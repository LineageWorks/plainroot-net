#include <plainroot/net/net.h>

#include <curl/curl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <future>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
constexpr size_t kCurlMaxWriteSize = CURL_MAX_WRITE_SIZE;
constexpr size_t kMaximumHeadersPerBlock = 1024;
constexpr size_t kMaximumRequestHeaders = 1024;
constexpr uint32_t kMaximumTimeoutMs = 24u * 60u * 60u * 1000u;
constexpr size_t kMaximumUrlBytes = 8192;
static_assert(kCurlMaxWriteSize <= PLAINROOT_NET_MIN_QUEUED_STREAM_BYTES,
              "stream queue minimum must fit one libcurl write callback");

struct Header {
  std::string name;
  std::string value;
};

struct Event {
  plainroot_net_event_kind_v1 kind = PLAINROOT_NET_EVENT_COMPLETE;
  uint64_t request_id = 0;
  uint32_t http_status = 0;
  std::vector<Header> headers;
  std::vector<uint8_t> bytes;
  plainroot_net_outcome_v1 outcome = PLAINROOT_NET_OUTCOME_INTERNAL_ERROR;
};

struct ClientOptions {
  uint32_t maximum_outstanding_requests =
      PLAINROOT_NET_DEFAULT_MAX_OUTSTANDING_REQUESTS;
  uint32_t maximum_queued_stream_chunks =
      PLAINROOT_NET_DEFAULT_MAX_QUEUED_STREAM_CHUNKS;
  uint64_t maximum_queued_stream_bytes =
      PLAINROOT_NET_DEFAULT_MAX_QUEUED_STREAM_BYTES;
  uint64_t maximum_response_bytes = PLAINROOT_NET_DEFAULT_MAX_RESPONSE_BYTES;
  uint64_t maximum_request_bytes = PLAINROOT_NET_DEFAULT_MAX_REQUEST_BYTES;
  uint64_t maximum_in_flight_body_bytes =
      PLAINROOT_NET_DEFAULT_MAX_IN_FLIGHT_BODY_BYTES;
  uint32_t maximum_response_header_bytes =
      PLAINROOT_NET_DEFAULT_MAX_HEADER_BYTES;
  uint32_t maximum_request_header_bytes =
      PLAINROOT_NET_DEFAULT_MAX_HEADER_BYTES;
  uint32_t default_connect_timeout_ms =
      PLAINROOT_NET_DEFAULT_CONNECT_TIMEOUT_MS;
  uint32_t default_total_timeout_ms = PLAINROOT_NET_DEFAULT_TOTAL_TIMEOUT_MS;
  uint32_t default_idle_timeout_ms = PLAINROOT_NET_DEFAULT_IDLE_TIMEOUT_MS;
  uint32_t default_maximum_redirects = PLAINROOT_NET_DEFAULT_MAX_REDIRECTS;
};

struct ClientState;
struct Request;

struct EventQueue {
  std::vector<std::optional<Event>> slots;
  size_t head = 0;
  size_t count = 0;

  void initialize(size_t capacity) { slots.resize(capacity); }
  size_t physical(size_t logical) const {
    return (head + logical) % slots.size();
  }
  bool push(Event &&event) {
    if (count == slots.size())
      return false;
    auto &slot = slots[physical(count)];
    if (slot.has_value())
      return false;
    slot.emplace(std::move(event));
    ++count;
    return true;
  }
  bool take_first_deliverable(
      const std::unordered_map<uint64_t, std::shared_ptr<Request>> &requests,
      Event &output, std::shared_ptr<Request> &request);
  bool has_deliverable(
      const std::unordered_map<uint64_t, std::shared_ptr<Request>> &requests)
      const;
  bool empty() const { return count == 0; }
  void clear() {
    for (size_t i = 0; i < count; ++i)
      slots[physical(i)].reset();
    head = 0;
    count = 0;
  }
};

struct Request {
  ClientState *client = nullptr;
  uint64_t id = 0;
  std::string method;
  std::string url;
  std::string proxy_url;
  std::vector<Header> request_headers;
  std::vector<uint8_t> request_body;
  std::vector<uint8_t> buffered_body;
  std::vector<Header> response_headers;
  plainroot_net_response_mode_v1 response_mode =
      PLAINROOT_NET_RESPONSE_BUFFERED;
  plainroot_net_redirect_policy_v1 redirect_policy =
      PLAINROOT_NET_REDIRECT_SAME_ORIGIN;
  plainroot_net_proxy_policy_v1 proxy_policy = PLAINROOT_NET_PROXY_SYSTEM;
  uint64_t maximum_response_bytes = PLAINROOT_NET_DEFAULT_MAX_RESPONSE_BYTES;
  uint32_t connect_timeout_ms = PLAINROOT_NET_DEFAULT_CONNECT_TIMEOUT_MS;
  uint32_t total_timeout_ms = PLAINROOT_NET_DEFAULT_TOTAL_TIMEOUT_MS;
  uint32_t idle_timeout_ms = PLAINROOT_NET_DEFAULT_IDLE_TIMEOUT_MS;
  uint32_t maximum_redirects = PLAINROOT_NET_DEFAULT_MAX_REDIRECTS;
  uint32_t redirect_count = 0;
  uint32_t http_status = 0;
  uint64_t received_body_bytes = 0;
  uint64_t response_header_bytes = 0;
  uint64_t accounted_request_bytes = 0;
  uint64_t accounted_response_bytes = 0;
  size_t location_header_index = std::numeric_limits<size_t>::max();
  uint64_t last_downloaded = 0;
  uint64_t last_uploaded = 0;
  Clock::time_point started_at{};
  Clock::time_point last_activity{};
  std::optional<plainroot_net_outcome_v1> forced_outcome;
  std::string redirect_target;
  CURL *easy = nullptr;
  curl_slist *curl_headers = nullptr;
  bool headers_emitted = false;
  bool pressure_paused = false;
  bool curl_paused = false;
  bool terminal = false; // Protected by ClientState::mutex.
  std::atomic<bool> user_paused{false};
  std::atomic<bool> cancellation_requested{false};

  ~Request() {
    if (easy != nullptr)
      curl_easy_cleanup(easy);
    if (curl_headers != nullptr)
      curl_slist_free_all(curl_headers);
  }
};

struct ClientState {
  explicit ClientState(ClientOptions value)
      : options(std::move(value)), owner_thread(std::this_thread::get_id()) {}
  ~ClientState() {
    if (worker.joinable()) {
      stopping.store(true);
      if (worker_wakeup_fd >= 0) {
        const uint64_t one = 1;
        (void)write(worker_wakeup_fd, &one, sizeof(one));
      }
      worker.join();
    }
    if (notification_fd >= 0)
      close(notification_fd);
    if (worker_wakeup_fd >= 0)
      close(worker_wakeup_fd);
  }

  ClientOptions options;
  std::thread::id owner_thread;
  int notification_fd = -1;
  int worker_wakeup_fd = -1;
  std::thread worker;
  std::mutex mutex;
  std::unordered_map<uint64_t, std::shared_ptr<Request>> requests;
  std::deque<std::shared_ptr<Request>> pending;
  EventQueue events;
  uint64_t next_request_id = 1;
  uint64_t queued_stream_bytes = 0;
  uint32_t queued_stream_chunks = 0;
  uint64_t in_flight_body_bytes = 0;
  uint32_t reserved_submissions = 0;
  std::atomic<bool> stopping{false};
  bool dispatching = false;
};

bool EventQueue::take_first_deliverable(
    const std::unordered_map<uint64_t, std::shared_ptr<Request>> &requests,
    Event &output, std::shared_ptr<Request> &request) {
  size_t chosen = count;
  for (size_t logical = 0; logical < count; ++logical) {
    const auto &candidate = slots[physical(logical)];
    if (!candidate.has_value())
      continue;
    const auto found = requests.find(candidate->request_id);
    if (found != requests.end() && found->second->user_paused.load())
      continue;
    chosen = logical;
    break;
  }
  if (chosen == count)
    return false;
  output = std::move(*slots[physical(chosen)]);
  slots[physical(chosen)].reset();
  const auto found = requests.find(output.request_id);
  request = found == requests.end() ? nullptr : found->second;
  for (size_t logical = chosen; logical + 1 < count; ++logical)
    slots[physical(logical)] = std::move(slots[physical(logical + 1)]);
  slots[physical(count - 1)].reset();
  --count;
  if (count == 0)
    head = 0;
  return true;
}

bool EventQueue::has_deliverable(
    const std::unordered_map<uint64_t, std::shared_ptr<Request>> &requests)
    const {
  for (size_t logical = 0; logical < count; ++logical) {
    const auto &candidate = slots[physical(logical)];
    if (!candidate.has_value())
      continue;
    const auto found = requests.find(candidate->request_id);
    if (found == requests.end() || !found->second->user_paused.load())
      return true;
  }
  return false;
}

std::once_flag curl_init_once;
CURLcode curl_init_result = CURLE_FAILED_INIT;

void initialize_curl() {
  std::call_once(curl_init_once, [] {
    curl_init_result = curl_global_init(CURL_GLOBAL_DEFAULT);
  });
}

void signal_fd(int fd) {
  if (fd < 0)
    return;
  const uint64_t one = 1;
  ssize_t result;
  do {
    result = write(fd, &one, sizeof(one));
  } while (result < 0 && errno == EINTR);
}

void drain_fd(int fd) {
  uint64_t value = 0;
  while (true) {
    const ssize_t result = read(fd, &value, sizeof(value));
    if (result == static_cast<ssize_t>(sizeof(value)))
      continue;
    if (result < 0 && errno == EINTR)
      continue;
    break;
  }
}

bool is_token_char(unsigned char ch) {
  if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') ||
      (ch >= 'a' && ch <= 'z'))
    return true;
  switch (ch) {
  case '!':
  case '#':
  case '$':
  case '%':
  case '&':
  case '\'':
  case '*':
  case '+':
  case '-':
  case '.':
  case '^':
  case '_':
  case '`':
  case '|':
  case '~':
    return true;
  default:
    return false;
  }
}

bool valid_token(std::string_view value) {
  return !value.empty() &&
         std::all_of(value.begin(), value.end(),
                     [](unsigned char ch) { return is_token_char(ch); });
}

bool valid_field_value(std::string_view value) {
  return std::none_of(value.begin(), value.end(), [](unsigned char ch) {
    return (ch < 0x20 && ch != '\t') || ch == 0x7f;
  });
}

std::string lower_ascii(std::string value) {
  for (char &ch : value)
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  return value;
}

std::string trim_ows(std::string_view input) {
  size_t begin = 0, end = input.size();
  while (begin < end && (input[begin] == ' ' || input[begin] == '\t'))
    ++begin;
  while (end > begin && (input[end - 1] == ' ' || input[end - 1] == '\t'))
    --end;
  return std::string(input.substr(begin, end - begin));
}

bool url_parts(const std::string &input, CURLU *url, std::string &scheme,
               std::string &host, std::string &port, bool reject_credentials,
               bool http_only) {
  if (curl_url_set(url, CURLUPART_URL, input.c_str(), 0) != CURLUE_OK)
    return false;
  char *scheme_raw = nullptr, *host_raw = nullptr, *port_raw = nullptr;
  char *user_raw = nullptr, *password_raw = nullptr;
  bool valid =
      curl_url_get(url, CURLUPART_SCHEME, &scheme_raw, 0) == CURLUE_OK &&
      curl_url_get(url, CURLUPART_HOST, &host_raw, 0) == CURLUE_OK;
  if (valid) {
    scheme = lower_ascii(scheme_raw);
    host = lower_ascii(host_raw);
    if (http_only && scheme != "http" && scheme != "https")
      valid = false;
    if (reject_credentials &&
        (curl_url_get(url, CURLUPART_USER, &user_raw, CURLU_GET_EMPTY) ==
             CURLUE_OK ||
         curl_url_get(url, CURLUPART_PASSWORD, &password_raw,
                      CURLU_GET_EMPTY) == CURLUE_OK))
      valid = false;
    if (curl_url_get(url, CURLUPART_PORT, &port_raw, CURLU_DEFAULT_PORT) ==
        CURLUE_OK)
      port = port_raw;
    else
      valid = false;
  }
  curl_free(scheme_raw);
  curl_free(host_raw);
  curl_free(port_raw);
  curl_free(user_raw);
  curl_free(password_raw);
  return valid;
}

bool valid_http_url(const std::string &input) {
  CURLU *url = curl_url();
  if (!url)
    return false;
  std::string scheme, host, port;
  const bool result = url_parts(input, url, scheme, host, port, true, true);
  curl_url_cleanup(url);
  return result;
}

bool valid_proxy_url(const std::string &input) {
  CURLU *url = curl_url();
  if (!url)
    return false;
  std::string scheme, host, port;
  const bool parts = url_parts(input, url, scheme, host, port, true, false);
  curl_url_cleanup(url);
  return parts && (scheme == "http" || scheme == "https" ||
                   scheme == "socks5" || scheme == "socks5h");
}

bool same_origin(const std::string &left, const std::string &right) {
  CURLU *a = curl_url(), *b = curl_url();
  if (!a || !b) {
    if (a)
      curl_url_cleanup(a);
    if (b)
      curl_url_cleanup(b);
    return false;
  }
  std::string as, ah, ap, bs, bh, bp;
  const bool av = url_parts(left, a, as, ah, ap, true, true);
  const bool bv = url_parts(right, b, bs, bh, bp, true, true);
  curl_url_cleanup(a);
  curl_url_cleanup(b);
  return av && bv && as == bs && ah == bh && ap == bp;
}

bool resolve_same_origin_redirect(const Request &request,
                                  std::string_view location,
                                  std::string &resolved) {
  const std::string ref = trim_ows(location);
  if (ref.empty() || ref.size() > 8192)
    return false;
  CURLU *url = curl_url();
  if (!url)
    return false;
  std::string candidate;
  bool valid =
      curl_url_set(url, CURLUPART_URL, request.url.c_str(), 0) == CURLUE_OK;
  if (valid)
    valid = curl_url_set(url, CURLUPART_URL, ref.c_str(), 0) == CURLUE_OK;
  char *absolute = nullptr;
  if (valid && curl_url_get(url, CURLUPART_URL, &absolute, 0) == CURLUE_OK)
    candidate.assign(absolute);
  else
    valid = false;
  curl_free(absolute);
  std::string scheme, host, port;
  if (valid)
    valid = url_parts(candidate, url, scheme, host, port, true, true);
  curl_url_cleanup(url);
  if (!valid || !same_origin(request.url, candidate))
    return false;
  resolved = std::move(candidate);
  return true;
}

bool push_event(ClientState *client, Event &&event) {
  bool pushed = false;
  {
    std::lock_guard lock(client->mutex);
    if (event.kind == PLAINROOT_NET_EVENT_DATA) {
      if (event.bytes.size() > client->options.maximum_queued_stream_bytes ||
          client->queued_stream_bytes >
              client->options.maximum_queued_stream_bytes -
                  event.bytes.size() ||
          client->queued_stream_chunks >=
              client->options.maximum_queued_stream_chunks)
        return false;
      const auto found = client->requests.find(event.request_id);
      if (found == client->requests.end() ||
          found->second->cancellation_requested.load() ||
          found->second->terminal)
        return false;
    }
    const bool stream_data = event.kind == PLAINROOT_NET_EVENT_DATA;
    const size_t data_size = event.bytes.size();
    pushed = client->events.push(std::move(event));
    if (pushed && stream_data) {
      client->queued_stream_bytes += data_size;
      ++client->queued_stream_chunks;
    }
  }
  if (pushed)
    signal_fd(client->notification_fd);
  return pushed;
}

void undo_response_budget(Request &request, uint64_t bytes) {
  std::lock_guard lock(request.client->mutex);
  request.client->in_flight_body_bytes -= bytes;
  request.accounted_response_bytes -= bytes;
}

void commit_terminal(ClientState *client,
                     const std::shared_ptr<Request> &request,
                     plainroot_net_outcome_v1 requested) {
  Event event;
  event.kind = PLAINROOT_NET_EVENT_COMPLETE;
  event.request_id = request->id;
  event.http_status = request->http_status;
  event.outcome = requested;
  bool queued = false;
  {
    std::lock_guard lock(client->mutex);
    if (request->terminal)
      return;
    if (request->cancellation_requested.load())
      event.outcome = PLAINROOT_NET_OUTCOME_CANCELLED;
    request->terminal = true;
    client->in_flight_body_bytes -= request->accounted_request_bytes;
    request->accounted_request_bytes = 0;
    request->request_body.clear();
    std::vector<uint8_t>().swap(request->request_body);
    if (event.outcome == PLAINROOT_NET_OUTCOME_OK &&
        request->response_mode == PLAINROOT_NET_RESPONSE_BUFFERED) {
      event.bytes = std::move(request->buffered_body);
    } else {
      client->in_flight_body_bytes -= request->accounted_response_bytes;
      request->accounted_response_bytes = 0;
      request->buffered_body.clear();
      std::vector<uint8_t>().swap(request->buffered_body);
    }
    // The fixed ring reserves one COMPLETE slot for every accepted request.
    queued = client->events.push(std::move(event));
  }
  if (queued)
    signal_fd(client->notification_fd);
}

size_t curl_write_callback(char *, size_t, size_t, void *);
size_t curl_header_callback(char *, size_t, size_t, void *);
int curl_progress_callback(void *, curl_off_t, curl_off_t, curl_off_t,
                           curl_off_t);

bool set_easy_options(Request &request, CURL *easy) {
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                           Clock::now() - request.started_at)
                           .count();
  if (elapsed >= request.total_timeout_ms) {
    request.forced_outcome = PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT;
    return false;
  }
  const long remaining = static_cast<long>(std::max<int64_t>(
      1, static_cast<int64_t>(request.total_timeout_ms) - elapsed));
  request.last_activity = Clock::now();
  request.last_downloaded = request.last_uploaded = 0;
  request.http_status = 0;
  request.response_headers.clear();
  request.headers_emitted = false;
  request.location_header_index = std::numeric_limits<size_t>::max();
  request.redirect_target.clear();
  request.forced_outcome.reset();
  auto set = [easy](CURLoption option, auto value) {
    return curl_easy_setopt(easy, option, value) == CURLE_OK;
  };
  if (!set(CURLOPT_URL, request.url.c_str()) ||
      !set(CURLOPT_PROTOCOLS_STR, "http,https") ||
      !set(CURLOPT_REDIR_PROTOCOLS_STR, "http,https") ||
      !set(CURLOPT_FOLLOWLOCATION, 0L) || !set(CURLOPT_NOSIGNAL, 1L) ||
      !set(CURLOPT_SSL_VERIFYPEER, 1L) || !set(CURLOPT_SSL_VERIFYHOST, 2L) ||
      !set(CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L) ||
      !set(CURLOPT_FAILONERROR, 0L) || !set(CURLOPT_ACCEPT_ENCODING, "") ||
      !set(CURLOPT_CONNECTTIMEOUT_MS,
           static_cast<long>(request.connect_timeout_ms)) ||
      !set(CURLOPT_TIMEOUT_MS, remaining) ||
      !set(CURLOPT_WRITEFUNCTION, &curl_write_callback) ||
      !set(CURLOPT_WRITEDATA, &request) ||
      !set(CURLOPT_HEADERFUNCTION, &curl_header_callback) ||
      !set(CURLOPT_HEADERDATA, &request) ||
      !set(CURLOPT_XFERINFOFUNCTION, &curl_progress_callback) ||
      !set(CURLOPT_XFERINFODATA, &request) || !set(CURLOPT_NOPROGRESS, 0L) ||
      !set(CURLOPT_PRIVATE, &request))
    return false;

  if (request.proxy_policy == PLAINROOT_NET_PROXY_DISABLED) {
    if (!set(CURLOPT_PROXY, "") || !set(CURLOPT_NOPROXY, ""))
      return false;
  } else if (request.proxy_policy == PLAINROOT_NET_PROXY_EXPLICIT) {
    if (!set(CURLOPT_PROXY, request.proxy_url.c_str()) ||
        !set(CURLOPT_NOPROXY, ""))
      return false;
  }

  request.curl_headers = nullptr;
  for (const Header &header : request.request_headers) {
    const std::string line = header.name + ": " + header.value;
    curl_slist *next = curl_slist_append(request.curl_headers, line.c_str());
    if (!next)
      return false;
    request.curl_headers = next;
  }
  if (request.curl_headers && !set(CURLOPT_HTTPHEADER, request.curl_headers))
    return false;

  if (request.method == "HEAD") {
    if (!set(CURLOPT_NOBODY, 1L))
      return false;
  } else if (request.method == "GET" && request.request_body.empty()) {
    if (!set(CURLOPT_HTTPGET, 1L))
      return false;
  } else if (request.method == "POST") {
    if (!set(CURLOPT_POST, 1L) ||
        !set(CURLOPT_POSTFIELDS,
             request.request_body.empty()
                 ? static_cast<const void *>("")
                 : static_cast<const void *>(request.request_body.data())) ||
        !set(CURLOPT_POSTFIELDSIZE_LARGE,
             static_cast<curl_off_t>(request.request_body.size())))
      return false;
  } else {
    if (!request.request_body.empty() &&
        (!set(CURLOPT_POSTFIELDS, request.request_body.data()) ||
         !set(CURLOPT_POSTFIELDSIZE_LARGE,
              static_cast<curl_off_t>(request.request_body.size()))))
      return false;
    if (!set(CURLOPT_CUSTOMREQUEST, request.method.c_str()))
      return false;
  }
  return true;
}

plainroot_net_outcome_v1 map_curl_error(CURLcode code, Request &request,
                                        CURL *easy) {
  if (request.forced_outcome)
    return *request.forced_outcome;
  if (code == CURLE_OK)
    return PLAINROOT_NET_OUTCOME_OK;
  if (code == CURLE_OPERATION_TIMEDOUT) {
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             Clock::now() - request.started_at)
                             .count();
    if (elapsed >= request.total_timeout_ms)
      return PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT;
    curl_off_t connect_time = 0;
    (void)curl_easy_getinfo(easy, CURLINFO_CONNECT_TIME_T, &connect_time);
    return connect_time == 0 && elapsed >= request.connect_timeout_ms
               ? PLAINROOT_NET_OUTCOME_CONNECT_TIMEOUT
               : PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT;
  }
  switch (code) {
  case CURLE_PEER_FAILED_VERIFICATION:
  case CURLE_SSL_CONNECT_ERROR:
  case CURLE_SSL_CERTPROBLEM:
  case CURLE_SSL_CACERT_BADFILE:
    return PLAINROOT_NET_OUTCOME_TLS_ERROR;
  case CURLE_URL_MALFORMAT:
  case CURLE_UNSUPPORTED_PROTOCOL:
    return PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
  default:
    return PLAINROOT_NET_OUTCOME_NETWORK_ERROR;
  }
}

size_t curl_write_callback(char *data, size_t size, size_t count,
                           void *opaque) {
  auto *request = static_cast<Request *>(opaque);
  if (!request || (size && count > SIZE_MAX / size))
    return 0;
  const size_t bytes = size * count;
  if (bytes == 0)
    return 0;
  request->last_activity = Clock::now();
  if (bytes > request->maximum_response_bytes ||
      request->received_body_bytes > request->maximum_response_bytes - bytes) {
    request->forced_outcome = PLAINROOT_NET_OUTCOME_RESPONSE_TOO_LARGE;
    return 0;
  }
  if (request->response_mode == PLAINROOT_NET_RESPONSE_BUFFERED) {
    {
      std::lock_guard lock(request->client->mutex);
      const uint64_t limit =
          request->client->options.maximum_in_flight_body_bytes;
      if (bytes > limit ||
          request->client->in_flight_body_bytes > limit - bytes) {
        request->forced_outcome = PLAINROOT_NET_OUTCOME_RESPONSE_TOO_LARGE;
        return 0;
      }
      request->client->in_flight_body_bytes += bytes;
      request->accounted_response_bytes += bytes;
    }
    try {
      request->buffered_body.reserve(request->buffered_body.size() + bytes);
      request->buffered_body.insert(request->buffered_body.end(),
                                    reinterpret_cast<uint8_t *>(data),
                                    reinterpret_cast<uint8_t *>(data) + bytes);
      request->received_body_bytes += bytes;
      return bytes;
    } catch (...) {
      undo_response_budget(*request, bytes);
      request->forced_outcome = PLAINROOT_NET_OUTCOME_INTERNAL_ERROR;
      return 0;
    }
  }

  if (bytes > request->client->options.maximum_queued_stream_bytes ||
      bytes > kCurlMaxWriteSize) {
    request->forced_outcome = PLAINROOT_NET_OUTCOME_INTERNAL_ERROR;
    return 0;
  }
  if (request->user_paused.load()) {
    request->curl_paused = true;
    return CURL_WRITEFUNC_PAUSE;
  }
  try {
    Event event;
    event.kind = PLAINROOT_NET_EVENT_DATA;
    event.request_id = request->id;
    event.http_status = request->http_status;
    event.outcome = PLAINROOT_NET_OUTCOME_OK;
    event.bytes.assign(reinterpret_cast<uint8_t *>(data),
                       reinterpret_cast<uint8_t *>(data) + bytes);
    if (!push_event(request->client, std::move(event))) {
      request->pressure_paused = true;
      request->curl_paused = true;
      return CURL_WRITEFUNC_PAUSE;
    }
    request->received_body_bytes += bytes;
    return bytes;
  } catch (...) {
    request->forced_outcome = PLAINROOT_NET_OUTCOME_INTERNAL_ERROR;
    return 0;
  }
}

size_t curl_header_callback(char *data, size_t size, size_t count,
                            void *opaque) {
  auto *request = static_cast<Request *>(opaque);
  if (!request || (size && count > SIZE_MAX / size))
    return 0;
  const size_t bytes = size * count;
  if (bytes == 0)
    return 0;
  request->last_activity = Clock::now();
  const uint32_t limit = request->client->options.maximum_response_header_bytes;
  if (bytes > limit || request->response_header_bytes > limit - bytes) {
    request->forced_outcome = PLAINROOT_NET_OUTCOME_HEADERS_TOO_LARGE;
    return 0;
  }
  request->response_header_bytes += bytes;
  try {
    std::string_view line(data, bytes);
    if (line.ends_with("\r\n")) {
      line.remove_suffix(2);
    } else if (line.ends_with('\n')) {
      line.remove_suffix(1);
    } else {
      request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
      return 0;
    }
    // libcurl can deliver HTTP trailers through the same callback. This API
    // reports the response header block only, so ignore fields after its end.
    if (request->headers_emitted)
      return bytes;
    if (line.starts_with("HTTP/")) {
      request->response_headers.clear();
      request->headers_emitted = false;
      request->http_status = 0;
      request->location_header_index = std::numeric_limits<size_t>::max();
      const size_t space = line.find(' ');
      if (space == std::string_view::npos) {
        request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
        return 0;
      }
      size_t begin = space + 1;
      while (begin < line.size() && line[begin] == ' ')
        ++begin;
      uint32_t status = 0;
      const size_t digits = std::min<size_t>(3, line.size() - begin);
      const auto parsed = std::from_chars(line.data() + begin,
                                          line.data() + begin + digits, status);
      if (digits != 3 || parsed.ec != std::errc{} ||
          parsed.ptr != line.data() + begin + digits || status < 100 ||
          status > 999 ||
          (begin + digits < line.size() && line[begin + digits] != ' ')) {
        request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
        return 0;
      }
      request->http_status = status;
      return bytes;
    }
    if (line.empty()) {
      if (request->http_status >= 100 && request->http_status < 200)
        return bytes;
      if (request->http_status >= 300 && request->http_status <= 399 &&
          request->location_header_index !=
              std::numeric_limits<size_t>::max() &&
          request->redirect_policy == PLAINROOT_NET_REDIRECT_SAME_ORIGIN) {
        if (request->redirect_count >= request->maximum_redirects) {
          request->forced_outcome = PLAINROOT_NET_OUTCOME_REDIRECT_REJECTED;
          return 0;
        }
        const std::string &location =
            request->response_headers[request->location_header_index].value;
        if (!resolve_same_origin_redirect(*request, location,
                                          request->redirect_target)) {
          request->forced_outcome = PLAINROOT_NET_OUTCOME_REDIRECT_REJECTED;
          return 0;
        }
        return 0;
      }
      Event event;
      event.kind = PLAINROOT_NET_EVENT_HEADERS;
      event.request_id = request->id;
      event.http_status = request->http_status;
      event.outcome = PLAINROOT_NET_OUTCOME_OK;
      event.headers = std::move(request->response_headers);
      if (!push_event(request->client, std::move(event))) {
        request->forced_outcome = PLAINROOT_NET_OUTCOME_INTERNAL_ERROR;
        return 0;
      }
      request->headers_emitted = true;
      return bytes;
    }
    if (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
      if (request->response_headers.empty()) {
        request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
        return 0;
      }
      std::string continuation = trim_ows(line);
      if (!valid_field_value(continuation)) {
        request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
        return 0;
      }
      if (!continuation.empty()) {
        auto &value = request->response_headers.back().value;
        value.push_back(' ');
        value += continuation;
      }
      return bytes;
    }
    const size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0 ||
        request->response_headers.size() >= kMaximumHeadersPerBlock) {
      request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
      return 0;
    }
    std::string name(line.substr(0, colon));
    if (!valid_token(name)) {
      request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
      return 0;
    }
    std::string value = trim_ows(line.substr(colon + 1));
    if (!valid_field_value(value)) {
      request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
      return 0;
    }
    request->response_headers.push_back({std::move(name), std::move(value)});
    if (lower_ascii(request->response_headers.back().name) == "location" &&
        request->location_header_index == std::numeric_limits<size_t>::max())
      request->location_header_index = request->response_headers.size() - 1;
    return bytes;
  } catch (...) {
    request->forced_outcome = PLAINROOT_NET_OUTCOME_INTERNAL_ERROR;
    return 0;
  }
}

int curl_progress_callback(void *opaque, curl_off_t, curl_off_t downloaded,
                           curl_off_t, curl_off_t uploaded) {
  auto *request = static_cast<Request *>(opaque);
  if (!request)
    return 1;
  const uint64_t received =
      static_cast<uint64_t>(std::max<curl_off_t>(0, downloaded));
  const uint64_t sent =
      static_cast<uint64_t>(std::max<curl_off_t>(0, uploaded));
  if (received != request->last_downloaded || sent != request->last_uploaded) {
    request->last_activity = Clock::now();
    request->last_downloaded = received;
    request->last_uploaded = sent;
  }
  return request->cancellation_requested.load() ? 1 : 0;
}

bool forbidden_request_header(std::string_view name) {
  const std::string value = lower_ascii(std::string(name));
  return value == "host" || value == "content-length" ||
         value == "transfer-encoding" || value == "connection" ||
         value == "proxy-authorization" || value == "proxy-connection";
}

plainroot_net_result_v1
validate_client_options(const plainroot_net_client_options_v1 *input,
                        ClientOptions &output) {
  if (!input)
    return PLAINROOT_NET_OK;
  if (input->struct_size < sizeof(*input))
    return PLAINROOT_NET_INVALID_ARGUMENT;
#define DEFAULT_FIELD(field, default_value)                                    \
  output.field = input->field == 0 ? default_value : input->field
  DEFAULT_FIELD(maximum_outstanding_requests,
                PLAINROOT_NET_DEFAULT_MAX_OUTSTANDING_REQUESTS);
  DEFAULT_FIELD(maximum_queued_stream_chunks,
                PLAINROOT_NET_DEFAULT_MAX_QUEUED_STREAM_CHUNKS);
  DEFAULT_FIELD(maximum_queued_stream_bytes,
                PLAINROOT_NET_DEFAULT_MAX_QUEUED_STREAM_BYTES);
  DEFAULT_FIELD(maximum_response_bytes,
                PLAINROOT_NET_DEFAULT_MAX_RESPONSE_BYTES);
  DEFAULT_FIELD(maximum_request_bytes, PLAINROOT_NET_DEFAULT_MAX_REQUEST_BYTES);
  DEFAULT_FIELD(maximum_in_flight_body_bytes,
                PLAINROOT_NET_DEFAULT_MAX_IN_FLIGHT_BODY_BYTES);
  DEFAULT_FIELD(maximum_response_header_bytes,
                PLAINROOT_NET_DEFAULT_MAX_HEADER_BYTES);
  DEFAULT_FIELD(maximum_request_header_bytes,
                PLAINROOT_NET_DEFAULT_MAX_HEADER_BYTES);
  DEFAULT_FIELD(default_connect_timeout_ms,
                PLAINROOT_NET_DEFAULT_CONNECT_TIMEOUT_MS);
  DEFAULT_FIELD(default_total_timeout_ms,
                PLAINROOT_NET_DEFAULT_TOTAL_TIMEOUT_MS);
  DEFAULT_FIELD(default_idle_timeout_ms, PLAINROOT_NET_DEFAULT_IDLE_TIMEOUT_MS);
  DEFAULT_FIELD(default_maximum_redirects, PLAINROOT_NET_DEFAULT_MAX_REDIRECTS);
#undef DEFAULT_FIELD
  if (output.maximum_outstanding_requests >
          PLAINROOT_NET_MAX_OUTSTANDING_REQUESTS ||
      output.maximum_queued_stream_chunks >
          PLAINROOT_NET_MAX_QUEUED_STREAM_CHUNKS ||
      output.maximum_queued_stream_bytes <
          PLAINROOT_NET_MIN_QUEUED_STREAM_BYTES ||
      output.maximum_queued_stream_bytes >
          PLAINROOT_NET_MAX_QUEUED_STREAM_BYTES ||
      output.maximum_response_bytes > PLAINROOT_NET_MAX_RESPONSE_BYTES ||
      output.maximum_request_bytes > PLAINROOT_NET_MAX_REQUEST_BYTES ||
      output.maximum_in_flight_body_bytes >
          PLAINROOT_NET_MAX_IN_FLIGHT_BODY_BYTES ||
      output.maximum_response_header_bytes > PLAINROOT_NET_MAX_HEADER_BYTES ||
      output.maximum_request_header_bytes > PLAINROOT_NET_MAX_HEADER_BYTES ||
      output.default_connect_timeout_ms > kMaximumTimeoutMs ||
      output.default_total_timeout_ms > kMaximumTimeoutMs ||
      output.default_idle_timeout_ms > kMaximumTimeoutMs ||
      output.default_maximum_redirects > PLAINROOT_NET_MAX_REDIRECTS)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  return PLAINROOT_NET_OK;
}

plainroot_net_result_v1
copy_request_options(ClientState *client,
                     const plainroot_net_request_options_v1 *input,
                     std::shared_ptr<Request> &output) {
  if (!input || input->struct_size < sizeof(*input) || !input->method ||
      !input->url || (input->header_count && !input->headers) ||
      (input->body_size && !input->body) ||
      input->header_count > kMaximumRequestHeaders)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  if (strnlen(input->method, 33) > 32 ||
      strnlen(input->url, kMaximumUrlBytes + 1) > kMaximumUrlBytes ||
      input->body_size > client->options.maximum_in_flight_body_bytes)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  if ((input->response_mode != PLAINROOT_NET_RESPONSE_BUFFERED &&
       input->response_mode != PLAINROOT_NET_RESPONSE_STREAMED) ||
      (input->redirect_policy != PLAINROOT_NET_REDIRECT_SAME_ORIGIN &&
       input->redirect_policy != PLAINROOT_NET_REDIRECT_NONE) ||
      (input->proxy_policy != PLAINROOT_NET_PROXY_SYSTEM &&
       input->proxy_policy != PLAINROOT_NET_PROXY_DISABLED &&
       input->proxy_policy != PLAINROOT_NET_PROXY_EXPLICIT))
    return PLAINROOT_NET_INVALID_ARGUMENT;
  try {
    auto request = std::make_shared<Request>();
    request->client = client;
    request->method = input->method;
    request->url = input->url;
    if (!valid_token(request->method) || request->method.size() > 32 ||
        !valid_http_url(request->url))
      return PLAINROOT_NET_INVALID_ARGUMENT;
    request->response_mode = input->response_mode;
    request->redirect_policy = input->redirect_policy;
    request->proxy_policy = input->proxy_policy;
    request->maximum_response_bytes =
        input->maximum_response_bytes == 0
            ? client->options.maximum_response_bytes
            : input->maximum_response_bytes;
    request->connect_timeout_ms =
        input->connect_timeout_ms == 0
            ? client->options.default_connect_timeout_ms
            : input->connect_timeout_ms;
    request->total_timeout_ms = input->total_timeout_ms == 0
                                    ? client->options.default_total_timeout_ms
                                    : input->total_timeout_ms;
    request->idle_timeout_ms = input->idle_timeout_ms == 0
                                   ? client->options.default_idle_timeout_ms
                                   : input->idle_timeout_ms;
    request->maximum_redirects = input->maximum_redirects == 0
                                     ? client->options.default_maximum_redirects
                                     : input->maximum_redirects;
    if (request->maximum_response_bytes == 0 ||
        request->maximum_response_bytes >
            client->options.maximum_response_bytes ||
        request->connect_timeout_ms == 0 ||
        request->connect_timeout_ms > kMaximumTimeoutMs ||
        request->total_timeout_ms == 0 ||
        request->total_timeout_ms > kMaximumTimeoutMs ||
        request->idle_timeout_ms == 0 ||
        request->idle_timeout_ms > kMaximumTimeoutMs ||
        request->maximum_redirects > PLAINROOT_NET_MAX_REDIRECTS ||
        input->body_size > client->options.maximum_request_bytes ||
        (request->method == "HEAD" && input->body_size != 0))
      return PLAINROOT_NET_INVALID_ARGUMENT;
    if (request->proxy_policy == PLAINROOT_NET_PROXY_EXPLICIT) {
      if (!input->proxy_url ||
          strnlen(input->proxy_url, kMaximumUrlBytes + 1) > kMaximumUrlBytes)
        return PLAINROOT_NET_INVALID_ARGUMENT;
      request->proxy_url = input->proxy_url;
      if (!valid_proxy_url(request->proxy_url))
        return PLAINROOT_NET_INVALID_ARGUMENT;
    }
    if (input->body_size) {
      const auto *body = static_cast<const uint8_t *>(input->body);
      request->request_body.assign(body, body + input->body_size);
      request->accounted_request_bytes = input->body_size;
    }
    size_t total_header_bytes = 0;
    request->request_headers.reserve(input->header_count);
    for (size_t i = 0; i < input->header_count; ++i) {
      const auto &header = input->headers[i];
      if (header.struct_size < sizeof(header) || !header.name || !header.value)
        return PLAINROOT_NET_INVALID_ARGUMENT;
      const size_t name_length = strnlen(
          header.name, client->options.maximum_request_header_bytes + 1u);
      const size_t value_length = strnlen(
          header.value, client->options.maximum_request_header_bytes + 1u);
      if (name_length > client->options.maximum_request_header_bytes ||
          value_length > client->options.maximum_request_header_bytes)
        return PLAINROOT_NET_INVALID_ARGUMENT;
      std::string name(header.name, name_length);
      std::string value(header.value, value_length);
      const size_t line_bytes = name.size() + value.size() + 4u;
      if (!valid_token(name) || forbidden_request_header(name) ||
          !valid_field_value(value) ||
          total_header_bytes > client->options.maximum_request_header_bytes ||
          line_bytes >
              client->options.maximum_request_header_bytes - total_header_bytes)
        return PLAINROOT_NET_INVALID_ARGUMENT;
      total_header_bytes += line_bytes;
      request->request_headers.push_back({std::move(name), std::move(value)});
    }
    output = std::move(request);
    return PLAINROOT_NET_OK;
  } catch (const std::bad_alloc &) {
    return PLAINROOT_NET_OUT_OF_MEMORY;
  } catch (...) {
    return PLAINROOT_NET_INVALID_ARGUMENT;
  }
}

void erase_data_events_locked(ClientState *client, uint64_t request_id);

struct Worker {
  ClientState *client;
  CURLM *multi;
  std::unordered_map<uint64_t, std::shared_ptr<Request>> active;

  void cleanup(Request &request) {
    if (request.easy) {
      (void)curl_multi_remove_handle(multi, request.easy);
      curl_easy_cleanup(request.easy);
      request.easy = nullptr;
    }
    if (request.curl_headers) {
      curl_slist_free_all(request.curl_headers);
      request.curl_headers = nullptr;
    }
  }

  void finish(const std::shared_ptr<Request> &request,
              plainroot_net_outcome_v1 outcome) {
    cleanup(*request);
    active.erase(request->id);
    commit_terminal(client, request, outcome);
  }

  bool add_request(const std::shared_ptr<Request> &request) {
    try {
      request->easy = curl_easy_init();
      if (!request->easy)
        return false;
      if (!set_easy_options(*request, request->easy)) {
        cleanup(*request);
        return false;
      }
      if (curl_multi_add_handle(multi, request->easy) != CURLM_OK) {
        cleanup(*request);
        return false;
      }
      return true;
    } catch (...) {
      cleanup(*request);
      return false;
    }
  }

  void process_pending() {
    std::deque<std::shared_ptr<Request>> queued;
    {
      std::lock_guard lock(client->mutex);
      queued.swap(client->pending);
    }
    for (const auto &request : queued) {
      if (client->stopping.load() || request->cancellation_requested.load()) {
        commit_terminal(client, request, PLAINROOT_NET_OUTCOME_CANCELLED);
        continue;
      }
      try {
        active.emplace(request->id, request);
        request->started_at = Clock::now();
        if (!add_request(request))
          finish(request, request->forced_outcome.value_or(
                              PLAINROOT_NET_OUTCOME_INTERNAL_ERROR));
      } catch (...) {
        finish(request, PLAINROOT_NET_OUTCOME_INTERNAL_ERROR);
      }
    }
  }

  bool queue_has_resume_capacity() {
    std::lock_guard lock(client->mutex);
    const uint64_t low_bytes =
        client->options.maximum_queued_stream_bytes * 3u / 4u;
    const uint32_t low_chunks =
        client->options.maximum_queued_stream_chunks * 3u / 4u;
    return client->queued_stream_bytes <= low_bytes &&
           client->queued_stream_chunks <= low_chunks &&
           client->options.maximum_queued_stream_bytes -
                   client->queued_stream_bytes >=
               kCurlMaxWriteSize &&
           client->queued_stream_chunks <
               client->options.maximum_queued_stream_chunks;
  }

  void process_active_controls() {
    for (auto it = active.begin(); it != active.end();) {
      const auto request = it->second;
      const auto now = Clock::now();
      const auto total_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              now - request->started_at)
              .count();
      const auto idle_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              now - request->last_activity)
              .count();
      plainroot_net_outcome_v1 stop_outcome =
          PLAINROOT_NET_OUTCOME_INTERNAL_ERROR;
      bool should_finish = false;
      if (request->cancellation_requested.load()) {
        stop_outcome = PLAINROOT_NET_OUTCOME_CANCELLED;
        should_finish = true;
      } else if (total_ms >= request->total_timeout_ms) {
        stop_outcome = PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT;
        should_finish = true;
      } else if (!request->user_paused.load() && !request->pressure_paused &&
                 idle_ms >= request->idle_timeout_ms) {
        stop_outcome = PLAINROOT_NET_OUTCOME_IDLE_TIMEOUT;
        should_finish = true;
      }
      if (should_finish) {
        ++it;
        finish(request, stop_outcome);
        it = active.begin();
        continue;
      }
      if (request->curl_paused && !request->user_paused.load() &&
          (!request->pressure_paused || queue_has_resume_capacity())) {
        request->pressure_paused = false;
        request->curl_paused = false;
        const CURLcode result = curl_easy_pause(request->easy, CURLPAUSE_CONT);
        if (result != CURLE_OK) {
          ++it;
          finish(request, PLAINROOT_NET_OUTCOME_NETWORK_ERROR);
          it = active.begin();
          continue;
        }
      }
      ++it;
    }
  }

  void handle_redirect(const std::shared_ptr<Request> &request) {
    const uint32_t redirect_status = request->http_status;
    cleanup(*request);
    request->url = std::move(request->redirect_target);
    ++request->redirect_count;
    const bool to_get = request->method != "HEAD" &&
                        (redirect_status == 303 ||
                         (request->method == "POST" &&
                          (redirect_status == 301 || redirect_status == 302)));
    if (to_get) {
      request->method = "GET";
      request->request_body.clear();
      std::vector<uint8_t>().swap(request->request_body);
      {
        std::lock_guard lock(client->mutex);
        client->in_flight_body_bytes -= request->accounted_request_bytes;
        request->accounted_request_bytes = 0;
      }
      request->request_headers.erase(
          std::remove_if(
              request->request_headers.begin(), request->request_headers.end(),
              [](const Header &h) {
                const auto name = lower_ascii(h.name);
                return name.starts_with("content-") || name == "expect";
              }),
          request->request_headers.end());
    }
    if (!add_request(request))
      finish(request, request->forced_outcome.value_or(
                          PLAINROOT_NET_OUTCOME_INTERNAL_ERROR));
  }

  void process_messages() {
    int remaining = 0;
    while (CURLMsg *message = curl_multi_info_read(multi, &remaining)) {
      if (message->msg != CURLMSG_DONE)
        continue;
      Request *raw = nullptr;
      (void)curl_easy_getinfo(message->easy_handle, CURLINFO_PRIVATE, &raw);
      if (!raw) {
        (void)curl_multi_remove_handle(multi, message->easy_handle);
        curl_easy_cleanup(message->easy_handle);
        continue;
      }
      const auto found = active.find(raw->id);
      if (found == active.end())
        continue;
      const auto request = found->second;
      if (!request->redirect_target.empty()) {
        handle_redirect(request);
        continue;
      }
      long status = 0;
      (void)curl_easy_getinfo(message->easy_handle, CURLINFO_RESPONSE_CODE,
                              &status);
      if (request->http_status == 0 && status > 0)
        request->http_status = static_cast<uint32_t>(status);
      if (!request->headers_emitted && message->data.result == CURLE_OK)
        request->forced_outcome = PLAINROOT_NET_OUTCOME_INVALID_RESPONSE;
      finish(request, map_curl_error(message->data.result, *request,
                                     message->easy_handle));
    }
  }

  void cancel_all() {
    {
      std::lock_guard lock(client->mutex);
      for (auto &[id, request] : client->requests) {
        (void)id;
        request->user_paused.store(false);
      }
    }
    signal_fd(client->notification_fd);
    while (!active.empty()) {
      const auto request = active.begin()->second;
      {
        std::lock_guard lock(client->mutex);
        request->cancellation_requested.store(true);
        request->user_paused.store(false);
        erase_data_events_locked(client, request->id);
      }
      finish(request, PLAINROOT_NET_OUTCOME_CANCELLED);
    }
    std::deque<std::shared_ptr<Request>> queued;
    {
      std::lock_guard lock(client->mutex);
      queued.swap(client->pending);
      for (const auto &request : queued) {
        request->cancellation_requested.store(true);
        request->user_paused.store(false);
        erase_data_events_locked(client, request->id);
      }
    }
    for (const auto &request : queued)
      commit_terminal(client, request, PLAINROOT_NET_OUTCOME_CANCELLED);
  }

  void fail_all() {
    {
      std::lock_guard lock(client->mutex);
      for (auto &[id, request] : client->requests) {
        (void)id;
        request->user_paused.store(false);
      }
    }
    signal_fd(client->notification_fd);
    while (!active.empty()) {
      const auto request = active.begin()->second;
      {
        std::lock_guard lock(client->mutex);
        request->user_paused.store(false);
        erase_data_events_locked(client, request->id);
      }
      finish(request, PLAINROOT_NET_OUTCOME_INTERNAL_ERROR);
    }
    std::deque<std::shared_ptr<Request>> queued;
    {
      std::lock_guard lock(client->mutex);
      queued.swap(client->pending);
      for (const auto &request : queued) {
        request->user_paused.store(false);
        erase_data_events_locked(client, request->id);
      }
    }
    for (const auto &request : queued)
      commit_terminal(client, request, PLAINROOT_NET_OUTCOME_INTERNAL_ERROR);
  }

  void run() {
    while (true) {
      drain_fd(client->worker_wakeup_fd);
      process_pending();
      process_active_controls();
      if (client->stopping.load()) {
        cancel_all();
        break;
      }
      int running = 0;
      CURLMcode result;
      do {
        result = curl_multi_perform(multi, &running);
      } while (result == CURLM_CALL_MULTI_PERFORM);
      if (result != CURLM_OK)
        while (!active.empty())
          finish(active.begin()->second, PLAINROOT_NET_OUTCOME_INTERNAL_ERROR);
      process_messages();
      process_active_controls();
      if (client->stopping.load())
        continue;
      if (active.empty()) {
        pollfd wake{client->worker_wakeup_fd, POLLIN, 0};
        int ready;
        do {
          ready = poll(&wake, 1, -1);
        } while (ready < 0 && errno == EINTR);
      } else {
        curl_waitfd wake{client->worker_wakeup_fd, CURL_WAIT_POLLIN, 0};
        int ready = 0;
        if (curl_multi_poll(multi, &wake, 1, 50, &ready) != CURLM_OK)
          while (!active.empty())
            finish(active.begin()->second,
                   PLAINROOT_NET_OUTCOME_INTERNAL_ERROR);
      }
    }
  }
};

void worker_main(ClientState *client, std::promise<bool> ready) {
  try {
    initialize_curl();
  } catch (...) {
    ready.set_value(false);
    return;
  }
  if (curl_init_result != CURLE_OK) {
    ready.set_value(false);
    return;
  }
  CURLM *multi = curl_multi_init();
  if (!multi) {
    ready.set_value(false);
    return;
  }
  (void)curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, 16L);
  (void)curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, 8L);
  ready.set_value(true);
  Worker worker{client, multi, {}};
  try {
    worker.run();
  } catch (...) {
    client->stopping.store(true);
    worker.fail_all();
  }
  // A failed worker cannot accept work after it has stopped processing.
  client->stopping.store(true);
  curl_multi_cleanup(multi);
}

bool is_owner_thread(const ClientState *client) {
  return client && client->owner_thread == std::this_thread::get_id();
}

void erase_data_events_locked(ClientState *client, uint64_t request_id) {
  EventQueue &queue = client->events;
  size_t logical = 0;
  while (logical < queue.count) {
    const size_t index = queue.physical(logical);
    const auto &event = queue.slots[index];
    if (!event || event->request_id != request_id ||
        event->kind != PLAINROOT_NET_EVENT_DATA) {
      ++logical;
      continue;
    }
    client->queued_stream_bytes -= event->bytes.size();
    --client->queued_stream_chunks;
    queue.slots[index].reset();
    for (size_t move = logical; move + 1 < queue.count; ++move)
      queue.slots[queue.physical(move)] =
          std::move(queue.slots[queue.physical(move + 1)]);
    queue.slots[queue.physical(queue.count - 1)].reset();
    --queue.count;
    if (queue.count == 0)
      queue.head = 0;
  }
}

} // namespace

struct plainroot_net_client {
  ClientState state;
  explicit plainroot_net_client(ClientOptions options)
      : state(std::move(options)) {}
};

extern "C" PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_create_v1(const plainroot_net_client_options_v1 *options,
                               plainroot_net_client **output) {
  if (!output)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  *output = nullptr;
  ClientOptions values;
  const auto valid = validate_client_options(options, values);
  if (valid != PLAINROOT_NET_OK)
    return valid;
  try {
    auto client = std::make_unique<plainroot_net_client>(values);
    client->state.events.initialize(
        static_cast<size_t>(values.maximum_outstanding_requests) * 2u +
        values.maximum_queued_stream_chunks);
    client->state.notification_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    client->state.worker_wakeup_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (client->state.notification_fd < 0 || client->state.worker_wakeup_fd < 0)
      return PLAINROOT_NET_INTERNAL_ERROR;
    std::promise<bool> promise;
    auto future = promise.get_future();
    client->state.worker =
        std::thread(worker_main, &client->state, std::move(promise));
    if (!future.get()) {
      client->state.worker.join();
      return PLAINROOT_NET_INTERNAL_ERROR;
    }
    *output = client.release();
    return PLAINROOT_NET_OK;
  } catch (const std::bad_alloc &) {
    return PLAINROOT_NET_OUT_OF_MEMORY;
  } catch (...) {
    return PLAINROOT_NET_INTERNAL_ERROR;
  }
}

extern "C" PLAINROOT_NET_API int
plainroot_net_client_notification_fd_v1(const plainroot_net_client *client) {
  return client ? client->state.notification_fd : -1;
}

extern "C" PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_dispatch_v1(plainroot_net_client *client,
                                 size_t maximum_events,
                                 plainroot_net_event_fn_v1 callback,
                                 void *user_data, size_t *dispatched) {
  if (dispatched)
    *dispatched = 0;
  if (!client || !callback || !dispatched)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  ClientState &state = client->state;
  if (!is_owner_thread(&state))
    return PLAINROOT_NET_WRONG_THREAD;
  {
    std::lock_guard lock(state.mutex);
    if (state.dispatching)
      return PLAINROOT_NET_BUSY;
    state.dispatching = true;
  }
  struct Guard {
    ClientState &state;
    ~Guard() {
      std::lock_guard lock(state.mutex);
      state.dispatching = false;
    }
  } guard{state};

  drain_fd(state.notification_fd);
  const size_t limit =
      maximum_events == 0 ? std::numeric_limits<size_t>::max() : maximum_events;
  while (*dispatched < limit) {
    Event event;
    std::shared_ptr<Request> request;
    {
      std::lock_guard lock(state.mutex);
      if (!state.events.take_first_deliverable(state.requests, event, request))
        break;
      if (event.kind == PLAINROOT_NET_EVENT_DATA) {
        state.queued_stream_bytes -= event.bytes.size();
        --state.queued_stream_chunks;
      }
    }
    if (event.kind == PLAINROOT_NET_EVENT_DATA)
      signal_fd(state.worker_wakeup_fd);
    std::array<plainroot_net_header_v1, kMaximumHeadersPerBlock> headers;
    size_t header_count = 0;
    for (const Header &header : event.headers) {
      plainroot_net_header_v1 header_view{};
      header_view.struct_size = sizeof(header_view);
      header_view.name = header.name.c_str();
      header_view.value = header.value.c_str();
      headers[header_count++] = header_view;
    }
    plainroot_net_event_v1 view{};
    view.struct_size = sizeof(view);
    view.kind = event.kind;
    view.request_id = event.request_id;
    view.http_status = event.http_status;
    view.headers = header_count == 0 ? nullptr : headers.data();
    view.header_count = header_count;
    if (event.kind == PLAINROOT_NET_EVENT_DATA ||
        (event.kind == PLAINROOT_NET_EVENT_COMPLETE && request &&
         request->response_mode == PLAINROOT_NET_RESPONSE_BUFFERED)) {
      view.data = event.bytes.empty() ? nullptr : event.bytes.data();
      view.data_size = event.bytes.size();
    }
    view.outcome = event.outcome;
    const auto action = callback(&view, user_data);
    ++*dispatched;
    if (event.kind == PLAINROOT_NET_EVENT_DATA && request) {
      if (action == PLAINROOT_NET_STREAM_PAUSE) {
        {
          std::lock_guard lock(state.mutex);
          if (!state.stopping.load() &&
              !request->cancellation_requested.load() && !request->terminal)
            request->user_paused.store(true);
        }
        signal_fd(state.worker_wakeup_fd);
      } else if (action == PLAINROOT_NET_STREAM_CANCEL) {
        {
          std::lock_guard lock(state.mutex);
          // Match cancel_v1's linearization rule: once the worker commits a
          // terminal result, a later callback action cannot change that result
          // or discard data queued before its COMPLETE event.
          if (!state.stopping.load() && !request->terminal) {
            request->cancellation_requested.store(true);
            request->user_paused.store(false);
            erase_data_events_locked(&state, request->id);
          }
        }
        signal_fd(state.worker_wakeup_fd);
      }
    }
    if (event.kind == PLAINROOT_NET_EVENT_COMPLETE) {
      std::lock_guard lock(state.mutex);
      if (request) {
        state.in_flight_body_bytes -= request->accounted_response_bytes;
        request->accounted_response_bytes = 0;
      }
      state.requests.erase(event.request_id);
    }
  }
  bool remaining = false;
  {
    std::lock_guard lock(state.mutex);
    remaining = state.events.has_deliverable(state.requests);
  }
  if (remaining)
    signal_fd(state.notification_fd);
  return PLAINROOT_NET_OK;
}

extern "C" PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_submit_v1(plainroot_net_client *client,
                               const plainroot_net_request_options_v1 *options,
                               uint64_t *request_id) {
  if (request_id)
    *request_id = 0;
  if (!client || !request_id || !options ||
      options->struct_size < sizeof(*options))
    return PLAINROOT_NET_INVALID_ARGUMENT;
  ClientState &state = client->state;
  const uint64_t body_size = options->body_size;
  if (body_size > state.options.maximum_request_bytes ||
      body_size > state.options.maximum_in_flight_body_bytes)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  {
    std::lock_guard lock(state.mutex);
    if (state.stopping.load())
      return PLAINROOT_NET_SHUTTING_DOWN;
    if (state.requests.size() + state.reserved_submissions >=
            state.options.maximum_outstanding_requests ||
        body_size > state.options.maximum_in_flight_body_bytes -
                        state.in_flight_body_bytes)
      return PLAINROOT_NET_QUEUE_FULL;
    ++state.reserved_submissions;
    state.in_flight_body_bytes += body_size;
  }

  std::shared_ptr<Request> request;
  const auto copied = copy_request_options(&state, options, request);
  if (copied != PLAINROOT_NET_OK) {
    std::lock_guard lock(state.mutex);
    --state.reserved_submissions;
    state.in_flight_body_bytes -= body_size;
    return copied;
  }
  {
    std::lock_guard lock(state.mutex);
    --state.reserved_submissions;
    if (state.stopping.load()) {
      state.in_flight_body_bytes -= body_size;
      request->accounted_request_bytes = 0;
      return PLAINROOT_NET_SHUTTING_DOWN;
    }
    if (state.next_request_id == 0) {
      state.in_flight_body_bytes -= body_size;
      request->accounted_request_bytes = 0;
      return PLAINROOT_NET_INTERNAL_ERROR;
    }
    request->id = state.next_request_id++;
    try {
      state.requests.emplace(request->id, request);
      state.pending.push_back(request);
    } catch (...) {
      state.requests.erase(request->id);
      state.in_flight_body_bytes -= body_size;
      request->accounted_request_bytes = 0;
      return PLAINROOT_NET_OUT_OF_MEMORY;
    }
  }
  *request_id = request->id;
  signal_fd(state.worker_wakeup_fd);
  return PLAINROOT_NET_OK;
}

extern "C" PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_cancel_v1(plainroot_net_client *client,
                               uint64_t request_id) {
  if (!client || request_id == 0)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  ClientState &state = client->state;
  {
    std::lock_guard lock(state.mutex);
    const auto found = state.requests.find(request_id);
    if (found == state.requests.end())
      return PLAINROOT_NET_NOT_FOUND;
    if (found->second->terminal)
      return PLAINROOT_NET_TOO_LATE;
    found->second->cancellation_requested.store(true);
    found->second->user_paused.store(false);
    erase_data_events_locked(&state, request_id);
  }
  signal_fd(state.worker_wakeup_fd);
  return PLAINROOT_NET_OK;
}

extern "C" PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_resume_v1(plainroot_net_client *client,
                               uint64_t request_id) {
  if (!client || request_id == 0)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  ClientState &state = client->state;
  {
    std::lock_guard lock(state.mutex);
    const auto found = state.requests.find(request_id);
    if (found == state.requests.end())
      return PLAINROOT_NET_NOT_FOUND;
    if (found->second->response_mode != PLAINROOT_NET_RESPONSE_STREAMED)
      return PLAINROOT_NET_INVALID_ARGUMENT;
    found->second->user_paused.store(false);
  }
  signal_fd(state.worker_wakeup_fd);
  signal_fd(state.notification_fd);
  return PLAINROOT_NET_OK;
}

extern "C" PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_shutdown_v1(plainroot_net_client *client) {
  if (!client)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  ClientState &state = client->state;
  if (!is_owner_thread(&state))
    return PLAINROOT_NET_WRONG_THREAD;
  {
    std::lock_guard lock(state.mutex);
    if (state.dispatching)
      return PLAINROOT_NET_BUSY;
    state.stopping.store(true);
    for (auto &[id, request] : state.requests) {
      (void)id;
      if (!request->terminal) {
        request->cancellation_requested.store(true);
        erase_data_events_locked(&state, request->id);
      }
      request->user_paused.store(false);
    }
  }
  signal_fd(state.notification_fd);
  signal_fd(state.worker_wakeup_fd);
  if (state.worker.joinable())
    state.worker.join();
  return PLAINROOT_NET_OK;
}

extern "C" PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_release_v1(plainroot_net_client *client) {
  if (!client)
    return PLAINROOT_NET_INVALID_ARGUMENT;
  ClientState &state = client->state;
  if (!is_owner_thread(&state))
    return PLAINROOT_NET_WRONG_THREAD;
  {
    std::lock_guard lock(state.mutex);
    if (state.dispatching)
      return PLAINROOT_NET_BUSY;
  }
  const auto shutdown = plainroot_net_client_shutdown_v1(client);
  if (shutdown != PLAINROOT_NET_OK)
    return shutdown;
  {
    std::lock_guard lock(state.mutex);
    state.events.clear();
    for (auto &[id, request] : state.requests) {
      (void)id;
      state.in_flight_body_bytes -= request->accounted_response_bytes;
      state.in_flight_body_bytes -= request->accounted_request_bytes;
      request->accounted_response_bytes = 0;
      request->accounted_request_bytes = 0;
    }
    state.requests.clear();
    state.pending.clear();
    state.queued_stream_bytes = 0;
    state.queued_stream_chunks = 0;
  }
  delete client;
  return PLAINROOT_NET_OK;
}
