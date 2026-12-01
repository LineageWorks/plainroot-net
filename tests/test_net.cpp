#include <plainroot/net/net.h>

#include "timeout_classification.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace std::chrono_literals;

#define CHECK(expression)                                                     \
  do {                                                                        \
    if (!(expression)) {                                                      \
      std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                   #expression);                                             \
      std::exit(1);                                                           \
    }                                                                         \
  } while (false)

namespace {

bool send_all(int fd, std::string_view bytes) {
  size_t sent = 0;
  while (sent < bytes.size()) {
    const ssize_t result = send(fd, bytes.data() + sent, bytes.size() - sent,
                                MSG_NOSIGNAL);
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    sent += static_cast<size_t>(result);
  }
  return true;
}

class HttpServer {
 public:
  HttpServer() {
    listen_fd_ = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(listen_fd_ >= 0);

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CHECK(bind(listen_fd_, reinterpret_cast<sockaddr*>(&address),
               sizeof(address)) == 0);
    CHECK(listen(listen_fd_, 8) == 0);

    socklen_t address_size = sizeof(address);
    CHECK(getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&address),
                      &address_size) == 0);
    port_ = ntohs(address.sin_port);
    worker_ = std::thread([this] { run(); });
  }

  HttpServer(const HttpServer&) = delete;
  HttpServer& operator=(const HttpServer&) = delete;

  ~HttpServer() {
    stopping_ = true;
    (void)shutdown(listen_fd_, SHUT_RDWR);
    if (worker_.joinable()) worker_.join();
    close(listen_fd_);
  }

  std::string url(std::string_view path) const {
    return "http://127.0.0.1:" + std::to_string(port_) +
           std::string(path);
  }

 private:
  void respond(int fd, std::string_view path) {
    if (path == "/delayed") std::this_thread::sleep_for(300ms);

    if (path == "/redirect-same") {
      (void)send_all(fd, "HTTP/1.1 302 Found\r\nLocation: /ok\r\n"
                         "Content-Length: 0\r\nConnection: close\r\n\r\n");
      return;
    }
    if (path == "/redirect-cross") {
      const std::string headers =
          "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/ok\r\n"
          "Content-Length: 0\r\nConnection: close\r\n\r\n";
      (void)send_all(fd, headers);
      return;
    }
    if (path == "/disconnect") {
      (void)send_all(fd, "HTTP/1.1 200 OK\r\nContent-Length: 32\r\n"
                         "Connection: close\r\n\r\npartial");
      return;
    }
    if (path == "/large-headers") {
      const std::string headers =
          "HTTP/1.1 200 OK\r\nX-Large: " + std::string(512, 'x') +
          "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      (void)send_all(fd, headers);
      return;
    }

    std::string body;
    unsigned status = 200;
    std::string reason = "OK";
    if (path == "/ok" || path == "/delayed") {
      body = "hello";
    } else if (path == "/missing") {
      status = 404;
      reason = "Not Found";
      body = "missing";
    } else if (path == "/too-large") {
      body = "12345678";
    } else if (path == "/stream") {
      body.assign(128 * 1024, 'x');
    } else {
      status = 404;
      reason = "Not Found";
      body = "unknown";
    }

    const std::string headers =
        "HTTP/1.1 " + std::to_string(status) + " " + reason +
        "\r\nContent-Length: " + std::to_string(body.size()) +
        "\r\nX-Test: loopback\r\nConnection: close\r\n\r\n";
    if (!send_all(fd, headers)) return;
    if (path != "/stream") {
      (void)send_all(fd, body);
      return;
    }
    for (size_t offset = 0; offset < body.size(); offset += 4096) {
      const size_t count = std::min<size_t>(4096, body.size() - offset);
      if (!send_all(fd, std::string_view(body).substr(offset, count))) return;
    }
  }

  void handle_connection(int fd) {
    std::string request;
    char buffer[2048];
    while (request.size() < 16 * 1024 &&
           request.find("\r\n\r\n") == std::string::npos) {
      const ssize_t count = recv(fd, buffer, sizeof(buffer), 0);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) return;
      request.append(buffer, static_cast<size_t>(count));
    }
    const size_t first_space = request.find(' ');
    const size_t second_space = first_space == std::string::npos
                                    ? std::string::npos
                                    : request.find(' ', first_space + 1);
    if (second_space == std::string::npos) return;
    respond(fd, std::string_view(request).substr(
                    first_space + 1, second_space - first_space - 1));
  }

  void run() {
    while (!stopping_) {
      pollfd descriptor{listen_fd_, POLLIN, 0};
      const int ready = poll(&descriptor, 1, 100);
      if (ready < 0 && errno == EINTR) continue;
      if (ready <= 0) continue;
      const int client = accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
      if (client < 0) {
        if (errno == EINTR || stopping_) continue;
        continue;
      }
      handle_connection(client);
      close(client);
    }
  }

  int listen_fd_ = -1;
  uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  std::thread worker_;
};

class TlsAlertServer {
 public:
  TlsAlertServer() {
    listen_fd_ = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(listen_fd_ >= 0);

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CHECK(bind(listen_fd_, reinterpret_cast<sockaddr*>(&address),
               sizeof(address)) == 0);
    CHECK(listen(listen_fd_, 4) == 0);

    socklen_t address_size = sizeof(address);
    CHECK(getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&address),
                      &address_size) == 0);
    port_ = ntohs(address.sin_port);
    worker_ = std::thread([this] { run(); });
  }

  TlsAlertServer(const TlsAlertServer&) = delete;
  TlsAlertServer& operator=(const TlsAlertServer&) = delete;

  ~TlsAlertServer() {
    stopping_ = true;
    (void)shutdown(listen_fd_, SHUT_RDWR);
    if (worker_.joinable()) worker_.join();
    close(listen_fd_);
  }

  std::string url() const {
    return "https://127.0.0.1:" + std::to_string(port_) + "/tls";
  }

 private:
  void run() {
    while (!stopping_) {
      pollfd descriptor{listen_fd_, POLLIN, 0};
      const int ready = poll(&descriptor, 1, 100);
      if (ready < 0 && errno == EINTR) continue;
      if (ready <= 0) continue;

      const int client = accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
      if (client < 0) {
        if (errno == EINTR || stopping_) continue;
        continue;
      }
      char client_hello[512];
      (void)recv(client, client_hello, sizeof(client_hello), 0);
      constexpr char alert[] = {0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28};
      (void)send_all(client, std::string_view(alert, sizeof(alert)));
      close(client);
    }
  }

  int listen_fd_ = -1;
  uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  std::thread worker_;
};

struct RequestResult {
  uint64_t request_id = 0;
  bool complete = false;
  bool pause_next_data = false;
  bool paused = false;
  uint32_t status = 0;
  plainroot_net_outcome_v1 outcome = PLAINROOT_NET_OUTCOME_INTERNAL_ERROR;
  std::string body;
  std::string test_header;
  size_t header_events = 0;
  size_t data_events = 0;
};

plainroot_net_stream_action_v1 on_event(const plainroot_net_event_v1* event,
                                        void* user_data) {
  auto* result = static_cast<RequestResult*>(user_data);
  if (result->request_id != 0 && event->request_id != result->request_id)
    return PLAINROOT_NET_STREAM_CONTINUE;
  try {
    if (event->kind == PLAINROOT_NET_EVENT_HEADERS) {
      ++result->header_events;
      result->status = event->http_status;
      for (size_t i = 0; i < event->header_count; ++i) {
        if (std::strcmp(event->headers[i].name, "X-Test") == 0)
          result->test_header = event->headers[i].value;
      }
    } else if (event->kind == PLAINROOT_NET_EVENT_DATA) {
      ++result->data_events;
      if (event->data_size != 0)
        result->body.append(reinterpret_cast<const char*>(event->data),
                            event->data_size);
      if (result->pause_next_data) {
        result->pause_next_data = false;
        result->paused = true;
        return PLAINROOT_NET_STREAM_PAUSE;
      }
    } else if (event->kind == PLAINROOT_NET_EVENT_COMPLETE) {
      result->complete = true;
      result->status = event->http_status;
      result->outcome = event->outcome;
      if (event->data_size != 0)
        result->body.append(reinterpret_cast<const char*>(event->data),
                            event->data_size);
    }
  } catch (...) {
    std::fprintf(stderr, "allocation failure in test event callback\n");
    std::abort();
  }
  return PLAINROOT_NET_STREAM_CONTINUE;
}

plainroot_net_client* create_client(
    uint32_t maximum_queued_stream_chunks = 0,
    uint64_t maximum_queued_stream_bytes = 0,
    uint32_t maximum_response_header_bytes = 0) {
  plainroot_net_client_options_v1 options{};
  options.struct_size = sizeof(options);
  options.maximum_queued_stream_chunks = maximum_queued_stream_chunks;
  options.maximum_queued_stream_bytes = maximum_queued_stream_bytes;
  options.maximum_response_header_bytes = maximum_response_header_bytes;
  plainroot_net_client* client = nullptr;
  CHECK(plainroot_net_client_create_v1(&options, &client) == PLAINROOT_NET_OK);
  CHECK(client != nullptr);
  return client;
}

uint64_t submit(plainroot_net_client* client, const std::string& url,
                uint64_t response_limit = 0, uint32_t total_timeout_ms = 0,
                uint32_t idle_timeout_ms = 0) {
  plainroot_net_request_options_v1 options{};
  options.struct_size = sizeof(options);
  options.method = "GET";
  options.url = url.c_str();
  options.proxy_policy = PLAINROOT_NET_PROXY_DISABLED;
  options.maximum_response_bytes = response_limit;
  options.total_timeout_ms = total_timeout_ms;
  options.idle_timeout_ms = idle_timeout_ms;
  uint64_t id = 0;
  CHECK(plainroot_net_client_submit_v1(client, &options, &id) ==
        PLAINROOT_NET_OK);
  CHECK(id != 0);
  return id;
}

size_t dispatch(plainroot_net_client* client, RequestResult& result) {
  size_t dispatched = 0;
  CHECK(plainroot_net_client_dispatch_v1(client, 0, on_event, &result,
                                         &dispatched) == PLAINROOT_NET_OK);
  return dispatched;
}

void wait_for(plainroot_net_client* client, RequestResult& result,
              bool (*predicate)(const RequestResult&),
              std::chrono::milliseconds timeout = 4s) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  const int notification_fd = plainroot_net_client_notification_fd_v1(client);
  CHECK(notification_fd >= 0);
  while (!predicate(result)) {
    const auto now = std::chrono::steady_clock::now();
    CHECK(now < deadline);
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - now);
    pollfd descriptor{notification_fd, POLLIN, 0};
    const int ready = poll(&descriptor, 1,
                           static_cast<int>(std::min(remaining, 100ms).count()));
    CHECK(ready >= 0 || errno == EINTR);
    if (ready > 0) dispatch(client, result);
  }
}

bool complete(const RequestResult& result) { return result.complete; }
bool paused(const RequestResult& result) { return result.paused; }

RequestResult perform(plainroot_net_client* client, const std::string& url,
                      uint64_t response_limit = 0,
                      uint32_t total_timeout_ms = 0,
                      uint32_t idle_timeout_ms = 0) {
  RequestResult result;
  (void)submit(client, url, response_limit, total_timeout_ms, idle_timeout_ms);
  wait_for(client, result, complete);
  return result;
}

void test_buffered_and_http_status(HttpServer& server) {
  plainroot_net_client* client = create_client();
  const RequestResult ok = perform(client, server.url("/ok"));
  CHECK(ok.complete);
  CHECK(ok.outcome == PLAINROOT_NET_OUTCOME_OK);
  CHECK(ok.status == 200);
  CHECK(ok.header_events == 1);
  CHECK(ok.test_header == "loopback");
  CHECK(ok.body == "hello");

  const RequestResult missing = perform(client, server.url("/missing"));
  CHECK(missing.outcome == PLAINROOT_NET_OUTCOME_OK);
  CHECK(missing.status == 404);
  CHECK(missing.body == "missing");
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_redirects(HttpServer& server) {
  plainroot_net_client* client = create_client();
  const RequestResult same = perform(client, server.url("/redirect-same"));
  CHECK(same.outcome == PLAINROOT_NET_OUTCOME_OK);
  CHECK(same.status == 200);
  CHECK(same.body == "hello");

  const RequestResult cross = perform(client, server.url("/redirect-cross"));
  CHECK(cross.outcome == PLAINROOT_NET_OUTCOME_REDIRECT_REJECTED);
  CHECK(cross.status == 302);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_limits_and_timeout(HttpServer& server) {
  plainroot_net_client* client = create_client();
  const RequestResult large = perform(client, server.url("/too-large"), 4);
  CHECK(large.outcome == PLAINROOT_NET_OUTCOME_RESPONSE_TOO_LARGE);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);

  client = create_client(0, 0, 128);
  const RequestResult large_headers =
      perform(client, server.url("/large-headers"));
  CHECK(large_headers.outcome == PLAINROOT_NET_OUTCOME_HEADERS_TOO_LARGE);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);

  client = create_client();
  const RequestResult timeout = perform(client, server.url("/delayed"), 0, 80);
  CHECK(timeout.outcome == PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT);
  std::this_thread::sleep_for(350ms);

  const RequestResult idle =
      perform(client, server.url("/delayed"), 0, 2000, 80);
  CHECK(idle.outcome == PLAINROOT_NET_OUTCOME_IDLE_TIMEOUT);
  std::this_thread::sleep_for(350ms);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_tls_handshake_failure() {
  TlsAlertServer server;
  plainroot_net_client* client = create_client();
  const RequestResult failed = perform(client, server.url(), 0, 2000);
  CHECK(failed.complete);
  CHECK(failed.outcome == PLAINROOT_NET_OUTCOME_TLS_ERROR);
  CHECK(failed.status == 0);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_connection_loss(HttpServer& server) {
  plainroot_net_client* client = create_client();
  const RequestResult lost = perform(client, server.url("/disconnect"));
  CHECK(lost.complete);
  CHECK(lost.outcome == PLAINROOT_NET_OUTCOME_NETWORK_ERROR);
  CHECK(lost.status == 200);
  // Buffered response bytes are exposed only for successful transfers.
  CHECK(lost.body.empty());
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_cancel(HttpServer& server) {
  plainroot_net_client* client = create_client();
  const uint64_t id = submit(client, server.url("/delayed"));
  CHECK(plainroot_net_client_cancel_v1(client, id) == PLAINROOT_NET_OK);
  RequestResult result;
  wait_for(client, result, complete);
  CHECK(result.outcome == PLAINROOT_NET_OUTCOME_CANCELLED);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_stream_pause_and_resume(HttpServer& server) {
  plainroot_net_client* client = create_client();
  plainroot_net_request_options_v1 options{};
  options.struct_size = sizeof(options);
  options.method = "GET";
  const std::string url = server.url("/stream");
  options.url = url.c_str();
  options.response_mode = PLAINROOT_NET_RESPONSE_STREAMED;
  options.proxy_policy = PLAINROOT_NET_PROXY_DISABLED;
  uint64_t id = 0;
  CHECK(plainroot_net_client_submit_v1(client, &options, &id) ==
        PLAINROOT_NET_OK);

  RequestResult result;
  result.pause_next_data = true;
  wait_for(client, result, paused);
  const size_t callbacks_at_pause = result.data_events;
  CHECK(callbacks_at_pause == 1);
  CHECK(dispatch(client, result) == 0);
  CHECK(result.data_events == callbacks_at_pause);
  CHECK(plainroot_net_client_resume_v1(client, id) == PLAINROOT_NET_OK);
  wait_for(client, result, complete);
  CHECK(result.outcome == PLAINROOT_NET_OUTCOME_OK);
  CHECK(result.status == 200);
  CHECK(result.body.size() == 128 * 1024);
  CHECK(result.data_events > 1);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_pause_after_transfer_completion(HttpServer& server) {
  plainroot_net_client_options_v1 limits{};
  limits.struct_size = sizeof(limits);
  limits.maximum_in_flight_body_bytes = 1;
  plainroot_net_client* client = nullptr;
  CHECK(plainroot_net_client_create_v1(&limits, &client) == PLAINROOT_NET_OK);

  const uint8_t byte = 1;
  const std::string url = server.url("/stream");
  plainroot_net_request_options_v1 options{};
  options.struct_size = sizeof(options);
  options.method = "POST";
  options.url = url.c_str();
  options.body = &byte;
  options.body_size = 1;
  options.response_mode = PLAINROOT_NET_RESPONSE_STREAMED;
  options.proxy_policy = PLAINROOT_NET_PROXY_DISABLED;
  RequestResult result;
  CHECK(plainroot_net_client_submit_v1(client, &options, &result.request_id) ==
        PLAINROOT_NET_OK);

  // A second upload fits only after the worker commits the first terminal
  // outcome and frees its upload byte. No callbacks have run yet.
  const std::string probe_url = server.url("/ok");
  options.url = probe_url.c_str();
  uint64_t probe_id = 0;
  const auto deadline = std::chrono::steady_clock::now() + 4s;
  auto admitted = plainroot_net_client_submit_v1(client, &options, &probe_id);
  while (admitted == PLAINROOT_NET_QUEUE_FULL) {
    CHECK(std::chrono::steady_clock::now() < deadline);
    std::this_thread::sleep_for(1ms);
    admitted = plainroot_net_client_submit_v1(client, &options, &probe_id);
  }
  CHECK(admitted == PLAINROOT_NET_OK);

  result.pause_next_data = true;
  dispatch(client, result);
  CHECK(result.data_events == 1 && !result.complete);
  CHECK(plainroot_net_client_resume_v1(client, result.request_id) == PLAINROOT_NET_OK);
  wait_for(client, result, complete);
  CHECK(result.outcome == PLAINROOT_NET_OUTCOME_OK && result.body.size() == 128 * 1024);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_stream_queue_pressure_resume(HttpServer& server) {
  plainroot_net_client* client = create_client(
      1, PLAINROOT_NET_MIN_QUEUED_STREAM_BYTES);
  plainroot_net_request_options_v1 options{};
  options.struct_size = sizeof(options);
  options.method = "GET";
  const std::string url = server.url("/stream");
  options.url = url.c_str();
  options.response_mode = PLAINROOT_NET_RESPONSE_STREAMED;
  options.proxy_policy = PLAINROOT_NET_PROXY_DISABLED;
  options.total_timeout_ms = 5000;
  uint64_t id = 0;
  CHECK(plainroot_net_client_submit_v1(client, &options, &id) ==
        PLAINROOT_NET_OK);

  const int notification_fd = plainroot_net_client_notification_fd_v1(client);
  CHECK(notification_fd >= 0);
  pollfd notification{notification_fd, POLLIN, 0};
  CHECK(poll(&notification, 1, 1000) == 1);
  // Leave delivery idle so the worker fills the one-chunk queue and must pause
  // libcurl before dispatch frees capacity.
  std::this_thread::sleep_for(50ms);

  RequestResult result;
  wait_for(client, result, complete);
  CHECK(result.outcome == PLAINROOT_NET_OUTCOME_OK);
  CHECK(result.status == 200);
  CHECK(result.body.size() == 128 * 1024);
  CHECK(result.data_events > 1);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
}

void test_invalid_url(HttpServer& server) {
  plainroot_net_client* client = create_client();
  plainroot_net_request_options_v1 options{};
  options.struct_size = sizeof(options);
  options.method = "GET";
  options.url = "file:///etc/passwd";
  uint64_t id = 99;
  CHECK(plainroot_net_client_submit_v1(client, &options, &id) ==
        PLAINROOT_NET_INVALID_ARGUMENT);
  CHECK(id == 0);
  CHECK(plainroot_net_client_release_v1(client) == PLAINROOT_NET_OK);
  (void)server;
}

void test_timeout_classification() {
  using plainroot::net::detail::classify_curl_timeout;

  CHECK(classify_curl_timeout(99, 100, 2000, 0) ==
        PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT);
  CHECK(classify_curl_timeout(100, 100, 2000, 0) ==
        PLAINROOT_NET_OUTCOME_CONNECT_TIMEOUT);
  CHECK(classify_curl_timeout(1999, 100, 2000, 1) ==
        PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT);
  CHECK(classify_curl_timeout(2000, 100, 2000, 0) ==
        PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT);
}

}  // namespace

int main() {
  test_timeout_classification();
  HttpServer server;
  test_invalid_url(server);
  test_buffered_and_http_status(server);
  test_redirects(server);
  test_limits_and_timeout(server);
  test_connection_loss(server);
  test_cancel(server);
  test_stream_pause_and_resume(server);
  test_pause_after_transfer_completion(server);
  test_stream_queue_pressure_resume(server);
  test_tls_handshake_failure();
  std::puts("plainroot-net HTTP contract: passed");
  return 0;
}
