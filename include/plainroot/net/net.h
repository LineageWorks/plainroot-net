/**
 * @file
 * @brief Network requests, response metadata, transfer progress, and request cancellation.
 *
 * Create the client on its dispatch thread. Submission copies request inputs.
 * Poll the borrowed notification descriptor and let dispatch consume it.
 * Response data in callbacks is borrowed for the callback duration. HTTP
 * status and transport outcome are reported separately.
 */

#ifndef PLAINROOT_NET_NET_H
#define PLAINROOT_NET_NET_H

#include <plainroot/net/export.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLAINROOT_NET_ABI_VERSION 1u
#define PLAINROOT_NET_DEFAULT_MAX_OUTSTANDING_REQUESTS 16u
#define PLAINROOT_NET_MAX_OUTSTANDING_REQUESTS 128u
#define PLAINROOT_NET_DEFAULT_MAX_QUEUED_STREAM_CHUNKS 256u
#define PLAINROOT_NET_MAX_QUEUED_STREAM_CHUNKS 16384u
#define PLAINROOT_NET_DEFAULT_MAX_QUEUED_STREAM_BYTES (4u * 1024u * 1024u)
#define PLAINROOT_NET_MAX_QUEUED_STREAM_BYTES (256u * 1024u * 1024u)
#define PLAINROOT_NET_MIN_QUEUED_STREAM_BYTES (16u * 1024u)
#define PLAINROOT_NET_DEFAULT_MAX_RESPONSE_BYTES (32u * 1024u * 1024u)
#define PLAINROOT_NET_MAX_RESPONSE_BYTES (256u * 1024u * 1024u)
#define PLAINROOT_NET_DEFAULT_MAX_REQUEST_BYTES (16u * 1024u * 1024u)
#define PLAINROOT_NET_MAX_REQUEST_BYTES (256u * 1024u * 1024u)
#define PLAINROOT_NET_DEFAULT_MAX_IN_FLIGHT_BODY_BYTES (64u * 1024u * 1024u)
#define PLAINROOT_NET_MAX_IN_FLIGHT_BODY_BYTES (1024u * 1024u * 1024u)
#define PLAINROOT_NET_DEFAULT_MAX_HEADER_BYTES (64u * 1024u)
#define PLAINROOT_NET_MAX_HEADER_BYTES (1024u * 1024u)
#define PLAINROOT_NET_DEFAULT_CONNECT_TIMEOUT_MS 10000u
#define PLAINROOT_NET_DEFAULT_TOTAL_TIMEOUT_MS 60000u
#define PLAINROOT_NET_DEFAULT_IDLE_TIMEOUT_MS 30000u
#define PLAINROOT_NET_DEFAULT_MAX_REDIRECTS 5u
#define PLAINROOT_NET_MAX_REDIRECTS 20u

typedef enum plainroot_net_result_v1 {
  /** The call itself succeeded; asynchronous transport outcomes arrive in the
   * COMPLETE event. */
  PLAINROOT_NET_OK = 0,
  /** A pointer, enum, string, structure size, URL, header, or limit is invalid.
   */
  PLAINROOT_NET_INVALID_ARGUMENT = 1,
  PLAINROOT_NET_OUT_OF_MEMORY = 2,
  /** Dispatch, shutdown, or release is already active on this client. */
  PLAINROOT_NET_BUSY = 3,
  /** Outstanding request or aggregate body-memory capacity is exhausted. */
  PLAINROOT_NET_QUEUE_FULL = 4,
  PLAINROOT_NET_SHUTTING_DOWN = 5,
  PLAINROOT_NET_WRONG_THREAD = 6,
  PLAINROOT_NET_NOT_FOUND = 7,
  PLAINROOT_NET_TOO_LATE = 8,
  /** A worker, eventfd, or internal invariant failed. */
  PLAINROOT_NET_INTERNAL_ERROR = 9,
} plainroot_net_result_v1;

typedef enum plainroot_net_outcome_v1 {
  /** Transport completed. HTTP 4xx/5xx statuses still use this outcome. */
  PLAINROOT_NET_OUTCOME_OK = 0,
  PLAINROOT_NET_OUTCOME_CANCELLED = 1,
  PLAINROOT_NET_OUTCOME_CONNECT_TIMEOUT = 2,
  PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT = 3,
  PLAINROOT_NET_OUTCOME_IDLE_TIMEOUT = 4,
  PLAINROOT_NET_OUTCOME_TLS_ERROR = 5,
  PLAINROOT_NET_OUTCOME_NETWORK_ERROR = 6,
  PLAINROOT_NET_OUTCOME_REDIRECT_REJECTED = 7,
  PLAINROOT_NET_OUTCOME_RESPONSE_TOO_LARGE = 8,
  PLAINROOT_NET_OUTCOME_HEADERS_TOO_LARGE = 9,
  PLAINROOT_NET_OUTCOME_INVALID_RESPONSE = 10,
  PLAINROOT_NET_OUTCOME_INTERNAL_ERROR = 11,
} plainroot_net_outcome_v1;

typedef enum plainroot_net_response_mode_v1 {
  PLAINROOT_NET_RESPONSE_BUFFERED = 0,
  PLAINROOT_NET_RESPONSE_STREAMED = 1,
} plainroot_net_response_mode_v1;

typedef enum plainroot_net_redirect_policy_v1 {
  /** Zero-initialized request options use bounded same-origin redirects. */
  PLAINROOT_NET_REDIRECT_SAME_ORIGIN = 0,
  PLAINROOT_NET_REDIRECT_NONE = 1,
} plainroot_net_redirect_policy_v1;

typedef enum plainroot_net_proxy_policy_v1 {
  PLAINROOT_NET_PROXY_SYSTEM = 0,
  PLAINROOT_NET_PROXY_DISABLED = 1,
  PLAINROOT_NET_PROXY_EXPLICIT = 2,
} plainroot_net_proxy_policy_v1;

typedef enum plainroot_net_event_kind_v1 {
  PLAINROOT_NET_EVENT_HEADERS = 1,
  PLAINROOT_NET_EVENT_DATA = 2,
  PLAINROOT_NET_EVENT_COMPLETE = 3,
} plainroot_net_event_kind_v1;

typedef enum plainroot_net_stream_action_v1 {
  PLAINROOT_NET_STREAM_CONTINUE = 0,
  PLAINROOT_NET_STREAM_PAUSE = 1,
  PLAINROOT_NET_STREAM_CANCEL = 2,
} plainroot_net_stream_action_v1;

typedef struct plainroot_net_client plainroot_net_client;

typedef struct plainroot_net_client_options_v1 {
  uint32_t struct_size;
  /** Outstanding means accepted until its COMPLETE event is dispatched. */
  uint32_t maximum_outstanding_requests;
  uint32_t maximum_queued_stream_chunks;
  uint64_t maximum_queued_stream_bytes;
  uint64_t maximum_response_bytes;
  uint64_t maximum_request_bytes;
  /** Aggregate request-body copies in progress or accepted and buffered
   * response-body bytes. Stream chunks have a separate queue bound. */
  uint64_t maximum_in_flight_body_bytes;
  uint32_t maximum_response_header_bytes;
  uint32_t maximum_request_header_bytes;
  uint32_t default_connect_timeout_ms;
  uint32_t default_total_timeout_ms;
  uint32_t default_idle_timeout_ms;
  uint32_t default_maximum_redirects;
} plainroot_net_client_options_v1;

typedef struct plainroot_net_header_v1 {
  uint32_t struct_size;
  const char *name;
  const char *value;
} plainroot_net_header_v1;

typedef struct plainroot_net_request_options_v1 {
  uint32_t struct_size;
  const char *method;
  const char *url;
  const plainroot_net_header_v1 *headers;
  size_t header_count;
  const void *body;
  size_t body_size;
  plainroot_net_response_mode_v1 response_mode;
  plainroot_net_redirect_policy_v1 redirect_policy;
  plainroot_net_proxy_policy_v1 proxy_policy;
  /** Used only with PLAINROOT_NET_PROXY_EXPLICIT. Credentials in proxy URLs
   * are rejected. A null URL selects libcurl's environment proxy policy. */
  const char *proxy_url;
  /** Zero selects the client's finite default for each value. */
  uint64_t maximum_response_bytes;
  uint32_t connect_timeout_ms;
  uint32_t total_timeout_ms;
  uint32_t idle_timeout_ms;
  uint32_t maximum_redirects;
} plainroot_net_request_options_v1;

typedef struct plainroot_net_event_v1 {
  uint32_t struct_size;
  plainroot_net_event_kind_v1 kind;
  uint64_t request_id;
  /** HTTP status is independent of outcome. A completed HTTP 4xx/5xx response
   * has outcome OK and its status is available here. */
  uint32_t http_status;
  /** Final response headers on HEADERS; null for DATA and COMPLETE. The array,
   * names, and values are borrowed for this callback only. */
  const plainroot_net_header_v1 *headers;
  size_t header_count;
  /** DATA is present only for streamed responses. Buffered response bytes are
   * present on successful buffered COMPLETE. Pointers are borrowed for this
   * callback only. */
  const uint8_t *data;
  size_t data_size;
  plainroot_net_outcome_v1 outcome;
} plainroot_net_event_v1;

/** Called only by dispatch on the thread which created the client. For a DATA
 * event, PAUSE stops delivery for that request until resume; CANCEL requests
 * cancellation and discards its not-yet-delivered DATA events. The current
 * chunk is considered delivered in either case. A resume called during this
 * callback does not override the callback's return action. Other return values
 * are treated as CONTINUE; return values for non-DATA events are ignored.
 * Callbacks must not throw exceptions across the C ABI. */
typedef plainroot_net_stream_action_v1 (*plainroot_net_event_fn_v1)(
    const plainroot_net_event_v1 *event, void *user_data);

/** Every non-null v1 input structure must have struct_size >= sizeof(the v1
 * structure); larger structures are accepted and unknown trailing bytes are
 * ignored. Header entries use the same rule. Null client options select finite
 * defaults. Every numeric client option set to zero selects its documented
 * default; values above the corresponding maximum, or a stream byte limit
 * below PLAINROOT_NET_MIN_QUEUED_STREAM_BYTES, are rejected. A per-request
 * response-byte limit may be zero for the client default and may not exceed
 * the configured client maximum. Zero timeout and redirect values select the
 * finite client defaults; nonzero timeout values may be at most 24 hours and
 * redirect counts may be at most PLAINROOT_NET_MAX_REDIRECTS.
 *
 * Client bounds include accepted outstanding requests, aggregate queued stream
 * bytes/chunks, per-response and per-upload byte limits, and aggregate request
 * body copies plus buffered response-body bytes. This body budget is reserved
 * before request-body copying begins. Buffered response bodies count against it
 * until their COMPLETE callback returns. Request and response headers have
 * per-request byte limits; their total is bounded by those limits multiplied
 * by the outstanding-request limit. Stream chunks use their separate queue
 * budget. The minimum stream byte budget matches libcurl's maximum write
 * callback chunk, so one paused callback can always fit after the queue drains.
 *
 * Create, dispatch, shutdown, and release are confined to the creating
 * thread. submit/cancel/resume are thread-safe while the client is alive. A
 * submit racing with shutdown is accepted only if its request is inserted
 * before shutdown marks the client stopping; a request still being copied at
 * that point is rejected with SHUTTING_DOWN. Callers must synchronize all API
 * use with release.
 */
PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_create_v1(const plainroot_net_client_options_v1 *options,
                               plainroot_net_client **output);

/** Borrowed pollable Linux fd. Do not read from or close it; dispatch consumes
 * notifications and preserves readiness while deliverable events remain. */
PLAINROOT_NET_API int
plainroot_net_client_notification_fd_v1(const plainroot_net_client *client);

/** maximum_events==0 dispatches until no deliverable events remain, including
 * events enqueued while callbacks run. Per-request event order is zero or one
 * HEADERS event, zero or more DATA events, then exactly one COMPLETE for each
 * accepted request, unless release discards pending events. HEADERS, when
 * available, contains the final response header block; HTTP trailers are
 * ignored. http_status is zero until an HTTP response status is received. The
 * output count is initialized to zero before validation. A callback may
 * submit, cancel, or resume requests, but dispatch is not reentrant. */
PLAINROOT_NET_API plainroot_net_result_v1 plainroot_net_client_dispatch_v1(
    plainroot_net_client *client, size_t maximum_events,
    plainroot_net_event_fn_v1 callback, void *user_data, size_t *dispatched);

/** Request inputs, including headers, body, and strings, are copied before
 * return. URLs must be absolute HTTP or HTTPS URLs without userinfo and are
 * limited to 8192 bytes. Header names and methods must be HTTP tokens; header
 * values reject control characters except horizontal tab. Host,
 * Content-Length, Transfer-Encoding, Connection, and proxy-auth headers are
 * managed or rejected by the library. Request headers have a finite per-
 * request byte limit. Request bodies have finite per-request and aggregate
 * in-flight byte limits.
 *
 * TLS peer and hostname checks are always enabled and use libcurl's configured
 * system trust store. Redirects default to same-origin only, where origin is
 * the normalized scheme, host, and effective port. Thus a scheme change,
 * including HTTPS downgrade, is rejected. Cross-origin redirects are never
 * followed, so caller-supplied authorization headers are not sent to another
 * origin. POST 301/302 and non-HEAD 303 redirects switch to GET and drop the
 * body and Content-* headers; 307/308 preserve method and body. Redirect hops
 * count toward the original finite overall deadline and response-header cap.
 * libcurl's standard proxy environment variables are honored by default;
 * callers may disable proxy use or supply an explicit HTTP(S)/SOCKS proxy URL
 * without userinfo. There are no implicit retries, cookie jar, credential
 * manager, or cache.
 *
 * IDs are unique for the lifetime of the client and assigned only on success.
 * On any failure the output ID is zero. QUEUE_FULL means outstanding-request
 * or aggregate body-memory capacity is unavailable. */
PLAINROOT_NET_API plainroot_net_result_v1 plainroot_net_client_submit_v1(
    plainroot_net_client *client,
    const plainroot_net_request_options_v1 *options, uint64_t *request_id);

/** Cancellation is idempotent until a terminal outcome is committed by the
 * worker; after that it returns TOO_LATE, even if COMPLETE has not yet been
 * dispatched. When cancel races completion, whichever operation commits first
 * determines the outcome. Unknown or already-dispatched IDs return NOT_FOUND.
 * On a successful cancel, queued DATA events for that request are discarded. */
PLAINROOT_NET_API plainroot_net_result_v1 plainroot_net_client_cancel_v1(
    plainroot_net_client *client, uint64_t request_id);

/** Resume a request paused by its DATA callback. Queue-pressure pauses resume
 * automatically after dispatch frees sufficient queue capacity. Resume is
 * valid while the request's COMPLETE event is still pending. */
PLAINROOT_NET_API plainroot_net_result_v1 plainroot_net_client_resume_v1(
    plainroot_net_client *client, uint64_t request_id);

/** Shutdown commits CANCELLED for each accepted request not already terminal,
 * preserves terminal outcomes already committed, joins the private worker,
 * and leaves one COMPLETE event per accepted request queued for dispatch.
 * Terminal queue capacity is reserved as requests are accepted. Shutdown may
 * be followed by dispatch. Release invokes shutdown if needed and discards
 * undispatched events. Neither may be called from a dispatch callback. */
PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_shutdown_v1(plainroot_net_client *client);
PLAINROOT_NET_API plainroot_net_result_v1
plainroot_net_client_release_v1(plainroot_net_client *client);

#ifdef __cplusplus
}
#endif

#endif
