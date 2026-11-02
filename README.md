# plainroot-net

`plainroot-net` is the Plainroot HTTP/HTTPS transport library. The initial
version provides an asynchronous C API with caller-thread event dispatch,
bounded buffered or streamed responses, cancellation, finite deadlines, and
verified TLS by default. libcurl is an implementation dependency and does not
appear in the public headers.

## Boundaries

- HTTP and HTTPS transport only. It does not discover devices, mount
  filesystems, or manage WebDAV sessions.
- libcurl is private to the shared library. No GIO, UI, toolkit, settings, or
  storage dependency is required.
- The private worker owns the libcurl multi handle and all easy handles.
  Application callbacks run only from `plainroot_net_client_dispatch_v1()` on
  the thread that created the client.
- Request inputs are copied on submission. Event data and response headers are
  borrowed only for the duration of their callback.
- Streaming queues have client-wide byte and chunk limits. Queue pressure
  pauses the corresponding transfer until dispatch frees capacity; consumers
  can apply additional per-request pause/resume control.
- HTTP status is independent of transport outcome. An HTTP error status is
  still a completed HTTP exchange.

TLS peer and host verification cannot be disabled. Only absolute HTTP(S) URLs
without userinfo are accepted. Redirects are limited to the same origin by
default, with a finite hop count; cross-origin and scheme-downgrade redirects
are rejected. There are no implicit retries, cookies, authentication manager,
or response cache. libcurl's standard proxy environment variables are honored
by default, and callers can disable them or provide an explicit credential-free
proxy URL.

## Build

The project requires Meson, a C++23 compiler, and libcurl development files
with pkg-config metadata. The standalone build is:

```sh
meson setup build
meson compile -C build
meson test -C build --print-errorlogs
meson install -C build
```

The project also builds and runs a C-compiled ABI smoke test. The transport
contract suite uses local loopback servers only. It covers buffered
responses, HTTP error statuses, TLS handshake failure, same-origin and rejected
cross-origin redirects, oversized response bodies and headers, total and idle
deadlines, connection loss during a buffered response, cancellation, streamed
pause/resume, and stream-queue saturation followed by successful backpressure
resume at the minimum supported queue limits. The total and idle deadline tests
use a loopback server that accepts each request, waits before sending response
headers, and then responds. This exercises a stalled HTTP response after the
TCP connection is established. Connect-timeout classification is covered by
direct boundary tests of the shared timeout classifier; the suite does not
attempt to induce a TCP connection-establishment timeout through network fault
injection.

Applications link with `pkg-config --cflags --libs plainroot-net`. libcurl is
recorded as a private pkg-config requirement because it is not part of the
public ABI.

## API overview

Create one client on the application's event-loop thread, submit requests from
any thread, and poll the borrowed notification fd. On readiness, call
`plainroot_net_client_dispatch_v1()` to deliver queued headers, stream chunks,
and terminal events on the client owner thread. The fd is consumed by dispatch;
callers must not read or close it.

`plainroot_net_client_shutdown_v1()` cancels accepted nonterminal requests and
joins the worker. Dispatch can then deliver their terminal events before
`plainroot_net_client_release_v1()`. Release performs shutdown if needed and
discards any events the caller has not dispatched.

See `include/plainroot/net/net.h` for the versioned ABI, ownership, bounds,
threading, and result contracts.
