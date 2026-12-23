# HTTP developer guide

The HTTP package shares request, response, compression, and protocol state
without forcing HTTP/1.1, HTTP/2, and HTTP/3 through one transport abstraction.
Each protocol keeps its own framing and lifecycle while the client and server
layers expose the same application model.

## Source layout

| Path | Responsibility |
| --- | --- |
| `cps/http/client/client` | High-level client, redirects, ALPN, and pooling |
| `cps/http/client/http1` | HTTP/1.1 client framing |
| `cps/http/client/http3` | HTTP/3 sessions over QUIC |
| `cps/http/server/http1` | Incremental request parser and response writer |
| `cps/http/server/http2` | HTTP/2 server connection and stream dispatch |
| `cps/http/server/dsl` | Router DSL, middleware, hooks, and generated handlers |
| `cps/http/shared/http2` | HTTP/2 frames, settings, flow control, and HPACK |
| `cps/http/shared/http3` | HTTP/3 frames, QPACK, and control streams |
| `cps/http/shared/ws` | WebSocket framing and compression |
| `cps/http/middleware` | Reusable request/response policies |

## Request flow

The transport parser produces a request with explicit framing boundaries. The
router matches method and path, populates parameters, and runs middleware and
the selected handler. The protocol writer normalizes response framing before
bytes are sent. Keep routing concerns out of wire parsers and keep protocol
state out of middleware.

## Request and response lifetimes

The HTTP/1 driver advances the reader after parsing a request. It keeps
the bytes in place until the response write completes. Use `toString` or
`toSeq` to retain request data beyond the handler. The next request can
start from pipelined bytes already in the buffer. Idle plain TCP connections
wait for socket readiness. A transport with its own buffers checks those
buffers before waiting. Fragmented headers, chunk extensions and trailers
resume the delimiter scan at the last possible split, even if a fill moved
the buffer. A completed write releases the response before the connection
waits for the next request.

`newResponse` with a string and `setBody` keep owned bytes alive across
future reads and middleware copies. Replacing or clearing one response
leaves other copies intact. The `ByteView` overload borrows its input.
Keep the backing storage alive and unchanged until the write finishes.

The connection frame keeps the handler's result future alive while
writing. The router and writer can inspect the completed headers in
place. Middleware that changes a response should still use `read()` for
a private value. A route that calls `pass()` continues with the next
eligible route. Middleware on an earlier route runs before any later
handler, including when a handler suspends. If the final matching
handler passes, dispatch continues to the not-found handler. A method
with no matching handler for an otherwise valid path still returns 405.

The HTTP/1 driver processes up to 32 consecutive buffered requests before
giving the reactor a turn. Already buffered bytes never require a new
socket readiness event. This keeps callbacks and timers moving even
when a long sequence of reads, handlers and writes finish synchronously.

The timeout middleware returns a finished result directly. For a pending
handler it cancels the timer on completion. Cancelling the response
cancels the pending handler. A deadline still returns 504 and a late
completion cannot change that reply.

The string builder and the socket writer share HTTP/1 framing. The writer
can send a header and a borrowed body in one operation. It uses the same
body suppression rules for HEAD, informational responses, 204, 205 and 304.

## Invariants

- A parser never consumes bytes belonging to the next request or frame.
- Conflicting or ambiguous message framing is rejected.
- Header names and values are validated before they reach a wire encoder.
- HTTP/2 and HTTP/3 stream state transitions follow their protocol state
  machines; connection errors and stream errors remain distinct.
- Flow-control credit is consumed and returned exactly once.
- A pooled connection is reused only when framing and peer state allow it.
- WebSocket control frames remain bounded and are never fragmented.

## Extending the package

For a new HTTP feature, decide whether it belongs to shared semantics, one wire
protocol, or the application layer. Add protocol fixtures for malformed input,
not only a successful round trip. DSL additions must preserve generated-name
hygiene and middleware ordering.

Every exported callable needs a `##` comment. Describe framing, ownership,
stream state, middleware order, or error mapping where applicable. Generated
helpers still need a useful contract; a macro name is not its documentation.

## Validation

```sh
nimble checkDocs
nimble docs
nimble test
nim c -r --mm:arc -d:release -d:nimAllocStats benchmarks/bench_http1_processing.nim
```

The generated Nim API reference is committed under `docs/api`; open
`docs/api/theindex.html` to search exported symbols and their `##` docstrings.

Run protocol interop after changing HPACK, QPACK, TLS negotiation, or QUIC
integration. Run the benchmark adapter only after correctness tests pass.

The HTTP/1 processing benchmark uses an in-memory stream and cached handler
results. It checks the response bytes and measures elapsed time and
allocations for individual requests and pipelined batches. Measure real
sockets separately to include client and scheduler delays.
