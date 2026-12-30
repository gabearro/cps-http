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

## What the router prepares

The DSL parses literal patterns at compile time. When the complete list
of routes is known, it can emit the path and method tests in declaration
order. There are limits on route count, depth and generated code size.
For up to eight leading declarations with simple paths, the matcher
first checks the verb and path directly. It can also check and capture
one required final parameter. A query, escaped bytes or a path needing
normalization goes through the full matcher. An optional parameter or
wildcard ends this shortcut so earlier declarations keep priority.
Larger tables and mutable routers use the ordinary matcher. Both paths
check captures, method eligibility and continuation after `pass()`.
The generated matcher can call a named action directly on a closed
router. Routes with middleware still run their chain. Direct matches
and full scans use the same rules for errors, suspension and `pass()`.
The parser still validates every received field. The character rules
and the ASCII case masks for short literal lookups are constants.

The HTTP/1 driver can consume an inline response from a router or
`compiledHandler`. A public handler call still returns a future.
Middleware using `await next(req)` can receive a ready value directly.
Storing the call result, adding callbacks or returning it to a caller
preserves the future. If the handler suspends, the driver waits for
that same operation. A saved `next` keeps its own route bindings and
can be called again. Keep an owned copy of request bytes needed later.

For a complete literal response on an eligible direct route, the DSL
can encode the HTTP/1.1 status, length and payload at compile time. It
limits this extra copy to bodies of at most 4,096 bytes. The router
still matches every request. HEAD, HTTP/1.0, connection close and
wrapped routes use the ordinary writer. A partial write retains the
same immutable bytes and resumes at the first unsent offset.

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

On a keep-alive connection the parser can remember the layout of a small,
validated request header after two messages of the same header size.
The layout records fixed syntax, field names, framing and ranges of
allowed bytes. It stores no target, host value, credentials or body.
Every subsequent byte of the header is checked. A mismatch or a split
message returns to the ordinary parser. Handler views always point at
the current request. Transfer coding and Expect use the full parser.
For one nonempty body with a single Content-Length, the layout can
accept a new decimal value at the same offsets. The parser reads the
digits again, checks the configured size limit and requires the whole
body to be buffered. Repeated lengths keep their validated spelling.

Each worker can share the validation pattern for a header layout.
A connection keeps its own pattern in case the worker slot changes.
Only a successful validation against the current bytes can reuse the
request views. The reader, storage generation, starting offset and
message length must also agree. If a body is incomplete, the parser
keeps the first outstanding fill and waits for the remaining bytes.

For a fresh parse the delimiter scan records up to sixteen line
endings in temporary storage. Additional fields follow the same parser
using an ordinary delimiter search. The connection keeps neither the
temporary offsets nor a copy of the input. All field values are still
validated, including values that the handler never reads.

`newResponse` with a string and `setBody` keep owned bytes alive across
future reads and middleware copies. Replacing or clearing one response
leaves other copies intact. The `ByteView` overload borrows its input.
Keep the backing storage alive and unchanged until the write finishes.
The DSL can use a literal body directly. For a reusable large payload,
construct an owned response once and return it by value. Copies share
its immutable body storage. Replacing a copy's body keeps the original
intact. This avoids copying the payload into a fresh response for every
request.

Each connection owns its input and response buffers. The driver waits
for the final write before offering inline header storage for reuse.
The DSL can fill that storage directly for an explicit list of response
headers. It evaluates expressions in order, preserving duplicate fields.
An expression that can suspend uses the normal sequence construction.
Under ARC and ORC, a worker can also save one body buffer with up to
8 KiB of spare capacity. A future or middleware may still own the body
when the write finishes. The next producer checks for exclusive ownership
before changing any bytes. If another owner remains, it drops the spare
and allocates fresh storage. The router makes the same ownership check
before clearing the captures of a middleware binding.

The connection frame keeps the handler's result future alive while
writing. The router and writer can inspect the completed headers in
place. Middleware that changes a response should still use `read()` for
a private value. A route that calls `pass()` continues with the next
eligible route. Middleware on an earlier route runs before any later
handler, including when a handler suspends. If the final matching
handler passes, dispatch continues to the not-found handler. A method
with no matching handler for an otherwise valid path still returns 405.

The HTTP/1 read driver owns one exchange in its closure. It keeps the
transport, operation slots, handler and active request fields together,
ahead of the larger validation pattern, response builder and configuration.
The continuation borrows the exchange for one synchronous phase at a
time. After an `await`, it obtains the exchange from the owning closure
again. No pointer to a field serves as the lifetime guard for a pending
operation.

When an idle socket becomes readable, the connection can parse, call
the handler and write a complete reply before returning to the loop.
A suspended handler or partial write hands control to the connection
frame. It first registers a callback that keeps the exchange and its
borrowed bytes alive. On the same owner the frame can take over that
registration. Shared or already completed futures follow ordinary
delivery. The connection checks for buffered input before rearming.

The HTTP/1 driver yields after 32 consecutive buffered requests or
about 150 µs of pipelined work. It checks elapsed time between messages
when more input is buffered. A running handler still owns the worker
until it yields or returns. Already buffered bytes never require a new
socket readiness event. This keeps callbacks and timers moving even
when a long sequence of reads, handlers and writes finish synchronously.

The timeout middleware returns a finished result directly. For a pending
handler it cancels the timer on completion. Cancelling the response
cancels the pending handler. A deadline still returns 504 and a late
completion cannot change that reply.

The string builder and the socket writer share HTTP/1 framing. The writer
can send a header and a borrowed body in one operation. It uses the same
body suppression rules for HEAD, informational responses, 204, 205 and 304.
When a persistent response has no application headers, the connection
can reuse its previous serialized header if the status, representation
length and protocol version agree. It selects the current response body
each time, even when two bodies have the same size.

## Optional idle connection handoff

On Linux with native epoll and a runtime exposing `watchReadyTcp`, a plain
HTTP/1 service can let a worker waiting for I/O take the next request on
another worker's socket. Create one `newReadyTcpGroup(runtime.ioShardCount)`
from `cps/io/tcp` before starting the workers. On each MT worker call
`server.enableReadySharing(group, shardId, maxBatch = 1)` after binding
and before `start()`. Use at least two workers. Each reactor can join one
such service. A worker checks local work and available connection capacity
before taking peer input. A synchronous first handler counts toward the
connection limit even if it runs a nested poll. This mode installs no
timer and needs no estimate of the other worker's delay.

The periodic POSIX API remains available with `newIdleTcpGroup` and
`server.enableIdleHandoff(group, shardId)`. Both mechanisms are off by
default. Use the same listeners, handlers, trust policy and limits
throughout a group. Stop or shut down every server before tearing down
the runtime. Calling `server.disableIdleHandoff()` stops either mechanism.

Only an empty HTTP/1 reader between messages can offer a connection.
Incomplete messages, buffered pipelined input, suspended handlers and
pending writes stay on their original worker. The new worker builds a
fresh HTTP handler around the same TCP connection. Do not retain request
streams or readers after a response. Avoid this option for TLS, upgrades,
per-connection authentication or any handler relying on the same worker
across requests. A transfer requires a fresh task and buffers. Measure
throughput and latency before enabling it in production.

The [handoff test](../tests/http/test_http_idle_handoff.nim) pauses a
worker with a partially received POST, a suspended handler and a large
write pending behind a slow reader. A peer must serve a binary POST and
a pipelined GET on a fourth connection. The test checks the full body
and response order on each connection. It stops the original server
before issuing a final request on the transferred socket. The
[readiness variant](../tests/http/test_http_idle_ready.nim) exercises the
same protocol without a heartbeat. The [capacity test](../tests/http/test_http_idle_batch.nim)
holds responses pending and disables sharing inside a new handler.

## Optional HTTP/1 execution leases

On Linux with native epoll and a runtime exposing `newLeaseTcpGroup`,
plain HTTP/1 servers can share request execution while the original
reactor keeps each connection. Construct one group before starting the
workers and enable it on each participating server before `start()`.

```nim
let group = newLeaseTcpGroup(runtime.ioShardCount)
# In each MT worker's startup callback, using its local server and shard ID
server.enableLeaseSharing(group, shardId, maxBatch = 1)
```

For experimental owner preference, import `cps/io/tcp` and use
`newProgressTcpGroup(runtime.ioShardCount)` if available. The HTTP
setup stays the same. A helper checks the exact readable wait again
on a later spare turn, unless an unchanged selected backlog already
shows excess work. With `maxBatch = MaxIdleTcpBatch` a helper can
take further work from that backlog while it has capacity, no local
work is ready and the owner's selected batch remains unchanged.
No heartbeat or elapsed stall estimate is required.

Use the same handlers, limits and trust policy on all workers. The same
restrictions on TLS, upgrades and connection state apply as for handoff.
Finish every stream operation before returning from a handler. Keep
request views, readers and streams local to the current request.

A helper runs the HTTP/1 parser, middleware and response writer on its
own reactor. A complete inline exchange uses a local scratch slot. The
helper drops the previous message, stream and peer before reuse and
discards the slot if another reference still owns the reader. A partial
message, a suspended handler or a blocked write keeps its exchange until
the operation finishes. A buffered pipeline stays on the helper and uses
the ordinary scheduling budget. The helper returns the lease after the
last response and an empty input buffer.

Shutdown revokes outstanding leases. An application future may finish
after its connection has been cancelled. Its input remains alive until
that future settles and a late reply cannot start a second write.

The [lease test](../tests/http/test_http_idle_lease.nim) exercises repeated
service during one interruption, reader retention, partial input,
backpressure and owner resumption. The
[cancellation test](../tests/http/test_http_idle_lease_cancel.nim) cancels
two requests on opposite sides of the peer task's registration.
The [pipeline and error test](../tests/http/test_http_idle_lease_errors.nim)
checks that timers and callbacks run during a long burst and that a
failed handler or malformed request ends only its own connection.

Run the same lease tests with `-d:TestProgressBatch=1` and
`-d:TestProgressBatch=16` to check the two progress settings. These
are test flags. The default tests exercise eager leases.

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
nimble testMms
nimble testWebRtc
nim c -r --mm:arc -d:release -d:nimAllocStats benchmarks/bench_http1_processing.nim
```

The generated Nim API reference is committed under `docs/api`; open
`docs/api/theindex.html` to search exported symbols and their `##` docstrings.

Use `CPS_TEST_MM=atomicArc nimble testMms` to run a single CI configuration.
The [WebRTC guide](webrtc.md) describes the client and server examples.

Run protocol interop after changing HPACK, QPACK, TLS negotiation, or QUIC
integration. Run the benchmark adapter only after correctness tests pass.

The HTTP/1 processing benchmark uses an in-memory stream and cached handler
results. It checks every response and includes any yields needed to
finish a pipelined batch. Divide the elapsed and process CPU nanoseconds
by the request count to compare costs per request. Measure real sockets
separately to include the kernel, client and scheduler delays.
