# CPS HTTP

HTTP clients and servers for the CPS runtime, with one shared implementation of
the protocol machinery used by both sides. HTTP/1.1, HTTP/2, and HTTP/3 live in
this repository because they share header handling, compression, WebSocket,
WebTransport, and connection state.

## HTTP/1.1 performance

With four server CPUs and 512 persistent connections, CPS HTTP served
**1.29 million GETs/s** and **1.27 million POSTs/s** over Linux loopback.
The [web-frameworks v1 routes](https://github.com/the-benchmarker/web-frameworks/tree/cececc8898ba1e7d353ece057197f854a4c81e73/nim/cps-http)
returned empty HTTP 200 responses. All **889,415,656** requests in the
48 measured runs succeeded.

| Connections | GET `/` per second | GET p99 | POST `/user` per second | POST p99 |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 1,284,822 | 107 µs | 1,256,761 | 105 µs |
| 256 | 1,285,296 | 378 µs | 1,277,618 | 394 µs |
| 512 | 1,291,628 | 747 µs | 1,270,302 | 799 µs |

Each cell is the median of eight 15-second runs. The client used six
separate CPUs in the same Linux VM on Apple Silicon. This adapter sent
38-byte responses before the benchmark added its `Date` requirement.
See the [test setup, two-host results and per-run data](benchmarks/http1/)
for network latency, CPU cost and the slowest requests.

With [CPS HTTP 2.1.8 on two Linux VMs](benchmarks/http1/release-2.1.8.md)
and 512 connections, the current adapter served **75,217 GETs/s**
and **69,451 POSTs/s**. The corresponding p99 latencies were
38.30 ms and 38.62 ms. These medians cover 12 runs and include network
transit and a current `Date` header in each 75-byte response.

## Features

### Client

- HTTP/1.1 and HTTP/2 with ALPN negotiation
- HTTP/3 over `cps-quic`
- Connection pooling, redirects, cookies, and decompression
- HTTPS with configurable browser fingerprint profiles
- WebSocket and Server-Sent Events clients
- Reliable, ordered WebRTC data channels with HTTP or application-defined signaling
- Streaming request and response bodies

### Server

- HTTP/1.1 and HTTP/2, plus HTTP/3 foundations
- [Optional idle connection handoff](docs/development.md#optional-idle-connection-handoff) for stateless plain HTTP/1 workers
- Sinatra-style routing DSL
- Path parameters, wildcards, optional segments, and sub-routers
- Middleware, compression, sessions, rate limits, and request timeouts
- WebSocket, SSE, chunked streaming, multipart uploads, and static files
- WebTransport and MASQUE protocol support

## Requirements

- Nim 2.4.4 or newer
- [cps-runtime](https://github.com/gabearro/cps-runtime)
- [cps-tls](https://github.com/gabearro/cps-tls)
- [cps-quic](https://github.com/gabearro/cps-quic)
- `checksums` and `zippy` from Nimble

## Install

```sh
nimble install https://github.com/gabearro/cps-http@3.0.0
```

## HTTPS client

```nim
import cps
import cps/httpclient

proc main(): CpsVoidFuture {.cps.} =
  let client = newHttpsClient()

  let response = await client.get("https://httpbin.org/get")
  echo response.statusCode
  echo response.httpVersion
  echo response.body

  let posted = await client.post(
    "https://httpbin.org/post",
    "hello from CPS"
  )
  echo posted.statusCode

runCps(main())
```

The client selects HTTP/2 or HTTP/1.1 through ALPN. HTTP/3 uses the same public
response types and shared header model.

## HTTP server DSL

```nim
import cps/http/server/dsl

let handler = router:
  get "/":
    text 200, "Hello, world!"

  get "/users/{id:int}":
    json 200, $(%*{
      "id": pathParams["id"],
      "name": "Alice"
    })

  post "/echo":
    respond 200, body()

  ws "/chat":
    while true:
      let message = await recvMessage()
      await sendText("echo: " & message.data)

  sse "/events":
    for i in 0 ..< 10:
      await sendEvent($i, event = "tick")
      await cpsSleep(1000)

  serveStatic "/static", "./public"

serve(handler, port = 8080)
```

## Middleware

```nim
let handler = router:
  cors:
    origins "https://example.com"

  compress()
  maxBodySize 1_048_576
  rateLimit 100, 60
  timeout 30_000

  get "/health":
    text 200, "ok"
```

Request helpers include `body`, `jsonBody`, `formParams`, `upload`,
`bearerToken`, `basicAuth`, `clientIp`, `pathParams`, and
`queryParams`. Response helpers include `json`, `html`, `text`,
`redirect`, `sendFile`, and `download`.

## WebSocket client

```nim
import cps
import cps/http/client/ws

proc echo(): CpsVoidFuture {.cps.} =
  let socket = await wssConnect("echo.websocket.org", 443)
  await socket.sendText("hello")
  let message = await socket.recvMessage()
  echo message.data
  socket.close()

runCps(echo())
```

## WebRTC data channels

The client and server can exchange an SDP offer and answer over HTTP, or
use an existing WebSocket or another signaling service. Each connection
exposes one bidirectional binary `AsyncStream`. The ICE, STUN, SDP, SCTP
and data channel logic is Nim. DTLS uses the same OpenSSL 3 backend as CPS
TLS. There is no separate WebRTC runtime. See the [client and server
examples](docs/webrtc.md) for signaling, address filtering and cleanup.
Run `nimble testWebRtc` to exercise local peers and both runtime modes.

This implementation gathers candidates before signaling. It supports
direct UDP connections with optional STUN, without TURN relaying, media
tracks or trickle ICE. Use authenticated signaling to protect fingerprints.

## TLS and HTTP/3

The default TLS path uses OpenSSL. Browser-level TLS fingerprint details and
QUIC handshakes use BoringSSL:

```sh
bash scripts/build_boringssl.sh
nim c -r -d:useBoringSSL your_program.nim
```

## Imports

| Import | Functionality |
| --- | --- |
| `cps/httpclient` | Client, pooling, HTTPS, redirects |
| `cps/httpserver` | Server and router types |
| `cps/http/server/dsl` | Declarative server DSL |
| `cps/http/client/ws` | WebSocket client |
| `cps/http/client/webrtc` | WebRTC initiator and HTTP offer exchange |
| `cps/http/server/webrtc` | WebRTC responder and HTTP answer handler |
| `cps/http/shared/webrtc` | WebRTC stream, SDP and connection lifecycle |
| `cps/http/client/sse` | SSE client |
| `cps/http/shared/http2` | HTTP/2 codec/state |
| `cps/http/shared/http3` | HTTP/3 codec/state |

## Development

Read the [HTTP developer guide](docs/development.md) before changing public
APIs, ownership, protocol state, or execution behavior.

```sh
nimble install -d -y
nimble setup -y
nimble checkDocs
nimble docs
nimble test
nimble testMms
nimble testWebRtc
```

The library supports ARC, ORC, and AtomicARC. `nimble testMms` runs the
same supported surface under all three memory managers.

`nimble docs` writes the generated API reference to
[`docs/api/theindex.html`](docs/api/theindex.html).

The suite covers compression, the DSL, HTTP/1.1 and HTTP/2 server behavior,
TLS, and WebSocket hardening. Protocol-specific interop tests remain
standalone so they can bring their own Python or browser dependencies.

To run the bidirectional WebSocket tests, install `websockets==15.0.1` in
a Python 3 virtual environment, activate it, and run
`nim c -r --mm:atomicArc --threads:on tests/http/test_ws.nim`.

The HTTP/3 transport timeout tests use live QUIC handshakes on loopback.
Build the pinned BoringSSL libraries with `bash scripts/build_boringssl.sh`
and run `nim c -r --mm:atomicArc -d:useBoringSSL tests/http/test_http3_client_timeout.nim`.
The tests use the `openssl` command to generate a temporary local certificate.

## License

MIT
