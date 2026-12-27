# WebRTC data channels

CPS exposes one reliable, ordered WebRTC data channel as an `AsyncStream`. Use the shared `read`, `write` and `close` operations. Reads can return fewer bytes than requested. Use a buffered reader and explicit framing for structured messages. You can have one reader and one writer active at once.

The Nim transport handles UDP ICE checks, SCTP and DCEP. It uses OpenSSL 3 for DTLS 1.2 and generates a new certificate for each peer. The data channel carries binary payloads. Audio, video, TURN relaying, trickle ICE and renegotiation are outside this implementation. See [RFC 8831](https://www.rfc-editor.org/rfc/rfc8831.html) for the data channel protocol.

When a burst of UDP packets is lost, the SCTP sender retries the oldest missing packet on timeout. It then uses acknowledgements to send the remaining missing packets in order as the congestion window opens. Late acknowledgements cancel pending retries. This follows the timeout recovery procedure in [RFC 9260 section 6.3.3](https://www.rfc-editor.org/rfc/rfc9260.html#section-6.3.3).

## Connection and transfer timing

The ICE agent waits up to 2.5 seconds for STUN responses. Once it has a public mapping, it gives redundant servers 150 ms to respond. It allows another 500 ms when a local address family still needs a public candidate. CPS proposes a 10 ms check interval with `a=ice-pacing`. A peer that omits the attribute keeps the 50 ms default. Concurrent agents share a 5 ms minimum between checks. See [RFC 8445 section 14.2](https://www.rfc-editor.org/rfc/rfc8445.html#section-14.2).

On a sustained stream the receiver can acknowledge two consecutive full packets together, waiting at most 4 ms for the second. It responds immediately during startup, on gaps and at message boundaries. The sender adjusts its queue to keep up with the congestion window. The congestion window and peer's advertised window still limit transmission.

Use `stream.roundTripMs()` to read the smoothed round-trip time in milliseconds from SCTP data acknowledgements. A worker can read this value without scheduling a callback on the reactor. Zero means the stream has no sample yet or has closed. A receive-only stream may have no sample.

To benchmark a data channel, run the loopback test with a one-way delay in milliseconds and a size in MiB.

```sh
nim c -d:release -r benchmarks/bench_webrtc_channel.nim 25 8
```

The example adds 50 ms round-trip delay. It checks every byte and reports channel setup, time to the first 128 KiB after the write starts, subsequent throughput and datagram counts in each direction. The test uses no external tracker or STUN server.

## Choose a signaling channel

Use `newWebRtcClient` and `acceptWebRtcOffer` when you already have a way to exchange SDP, such as a WebTorrent tracker. For a CPS HTTP endpoint, use `connectWebRtc` and `answerWebRtcRequest`. Both approaches gather a complete description before sending it.

Treat SDP as sensitive. It contains ICE credentials and IP addresses. Each endpoint verifies the other certificate against the SHA-256 fingerprint in its received SDP. An authenticated signaling channel protects that binding. See [RFC 8122](https://www.rfc-editor.org/rfc/rfc8122.html) and the [WebRTC security architecture](https://www.rfc-editor.org/rfc/rfc8827.html).

- The low-level wrappers allow local addresses by default. Set `publicOnly = true` for untrusted signaling. Both HTTP helpers already default to public addresses.
- Supply `candidateFilter` to apply additional checks to remote numeric endpoints. Set `bindIp` to select a local address.
- No STUN server is contacted by default. If you need a public candidate behind NAT, configure `iceServers` with STUN servers you trust. A direct UDP path between peers is required.
- Close every peer on success, error or cancellation. Use `timeoutMs` for setup and apply separate timeouts to application reads and writes.

## Exchange SDP directly

This loopback example passes the SDP in memory. In a distributed application the client sends the offer to the server and receives the answer over your chosen signaling channel.

```nim
import cps/[runtime, eventloop, transform]
import cps/io/streams
import cps/http/client/webrtc as caller
import cps/http/server/webrtc as receiver

proc localExample(): CpsVoidFuture {.cps.} =
  let client = caller.newWebRtcClient(bindIp = "127.0.0.1")
  try:
    let offer = await client.localDescription()
    let server = receiver.acceptWebRtcOffer(offer, bindIp = "127.0.0.1")
    try:
      let answer = await server.localDescription()
      client.setRemoteDescription(answer)
      await client.waitOpen()
      await server.waitOpen()
      await client.write("x")
      let value = await server.read(1)
      doAssert value == "x"
    finally:
      server.close()
  finally:
    client.close()

let done = localExample()
runCps(done)
done.read()
```

## Exchange SDP with an HTTP POST

The client owns a dedicated HTTP/1.1 stream once you call `connectWebRtc`. It sends a complete `application/sdp` offer, accepts a 200 or 201 SDP response, closes the signaling stream and returns the open WebRTC channel. It never follows redirects. The setup deadline covers the HTTP exchange and the data channel handshake. The response body limit is 65,536 bytes.

On the server, route and authorize the request first. `answerWebRtcRequest` returns an HTTP response and a pending peer, or a rejection response with a nil peer. **Return the HTTP response before waiting for the peer to open.** The client needs that answer to finish its handshake. Configure the HTTP server's body limit to reject oversized offers before buffering.

The example uses plain HTTP on loopback. For a remote deployment use a verified TLS stream with HTTP/1.1, authenticate callers, apply rate and connection limits, and supervise your channel tasks. The SDP POST convention here is specific to these helpers.

```nim
import cps/[runtime, eventloop, transform]
import cps/io/[streams, tcp, timeouts]
import cps/http/client/webrtc as caller
import cps/http/server/[types, server, webrtc]

proc echoOne(peer: WebRtcStream): CpsVoidFuture {.cps.} =
  try:
    await peer.waitOpen()
    let message = await withTimeout(peer.read(1), 5000)
    if message.len == 1: await peer.write(message)
  except AsyncIoError:
    discard
  finally:
    peer.close()

proc handler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
  if req.path != "/webrtc": return newResponse(404)
  let reply = await req.answerWebRtcRequest(
    bindIp = "127.0.0.1", publicOnly = false)
  if reply.peer != nil:
    discard echoOne(reply.peer)
  return reply.response

proc localHttpExample(): CpsVoidFuture {.cps.} =
  let service = newHttpServer(handler, host = "127.0.0.1", port = 0,
                              maxRequestBodySize = MaxWebRtcSdpBytes)
  service.bindAndListen()
  let running = service.start()
  try:
    let socket = await tcpConnect("127.0.0.1", service.getPort())
    let peer = await socket.connectWebRtc("127.0.0.1", service.getPort(),
      bindIp = "127.0.0.1", publicOnly = false)
    try:
      await peer.write("x")
      let reply = await withTimeout(peer.read(1), 5000)
      doAssert reply == "x"
    finally:
      peer.close()
  finally:
    service.stop()
  await running

let done = localHttpExample()
runCps(done)
done.read()
```

## Run the local tests

```sh
nim c -r tests/http/test_webrtc_dtls.nim
nim c -r tests/http/test_webrtc_signaling.nim
nim c -r --mm:atomicArc -d:testWebRtcMt tests/http/test_webrtc_signaling.nim
nim c -r tests/http/test_webrtc.nim
```
