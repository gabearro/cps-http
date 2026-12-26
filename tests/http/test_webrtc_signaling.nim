## Exercise the same HTTP/1.1 server and client used by applications. Only
## numeric loopback candidates are eligible and no external STUN service runs.

import std/strutils
import cps/[runtime, eventloop, transform]
import cps/io/[tcp, streams, buffered, timeouts]
import cps/http/client/http1 as clientHttp
import cps/http/client/webrtc as clientRtc
import cps/http/server/types
import cps/http/server/http1 as serverHttp
import cps/http/server/webrtc as serverRtc
when defined(testWebRtcMt):
  import cps/mt/mtruntime
  let reactor = initMtRuntime(numWorkers = 2, numBlockingThreads = 1)

const
  Loopback = "127.0.0.1"
  SdpHeaders = @[("Content-Type", "application/sdp")]

proc finish(f: CpsVoidFuture) =
  runCps(f)
  f.read() # Void futures require an explicit read to surface errors.

proc response(wire: string, limit: int): HttpResponse =
  let stream = newBufferStream()
  defer: stream.close()
  finish stream.write(wire)
  stream.signalEof()
  let conn = Http1Connection(stream: stream, reader: newBufferedReader(stream))
  if limit < 0: return runCps(conn.recvResponse())
  runCps(conn.recvResponse(maxBodyBytes = limit))

block boundedBody:
  let fixed = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntext"
  let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nte\r\n2\r\nxt\r\n0\r\n\r\n"
  let closed = "HTTP/1.0 200 OK\r\n\r\ntext"
  for wire in [fixed, chunked, closed]:
    doAssert response(wire, 4).body == "text"
    doAssert response(wire, -1).body == "text"
  for wire in [fixed, chunked, closed, "HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n",
               "HTTP/1.1 100 Continue\r\nContent-Length: 2\r\n\r\nok" & fixed]:
    var rejected = false
    try: discard response(wire, if wire.startsWith("HTTP/1.1 100"): 4 else: 3)
    except ValueError as e: rejected = e.msg == "HTTP response body too large"
    doAssert rejected
  echo "PASS: bounded HTTP responses across framing modes"

proc reject(code: int, req: HttpRequest) =
  let answer = runCps(req.answerWebRtcRequest(bindIp = Loopback, publicOnly = false))
  doAssert answer.peer == nil
  doAssert answer.response.statusCode == code
  doAssert answer.response.getResponseHeader("Cache-Control") == "no-store"
  if code == 405: doAssert answer.response.getResponseHeader("Allow") == "POST"

block validateRequest:
  reject(405, newOwnedRequest("GET", "/webrtc"))
  reject(415, newOwnedRequest("POST", "/webrtc", body = "offer"))
  reject(415, newOwnedRequest("POST", "/webrtc", SdpHeaders & SdpHeaders, "offer"))
  reject(415, newOwnedRequest("POST", "/webrtc",
    SdpHeaders & @[("Content-Encoding", "gzip")], "offer"))
  reject(413, newOwnedRequest("POST", "/webrtc", SdpHeaders, repeat('x', MaxWebRtcSdpBytes + 1)))
  reject(400, newOwnedRequest("POST", "/webrtc", SdpHeaders))
  reject(400, newOwnedRequest("POST", "/webrtc", SdpHeaders, "v=0\r\n"))
  echo "PASS: HTTP methods, SDP envelopes and limits"

proc rejectResponse(wire: string, extraHeaders: seq[(string, string)] = @[]) =
  let signal = newPrefixedStream(newBufferStream(), wire)
  var rejected = false
  try:
    let peer = runCps(signal.connectWebRtc(Loopback, 80, extraHeaders = extraHeaders,
                                          bindIp = Loopback, publicOnly = false))
    peer.close()
  except WebRtcError as err:
    doAssert "private-example" notin err.msg
    rejected = true
  doAssert rejected and signal.closed

block validateResponse:
  rejectResponse("HTTP/1.1 307 Temporary Redirect\r\nLocation: /private-example\r\nContent-Length: 0\r\n\r\n")
  rejectResponse("HTTP/1.1 200 OK\r\nContent-Length: 65537\r\nContent-Type: application/sdp\r\n\r\n")
  rejectResponse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Type: text/html\r\n\r\n")
  rejectResponse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Type: application/sdp\r\n" &
                 "Content-Type: application/sdp\r\n\r\n")
  rejectResponse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Type: application/sdp\r\n" &
                 "Content-Encoding: gzip\r\n\r\n")
  rejectResponse("HTTP/1.1 200 OK\r\nprivate-example\r\n\r\n")
  rejectResponse("", @[("Host", "private-example")])
  let local = newWebRtcClient(bindIp = Loopback)
  defer: local.close()
  let offer = runCps(local.localDescription())
  let request = newOwnedRequest("POST", "/webrtc", SdpHeaders, offer)
  let reply = runCps(request.answerWebRtcRequest())
  doAssert reply.peer == nil and reply.response.statusCode == 400
  echo "PASS: rejected redirects, response errors, private ICE and reserved headers"

proc allowLoopback(ip: string, port: int): bool = ip == Loopback and port > 0

var accepted: WebRtcStream
proc responder(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
  doAssert req.path == "/signal" and req.getHeader("X-Example") == "yes"
  let answer = await req.answerWebRtcRequest(bindIp = Loopback, publicOnly = false,
                                             candidateFilter = allowLoopback)
  doAssert answer.response.statusCode == 200 and answer.peer != nil
  doAssert answer.response.getResponseHeader("Cache-Control") == "no-store"
  accepted = answer.peer
  # Return the SDP before waiting for DTLS. The client needs our fingerprint.
  return answer.response

proc serveOnce(server: HttpServer): CpsVoidFuture {.cps.} =
  let conn = await server.listener.accept()
  try:
    await serverHttp.handleHttp1Connection(conn, server.config, server.handler)
  finally:
    conn.close()

proc exchange(): CpsVoidFuture {.cps.} =
  let server = newHttpServer(responder, host = Loopback, port = 0, deferAcceptSeconds = 0,
                             maxRequestBodySize = MaxWebRtcSdpBytes)
  server.bindAndListen()
  try:
    let served = serveOnce(server)
    let signal = await tcpConnect(Loopback, server.getPort())
    let client = await signal.connectWebRtc(Loopback, server.getPort(), "/signal",
      extraHeaders = @[("X-Example", "yes")], bindIp = Loopback, label = "binary",
      publicOnly = false, candidateFilter = allowLoopback, timeoutMs = 10_000)
    try:
      await served
      doAssert signal.closed and accepted != nil
      await accepted.waitOpen()
      doAssert accepted.label == "binary" and accepted.remoteIp == Loopback
      doAssert client.remoteIp == Loopback and client.remotePort > 0
      let payload = repeat("\x00\x01\xff\xfe", 8192)
      await client.write(payload)
      let received = await newBufferedReader(accepted).readExact(payload.len)
      doAssert received == payload
      await accepted.write("ok")
      let ack = await newBufferedReader(client).readExact(2)
      doAssert ack == "ok"
    finally:
      client.close()
  finally:
    server.stop()
    if accepted != nil: accepted.close()

finish withTimeout(exchange(), 15_000)
echo "PASS: loopback HTTP offer and answer, then bidirectional WebRTC bytes"

proc stalled(cancelRequest: bool): CpsVoidFuture {.cps.} =
  let server = newHttpServer(responder, host = Loopback, port = 0, deferAcceptSeconds = 0)
  server.bindAndListen()
  try:
    let signal = await tcpConnect(Loopback, server.getPort())
    let remote = await server.listener.accept()
    try:
      let setup = signal.connectWebRtc(Loopback, server.getPort(), bindIp = Loopback,
        publicOnly = false, timeoutMs = (if cancelRequest: 5000 else: 200))
      let reader = newBufferedReader(remote)
      let request = await serverHttp.parseRequest(remote, reader, server.config)
      doAssert request.meth == "POST" and request.path == "/webrtc"
      # parseRequest leaves the borrowed request in this one-request buffer.
      reader.consumeBuffered(reader.available)
      let completed = newCpsVoidFuture()
      setup.addCallback(proc() = completed.complete())
      if cancelRequest: setup.cancel()
      await completed
      doAssert setup.hasError
      if cancelRequest:
        doAssert setup.isCancelled and setup.getError() of CancellationError
      else:
        doAssert setup.getError() of TimeoutError
      # On a worker the future can publish cancellation before the reactor runs
      # its deferred cleanup. Require actual EOF on the server end of the socket.
      let eof = await reader.read(1).withTimeout(2000)
      doAssert eof.len == 0 and signal.closed
    finally:
      remote.close()
  finally:
    server.stop()

finish withTimeout(stalled(true), 6000)
finish withTimeout(stalled(false), 6000)
echo "PASS: deadline and cancellation close pending HTTP signaling"

when defined(testWebRtcMt):
  shutdownMtRuntime(reactor)
