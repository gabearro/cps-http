## Tests for HTTP Server (single-threaded)
##
## Tests HTTP/1.1 and HTTP/2 server functionality including
## plaintext and TLS modes.

import std/[strutils, nativesockets, osproc, os, monotimes, times]
from std/posix import Sockaddr_in, SockLen
import cps/runtime
import cps/transform
import cps/eventloop
import cps/concurrency/taskgroup
import cps/io/streams
import cps/io/tcp
import cps/io/buffered
from cps/io/timeouts import withTimeout
import cps/http/server/types
import cps/http/server/http1 as http1_server
import cps/http/server/http2 as http2_server
import cps/http/server/router
import cps/http/server/server as http_server
import cps/http/shared/http2
import cps/http/shared/hpack
import cps/tls/client as tls
import cps/tls/server as tls_server
import cps/http/client/http1
import cps/http/client/client

# ============================================================
# Helpers
# ============================================================

proc getListenerPort(listener: TcpListener): int =
  var localAddr: Sockaddr_in
  var addrLen: SockLen = sizeof(localAddr).SockLen
  let rc = posix.getsockname(listener.fd, cast[ptr SockAddr](addr localAddr), addr addrLen)
  assert rc == 0, "getsockname failed"
  result = ntohs(localAddr.sin_port).int

proc echoHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
  ## Simple handler: returns the request body as the response body.
  return newResponse(200, req.body, @[
    ("X-Method", req.meth.toString()),
    ("X-Path", req.path.toString())])

proc helloHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
  ## Handler that returns a fixed greeting.
  return newResponse(200, "Hello, World!")

proc sleepHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
  ## Handler that sleeps before responding (tests async handlers).
  await cpsSleep(50)
  return newResponse(200, "delayed response")

proc generateTestCert(): (string, string) =
  ## Generate a self-signed cert + key for testing. Returns (certFile, keyFile).
  let certFile = getTempDir() / "test_server_cert.pem"
  let keyFile = getTempDir() / "test_server_key.pem"
  # Only generate if not already present (or stale)
  if not fileExists(certFile) or not fileExists(keyFile):
    let cmd = "openssl req -x509 -newkey rsa:2048 -keyout " & keyFile &
              " -out " & certFile &
              " -days 1 -nodes -subj '/CN=localhost' 2>/dev/null"
    let exitCode = execCmd(cmd)
    assert exitCode == 0, "Failed to generate test certificate"
  result = (certFile, keyFile)

static:
  # String-only callers can validate fields at compile time.
  const text = repeat("q", 4096)
  doAssert isValidHeaderValue("") and isValidHeaderValue("az\t :\xff")
  doAssert isValidHeaderValue(text) and not isValidHeaderValue(text & "\x7f")
  doAssert not isValidHeaderValue("a\0b") and not isValidHeaderValue("a\nb")

block testHeaderComparisons:
  var left = "X-a"
  var right = "x-A"
  for a in 0 .. 255:
    for b in 0 .. 255:
      left[2] = char(a)
      right[2] = char(b)
      let same = toLowerAscii(left[2]) == toLowerAscii(right[2])
      doAssert eqCaseInsensitive(left, right) == same
      doAssert eqCaseInsensitive(view(left), right) == same
      doAssert eqCaseInsensitive(view(left), view(right)) == same
  doAssert eqCaseInsensitive(default(ByteView), "")
  doAssert not eqCaseInsensitive(view("close"), "closed")
  echo "PASS: Header comparisons fold only ASCII letters"

block testHttpFieldTokenLists:
  proc parseList(field: string): string =
    let stream = newBufferStream().AsyncStream
    defer: stream.close()
    let reader = newBufferedReader(stream, 7)
    stream.write("POST /items HTTP/1.1\r\nHost: test\r\n" & field &
      "\r\n\r\n3\r\nabc\r\n0\r\n\r\n").read()
    try:
      let req = runCps(http1_server.parseRequest(stream, reader, HttpServerConfig()))
      result = req.body.toString()
    except CatchableError as err:
      result = err.msg
  doAssert parseList("Transfer-Encoding:\tChUnKeD \t") == "abc"
  doAssert parseList("Transfer-Encoding: chunked,\tchunked") == "Bad Request"
  doAssert parseList("Transfer-Encoding: ,chunked") == "Bad Request"
  doAssert parseList("Expect: 100-continue, \tother") == "Expectation Failed"
  echo "PASS: Field lists preserve whitespace, duplicate and empty token handling"

block testHeaderNameBytes:
  const token = Letters + Digits + {'!', '#', '$', '%', '&', '\'', '*', '+',
                                    '-', '.', '^', '_', '`', '|', '~'}
  for octet in 0 .. 255:
    let ch = char(octet)
    let name = "X-" & ch & "-name"
    let line = name & ": field"
    let valid = ch in token
    doAssert isValidHeaderName(name) == valid
    doAssert isValidHeaderName(view(name)) == valid
    let expected = if valid: name.len elif ch == ':': 2 else: 0
    doAssert http1FieldNameLength(view(line)) == expected
  for line in ["", ":", " : value", "no-colon", "a\x00b: value"]:
    doAssert http1FieldNameLength(view(line)) == 0
  echo "PASS: HTTP field names and separators agree for all bytes"


block testHeaderValueBytes:
  doAssert isValidHeaderValue("") and isValidHeaderValue(ByteView())
  for size in [1, 7, 23, 127, 128, 129, 255, 256, 257, 4096]:
    var value = repeat('x', size)
    # The bytes just outside this borrowed range would be invalid inside it.
    var frame = "\0" & value & "\0"
    for pos in [0, size div 2, size - 1]:
      for code in 0 .. 255:
        let c = char(code)
        value[pos] = c
        frame[pos + 1] = c
        let valid = c in {'\t', ' '..'~', '\x80'..'\xff'}
        doAssert isValidHeaderValue(value) == valid
        doAssert isValidHeaderValue(view(frame)[1 .. size]) == valid
      value[pos] = 'x'
      frame[pos + 1] = 'x'
  echo "PASS: Owned and borrowed header values agree at block boundaries"

block testFieldWhitespaceAndBoundaries:
  let text = repeat("a", 127) & "\t" & repeat("b", 128) & ":tail"
  let stream = newBufferStream().AsyncStream
  let reader = newBufferedReader(stream, 128)
  let config = HttpServerConfig(maxRequestBodySize: 4096, readTimeoutMs: 2000)
  stream.write("POST /field HTTP/1.1\r\nHost: local\r\nX-Empty:\t  \r\n" &
    "X-Note:\t " & text & " \t\r\nTransfer-Encoding: chunked\r\n\r\n" &
    "3\r\none\r\n0\r\nX-End:\t " & text & " \t\r\nX-Blank:\r\n\r\n").read()
  let req = runCps(http1_server.parseRequest(stream, reader, config))
  doAssert req.body == "one" and req.headers.len == 4
  doAssert req.headers[1].name == "X-Empty" and req.headers[1].value.len == 0
  doAssert req.getHeader("X-Note") == text
  stream.close()
  echo "PASS: Header and trailer lines with empty and long values"

block testIndexedHeaderLookup:
  # Each short line can be indexed independently of the preceding long one.
  # The remaining lines must keep working after the fixed prefix fills.
  for size in [0, 1, 252, 253, 254, 255, 256, 511]:
    let first = repeat('u', size)
    let raw = "hOsT: h\r\nX:" & first & "\r\nY_z:  ok\t \r\nY^z: two\r\n" &
      "Foo: seen:first\r\nFOO: later\r\nFoo-2: a\r\nA: tail\r\nLast: end"
    for cap in [13, 4096]:
      let stream = newBufferStream().AsyncStream
      let reader = newBufferedReader(stream, cap)
      stream.write("POST / HTTP/1.1\r\n" & raw & "\r\nContent-Length: 4\r\n\r\ndata").read()
      let req = runCps(http1_server.parseRequest(stream, reader, HttpServerConfig()))
      doAssert req.headers.len == 10 and req.body == "data"
      doAssert req.getHeader("HoST") == "h"
      doAssert req.getHeader("x") == first
      doAssert req.getHeader("y_Z") == "ok" and req.getHeader("y^Z") == "two"
      doAssert req.getHeader("y~Z").len == 0
      doAssert req.getHeader("foo") == "seen:first"
      doAssert req.getHeader("Foo: seen").len == 0
      doAssert req.getHeader("A") == "tail" and req.getHeader("LAST") == "end"
      doAssert req.getHeader("Content-Length") == "4"
      var count = 0
      for (key, value) in req.headers:
        let dynamic = key.toString().toUpperAscii()
        doAssert req.getHeader(dynamic) == (if count == 5: view("seen:first") else: value)
        doAssert req.headers[count] == (key, value)
        inc count
      doAssert count == 10
      stream.close()

  let pairs = @[(":method", "GET"), (":protocol", "ws"), ("Y_z", "yes"), ("x", "one")]
  let decoded = HttpRequest(headers: sharedHeaders(pairs))
  doAssert decoded.getHeader(":method").len == 0
  doAssert decoded.getHeader(":protocol") == "ws"
  doAssert decoded.getHeader("y_Z") == "yes"
  let owned = newOwnedRequest("GET", "/", headers = pairs)
  doAssert owned.getHeader("y_Z") == "yes"
  doAssert owned.getHeader("X") == "one"
  echo "PASS: Header lookups preserve wire order, punctuation and long lines"

block testPipelineProgress:
  proc check(count: int, slow: bool) =
    # All reads and writes complete inline. Check that the time limit also
    # applies to a short pipeline, below the request count limit.
    let loop = getEventLoop()
    var requests: string
    for i in 0 ..< count:
      requests.add "GET /item/" & $i & " HTTP/1.1\r\nHost: local\r\n\r\n"
    var supplied = false
    var replies = 0
    var atCallback, atTimer = -1
    let stream = AsyncStream()
    stream.readIntoProc = proc(s: AsyncStream, dest: pointer, cap: int): int =
      if supplied: return 0
      doAssert requests.len <= cap
      copyMem(dest, unsafeAddr requests[0], requests.len)
      supplied = true
      requests.len
    stream.writevBorrowedProc = proc(s: AsyncStream, head: pointer, headLen: int,
                                     body: pointer, size: int): CpsVoidFuture =
      let expected = "/item/" & $replies
      doAssert headLen > 0 and size == expected.len
      doAssert equalMem(body, unsafeAddr expected[0], size)
      inc replies
      cachedCompletedVoidFuture()
    let respond: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      if slow and replies < 2: sleep(1)
      completedFuture(newResponse(200, req.path))
    loop.scheduleCallback(proc() = atCallback = replies)
    loop.registerTimer(0, proc() = atTimer = replies)
    let work = handleHttp1Connection(stream,
      HttpServerConfig(initialReadBufferBytes: requests.len), respond)
    runCps(work)
    doAssert stream.closed and replies == count
    doAssert atCallback > 0 and atCallback < count
    doAssert atTimer > 0 and atTimer < count
    doAssert not loop.hasWork()
    if slow: doAssert atCallback == 1
  check(512, false)
  check(8, true)
  echo "PASS: a long pipeline yields to queued callbacks and timers in order"

block testBufferedAndSplitBodies:
  let cfg = HttpServerConfig(maxRequestBodySize: 4096, readTimeoutMs: 2000)
  let body = repeat("a\0bc", 1024)
  let hdr = "POST /inbox HTTP/1.1\r\nHost: local\r\nContent-Length: 4096\r\n\r\n"
  for cutoff in [0, 511, 4096]:
    let buffer = newBufferStream()
    let stream = buffer.AsyncStream
    let reader = newBufferedReader(stream, 256)
    stream.write(hdr & body[0 ..< cutoff]).read()
    let pending = http1_server.parseRequest(stream, reader, cfg)
    if cutoff < body.len:
      doAssert not pending.finished
      stream.write(body[cutoff .. ^1]).read()
    let parsed = runCps(pending)
    doAssert parsed.path == "/inbox"
    doAssert parsed.body == body
    doAssert parsed.getHeader("Host") == "local"
    stream.close()
  let buffer = newBufferStream()
  let stream = buffer.AsyncStream
  let reader = newBufferedReader(stream, 8192)
  stream.write(hdr.replace("4096", "4097") & body & "!").read()
  try:
    discard runCps(http1_server.parseRequest(stream, reader, cfg))
    doAssert false, "Oversized body accepted"
  except CatchableError as err:
    doAssert err.msg == "Payload Too Large"
  stream.close()
  echo "PASS: Fixed-length requests survive splits, buffer growth and size limits"

block testKeepAliveBodyLengths:
  proc message(length, payload: string, repeated = ""): string =
    result = "POST /in HTTP/1.1\r\nHost: test\r\nContent-Length:\t " & length & " \t\r\n"
    if repeated.len != 0: result.add "Content-Length: " & repeated & "\r\n"
    result.add "\r\n" & payload

  proc check(length, payload: string, code: int, split = false, second = "") =
    # Two equal-sized headers let the connection remember the field positions.
    let width = length.len
    let repeated = if second.len != 0: "02" else: ""
    let warmup = message(align("1", width, '0'), "x", if repeated.len > 0: "01" else: "") &
                 message(align("2", width, '0'), "yz", repeated)
    let stream = AsyncStream()
    let last = message("00", "") & message("03", "end")
    let first = warmup & message(length, payload, second) & (if split: "" else: last)
    var supplied = false
    var replies, bodies: seq[string]
    let remaining = newCpsFuture[string]()
    stream.readIntoProc = proc(s: AsyncStream, dest: pointer, size: int): int =
      if supplied:
        if split and not remaining.finished: return -1
        return 0
      doAssert first.len <= size
      copyMem(dest, unsafeAddr first[0], first.len)
      supplied = true
      first.len
    stream.readProc = proc(s: AsyncStream, size: int): CpsFuture[string] = remaining
    stream.writeProc = proc(s: AsyncStream, data: string): CpsVoidFuture =
      replies.add data
      cachedCompletedVoidFuture()
    let handler: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      bodies.add req.body.toString()
      completedFuture(newResponse(200, "ok"))
    let done = handleHttp1Connection(stream, HttpServerConfig(maxRequestBodySize: 15), handler)
    if split:
      doAssert not done.finished and bodies == @["x", "yz"]
      remaining.complete("def" & last)
    runCps(done)
    doAssert stream.closed and replies[^1].startsWith("HTTP/1.1 " & $code & " ")
    if code == 200:
      let expected = if split: payload & "def" else: payload
      doAssert bodies == @["x", "yz", expected, "", "end"] and replies.len == 5
    else:
      doAssert bodies == @["x", "yz"] and replies.len == 3
  check("15", repeat("z", 15), 200)
  check("03", "a\0b", 200)
  check("00", "", 200)
  check("06", "abc", 200, split = true)
  check("16", repeat("z", 16), 413)
  check("1a", "a", 400)
  check(repeat("9", 24), "", 400)
  check("03", "abc", 400, second = "02")
  check("03", "abc", 200, second = "03")
  echo "PASS: keep-alive body lengths, repeated fields, fragments and following requests"

block testByteViewFind:
  # Both ends of the slice have extra bytes in the original storage.
  let storage = "xA\0A\r\r\n\xffB\r\n"
  let part = view(storage)[1 .. ^3]
  doAssert part.len == 8
  doAssert part.find('x') == -1 and part.find("B\r") == -1
  doAssert part.find('A', -9) == 0 and part.find('A', 1) == 2
  doAssert part.find('\0') == 1 and part.find("\0A") == 1
  doAssert part.find("\r\n") == 4 and part.find("\r\n", 5) == -1
  doAssert part.find('\xff') == 6 and part.find("\xffB") == 6
  doAssert part.find('B', high(int)) == -1
  doAssert part.find("", -2) == 0 and part.find("", 9) == 8
  doAssert default(ByteView).find('a') == -1
  doAssert default(ByteView).find("") == 0

block testFragmentedHeaderAndChunkLines:
  # Exercise every split position, including the CRLF of the chunk extension
  # and trailer. A borrowed view must refer to the final, grown buffer.
  let value = repeat("value", 37)
  let wire = "POST /data HTTP/1.1\r\nHost: test\r\nX-Long: " & value &
    "\r\nTransfer-Encoding: chunked\r\n\r\n3;label=" & value &
    "\r\nabc\r\n0\r\nX-Trailer: " & value & "\r\n\r\n"
  for width in [1, 2, 3, 7, 23]:
    let stream = newBufferStream().AsyncStream
    let reader = newBufferedReader(stream, width)
    runCps(stream.write(wire))
    let parsed = runCps(http1_server.parseRequest(stream, reader, HttpServerConfig()))
    doAssert parsed.getHeader("X-Long") == value
    doAssert parsed.path == "/data" and parsed.body == "abc"
    stream.close()
  echo "PASS: Fragmented request headers, chunk extensions and trailers"

block testFixedBodyReadError:
  # A custom stream can fail an immediately completed body read. Preserve
  # its timeout status just as when the underlying operation suspends.
  let stream = AsyncStream()
  var count = 0
  stream.readProc = proc(s: AsyncStream, size: int): CpsFuture[string] =
    inc count
    if count == 1:
      return completedFuture("POST /data HTTP/1.1\r\nHost: local\r\nContent-Length: 3\r\n\r\n")
    return failedFuture[string](newException(streams.TimeoutError, "late body"))
  let reader = newBufferedReader(stream, 512)
  try:
    discard runCps(http1_server.parseRequest(stream, reader, HttpServerConfig()))
    doAssert false, "Expected body read timeout"
  except CatchableError as err:
    doAssert err.msg == "Request Timeout"
  doAssert count == 2
  stream.close()
  echo "PASS: A failed immediate body read preserves its timeout status"

block testKeepAliveResponseRelease:
  # The connection owns both spans until the write completes. It should
  # release the previous response before waiting for a new request.
  const bodyBytes = 1024 * 1024
  let writeGate = newCpsVoidFuture()
  let idleGate = newCpsVoidFuture()
  var bodyPtr: ptr UncheckedArray[char]
  var supplied, waiting: bool
  let conn = TcpStream()
  conn.readIntoProc = proc(s: AsyncStream, dest: pointer, cap: int): int =
    if supplied: return 0
    supplied = true
    let wire = "GET /report HTTP/1.1\r\nHost: local\r\n\r\n"
    doAssert wire.len <= cap
    copyMem(dest, unsafeAddr wire[0], wire.len)
    wire.len
  conn.writevBorrowedProc = proc(s: AsyncStream, head: pointer, headLen: int,
                                 body: pointer, size: int): CpsVoidFuture =
    doAssert headLen > 0 and size == bodyBytes
    bodyPtr = cast[ptr UncheckedArray[char]](body)
    writeGate
  conn.waitReadableProc = proc(s: AsyncStream): CpsVoidFuture =
    doAssert writeGate.finished
    waiting = true
    idleGate
  proc report(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    completedFuture(newResponse(200, repeat('x', bodyBytes)))

  let done = handleHttp1Connection(conn, HttpServerConfig(), report)
  doAssert bodyPtr != nil and not waiting and not done.finished
  for i in 0 ..< bodyBytes: doAssert bodyPtr[i] == 'x'
  when defined(nimAllocStats) and not defined(useMalloc):
    let pending = getOccupiedMem()
  writeGate.complete()
  doAssert waiting and not done.finished
  when defined(nimAllocStats) and not defined(useMalloc):
    let idle = getOccupiedMem()
    if pending > bodyBytes and idle > 0:
      doAssert pending - idle > bodyBytes div 2,
        "an idle connection still retains the previous response"
  idleGate.complete()
  doAssert done.finished and conn.closed
  done.read()
  echo "PASS: Keep-alive releases a large response after the write completes"

block testInitialConnectionRead:
  # Data may be waiting at accept time, arrive later, or stop in the middle
  # of the header. Check both ownership modes on real loopback sockets.
  let previous = localFutureDefaultEnabled()
  let listener = tcpListen("127.0.0.1", 0)
  var calls = 0
  proc serveOne(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    inc calls
    doAssert req.path == "/first" and req.getHeader("X-Ref") == "one"
    completedFuture(newResponse(200, "ok"))

  const
    prefix = "GET /first HTTP/1.1\r\nHost: test\r\nX-"
    suffix = "Ref: one\r\nConnection: close\r\n\r\n"
  for local in [true, false]:
    setLocalFutureDefault(local)
    for scenario in ["already", "later", "partial", "too long", "timeout", "closed"]:
      calls = 0
      let accepting = listener.accept()
      let client = runCps(tcpConnect("127.0.0.1", listener.localPort))
      let peer = runCps(accepting)
      if scenario in ["already", "partial", "too long"]:
        let initial = case scenario
          of "already": prefix & suffix
          of "partial": prefix
          else: prefix & repeat("a", 160)
        runCps(client.AsyncStream.write(initial))
        runCps(peer.waitReadableProc(peer))
      let timeout = if scenario == "timeout": 25 else: 1000
      let config = HttpServerConfig(readTimeoutMs: timeout, maxHeaderBytes: 128)
      let done = handleHttp1Connection(peer, config, serveOne)
      if scenario in ["partial", "later", "closed"]:
        doAssert not done.finished and calls == 0
        if scenario == "closed": client.closeImmediately()
        elif scenario == "later": runCps(client.AsyncStream.write(prefix & suffix))
        else: runCps(client.AsyncStream.write(suffix))
      runCps(done)
      doAssert peer.closed
      if scenario != "closed":
        var bytes = ""
        while true:
          let part = runCps(client.AsyncStream.read(1024))
          if part.len == 0: break
          bytes.add part
        let code = case scenario
          of "timeout": 408
          of "too long": 431
          else: 200
        doAssert bytes.startsWith("HTTP/1.1 " & $code & " ")
        if code == 200:
          doAssert calls == 1 and bytes.endsWith("\r\n\r\nok")
        else: doAssert calls == 0
        client.closeImmediately()
      else: doAssert calls == 0
  listener.close()
  setLocalFutureDefault(previous)
  echo "PASS: initial data, delayed first bytes, limits, timeout and early close"

block testCloseAfterPendingWrite:
  # The first request can arrive in two fills before and after the
  # initial probe. The second closes only after the write succeeds.
  proc waitChecked(f: CpsVoidFuture) =
    let timed = withTimeout(f, 3000)
    runCps(timed)
    timed.read()

  proc exchange(early, requested, fails: bool) =
    let listener = tcpListen("127.0.0.1", 0)
    let accepted = listener.accept()
    let client = runCps(tcpConnect("127.0.0.1", listener.localPort))
    let peer = runCps(accepted)
    listener.close()
    let first = newCpsVoidFuture()
    let sending = newCpsVoidFuture()
    let written = newCpsVoidFuture()
    var calls, writes, graceful: int
    let closeTransport = peer.closeProc
    peer.closeProc = proc(s: AsyncStream) =
      inc graceful
      closeTransport(s)
    peer.writevBorrowedProc = proc(s: AsyncStream, head: pointer, hn: int,
                                    body: pointer, bn: int): CpsVoidFuture =
      inc writes
      if writes == 1:
        first.complete()
        return completedVoidFuture()
      let expected = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\n"
      doAssert writes == 2 and hn == expected.len and bn == 1
      doAssert equalMem(head, unsafeAddr expected[0], hn)
      sending.complete()
      written
    let handler: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      inc calls
      doAssert req.remoteAddr == "peer" and req.path == (if calls == 1: "/a" else: "/b")
      if calls == 2 and not requested:
        return completedFuture(newResponse(200, "b", @[("Connection", "close")]))
      completedFuture(newResponse(200, "a"))

    const prefix = "GET /a HTTP/1.1\r\nHo"
    const suffix = "st: test\r\n\r\n"
    if early:
      waitChecked(client.AsyncStream.write(prefix))
      waitChecked(peer.waitReadableProc(peer))
    let config = HttpServerConfig(readTimeoutMs: 2000)
    let connection = handleHttp1Connection(peer, config, handler, "peer")
    doAssert not connection.finished and calls == 0
    waitChecked(client.AsyncStream.write(if early: suffix else: prefix & suffix))
    waitChecked(first)
    let close = if requested: "Connection: close\r\n" else: ""
    waitChecked(client.AsyncStream.write("GET /b HTTP/1.1\r\nHost: test\r\n" & close & "\r\n"))
    waitChecked(sending)
    doAssert not peer.closed and not connection.finished and calls == 2
    if fails: written.fail(newException(system.IOError, "late write failure"))
    else: written.complete()
    waitChecked(connection)
    doAssert peer.closed and calls == 2 and writes == 2
    doAssert graceful == ord(fails)
    peer.closeProc = nil
    peer.writevBorrowedProc = nil
    client.closeImmediately()
    discard getEventLoop().poll()

  let previous = localFutureDefaultEnabled()
  for local in [false, true]:
    setLocalFutureDefault(local)
    for early in [false, true]:
      for requested in [false, true]:
        for fails in [false, true]:
          exchange(early, requested, fails)
  setLocalFutureDefault(previous)
  echo "PASS: closing a pending reply distinguishes completion from failure"


block testConnectionPeerAndFields:
  # The next pipelined request can start inside the callback of the last write.
  let stream = AsyncStream()
  var supplied = false
  var pending: CpsVoidFuture
  var saved: seq[string]
  stream.readIntoProc = proc(s: AsyncStream, dst: pointer, size: int): int =
    if supplied: return 0
    supplied = true
    let requests = "GET /a HTTP/1.1\r\nHost: test\r\nX-Id:\t a:b \t\r\nx-id: skip\r\n\r\n" &
                   "GET /b HTTP/1.1\r\nHost: test\r\nX-Id-2: skip\r\nx-iD: b\r\n\r\n"
    doAssert requests.len <= size
    copyMem(dst, unsafeAddr requests[0], requests.len)
    requests.len
  stream.writevBorrowedProc = proc(s: AsyncStream, head: pointer, hn: int,
                                   body: pointer, bn: int): CpsVoidFuture =
    doAssert pending == nil and hn > 0 and bn > 0
    pending = newCpsVoidFuture()
    pending
  let handler: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    saved.add req.remoteAddr
    let field = req.getHeader("X-ID")
    if req.path == "/a":
      doAssert field == "a:b" and req.getHeader("X-Id:\t a").len == 0
    else:
      doAssert req.path == "/b" and field == "b"
    completedFuture(newResponse(200, field))

  var name: string
  name.add "198.51.100.20"
  let done = handleHttp1Connection(stream, HttpServerConfig(), handler, name)
  name.add ".changed"
  for i in 1 .. 2:
    doAssert saved.len == i and not done.finished
    let write = move(pending)
    write.complete()
  done.read()
  doAssert stream.closed and saved == @["198.51.100.20", "198.51.100.20"]
  echo "PASS: peer names and first matching fields survive pipelined writes"

block testKeepAliveReplyPolicy:
  # Span a fragmented header, a suspended handler and a blocked write.
  # Use identical lengths across HEAD and GET so the same response head
  # can be reused. Every message must still take its own payload policy.
  const
    host = "\r\nHost: test\r\n\r\n"
    get = "GET /abc HTTP/1.1" & host
    head = "HEAD /abc HTTP/1.1" & host
    prefix = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"
  let stream = AsyncStream()
  let rest = newCpsFuture[string]()
  let response = newCpsFuture[HttpResponseBuilder]()
  let written = newCpsVoidFuture()
  var supplied = false
  var sent, seen: seq[string]
  stream.readIntoProc = proc(s: AsyncStream, dst: pointer, size: int): int =
    if supplied: return if rest.finished: 0 else: -1
    let input = get & head & head & head & "GET /def HT"
    doAssert input.len <= size
    copyMem(dst, unsafeAddr input[0], input.len)
    supplied = true
    input.len
  stream.readProc = proc(s: AsyncStream, size: int): CpsFuture[string] = rest
  stream.writeProc = proc(s: AsyncStream, data: string): CpsVoidFuture =
    sent.add data
    if sent.len == 5: return written
    cachedCompletedVoidFuture()
  let handler: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    doAssert req.remoteAddr == "198.51.100.55"
    seen.add req.path.toString()
    if seen.len == 5: return response
    completedFuture(newResponse(if seen.len in 8..9: 205 else: 200, "abc"))
  let done = handleHttp1Connection(stream, HttpServerConfig(), handler, "198.51.100.55")
  # A slow test build can exhaust the pipeline budget inside this batch.
  for i in 0 ..< 8:
    if not getEventLoop().poll(): break
  doAssert sent == @[prefix & "abc", prefix, prefix, prefix]
  doAssert not done.finished
  rest.complete("TP/1.1" & host & get & get & get & get &
    "GET /end HTTP/1.0\r\nConnection: close\r\n\r\n" & get)
  for i in 0 ..< 8:
    if seen.len == 5 or not getEventLoop().poll(): break
  doAssert seen.len == 5 and seen[^1] == "/def" and sent.len == 4
  response.complete(newResponse(200, "def"))
  doAssert seen.len == 5 and sent[^1] == prefix & "def"
  doAssert not done.finished
  written.complete()
  runCps(done)
  doAssert stream.closed and seen.len == 10 and seen[^1] == "/end"
  doAssert sent[5..6] == @[prefix & "abc", prefix & "abc"]
  for i in 7..8: doAssert sent[i] == buildResponseString(newResponse(205, "abc"))
  doAssert sent[9] == buildResponseString(newResponse(200, "abc", @[("Connection", "close")]))
  echo "PASS: reply policy and peer across header, handler and write suspension"

block testSinglePollHandoff:
  # First input, blocked read, split header, pipeline and EOF. A new
  # parser frame must not repeat a transport result already consumed.
  let stream = AsyncStream()
  let readable = newCpsVoidFuture()
  var count, arms, writes: int
  var paths: seq[string]
  stream.readIntoProc = proc(s: AsyncStream, dst: pointer, size: int): int =
    inc count
    var data: string
    case count
    of 1: data = "GET /a HTTP/1.1\r\nHost: test\r\n\r\n"
    of 2: return -1
    of 3:
      doAssert readable.finished and arms == 1
      data = "GET /b HTTP/1.1\r\nHo"
    of 4:
      data = "st: test\r\n\r\nGET /c HTTP/1.1\r\nHost: test\r\n\r\n"
    of 5: return 0
    else: doAssert false, "extra transport call"
    doAssert data.len <= size
    copyMem(dst, unsafeAddr data[0], data.len)
    data.len
  stream.waitReadableProc = proc(s: AsyncStream): CpsVoidFuture =
    inc arms
    doAssert arms == 1 and count == 2
    readable
  stream.writeProc = proc(s: AsyncStream, data: string): CpsVoidFuture =
    inc writes
    cachedCompletedVoidFuture()
  let handler: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    paths.add req.path.toString()
    completedFuture(newResponse(200, paths[^1]))
  let done = handleHttp1Connection(stream, HttpServerConfig(), handler)
  doAssert count == 2 and arms == 1 and writes == 1 and not done.finished
  readable.complete()
  runCps(done)
  doAssert stream.closed and count == 5 and arms == 1 and writes == 3
  doAssert paths == @["/a", "/b", "/c"]

block testKeepAliveOffsets:
  # A sequence of same-size headers is interrupted by front-of-buffer
  # compaction, a delayed header and a long body spanning several fills.
  type Expected = tuple[path, id, body: string]
  let stream = AsyncStream()
  var chunks: seq[string]
  var messages: seq[Expected]
  var next, reads, checked, writes: int
  proc request(i, count: int): string =
    let id = align($i, 3, '0')
    let body = repeat(chr(1 + i), count)
    let path = "/p" & id
    messages.add (path, id, body)
    "POST " & path & " HTTP/1.1\r\nHost: test\r\nX-Id: " & id &
      "\r\nContent-Length: " & align($count, 4, '0') & "\r\n\r\n" & body
  for i in 1..10: chunks.add request(i, i)
  chunks.add request(11, 3) & request(12, 8)
  let split = request(13, 4)
  chunks.add split[0..17]
  chunks.add split[18..^1]
  let longBody = request(14, 1050)
  for off in countup(0, longBody.high, 240):
    chunks.add longBody[off ..< min(off+240, longBody.len)]
  for i in 15..24: chunks.add request(i, 30-i)
  stream.readIntoProc = proc(s: AsyncStream, dst: pointer, size: int): int =
    if next == chunks.len: return 0
    if next == 12 or next == 15: return -1
    let chunk = chunks[next]
    inc next
    doAssert chunk.len <= size
    copyMem(dst, unsafeAddr chunk[0], chunk.len)
    chunk.len
  stream.readProc = proc(s: AsyncStream, size: int): CpsFuture[string] =
    let part = chunks[next]
    inc next
    inc reads
    let ready = newCpsFuture[string]()
    scheduleCallback(proc() = ready.complete(part))
    ready
  stream.writeProc = proc(s: AsyncStream, data: string): CpsVoidFuture =
    doAssert data == buildResponseString(newResponse(200, messages[writes].id))
    inc writes
    cachedCompletedVoidFuture()
  let handler: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    let expected = messages[checked]
    inc checked
    doAssert req.remoteAddr == "local" and req.path == expected.path
    doAssert req.body == expected.body and req.getHeader("X-Id") == expected.id
    completedFuture(newResponse(200, expected.id))
  runCps(handleHttp1Connection(stream, HttpServerConfig(initialReadBufferBytes: 256), handler, "local"))
  doAssert stream.closed and reads == 2 and writes == 24 and checked == 24
  echo "PASS: request offsets and lengths survive delayed fills and buffer growth"

block testResponsePrefixes:
  for code in [100, 103, 199, 200, 201, 204, 205, 206, 304, 418, 429, 503, 599, 700]:
    for length in [0, 1, 9, 10, 99, 100, 1000]:
      let body = repeat("x", length)
      for fields in [false, true]:
        var expected = "HTTP/1.1 " & $code & " " & statusMessage(code) & "\r\n"
        var response = newResponse(code, body)
        if fields:
          response.headers = @[("X-Tag", "one"), ("X-Tag", "two")]
          expected.add "X-Tag: one\r\nX-Tag: two\r\n"
        if code in 100 .. 199 or code in [204, 304]:
          expected.add "\r\n"
        elif code == 205:
          expected.add "Content-Length: 0\r\n\r\n"
        else:
          expected.add "Content-Length: " & $length & "\r\n\r\n" & body
        doAssert buildResponseString(response) == expected
  echo "PASS: response framing with and without application fields"

block testPendingResponseHeaders:
  # Resume a delayed result into a delayed write. Drop the application
  # reference before the transport reads either span.
  let stream = AsyncStream()
  var reply = newCpsFuture[HttpResponseBuilder]()
  let writeGate = newCpsVoidFuture()
  var headPtr, bodyPtr: pointer
  var headBytes, bodyBytes: int
  var sent = false
  stream.readIntoProc = proc(s: AsyncStream, buf: pointer, size: int): int =
    if sent: return 0
    sent = true
    let req = "GET /data HTTP/1.1\r\nHost: local\r\n\r\n"
    doAssert size >= req.len
    copyMem(buf, unsafeAddr req[0], req.len)
    req.len
  stream.writevBorrowedProc = proc(s: AsyncStream, head: pointer, hn: int,
                                   body: pointer, bn: int): CpsVoidFuture =
    headPtr = head
    bodyPtr = body
    headBytes = hn
    bodyBytes = bn
    writeGate
  let done = handleHttp1Connection(stream, HttpServerConfig(),
    proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] = reply)
  doAssert not done.finished and headPtr == nil
  let expected = "HTTP/1.1 201 Created\r\nX-Node: item-47\r\nContent-Length: 8192\r\n\r\n"
  reply.complete(newResponse(201, repeat("x\0", 4096),
    @[("X-Node", "item-" & $47)]))
  reply = nil
  doAssert not done.finished and not stream.closed
  doAssert headBytes == expected.len and bodyBytes == 8192
  doAssert equalMem(headPtr, unsafeAddr expected[0], expected.len)
  for i in 0 ..< bodyBytes:
    doAssert cast[ptr UncheckedArray[char]](bodyPtr)[i] == "x\0"[i mod 2]
  writeGate.complete()
  doAssert done.finished and stream.closed
  done.read()
  echo "PASS: a delayed response holds both spans through a delayed write"

block testBorrowedByteSearch:
  # Search a non-terminated subrange with repeated prefix bytes, embedded
  # zero, a non-ASCII byte and a CRLF that straddles the end of the view.
  let storage = "xababaz\0\xFF\r\nend\r\n"
  let bytes = view(storage)[1 ..< storage.len - 1]
  doAssert bytes.find('a', -1) == 0
  doAssert bytes.find("abaz") == 2
  doAssert bytes.find("aba", 1) == 2
  doAssert bytes.find('\0') == 6 and bytes.find("\0\xFF") == 6
  doAssert bytes.find('\xFF') == 7
  doAssert bytes.find("\r\n") == 8
  doAssert bytes.find("\r\n", 9) == -1
  doAssert bytes.find("\r", bytes.len - 1) == bytes.len - 1
  doAssert bytes.find('x', high(int)) == -1
  doAssert bytes.find("", high(int)) == bytes.len
  doAssert ByteView().find('x') == -1 and ByteView().find("") == 0
  echo "PASS: Binary searches stay inside a borrowed view"

block testResponseBodyOwnership:
  let body = repeat("a\0b", 4096)
  var original = newResponse(200, body)
  let fut = newCpsFuture[HttpResponseBuilder]()
  fut.complete(original)
  original.setBody("replacement")
  var copy = fut.read()
  doAssert copy.body == body
  copy.clearBody()
  doAssert copy.body.len == 0
  doAssert fut.read().body == body
  doAssert original.body == "replacement"
  original.setBody("")
  doAssert original.body.len == 0
  let borrowed = newResponse(200, view(body))
  doAssert borrowed.body.data == view(body).data
  when defined(nimAllocStats):
    let before = getAllocStats()
    for i in 0 ..< 100:
      var another = fut.read()
      doAssert another.body.len == body.len
      another.clearBody()
    let cost = getAllocStats() - before
    doAssert cost == default(AllocStats), "copying response bodies allocated " & $cost
  echo "PASS: Response copies retain their body across future reads and edits"

# ============================================================
# Test 1: HTTP/1.1 echo (plaintext)
# ============================================================
block testH1Echo:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  # Server: accept one connection, handle it
  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        helloHandler(req))

  # Client: send a raw HTTP/1.1 GET request
  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reqStr = "GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(reqStr)
    # Read response
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let response = cf.read()
  assert "200 OK" in response, "Expected 200 OK, got: " & response
  assert "Hello, World!" in response, "Expected body 'Hello, World!'"
  listener.close()
  echo "PASS: HTTP/1.1 echo (plaintext)"

# ============================================================
# Test 2: HTTP/1.1 keep-alive (multiple requests on one connection)
# ============================================================
block testH1KeepAlive:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        echoHandler(req))

  proc clientTask(p: int): CpsFuture[seq[string]] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reader = newBufferedReader(conn.AsyncStream)
    var responses: seq[string]

    # Send 3 requests on the same connection
    for i in 0 ..< 3:
      let body = "msg" & $i
      let reqStr = "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: " &
                   $body.len & "\r\n\r\n" & body
      await conn.AsyncStream.write(reqStr)

      # Read response status line + headers + body
      let statusLine = await reader.readLine()
      var contentLen = 0
      while true:
        let line = await reader.readLine()
        if line == "":
          break
        if line.toLowerAscii.startsWith("content-length:"):
          contentLen = parseInt(line.split(':')[1].strip())
      if contentLen > 0:
        let respBody = await reader.readExact(contentLen)
        responses.add respBody
      else:
        responses.add ""

    # Close with Connection: close
    let closeReq = "GET /done HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(closeReq)
    let finalStatus = await reader.readLine()
    discard finalStatus
    conn.AsyncStream.close()
    return responses

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let responses = cf.read()
  assert responses.len == 3, "Expected 3 responses, got " & $responses.len
  assert responses[0] == "msg0", "Response 0: " & responses[0]
  assert responses[1] == "msg1", "Response 1: " & responses[1]
  assert responses[2] == "msg2", "Response 2: " & responses[2]
  listener.close()
  echo "PASS: HTTP/1.1 keep-alive (3 requests on 1 connection)"

block testKeepAliveBufferedAndIdle:
  # Put two requests in one write. Waiting for socket readiness before
  # consuming the second header would strand it until the idle timeout.
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  proc serve(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream,
      HttpServerConfig(readTimeoutMs: 400), echoHandler)

  proc exchange(p: int): CpsFuture[bool] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reader = newBufferedReader(conn.AsyncStream)
    await conn.AsyncStream.write(
      "POST /one HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\na\0b" &
      "GET /two HTTP/1.1\r\nHost: localhost\r\n\r\n")
    var lastSent: MonoTime
    for path in ["/one", "/two", "/three"]:
      if path == "/three":
        # A new request must get a fresh idle interval, even when the
        # previous interval's timer expires during that wait.
        await cpsSleep(150)
        lastSent = getMonoTime()
        await conn.AsyncStream.write("GET /three HTTP/1.1\r\nHost: localhost\r\n\r\n")
      let status = await reader.readLine()
      doAssert status.startsWith("HTTP/1.1 200")
      var sawPath = false
      while true:
        let line = await reader.readLine()
        if line.len == 0: break
        if line.toLowerAscii() == "x-path: " & path:
          sawPath = true
      doAssert sawPath
      if path == "/one":
        let echoed = await reader.readExact(3)
        doAssert echoed == "a\0b"
    let timeoutStatus = await reader.readLine()
    doAssert timeoutStatus.startsWith("HTTP/1.1 408")
    doAssert (getMonoTime() - lastSent).inMilliseconds >= 390
    conn.AsyncStream.close()
    return true

  let served = serve(listener)
  doAssert runCps(exchange(port))
  runCps(served)
  if served.hasError(): raise served.getError()
  listener.close()
  echo "PASS: HTTP/1.1 pipelined requests precede idle timeout"

# ============================================================
# Test 3: HTTP/1.1 POST with body
# ============================================================
block testH1Post:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        echoHandler(req))

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let body = "key=value&foo=bar"
    let reqStr = "POST /submit HTTP/1.1\r\nHost: localhost\r\nContent-Length: " &
                 $body.len & "\r\nConnection: close\r\n\r\n" & body
    await conn.AsyncStream.write(reqStr)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let response = cf.read()
  assert "200 OK" in response, "Expected 200 OK"
  assert "key=value&foo=bar" in response, "Expected echoed body"
  listener.close()
  echo "PASS: HTTP/1.1 POST with body"

# ============================================================
# Test 4: HTTP/1.1 large payload (100KB)
# ============================================================
block testH1LargePayload:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()
  let largeBody = 'A'.repeat(100_000)

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        echoHandler(req))

  proc clientTask(p: int, payload: string): CpsFuture[int] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reqStr = "POST /big HTTP/1.1\r\nHost: localhost\r\nContent-Length: " &
                 $payload.len & "\r\nConnection: close\r\n\r\n" & payload
    await conn.AsyncStream.write(reqStr)
    # Read response and extract Content-Length
    let reader = newBufferedReader(conn.AsyncStream)
    let statusLine = await reader.readLine()
    discard statusLine
    var bodyLen = 0
    while true:
      let line = await reader.readLine()
      if line == "":
        break
      if line.toLowerAscii.startsWith("content-length:"):
        bodyLen = parseInt(line.split(':')[1].strip())
    conn.AsyncStream.close()
    return bodyLen

  let sf = serverTask(listener, config)
  let cf = clientTask(port, largeBody)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let responseBodyLen = cf.read()
  assert responseBodyLen == 100_000, "Expected 100000 byte response, got " & $responseBodyLen
  listener.close()
  echo "PASS: HTTP/1.1 large payload (100KB)"

# ============================================================
# Test 4b: HTTP/1.1 header/request-line limits
# ============================================================
block testH1HeaderAndRequestLineLimits:
  # Header count limit -> 431
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig(maxHeaderCount: 2)

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          helloHandler(req))

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let reqStr = "GET / HTTP/1.1\r\nHost: localhost\r\nA: 1\r\nB: 2\r\nC: 3\r\nConnection: close\r\n\r\n"
      await conn.AsyncStream.write(reqStr)
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break

    let response = cf.read()
    assert "431 Request Header Fields Too Large" in response, "Expected 431, got: " & response
    listener.close()

  # Request line limit -> 414
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig(maxRequestLineSize: 16)

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          helloHandler(req))

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let reqStr = "GET /this-path-is-too-long HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
      await conn.AsyncStream.write(reqStr)
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break

    let response = cf.read()
    assert "414 URI Too Long" in response, "Expected 414, got: " & response
    listener.close()

  echo "PASS: HTTP/1.1 header/request-line limits"

# ============================================================
# Test 5: HTTP/1.1 connection drop (graceful handling)
# ============================================================
block testH1ConnectionDrop:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        helloHandler(req))

  # Client: connect and immediately close without sending anything
  proc clientTask(p: int): CpsVoidFuture {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    conn.AsyncStream.close()

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  var ticks = 0
  while not sf.finished and ticks < 200:
    loop.tick()
    inc ticks
    if not loop.hasWork:
      break

  assert sf.finished, "Server should have handled the dropped connection"
  # Server may or may not have an error depending on timing of the client
  # close vs. the read attempt. Either way, it should complete without hanging.
  listener.close()
  echo "PASS: HTTP/1.1 connection drop (graceful handling)"

# ============================================================
# Test 6: HTTP/1.1 concurrent connections
# ============================================================
block testH1Concurrent:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()
  let numClients = 10

  # Server: accept multiple connections, handle each concurrently
  proc acceptLoop(l: TcpListener, cfg: HttpServerConfig, n: int): CpsVoidFuture {.cps.} =
    for i in 0 ..< n:
      let client = await l.accept()
      # Spawn (fire-and-forget) each connection handler
      discard handleHttp1Connection(client.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          helloHandler(req))

  proc clientTask(p: int, id: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reqStr = "GET /client" & $id & " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(reqStr)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = acceptLoop(listener, config, numClients)
  var clientFuts: seq[CpsFuture[string]]
  for i in 0 ..< numClients:
    clientFuts.add clientTask(port, i)

  let loop = getEventLoop()
  var allDone = false
  var ticks = 0
  while not allDone and ticks < 1000:
    loop.tick()
    inc ticks
    allDone = true
    for i in 0 ..< clientFuts.len:
      if not clientFuts[i].finished:
        allDone = false
        break
    if not loop.hasWork:
      break

  var successCount = 0
  for i in 0 ..< clientFuts.len:
    if clientFuts[i].finished and not clientFuts[i].hasError():
      let resp = clientFuts[i].read()
      if "200 OK" in resp and "Hello, World!" in resp:
        inc successCount

  assert successCount == numClients, "Expected " & $numClients & " successful responses, got " & $successCount
  listener.close()
  echo "PASS: HTTP/1.1 concurrent connections (" & $numClients & " clients)"

# ============================================================
# Test 7: HTTP/1.1 async handler (handler awaits cpsSleep)
# ============================================================
block testH1AsyncHandler:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        sleepHandler(req))

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reqStr = "GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(reqStr)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let response = cf.read()
  assert "200 OK" in response, "Expected 200 OK"
  assert "delayed response" in response, "Expected 'delayed response'"
  listener.close()
  echo "PASS: HTTP/1.1 async handler (cpsSleep)"

# ============================================================
# Test 8: TLS HTTP/1.1 integration
# ============================================================
block testTlsH1:
  let (certFile, keyFile) = generateTestCert()
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig(useTls: true, certFile: certFile, keyFile: keyFile)
  let tlsCtx = newTlsServerContext(certFile, keyFile, @["http/1.1"])

  proc serverTask(l: TcpListener, ctx: TlsServerContext,
                  cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let tcpClient = await l.accept()
    let tlsStream = await tlsAccept(ctx, tcpClient)
    await handleHttp1Connection(tlsStream.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        helloHandler(req))

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    # Use our TLS client (doesn't verify certs — fine for testing)
    let tcpConn = await tcpConnect("127.0.0.1", p)
    let tlsStream = newTlsStream(tcpConn, "localhost", @["http/1.1"])
    await tlsConnect(tlsStream)
    let reader = newBufferedReader(tlsStream.AsyncStream)
    let h1conn = Http1Connection(
      stream: tlsStream.AsyncStream,
      reader: reader,
      host: "localhost",
      port: p,
      keepAlive: false
    )
    await sendRequest(h1conn, "GET", "/tls-test",
                      @[("Connection", "close")])
    let resp = await recvResponse(h1conn)
    tlsStream.AsyncStream.close()
    return $resp.statusCode & ":" & resp.body

  let sf = serverTask(listener, tlsCtx, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let result = cf.read()
  assert result.startsWith("200:"), "Expected 200, got: " & result
  assert "Hello, World!" in result, "Expected Hello, World!"
  listener.close()
  closeTlsServerContext(tlsCtx)
  echo "PASS: TLS HTTP/1.1 integration"

# ============================================================
# Test 9: TLS HTTP/2 integration (ALPN h2)
# ============================================================
block testTlsH2:
  let (certFile, keyFile) = generateTestCert()
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig(useTls: true, certFile: certFile, keyFile: keyFile, enableHttp2: true)
  let tlsCtx = newTlsServerContext(certFile, keyFile, @["h2", "http/1.1"])

  proc serverTask(l: TcpListener, ctx: TlsServerContext,
                  cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let tcpClient = await l.accept()
    let tlsStream = await tlsAccept(ctx, tcpClient)
    if tlsStream.alpnProto == "h2":
      await handleHttp2Connection(tlsStream.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          helloHandler(req))
    else:
      await handleHttp1Connection(tlsStream.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          helloHandler(req))

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let tcpConn = await tcpConnect("127.0.0.1", p)
    let tlsStream = newTlsStream(tcpConn, "localhost", @["h2", "http/1.1"])
    await tlsConnect(tlsStream)

    let alpn = tlsStream.alpnProto
    if alpn != "h2":
      return "ALPN negotiated " & alpn & " instead of h2"

    # Do HTTP/2 request
    let h2conn = newHttp2Connection(tlsStream.AsyncStream)
    await initConnection(h2conn)
    # Start receive loop in background
    discard runReceiveLoop(h2conn)
    let resp = await http2.request(h2conn, "GET", "/h2-test", "localhost")
    return $resp.statusCode & ":" & resp.body

  let sf = serverTask(listener, tlsCtx, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let result = cf.read()
  assert result.startsWith("200:"), "Expected 200, got: " & result
  assert "Hello, World!" in result, "Expected Hello, World! in: " & result
  listener.close()
  closeTlsServerContext(tlsCtx)
  echo "PASS: TLS HTTP/2 integration (ALPN h2)"

# ============================================================
# Test 10: HTTP/2 concurrent streams
# ============================================================
block testH2ConcurrentStreams:
  let (certFile, keyFile) = generateTestCert()
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig(useTls: true, certFile: certFile, keyFile: keyFile, enableHttp2: true)
  let tlsCtx = newTlsServerContext(certFile, keyFile, @["h2"])

  proc serverTask(l: TcpListener, ctx: TlsServerContext,
                  cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let tcpClient = await l.accept()
    let tlsStream = await tlsAccept(ctx, tcpClient)
    await handleHttp2Connection(tlsStream.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        echoHandler(req))

  proc clientTask(p: int): CpsFuture[seq[string]] {.cps.} =
    let tcpConn = await tcpConnect("127.0.0.1", p)
    let tlsStream = newTlsStream(tcpConn, "localhost", @["h2"])
    await tlsConnect(tlsStream)

    let h2conn = newHttp2Connection(tlsStream.AsyncStream)
    await initConnection(h2conn)
    discard runReceiveLoop(h2conn)

    # Send 3 concurrent requests on different streams
    let f1 = http2.request(h2conn, "POST", "/stream1", "localhost", body = "data1")
    let f2 = http2.request(h2conn, "POST", "/stream2", "localhost", body = "data2")
    let f3 = http2.request(h2conn, "POST", "/stream3", "localhost", body = "data3")

    let r1 = await f1
    let r2 = await f2
    let r3 = await f3

    var results: seq[string]
    results.add r1.body
    results.add r2.body
    results.add r3.body
    return results

  let sf = serverTask(listener, tlsCtx, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let results = cf.read()
  assert results.len == 3, "Expected 3 results"
  assert results[0] == "data1", "Stream 1: " & results[0]
  assert results[1] == "data2", "Stream 2: " & results[1]
  assert results[2] == "data3", "Stream 3: " & results[2]
  listener.close()
  closeTlsServerContext(tlsCtx)
  echo "PASS: HTTP/2 concurrent streams (3 streams)"

# ============================================================
# Test 11: HTTP/2 POST with body (DATA frames round-trip)
# ============================================================
block testH2PostBody:
  let (certFile, keyFile) = generateTestCert()
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig(useTls: true, certFile: certFile, keyFile: keyFile, enableHttp2: true)
  let tlsCtx = newTlsServerContext(certFile, keyFile, @["h2"])

  proc serverTask(l: TcpListener, ctx: TlsServerContext,
                  cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let tcpClient = await l.accept()
    let tlsStream = await tlsAccept(ctx, tcpClient)
    await handleHttp2Connection(tlsStream.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        echoHandler(req))

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let tcpConn = await tcpConnect("127.0.0.1", p)
    let tlsStream = newTlsStream(tcpConn, "localhost", @["h2"])
    await tlsConnect(tlsStream)

    let h2conn = newHttp2Connection(tlsStream.AsyncStream)
    await initConnection(h2conn)
    discard runReceiveLoop(h2conn)

    let postBody = "Hello from HTTP/2 POST"
    let resp = await http2.request(h2conn, "POST", "/post-test", "localhost",
                                    body = postBody)
    return resp.body

  let sf = serverTask(listener, tlsCtx, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let result = cf.read()
  assert result == "Hello from HTTP/2 POST", "Expected echoed body, got: " & result
  listener.close()
  closeTlsServerContext(tlsCtx)
  echo "PASS: HTTP/2 POST with body (DATA frames round-trip)"

# ============================================================
# Test 12: Server stop (clean shutdown)
# ============================================================
block testServerStop:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  var serverStopped = false

  # Use a server object to test stop()
  let srv = newHttpServer(
    proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
      helloHandler(req),
    host = "127.0.0.1",
    port = 0
  )
  srv.listener = listener
  srv.boundPort = port
  srv.running = true

  # Accept one connection, handle, then stop
  proc serverTask(l: TcpListener, s: HttpServer): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    let cfg = s.config
    await handleHttp1Connection(client.AsyncStream, cfg, s.handler)
    s.running = false

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reqStr = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(reqStr)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, srv)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  let response = cf.read()
  assert "200 OK" in response
  assert not srv.running, "Server should have stopped"
  listener.close()
  echo "PASS: Server stop (clean shutdown)"

# ============================================================
# Test 13: HTTP/2 stream stress (frame write serialization)
# ============================================================
block testH2ConcurrentStress:
  let (certFile, keyFile) = generateTestCert()
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig(useTls: true, certFile: certFile, keyFile: keyFile, enableHttp2: true)
  let tlsCtx = newTlsServerContext(certFile, keyFile, @["h2"])
  let streamCount = 24

  proc serverTask(l: TcpListener, ctx: TlsServerContext,
                  cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let tcpClient = await l.accept()
    let tlsStream = await tlsAccept(ctx, tcpClient)
    await handleHttp2Connection(tlsStream.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        echoHandler(req))

  proc clientTask(p: int): CpsFuture[bool] {.cps.} =
    let tcpConn = await tcpConnect("127.0.0.1", p)
    let tlsStream = newTlsStream(tcpConn, "localhost", @["h2"])
    await tlsConnect(tlsStream)

    let h2conn = newHttp2Connection(tlsStream.AsyncStream)
    await initConnection(h2conn)
    discard runReceiveLoop(h2conn)

    var payloads: seq[string]
    var reqFuts: seq[CpsFuture[Http2Response]]
    var i = 0
    while i < streamCount:
      let idx = i
      let payload = "stream-" & $idx & ":" & char(ord('A') + (idx mod 26)).repeat(512 + (idx mod 8))
      payloads.add payload
      reqFuts.add http2.request(h2conn, "POST", "/stress/" & $idx, "localhost", body = payload)
      inc i

    var j = 0
    while j < reqFuts.len:
      let resp = await reqFuts[j]
      if resp.statusCode != 200 or resp.body != payloads[j]:
        return false
      inc j
    tlsStream.AsyncStream.close()
    return true

  let sf = serverTask(listener, tlsCtx, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  var ticks = 0
  while not cf.finished and ticks < 4000:
    loop.tick()
    inc ticks
    if not loop.hasWork:
      break

  assert cf.finished, "HTTP/2 stress client did not complete"
  assert cf.read(), "HTTP/2 concurrent stress response mismatch"
  listener.close()
  closeTlsServerContext(tlsCtx)
  echo "PASS: HTTP/2 concurrent stress (24 streams)"

# ============================================================
# Test 14: HTTP/1.1 chunked trailers preserve keep-alive parser state
# ============================================================
block testH1ChunkedTrailersKeepAlive:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc mixedHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
    if req.path == "/chunk":
      return newResponse(200, req.body)
    return newResponse(200, "next")

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg, mixedHandler)

  proc readResponse(reader: BufferedReader): CpsFuture[(int, string)] {.cps.} =
    let statusLine = await reader.readLine()
    if statusLine.len == 0:
      return (0, "")
    let parts = statusLine.split(' ')
    var status = 0
    if parts.len >= 2:
      status = parseInt(parts[1])
    var contentLen = 0
    while true:
      let line = await reader.readLine()
      if line.len == 0:
        break
      if line.toLowerAscii.startsWith("content-length:"):
        contentLen = parseInt(line.split(':', 1)[1].strip())
    var body = ""
    if contentLen > 0:
      body = await reader.readExact(contentLen)
    return (status, body)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let stream = conn.AsyncStream
    let reader = newBufferedReader(stream)

    let req1 = "POST /chunk HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n" &
               "4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer-One: 1\r\nX-Trailer-Two: 2\r\n\r\n"
    let req2 = "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await stream.write(req1 & req2)

    let r1 = await readResponse(reader)
    let r2 = await readResponse(reader)
    stream.close()
    return $r1[0] & ":" & r1[1] & "|" & $r2[0] & ":" & r2[1]

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  assert cf.finished, "HTTP/1 chunked trailers client did not complete"
  let result = cf.read()
  assert result == "200:Wikipedia|200:next", "Unexpected chunked trailer keep-alive result: " & result
  listener.close()
  echo "PASS: HTTP/1.1 chunked trailers keep parser state for next request"

# ============================================================
# Test 15: Header/cookie injection is rejected
# ============================================================
block testHeaderAndCookieInjectionRejection:
  # Unit-level response header sanitization fallback.
  let invalidNameResp = newResponse(200, "ok", @[("Bad\r\nInjected", "x")])
  let invalidNameRaw = buildResponseString(invalidNameResp)
  assert "500 Internal Server Error" in invalidNameRaw
  assert "Injected" notin invalidNameRaw

  let invalidValueResp = newResponse(200, "ok", @[("X-Test", "ok\r\nInjected: yes")])
  let invalidValueRaw = buildResponseString(invalidValueResp)
  assert "500 Internal Server Error" in invalidValueRaw
  assert "Injected: yes" notin invalidValueRaw

  # Integration-level: invalid handler headers never get emitted.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          let respFut = newCpsFuture[HttpResponseBuilder]()
          respFut.complete(newResponse(200, "unsafe", @[("X-Unsafe", "bad\r\nInjected: 1")]))
          return respFut)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      await conn.AsyncStream.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "500 Internal Server Error" in response
    assert "Injected: 1" notin response
    listener.close()

  var cookieRejected = false
  try:
    discard setCookieHeader("session", "ok\r\nInjected: 1")
  except ValueError:
    cookieRejected = true
  assert cookieRejected, "Cookie injection should be rejected"
  echo "PASS: Header/cookie injection rejection"

# ============================================================
# Test 16: Lifecycle callbacks and graceful shutdown drain
# ============================================================
block testLifecycleCallbacksAndShutdownDrain:
  var startHits = 0
  var shutdownHits = 0
  var drained = false

  proc okHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
    return newResponse(200, "ok")

  let srv = newHttpServer(okHandler, host = "127.0.0.1", port = 0)
  srv.onStart(proc() = inc startHits)
  srv.onShutdown(proc() = inc shutdownHits)

  # start() invokes onStart callbacks when server begins accepting.
  for cb in srv.onStartCallbacks:
    cb()

  # Simulate one in-flight connection task and ensure shutdown drains it.
  proc inflightTask(): CpsVoidFuture {.cps.} =
    await cpsSleep(75)
    drained = true

  srv.connGroup.spawn(inflightTask())
  let shutdownFut = srv.shutdown(1000)

  let loop = getEventLoop()
  var ticks = 0
  while ticks < 2000 and not shutdownFut.finished:
    loop.tick()
    inc ticks

  assert startHits == 1, "onStart callback registration should be honored"
  assert shutdownHits == 1, "onShutdown callback should run once"
  assert shutdownFut.finished, "shutdown() should complete"
  assert drained, "shutdown() should drain active connGroup work"
  echo "PASS: lifecycle callbacks + graceful shutdown drain"

# ============================================================
# Test 17: HTTP/1.1 Host header validation
# ============================================================
block testH1HostHeaderValidation:
  proc okHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
    return newResponse(200, "ok")

  # Missing Host on HTTP/1.1 must be rejected.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg, okHandler)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      await conn.AsyncStream.write("GET / HTTP/1.1\r\nConnection: close\r\n\r\n")
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "400 Bad Request" in response, "Missing Host should be 400, got: " & response
    listener.close()

  # Duplicate Host headers on HTTP/1.1 must be rejected.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg, okHandler)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let reqStr = "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\nConnection: close\r\n\r\n"
      await conn.AsyncStream.write(reqStr)
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "400 Bad Request" in response, "Duplicate Host should be 400, got: " & response
    listener.close()

  echo "PASS: HTTP/1.1 Host header validation"

# ============================================================
# Test 17b: HTTP/1.1 version validation
# ============================================================
block testH1VersionValidation:
  proc okHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
    return newResponse(200, "ok")

  # Unsupported HTTP major/minor should return 505.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg, okHandler)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      await conn.AsyncStream.write("GET / HTTP/1.2\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "505 HTTP Version Not Supported" in response, "Expected 505 for HTTP/1.2, got: " & response
    listener.close()

  # Malformed protocol token should return 400.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg, okHandler)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      await conn.AsyncStream.write("GET / HTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "400 Bad Request" in response, "Expected 400 for malformed protocol token, got: " & response
    listener.close()

  echo "PASS: HTTP/1.1 version validation"

# ============================================================
# Test 18: HTTP/1.1 conflicting Content-Length values are rejected
# ============================================================
block testH1ConflictingContentLengthRejected:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        helloHandler(req))

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reqStr = "POST / HTTP/1.1\r\n" &
                 "Host: localhost\r\n" &
                 "Content-Length: 5\r\n" &
                 "Content-Length: 4\r\n" &
                 "Connection: close\r\n\r\n" &
                 "HELLO"
    await conn.AsyncStream.write(reqStr)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let response = cf.read()
  assert "400 Bad Request" in response, "Conflicting Content-Length must be 400, got: " & response
  listener.close()
  echo "PASS: HTTP/1.1 conflicting Content-Length rejected"

# ============================================================
# Test 19: HTTP/1.1 invalid Transfer-Encoding token is rejected
# ============================================================
block testH1InvalidTransferEncodingRejected:
  # Invalid token spelling should be rejected.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          helloHandler(req))

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let reqStr = "POST / HTTP/1.1\r\n" &
                   "Host: localhost\r\n" &
                   "Transfer-Encoding: xchunked\r\n" &
                   "Connection: close\r\n\r\n" &
                   "0\r\n\r\n"
      await conn.AsyncStream.write(reqStr)
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "400 Bad Request" in response, "Invalid Transfer-Encoding must be 400, got: " & response
    listener.close()

  # Unsupported transfer coding chain should be rejected.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          helloHandler(req))

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let reqStr = "POST / HTTP/1.1\r\n" &
                   "Host: localhost\r\n" &
                   "Transfer-Encoding: gzip, chunked\r\n" &
                   "Connection: close\r\n\r\n" &
                   "0\r\n\r\n"
      await conn.AsyncStream.write(reqStr)
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "400 Bad Request" in response, "Unsupported Transfer-Encoding chain must be 400, got: " & response
    listener.close()

  echo "PASS: HTTP/1.1 invalid Transfer-Encoding rejected"

# ============================================================
# Test 20: HTTP/1.1 Connection token list honoring close
# ============================================================
block testH1ConnectionTokenListClose:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let respFut = newCpsFuture[HttpResponseBuilder]()
        respFut.complete(newResponse(200, "ok"))
        return respFut)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let req1 = "GET /one HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, close\r\n\r\n"
    let req2 = "GET /two HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(req1 & req2)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let response = cf.read()
  let statusCount = count(response, "HTTP/1.1 200 OK")
  assert statusCount == 1, "Expected exactly one response when Connection has close token, got " &
    $statusCount & " in: " & response
  listener.close()
  echo "PASS: HTTP/1.1 Connection token list close honored"

# ============================================================
# Test 21: HTTP/1.1 client chunked trailers preserve next response parse
# ============================================================
block testH1ClientChunkedTrailerParsing:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    let resp1 = "HTTP/1.1 200 OK\r\n" &
                "Transfer-Encoding: chunked\r\n" &
                "Connection: keep-alive\r\n\r\n" &
                "4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\n"
    let resp2 = "HTTP/1.1 200 OK\r\n" &
                "Content-Length: 4\r\n" &
                "Connection: close\r\n\r\n" &
                "done"
    await client.AsyncStream.write(resp1 & resp2)
    client.AsyncStream.close()

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: true
    )
    let r1 = await recvResponse(h1conn)
    let r2 = await recvResponse(h1conn)
    conn.AsyncStream.close()
    return $r1.statusCode & ":" & r1.body & "|" & $r2.statusCode & ":" & r2.body

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  assert cf.finished, "HTTP/1.1 client trailer parsing task did not complete"
  let result = cf.read()
  assert result == "200:Wikipedia|200:done", "Unexpected client parse result: " & result
  listener.close()
  echo "PASS: HTTP/1.1 client chunked trailer parsing keep-alive"

# ============================================================
# Test 22: HTTP/1.1 strict header syntax
# ============================================================
block testH1StrictHeaderSyntax:
  proc okHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
    return newResponse(200, "ok")

  # Header names cannot have whitespace before the colon.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg, okHandler)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      await conn.AsyncStream.write("GET / HTTP/1.1\r\nHost : localhost\r\nConnection: close\r\n\r\n")
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "400 Bad Request" in response, "Header whitespace before colon must be 400, got: " & response
    listener.close()

  # Obsolete folded/indented header lines are rejected.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg, okHandler)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      await conn.AsyncStream.write("GET / HTTP/1.1\r\nHost: localhost\r\n X-Test: 1\r\nConnection: close\r\n\r\n")
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "400 Bad Request" in response, "Leading-space header lines must be 400, got: " & response
    listener.close()

  echo "PASS: HTTP/1.1 strict header syntax"

# ============================================================
# Test 23: HTTP/1.1 client request header injection prevention
# ============================================================
block testH1ClientRequestHeaderValidation:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsFuture[int] {.cps.} =
    let client = await l.accept()
    let data = await client.AsyncStream.read(4096)
    client.AsyncStream.close()
    return data.len

  proc clientTask(p: int): CpsFuture[bool] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: true
    )
    var rejected = false
    var sendFut: CpsVoidFuture = nil
    try:
      sendFut = sendRequest(h1conn, "GET", "/", @[("X-Test", "ok\r\nInjected: 1")])
    except ValueError:
      rejected = true
    if not rejected and not sendFut.isNil:
      try:
        await sendFut
      except ValueError:
        rejected = true
    conn.AsyncStream.close()
    return rejected

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not sf.finished or not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break

  assert cf.finished, "Client validation task did not complete"
  assert sf.finished, "Server capture task did not complete"
  assert cf.read(), "Client should reject CRLF header injection attempts"
  assert sf.read() == 0, "No bytes should be sent when request validation fails"
  listener.close()
  echo "PASS: HTTP/1.1 client request header validation"

# ============================================================
# Test 24: HTTP/1.1 Expect handling
# ============================================================
block testH1ExpectHandling:
  # Expect: 100-continue should get interim 100 before body upload.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          let respFut = newCpsFuture[HttpResponseBuilder]()
          respFut.complete(newResponse(200, req.body))
          return respFut)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let reader = newBufferedReader(conn.AsyncStream)
      let headersOnly =
        "POST /expect HTTP/1.1\r\n" &
        "Host: localhost\r\n" &
        "Expect: 100-continue\r\n" &
        "Content-Length: 5\r\n" &
        "Connection: close\r\n\r\n"
      await conn.AsyncStream.write(headersOnly)

      let interimStatus = await reader.readLine()
      while true:
        let line = await reader.readLine()
        if line.len == 0:
          break

      await conn.AsyncStream.write("HELLO")

      let finalStatus = await reader.readLine()
      var cl = 0
      while true:
        let line = await reader.readLine()
        if line.len == 0:
          break
        if line.toLowerAscii.startsWith("content-length:"):
          cl = parseInt(line.split(':', 1)[1].strip())
      var body = ""
      if cl > 0:
        body = await reader.readExact(cl)

      conn.AsyncStream.close()
      return interimStatus & "|" & finalStatus & "|" & body

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let result = cf.read()
    assert "HTTP/1.1 100 Continue" in result, "Expected interim 100 Continue, got: " & result
    assert "HTTP/1.1 200 OK" in result, "Expected final 200 OK, got: " & result
    assert result.endsWith("|HELLO"), "Expected echoed body after continue, got: " & result
    listener.close()

  # Unsupported expectations should be rejected with 417.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)
    let config = HttpServerConfig()

    proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
      let client = await l.accept()
      await handleHttp1Connection(client.AsyncStream, cfg,
        proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
          let respFut = newCpsFuture[HttpResponseBuilder]()
          respFut.complete(newResponse(200, "unexpected"))
          return respFut)

    proc clientTask(p: int): CpsFuture[string] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let reqStr =
        "GET /expect HTTP/1.1\r\n" &
        "Host: localhost\r\n" &
        "Expect: nonsense\r\n" &
        "Connection: close\r\n\r\n"
      await conn.AsyncStream.write(reqStr)
      var response = ""
      while true:
        let chunk = await conn.AsyncStream.read(4096)
        if chunk.len == 0:
          break
        response &= chunk
      conn.AsyncStream.close()
      return response

    let sf = serverTask(listener, config)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    let response = cf.read()
    assert "417 Expectation Failed" in response, "Unsupported Expect should be 417, got: " & response
    listener.close()

  echo "PASS: HTTP/1.1 Expect handling"

# ============================================================
# Test 25: HTTP/1.1 client skips interim responses
# ============================================================
block testH1ClientSkipsInterimResponses:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    let rawResp =
      "HTTP/1.1 100 Continue\r\n\r\n" &
      "HTTP/1.1 200 OK\r\n" &
      "Content-Length: 2\r\n" &
      "Connection: close\r\n\r\n" &
      "ok"
    await client.AsyncStream.write(rawResp)
    client.AsyncStream.close()

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: false
    )
    let resp = await recvResponse(h1conn)
    conn.AsyncStream.close()
    return $resp.statusCode & ":" & resp.body

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  assert cf.read() == "200:ok", "Client should skip 100 and return final response"
  listener.close()
  echo "PASS: HTTP/1.1 client skips interim responses"

# ============================================================
# Test 26: HTTP/1.0 close-delimited response body parsing
# ============================================================
block testH1ClientParsesHttp10CloseDelimitedBody:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    let rawResp =
      "HTTP/1.0 200 OK\r\n" &
      "Content-Type: text/plain\r\n\r\n" &
      "legacy-body"
    await client.AsyncStream.write(rawResp)
    client.AsyncStream.close()

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: false
    )
    let resp = await recvResponse(h1conn)
    conn.AsyncStream.close()
    return resp.httpVersion & "|" & resp.body

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let result = cf.read()
  assert result == "HTTP/1.0|legacy-body", "Expected HTTP/1.0 close-delimited body, got: " & result
  listener.close()
  echo "PASS: HTTP/1.0 close-delimited response parsing"

# ============================================================
# Test 27: HTTP/1.1 no-body status responses strip body framing
# ============================================================
block testH1NoBodyStatusResponseFraming:
  let raw204 = buildResponseString(newResponse(
    204,
    "should-not-be-sent",
    @[("Content-Length", "999"), ("Transfer-Encoding", "chunked"), ("Connection", "close")]
  ))
  assert "HTTP/1.1 204 No Content" in raw204
  assert "Transfer-Encoding:" notin raw204, "204 must not include Transfer-Encoding"
  assert "Content-Length:" notin raw204, "204 must not include Content-Length"
  let split204 = raw204.split("\r\n\r\n", 1)
  assert split204.len == 2, "Malformed 204 raw response"
  assert split204[1].len == 0, "204 must not include a response body"

  let raw304 = buildResponseString(newResponse(
    304,
    "also-not-sent",
    @[("Content-Length", "123"), ("Connection", "close")]
  ))
  assert "HTTP/1.1 304 Not Modified" in raw304
  assert "Content-Length:" notin raw304, "304 must not include Content-Length in this implementation"
  let split304 = raw304.split("\r\n\r\n", 1)
  assert split304.len == 2, "Malformed 304 raw response"
  assert split304[1].len == 0, "304 must not include a response body"

  let raw205 = buildResponseString(newResponse(
    205,
    "should-not-be-sent",
    @[("Content-Length", "123"), ("Transfer-Encoding", "chunked"), ("Connection", "close")]
  ))
  assert "HTTP/1.1 205 Reset Content" in raw205
  assert "Transfer-Encoding:" notin raw205, "205 must not include Transfer-Encoding"
  assert "Content-Length: 0" in raw205, "205 must explicitly indicate zero-length payload"
  let split205 = raw205.split("\r\n\r\n", 1)
  assert split205.len == 2, "Malformed 205 raw response"
  assert split205[1].len == 0, "205 must not include a response body"
  echo "PASS: HTTP/1.1 no-body status response framing"

block testHttp10KeepAlive:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let cached = completedFuture(newResponse(200))
  proc answer(req: HttpRequest): CpsFuture[HttpResponseBuilder] = cached
  proc serve(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream,
      HttpServerConfig(readTimeoutMs: 2000), answer)
  proc exchange(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    await conn.AsyncStream.write(
      "GET /first HTTP/1.0\r\nConnection: keep-alive\r\n\r\n" &
      "GET /second HTTP/1.0\r\nConnection: close\r\n\r\n")
    var reply = ""
    while true:
      let data = await conn.AsyncStream.read(4096)
      if data.len == 0: break
      reply.add(data)
    conn.AsyncStream.close()
    return reply
  let served = serve(listener)
  let wire = runCps(exchange(port))
  runCps(served)
  if served.hasError(): raise served.getError()
  listener.close()
  doAssert wire == buildResponseString(newResponse(200, "", @[("Connection", "keep-alive")])) &
                   buildResponseString(newResponse(200, "", @[("Connection", "close")]))
  doAssert cached.read().headers.len == 0
  echo "PASS: HTTP/1.0 keep-alive and close leave cached responses unchanged"

block testPipelinedResponseFraming:
  # Compare the live connection with buildResponseString. A forbidden body
  # would otherwise become a prefix of the following response.
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  proc answer(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    if req.path == "/head":
      return completedFuture(newResponse(200, "ignored", @[("Content-Length", "00023")]))
    if req.path == "/overflow":
      return completedFuture(newResponse(200, "ignored", @[("Content-Length", $high(int) & "0")]))
    if req.path == "/last":
      return completedFuture(newResponse(201, "end\0here", @[("X-Item", "yes")]))
    completedFuture(newResponse(parseInt(req.path.toString()[1 .. ^1]), "omit"))

  proc serve(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream,
      HttpServerConfig(readTimeoutMs: 2000), answer)

  proc exchange(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    await conn.AsyncStream.write(
      "GET /204 HTTP/1.1\r\nHost: local\r\n\r\n" &
      "GET /205 HTTP/1.1\r\nHost: local\r\n\r\n" &
      "GET /304 HTTP/1.1\r\nHost: local\r\n\r\n" &
      "HEAD /head HTTP/1.1\r\nHost: local\r\n\r\n" &
      "HEAD /overflow HTTP/1.1\r\nHost: local\r\n\r\n" &
      "GET /last HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
    var reply = ""
    while true:
      let data = await conn.AsyncStream.read(4096)
      if data.len == 0: break
      reply.add(data)
    conn.AsyncStream.close()
    return reply

  var expected = ""
  for status in [204, 205, 304]:
    expected.add buildResponseString(newResponse(status, "omit"))
  expected.add "HTTP/1.1 200 OK\r\nContent-Length: 23\r\n\r\n"
  expected.add "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n"
  expected.add buildResponseString(newResponse(201, "end\0here",
    @[("X-Item", "yes"), ("Connection", "close")]))
  let served = serve(listener)
  let wire = runCps(exchange(port))
  runCps(served)
  if served.hasError(): raise served.getError()
  listener.close()
  doAssert wire == expected, "Unexpected bytes in pipelined responses: " & wire.escape()
  echo "PASS: Pipelined response framing matches the selected body length"

# ============================================================
# Test 28: HTTP/1.1 client HEAD request parsing
# ============================================================
block testH1ClientHeadSkipsBodyRead:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    let rawResp =
      "HTTP/1.1 200 OK\r\n" &
      "Content-Length: 14\r\n" &
      "Connection: close\r\n\r\n"
    await client.AsyncStream.write(rawResp)
    client.AsyncStream.close()

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: false
    )
    let resp = await request(h1conn, "HEAD", "/head-test")
    conn.AsyncStream.close()
    return $resp.statusCode & ":" & $resp.body.len

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let result = cf.read()
  assert result == "200:0", "HEAD response body must be empty and non-blocking, got: " & result
  listener.close()
  echo "PASS: HTTP/1.1 client HEAD response handling"

# ============================================================
# Test 29: HTTP/1.1 empty Host is rejected
# ============================================================
block testH1EmptyHostRejected:
  proc okHandler(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
    return newResponse(200, "ok")

  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg, okHandler)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    await conn.AsyncStream.write("GET / HTTP/1.1\r\nHost:   \r\nConnection: close\r\n\r\n")
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let response = cf.read()
  assert "400 Bad Request" in response, "Empty Host header must be 400, got: " & response
  listener.close()
  echo "PASS: HTTP/1.1 empty Host rejected"

# ============================================================
# Test 30: HTTP/1.1 close token across multiple Connection headers
# ============================================================
block testH1SplitConnectionHeadersClose:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let respFut = newCpsFuture[HttpResponseBuilder]()
        respFut.complete(newResponse(200, "ok"))
        return respFut)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let req1 = "GET /one HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n"
    let req2 = "GET /two HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(req1 & req2)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let response = cf.read()
  let statusCount = count(response, "HTTP/1.1 200 OK")
  assert statusCount == 1, "Expected one response when split Connection headers include close, got " &
    $statusCount & " in: " & response
  listener.close()
  echo "PASS: HTTP/1.1 split Connection headers close honored"

# ============================================================
# Test 31: HTTP/1.1 request Connection: close forces response close token
# ============================================================
block testH1RequestCloseForcesResponseCloseToken:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let respFut = newCpsFuture[HttpResponseBuilder]()
        respFut.complete(newResponse(200, "ok", @[("Connection", "keep-alive")]))
        return respFut)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let req1 = "GET /one HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    let req2 = "GET /two HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(req1 & req2)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let response = cf.read()
  let lowerResp = response.toLowerAscii
  assert count(response, "HTTP/1.1 200 OK") == 1, "Server must close after request Connection: close"
  assert "connection: close" in lowerResp, "Response must advertise Connection: close when closing"
  assert "connection: keep-alive" notin lowerResp, "Response must not emit contradictory keep-alive token"
  assert count(lowerResp, "connection:") == 1, "Response must emit a single Connection header when forced close"
  listener.close()
  echo "PASS: HTTP/1.1 response close token forced when request asks close"

# ============================================================
# Test 32: Expect + oversized Content-Length returns 413 without interim 100
# ============================================================
block testH1ExpectOversizedNoInterimContinue:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig(maxRequestBodySize: 4)

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let respFut = newCpsFuture[HttpResponseBuilder]()
        respFut.complete(newResponse(200, "unexpected"))
        return respFut)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reader = newBufferedReader(conn.AsyncStream)
    let reqStr =
      "POST /expect HTTP/1.1\r\n" &
      "Host: localhost\r\n" &
      "Expect: 100-continue\r\n" &
      "Content-Length: 5\r\n" &
      "Connection: close\r\n\r\n"
    await conn.AsyncStream.write(reqStr)
    let statusLine = await reader.readLine()
    var response = statusLine
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let response = cf.read()
  assert response.startsWith("HTTP/1.1 413"), "Oversized Expect request should start with 413, got: " & response
  assert "100 Continue" notin response, "Oversized Expect request must not emit interim 100"
  listener.close()
  echo "PASS: HTTP/1.1 oversized Expect rejected without interim 100"

# ============================================================
# Test 33: HTTP/1.1 client honors close across multiple Connection headers
# ============================================================
block testH1ClientMultipleConnectionHeaders:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    let rawResp =
      "HTTP/1.1 200 OK\r\n" &
      "Connection: keep-alive\r\n" &
      "Connection: close\r\n\r\n" &
      "body-by-close"
    await client.AsyncStream.write(rawResp)
    client.AsyncStream.close()

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: false
    )
    try:
      let resp = await recvResponse(h1conn)
      conn.AsyncStream.close()
      return $resp.statusCode & ":" & resp.body
    except ValueError as e:
      conn.AsyncStream.close()
      return "error:" & e.msg

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let result = cf.read()
  assert result == "200:body-by-close", "Client must treat any Connection: close token as close-delimited, got: " & result
  listener.close()
  echo "PASS: HTTP/1.1 client multi-Connection close parsing"

# ============================================================
# Test 34: HTTP/1.1 client request framing validation
# ============================================================
block testH1ClientRequestFramingValidation:
  # Transfer-Encoding is not supported by this request sender.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)

    proc serverTask(l: TcpListener): CpsFuture[int] {.cps.} =
      let client = await l.accept()
      let data = await client.AsyncStream.read(4096)
      client.AsyncStream.close()
      return data.len

    proc clientTask(p: int): CpsFuture[bool] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let h1conn = Http1Connection(
        stream: conn.AsyncStream,
        reader: newBufferedReader(conn.AsyncStream),
        host: "localhost",
        port: p,
        keepAlive: false
      )
      var rejected = false
      var sendFut: CpsVoidFuture = nil
      try:
        sendFut = sendRequest(h1conn, "POST", "/", @[("Transfer-Encoding", "chunked")], "hello")
      except ValueError:
        rejected = true
      if not rejected and not sendFut.isNil:
        try:
          await sendFut
        except ValueError:
          rejected = true
      conn.AsyncStream.close()
      return rejected

    let sf = serverTask(listener)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not sf.finished or not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    assert cf.finished and cf.read(), "Client must reject outbound Transfer-Encoding requests"
    assert sf.finished and sf.read() == 0, "Rejected Transfer-Encoding request must send no bytes"
    listener.close()

  # Caller-provided Content-Length must match body size.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)

    proc serverTask(l: TcpListener): CpsFuture[int] {.cps.} =
      let client = await l.accept()
      let data = await client.AsyncStream.read(4096)
      client.AsyncStream.close()
      return data.len

    proc clientTask(p: int): CpsFuture[bool] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let h1conn = Http1Connection(
        stream: conn.AsyncStream,
        reader: newBufferedReader(conn.AsyncStream),
        host: "localhost",
        port: p,
        keepAlive: false
      )
      var rejected = false
      var sendFut: CpsVoidFuture = nil
      try:
        sendFut = sendRequest(h1conn, "POST", "/", @[("Content-Length", "1")], "hello")
      except ValueError:
        rejected = true
      if not rejected and not sendFut.isNil:
        try:
          await sendFut
        except ValueError:
          rejected = true
      conn.AsyncStream.close()
      return rejected

    let sf = serverTask(listener)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not sf.finished or not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    assert cf.finished and cf.read(), "Client must reject mismatched Content-Length"
    assert sf.finished and sf.read() == 0, "Rejected mismatched Content-Length request must send no bytes"
    listener.close()

  # Request targets with control characters must be rejected.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)

    proc serverTask(l: TcpListener): CpsFuture[int] {.cps.} =
      let client = await l.accept()
      let data = await client.AsyncStream.read(4096)
      client.AsyncStream.close()
      return data.len

    proc clientTask(p: int): CpsFuture[bool] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let h1conn = Http1Connection(
        stream: conn.AsyncStream,
        reader: newBufferedReader(conn.AsyncStream),
        host: "localhost",
        port: p,
        keepAlive: false
      )
      var rejected = false
      var sendFut: CpsVoidFuture = nil
      try:
        sendFut = sendRequest(h1conn, "GET", "/bad\0path")
      except ValueError:
        rejected = true
      if not rejected and not sendFut.isNil:
        try:
          await sendFut
        except ValueError:
          rejected = true
      conn.AsyncStream.close()
      return rejected

    let sf = serverTask(listener)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not sf.finished or not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    assert cf.finished and cf.read(), "Client must reject request targets with control chars"
    assert sf.finished and sf.read() == 0, "Rejected request target must send no bytes"
    listener.close()

  # Explicit empty Host must be rejected.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)

    proc serverTask(l: TcpListener): CpsFuture[int] {.cps.} =
      let client = await l.accept()
      let data = await client.AsyncStream.read(4096)
      client.AsyncStream.close()
      return data.len

    proc clientTask(p: int): CpsFuture[bool] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let h1conn = Http1Connection(
        stream: conn.AsyncStream,
        reader: newBufferedReader(conn.AsyncStream),
        host: "localhost",
        port: p,
        keepAlive: false
      )
      var rejected = false
      var sendFut: CpsVoidFuture = nil
      try:
        sendFut = sendRequest(h1conn, "GET", "/", @[("Host", "")])
      except ValueError:
        rejected = true
      if not rejected and not sendFut.isNil:
        try:
          await sendFut
        except ValueError:
          rejected = true
      conn.AsyncStream.close()
      return rejected

    let sf = serverTask(listener)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not sf.finished or not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    assert cf.finished and cf.read(), "Client must reject empty Host header values"
    assert sf.finished and sf.read() == 0, "Rejected empty Host request must send no bytes"
    listener.close()

  # Auto Host must include authority port on non-default ports.
  block:
    let listener = tcpListen("127.0.0.1", 0)
    let port = getListenerPort(listener)

    proc serverTask(l: TcpListener): CpsFuture[string] {.cps.} =
      let client = await l.accept()
      let data = await client.AsyncStream.read(4096)
      client.AsyncStream.close()
      return data

    proc clientTask(p: int): CpsFuture[bool] {.cps.} =
      let conn = await tcpConnect("127.0.0.1", p)
      let h1conn = Http1Connection(
        stream: conn.AsyncStream,
        reader: newBufferedReader(conn.AsyncStream),
        host: "localhost",
        port: p,
        keepAlive: false
      )
      await sendRequest(h1conn, "GET", "/")
      conn.AsyncStream.close()
      return true

    let sf = serverTask(listener)
    let cf = clientTask(port)
    let loop = getEventLoop()
    while not sf.finished or not cf.finished:
      loop.tick()
      if not loop.hasWork:
        break
    assert sf.finished, "Server capture task did not complete for auto Host"
    let raw = sf.read().toLowerAscii
    let expected = "host: localhost:" & $port
    assert expected in raw, "Auto Host must include non-default port, got: " & raw
    listener.close()

  echo "PASS: HTTP/1.1 client request framing validation"

# ============================================================
# Test 35: HTTP/1.1 client rejects malformed status-code width
# ============================================================
block testH1ClientRejectsMalformedStatusCode:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    let rawResp =
      "HTTP/1.1 20 OK\r\n" &
      "Content-Length: 0\r\n" &
      "Connection: close\r\n\r\n"
    await client.AsyncStream.write(rawResp)
    client.AsyncStream.close()

  proc clientTask(p: int): CpsFuture[bool] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: false
    )
    var rejected = false
    try:
      discard await recvResponse(h1conn)
    except ValueError:
      rejected = true
    conn.AsyncStream.close()
    return rejected

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  assert cf.finished and cf.read(), "Client must reject malformed 2-digit status codes"
  listener.close()
  echo "PASS: HTTP/1.1 client status-line validation"

# ============================================================
# Test 36: HTTP/1.1 server response framing normalization
# ============================================================
block testH1ServerResponseFramingNormalization:
  let rawTe = buildResponseString(newResponse(
    200,
    "abc",
    @[("Transfer-Encoding", "chunked")]
  ))
  assert "Transfer-Encoding:" notin rawTe, "Builder must not emit Transfer-Encoding framing"
  assert "Content-Length: 3\r\n" in rawTe, "Builder must emit canonical Content-Length for body"
  let splitTe = rawTe.split("\r\n\r\n", 1)
  assert splitTe.len == 2 and splitTe[1] == "abc", "Body bytes must match response payload"

  let rawBadCl = buildResponseString(newResponse(
    200,
    "HELLO",
    @[("Content-Length", "1")]
  ))
  assert "Content-Length: 1\r\n" notin rawBadCl, "Builder must not trust caller Content-Length"
  assert "Content-Length: 5\r\n" in rawBadCl, "Builder must normalize Content-Length to payload size"
  let splitBadCl = rawBadCl.split("\r\n\r\n", 1)
  assert splitBadCl.len == 2 and splitBadCl[1] == "HELLO", "Normalized response must preserve payload"
  echo "PASS: HTTP/1.1 server response framing normalization"

# ============================================================
# Test 37: HTTP/1.1 HEAD response has metadata only (no body bytes)
# ============================================================
block testH1ServerHeadNoBody:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let respFut = newCpsFuture[HttpResponseBuilder]()
        respFut.complete(newResponse(200, "HELLO"))
        return respFut)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let req = "HEAD /head HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(req)
    var raw = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      raw &= chunk
    conn.AsyncStream.close()
    return raw

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let raw = cf.read()
  assert "HTTP/1.1 200 OK" in raw, "Expected successful HEAD response status"
  assert "Content-Length: 5\r\n" in raw, "HEAD response should preserve representation length"
  let parts = raw.split("\r\n\r\n", 1)
  assert parts.len == 2, "Malformed HEAD raw response"
  assert parts[1].len == 0, "HEAD response must not include payload bytes"
  listener.close()
  echo "PASS: HTTP/1.1 server HEAD no-body semantics"

# ============================================================
# Test 38: HTTP/1.1 server rejects control chars in request-target
# ============================================================
block testH1ServerRejectsControlCharsInPath:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let respFut = newCpsFuture[HttpResponseBuilder]()
        respFut.complete(newResponse(200, "unexpected"))
        return respFut)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let req = "GET /bad\0path HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    await conn.AsyncStream.write(req)
    var response = ""
    while true:
      let chunk = await conn.AsyncStream.read(4096)
      if chunk.len == 0:
        break
      response &= chunk
    conn.AsyncStream.close()
    return response

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let response = cf.read()
  assert "400 Bad Request" in response, "Control chars in request-target must be rejected, got: " & response
  listener.close()
  echo "PASS: HTTP/1.1 server request-target control-char rejection"

# ============================================================
# Test 39: Expect 100-continue is not emitted for invalid TE
# ============================================================
block testH1ExpectInvalidTeNoInterimContinue:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg,
      proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let respFut = newCpsFuture[HttpResponseBuilder]()
        respFut.complete(newResponse(200, "unexpected"))
        return respFut)

  proc consumeHeaders(reader: BufferedReader): CpsVoidFuture {.cps.} =
    while true:
      let line = await reader.readLine()
      if line.len == 0:
        break

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let reader = newBufferedReader(conn.AsyncStream)
    let req =
      "POST /x HTTP/1.1\r\n" &
      "Host: localhost\r\n" &
      "Expect: 100-continue\r\n" &
      "Transfer-Encoding: xchunked\r\n" &
      "Connection: close\r\n\r\n"
    await conn.AsyncStream.write(req)

    let status = await reader.readLine()
    await consumeHeaders(reader)
    conn.AsyncStream.close()
    return status

  let sf = serverTask(listener, config)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  let status = cf.read()
  assert status.startsWith("HTTP/1.1 400"), "Invalid TE with Expect must fail directly with 400, got: " & status
  assert "100 Continue" notin status, "Invalid TE must not emit interim 100 Continue"
  listener.close()
  echo "PASS: HTTP/1.1 invalid TE with Expect rejected before interim 100"

# ============================================================
# Test 40: HTTP/1.1 client rejects oversized response headers
# ============================================================
block testH1ClientRejectsOversizedResponseHeaders:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    var resp = "HTTP/1.1 200 OK\r\n"
    for i in 0 ..< 300:
      resp.add("X-" & $i & ": v\r\n")
    resp.add("Content-Length: 2\r\nConnection: close\r\n\r\nok")
    await client.AsyncStream.write(resp)
    client.AsyncStream.close()

  proc clientTask(p: int): CpsFuture[bool] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: false
    )
    var rejected = false
    try:
      discard await recvResponse(h1conn)
    except ValueError:
      rejected = true
    conn.AsyncStream.close()
    return rejected

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  assert cf.finished and cf.read(), "Client must reject oversized response headers"
  listener.close()
  echo "PASS: HTTP/1.1 client oversized response headers rejected"

# ============================================================
# Test 41: HTTP/1.1 client rejects oversized status line
# ============================================================
block testH1ClientRejectsOversizedStatusLine:
  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)

  proc serverTask(l: TcpListener): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    var longMsg = ""
    for _ in 0 ..< 9000:
      longMsg.add('A')
    let resp =
      "HTTP/1.1 200 " & longMsg & "\r\n" &
      "Content-Length: 2\r\n" &
      "Connection: close\r\n\r\n" &
      "ok"
    await client.AsyncStream.write(resp)
    client.AsyncStream.close()

  proc clientTask(p: int): CpsFuture[bool] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let h1conn = Http1Connection(
      stream: conn.AsyncStream,
      reader: newBufferedReader(conn.AsyncStream),
      host: "localhost",
      port: p,
      keepAlive: false
    )
    var rejected = false
    try:
      discard await recvResponse(h1conn)
    except ValueError:
      rejected = true
    conn.AsyncStream.close()
    return rejected

  let sf = serverTask(listener)
  let cf = clientTask(port)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  assert cf.finished and cf.read(), "Client must reject oversized HTTP status line"
  listener.close()
  echo "PASS: HTTP/1.1 client oversized status line rejected"

echo ""
echo "All HTTP server tests passed!"
