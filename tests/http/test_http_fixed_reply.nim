## A generated immutable response has the same wire image as the regular
## HTTP/1 writer. Exercise a cache hit, then ordinary request-dependent output.
import std/strutils
import cps/[runtime, eventloop]
import cps/http/server/[dsl, http1]
from cps/http/server/router {.all.} as routes import startParsedHttp1
from cps/http/server/private/http1_framing import Http1ReplyPolicy, fixedResponse

template match(code: static int, content: static string) =
  block:
    const image = fixedResponse(code, content)
    let regular = buildResponseString(newResponse(code, content))
    doAssert image.wire == regular
    doAssert image.headLen == regular.find("\r\n\r\n") + 4

match(100, "no")
match(101, "no")
match(200, "")
match(200, "\0\x01payload\0")
match(201, "hello")
match(204, "invisible")
match(205, "invisible")
match(206, "data")
match(304, "ignored")
match(418, "teapot")
match(500, "failure")
match(599, "HTTP/1.1 200 OK\r\n\r\n")
match(202, repeat('v', 4096))

let application = router:
  get "/binary":
    respond 201, "a\0b"
  get "/empty":
    respond 204, "no content"
  post "/reply":
    respond 202, "new"
  get "/variable/{id}":
    respond 200, pathParams["id"]
  get "/reset":
    respond 205, "no content"

proc drive() =
  var state = connectionHandler(application)
  var value: HttpResponseBuilder
  var pending: CpsFuture[HttpResponseBuilder]
  proc check(verb, path: string, code: int, content: string, offer, encoded: bool) =
    let req = newOwnedRequest(verb, path)
    var fixed: Http1ReplyPolicy
    let dest = if offer: addr fixed else: nil
    startParsedHttp1(state, req, value, pending, dest)
    let reference = buildResponseString(newResponse(code, content))
    doAssert (fixed.prepared != nil) == encoded, path
    if encoded:
      doAssert pending == nil
      doAssert fixed.prepared.headLen == reference.find("\r\n\r\n") + 4
      doAssert fixed.prepared.bytes.toString == reference
    else:
      if pending != nil:
        doAssert pending.finished
        value = pending.read()
        pending = nil
      doAssert buildResponseString(value) == reference
    reset(value)
  # Resolve the adapter on the first real request. No synthetic invocation.
  check("GET", "/binary", 201, "a\0b", true, false)
  check("GET", "/binary", 201, "a\0b", true, true)
  check("GET", "/binary", 201, "a\0b", false, false)
  check("GET", "/variable/alpha", 200, "alpha", true, false)
  check("POST", "/reply", 202, "new", true, true)
  check("GET", "/empty", 204, "no content", true, true)
  check("GET", "/variable/beta", 200, "beta", true, false)
  check("GET", "/reset", 205, "no content", true, true)
  for flags in [Http1ReplyPolicy(http10: true), Http1ReplyPolicy(close: true),
                Http1ReplyPolicy(head: true)]:
    var policy = flags
    let req = newOwnedRequest("GET", "/binary")
    startParsedHttp1(state, req, value, pending, addr policy)
    doAssert policy.prepared == nil and value.statusCode == 201
    doAssert value.body == "a\0b"
    reset(value)

drive()

from cps/private/socket_stream import nil

when defined(posix) and declared(socket_stream.startPackedWrite):
  import std/os
  import cps/io/[tcp, streams]
  from cps/private/socket_stream import startPackedWrite, isWriting
  from std/nativesockets import setBlocking, SocketHandle
  from std/posix import socketpair, AF_UNIX, SOCK_STREAM, read, close, setsockopt,
    SOL_SOCKET, SO_SNDBUF, EWOULDBLOCK, EAGAIN
  type Pair = tuple[stream: TcpStream, other: cint]
  proc openPair(): Pair =
    var fds: array[2, cint]
    doAssert posix.socketpair(posix.AF_UNIX, posix.SOCK_STREAM, 0, fds) == 0
    for fd in fds: setBlocking(SocketHandle(fd), false)
    result = (newTcpStream(SocketHandle(fds[0])), fds[1])
    var bytes = 4096.cint
    doAssert posix.setsockopt(result.stream.fd, posix.SOL_SOCKET, posix.SO_SNDBUF,
      addr bytes, posix.SockLen(sizeof(bytes))) == 0
  proc drain(p: Pair, output: var string) =
    var buf: array[16384, char]
    while true:
      let n = posix.read(p.other, addr buf[0], buf.len)
      if n < 0:
        doAssert int(osLastError()) in [int(EWOULDBLOCK), int(EAGAIN)]
        return
      if n == 0: return
      let start = output.len
      output.setLen(start + n)
      copyMem(addr output[start], addr buf[0], n)
  proc asString(data: pointer, n: int): string =
    result = newString(n)
    if n > 0: copyMem(addr result[0], data, n)
  proc overrideTest() =
    let p = openPair()
    var gate = newCpsVoidFuture()
    var head, body: pointer
    var prefix, suffix: int
    p.stream.writevBorrowedProc = proc(s: AsyncStream, src: pointer, n: int,
                                    tail: pointer, m: int): CpsVoidFuture =
      head = src
      body = tail
      prefix = n
      suffix = m
      result = gate
    var pending: CpsVoidFuture
    let whole = "headA\0B"
    p.stream.startPackedWrite(unsafeAddr whole[0], whole.len, 4, pending)
    doAssert pending == gate and not pending.finished
    doAssert asString(head, prefix) == "head" and asString(body, suffix) == "A\0B"
    gate.complete()
    p.stream.close()
    discard posix.close(p.other)
  proc pressure(cancel: bool) =
    let p = openPair()
    let loop = getEventLoop()
    let whole = "head" & repeat("abcd\0efg", 65536)
    var pending, other: CpsVoidFuture
    p.stream.startPackedWrite(unsafeAddr whole[0], whole.len, 4, pending)
    doAssert p.stream.isWriting and pending != nil and not pending.finished
    p.stream.startPackedWrite(unsafeAddr whole[0], whole.len, 4, other)
    doAssert other != nil and other.finished and other.hasError
    if cancel: pending.cancel()
    var received = ""
    for i in 0 ..< 100000:
      p.drain(received)
      discard loop.poll()
      if pending.finished and (cancel or received.len == whole.len): break
    doAssert pending.finished
    if cancel:
      doAssert pending.isCancelled and received.len < whole.len
      doAssert whole.startsWith(received)
    else:
      doAssert not pending.hasError and whole == received
    p.stream.close()
    discard posix.close(p.other)
  overrideTest()
  pressure(false)
  pressure(true)

  proc pipeline(cancel: bool) =
    # Fill the receive buffer once. The server still uses its real socket,
    # send hooks, nonblocking waits, pipeline yield and shutdown sequence.
    let p = openPair()
    let loop = getEventLoop()
    var input, expected, got: string
    for i in 0 ..< 400:
      case i mod 10
      of 0:
        input.add "GET /variable/" & $i & " HTTP/1.1\r\nHost: test\r\n\r\n"
        expected.add buildResponseString(newResponse(200, $i))
      of 1:
        input.add "GET /empty HTTP/1.1\r\nHost: test\r\n\r\n"
        expected.add buildResponseString(newResponse(204, "no content"))
      of 2:
        input.add "GET /binary HTTP/1.0\r\nHost: test\r\nConnection: keep-alive\r\n\r\n"
        expected.add buildResponseString(newResponse(201, "a\0b", @[("Connection","keep-alive")]))
      of 3:
        input.add "POST /reply HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nx\0z"
        expected.add buildResponseString(newResponse(202, "new"))
      else:
        input.add "GET /binary HTTP/1.1\r\nHost: test\r\nX-Trace: " & $i & "\r\n\r\n"
        expected.add buildResponseString(newResponse(201, "a\0b"))
    input.add "GET /reset HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
    expected.add buildResponseString(newResponse(205, "no content", @[("Connection", "close")]))
    var given = false
    p.stream.readIntoProc = proc(s: AsyncStream, dest: pointer, cap: int): int =
      if given: return 0
      given = true
      doAssert cap >= input.len
      copyMem(dest, unsafeAddr input[0], input.len)
      input.len
    let task = handleHttp1Connection(p.stream,
      HttpServerConfig(maxRequestBodySize: 1024, initialReadBufferBytes: input.len + 1), application)
    for i in 0 ..< 10000:
      if p.stream.isWriting or task.finished: break
      discard loop.poll()
    doAssert p.stream.isWriting and not task.finished
    if cancel: task.cancel()
    for i in 0 ..< 100000:
      p.drain(got)
      discard loop.poll()
      if task.finished and (cancel or got.len >= expected.len): break
    p.drain(got)
    doAssert task.finished
    if cancel:
      doAssert task.isCancelled
      doAssert got.len < expected.len and expected.startsWith(got)
    else:
      task.read()
      doAssert got == expected, $got.len & " vs " & $expected.len
    if not p.stream.closed: p.stream.close()
    discard posix.close(p.other)
  pipeline(false)
  pipeline(true)

echo "PASS compiled HTTP/1 bytes, dynamic fallback, overrides and partial writes"
