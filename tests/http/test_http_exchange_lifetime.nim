## An operation can cancel the connection *inside* the handler or write
## hook, before generated code has a chance to subscribe to its result.
## The pending operation alone must keep the exchange and byte views alive.
import std/strutils
import cps/[runtime, eventloop]
import cps/io/streams
import cps/http/server/[http1, types]

type
  StopPoint = enum inHandler, inWrite
  Probe = object
    at: StopPoint
    task, writing: CpsVoidFuture
    input: CpsFuture[string]
    response: CpsFuture[HttpResponseBuilder]
    path, body: ByteView
    header, payload: pointer
    headerLen, payloadLen: int
    reads, calls, sends, retired: int
  Lease = object
    owner: ptr Probe
  LeaseRef = ref Lease

proc `=destroy`(lease: var Lease) =
  if lease.owner != nil:
    inc lease.owner.retired
    lease.owner = nil

proc endpoint(p: ptr Probe): HttpHandler =
  # No test-owned reference to this lease survives connection startup.
  let lease = LeaseRef(owner: p)
  result = proc(request: HttpRequest): CpsFuture[HttpResponseBuilder] =
    doAssert lease.owner == p and p.task != nil and p.calls == 0
    inc p.calls
    p.path = request.path
    p.body = request.body
    if p.at == inHandler: p.task.cancel()
    p.response

proc source(p: ptr Probe): AsyncStream =
  result = AsyncStream()
  result.readProc = proc(s: AsyncStream, n: int): CpsFuture[string] =
    inc p.reads
    doAssert p.reads == 1
    p.input
  result.writevBorrowedProc = proc(s: AsyncStream, head: pointer, hn: int,
                                   body: pointer, bn: int): CpsVoidFuture =
    doAssert p.at == inWrite and p.task != nil and p.sends == 0
    inc p.sends
    p.header = head
    p.headerLen = hn
    p.payload = body
    p.payloadLen = bn
    p.task.cancel()
    p.writing

proc drain() =
  for _ in 0 ..< 8:
    if not getEventLoop().poll(): break

proc activate(stream: AsyncStream, p: ptr Probe): CpsVoidFuture {.noinline.} =
  # Let the argument temporary go out of scope before checking release.
  # It holds a separate reference to the same endpoint closure.
  handleHttp1Connection(stream,
    HttpServerConfig(initialReadBufferBytes: 1024, maxRequestBodySize: 1024), endpoint(p))

proc exercise(at: StopPoint, shared: bool) =
  var state = Probe(at: at)
  let p = addr state
  p.input = newCpsFuture[string]()
  p.response = newCpsFuture[HttpResponseBuilder]()
  p.writing = newCpsVoidFuture()
  if shared:
    p.response.ensureShared()
    p.writing.ensureShared()
  let stream = source(p)
  p.task = activate(stream, p)
  drain()
  doAssert not p.task.finished and p.calls == 0 and p.reads == 1
  let value = "left\0right"
  p.input.complete("POST /file/37 HTTP/1.1\r\nHost: local\r\nContent-Length: " &
                   $value.len & "\r\n\r\n" & value)
  p.input = nil
  drain()
  doAssert p.calls == 1 and p.sends == 0
  if at == inWrite:
    doAssert not p.task.finished
    p.response.complete(newResponse(201, repeat("abc\0", 2048),
      @[("X-Item", "item-" & $37)]))
    p.response = nil
    drain()
    doAssert p.sends == 1 and not p.writing.finished
  doAssert p.task.isCancelled
  p.task = nil
  drain()
  doAssert p.retired == 0
  if at == inHandler:
    doAssert not p.response.finished
    doAssert p.path.toString() == "/file/37" and p.body.toString() == value
    p.response.complete(newResponse(200, "unused"))
    p.response = nil
  else:
    let head = "HTTP/1.1 201 Created\r\nX-Item: item-37\r\nContent-Length: 8192\r\n\r\n"
    doAssert p.headerLen == head.len and p.payloadLen == 8192
    doAssert equalMem(p.header, unsafeAddr head[0], head.len)
    for i in 0 ..< p.payloadLen:
      doAssert cast[ptr UncheckedArray[char]](p.payload)[i] == "abc\0"[i mod 4]
    p.writing.complete()
    p.writing = nil
  drain()
  doAssert p.retired == 1 and p.calls == 1 and p.sends == ord(at == inWrite)
  stream.readProc = nil
  stream.writevBorrowedProc = nil

let previous = localFutureDefaultEnabled()
setLocalFutureDefault(true)
for at in StopPoint:
  for shared in [false, true]: exercise(at, shared)
setLocalFutureDefault(previous)
echo "PASS cancellation before response and write registration"
