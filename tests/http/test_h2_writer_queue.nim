## Exercise delivery order while completion callbacks queue another batch.
import cps/runtime
import cps/eventloop
import cps/io/streams
import cps/http/server/types
import cps/http/server/http2 as server
from cps/http/shared/http2 import Http2Frame, FrameData

type Outcome = enum immediate, deferred, immediateError, delayedError, thrown

proc checkWriter(outcome: Outcome) =
  let stream = AsyncStream()
  let gate = newCpsVoidFuture()
  var captured: seq[string]
  stream.writeProc = proc(s: AsyncStream, data: string): CpsVoidFuture =
    captured.add data
    if captured.len == 1:
      case outcome
      of immediate: discard
      of deferred, delayedError: return gate
      of immediateError: return failedVoidFuture(newException(system.IOError, "immediate"))
      of thrown: raise newException(system.IOError, "during write")
    completedVoidFuture()
  let conn = newHttp2ServerConnection(stream, HttpServerConfig(), nil)
  proc send(n: byte): CpsVoidFuture =
    server.sendFrame(conn, Http2Frame(length: 1'u32, frameType: FrameData,
                                      streamId: 1'u32, payload: @[n]))
  let first = send(1)
  let second = send(2)
  let cancelled = send(3)
  cancelled.cancel()
  var order = ""
  var nested: CpsVoidFuture
  first.addCallbackOn(default(RuntimeHandle), proc() =
    order.add 'a'
    nested = send(4))
  second.addCallbackOn(default(RuntimeHandle), proc() = order.add 'b')
  let loop = getEventLoop()
  for i in 0 ..< 20:
    if captured.len > 0: break
    discard loop.poll()
  doAssert captured.len > 0 and captured[0].len >= 20
  doAssert captured[0][9] == char(1) and captured[0][19] == char(2)
  if outcome in {deferred, delayedError}:
    doAssert not first.finished and not second.finished and nested == nil
    if outcome == deferred: gate.complete()
    else: gate.fail(newException(system.IOError, "deferred"))
  for i in 0 ..< 20:
    if nested != nil and nested.finished and not conn.writerRunning: break
    discard loop.poll()
  doAssert cancelled.isCancelled and order == "ab"
  doAssert first.finished and second.finished and nested != nil and nested.finished
  doAssert not conn.writerRunning
  if outcome in {immediate, deferred}:
    doAssert not first.hasError and not second.hasError and not nested.hasError
    doAssert captured.len == 2 and captured[1].len == 10 and captured[1][9] == char(4)
  else:
    doAssert first.hasError and second.hasError and nested.hasError
    doAssert captured.len == 1 and not conn.running and conn.writerError != nil
  stream.writeProc = nil
  echo "PASS: HTTP/2 writer delivery ", outcome

for outcome in Outcome: checkWriter(outcome)
