## A deterministic dispatcher can retain delivered jobs while the same
## connection alternates between suspended handlers and delayed writes.
## This deliberately separates publication, cancellation and delivery.
import std/strutils
from std/importutils import privateAccess
import cps/[runtime, eventloop]
import cps/io/streams
from cps/io/tcp import nil
import cps/http/server/types
import cps/http/server/http1 as h1

const
  canTransfer = declared(tcp.driveReadableSignal) and
    compiles(replaceLocalCallback(default(CpsVoidFuture), nil, nil))
  canGrant = declared(PermitSource) and declared(grantPermit) and
    declared(preparePermitResume) and declared(abandonResumePermit)

type
  Action = enum normal, failReply, failWrite, stopReply, stopWrite
  Publication = enum local, shareBefore, promoteAfter
  Job = proc() {.closure.}

when canGrant:
  type Credit = ref object of PermitSource
    returned: int

  proc restore(p: PermitSource) {.nimcall.} =
    inc Credit(p).returned

proc bytes(p: pointer, n: int): string =
  result = newString(n)
  if n > 0: copyMem(addr result[0], p, n)

proc exercise(rt: CpsRuntime, action: Action, mode: Publication, listeners: int, queued: bool) =
  let worker = rt.flavor == rfMultiThread
  var pinned: typeof(rt.pinnedCallbackDispatcher)
  let previous = localFutureDefaultEnabled()
  if not worker: setCurrentRuntime(rt)
  setLocalFutureDefault(true)
  let stream = AsyncStream()
  var jobs, saved: seq[Job]
  proc enqueue(job: sink Job) {.gcsafe.} =
    {.cast(gcsafe).}: jobs.add move(job)
  defer:
    if worker: rt.pinnedCallbackDispatcher = move(pinned)
    else: rt.callbackDispatcher = nil
    stream.writevBorrowedProc = nil
    stream.readIntoProc = nil
    if not stream.closed: stream.close()
    saved.setLen(0)
    if not worker: setCurrentRuntime(nil)
    setLocalFutureDefault(previous)

  let loop = getEventLoop()
  when canTransfer:
    var parked, retired: Job
    template checkRegistration(fut: untyped): bool =
      block:
        let transferred = queued and mode == local and listeners == 0 and fut.isLocalFast
        if transferred:
          # Inspect the internal registration before it crosses the custom
          # dispatcher boundary. Only the external job is single-use.
          privateAccess(typeof(fut[]))
          let current = fut.inlineCallback
          doAssert current != nil
          if parked == nil: parked = current
          else: doAssert parked == current, "the exchange rebuilt its delivery closure"
        transferred

    proc checkDelivery(transferred: bool) =
      if transferred:
        doAssert jobs.len == 1, "duplicate queued completion"

  proc drain() =
    # Keep previously delivered closures alive, including when a job
    # immediately installs another pending operation on the same exchange.
    for attempt in 0 ..< 20:
      if jobs.len == 0:
        discard loop.poll()
        if jobs.len == 0: return
      let batch = move(jobs)
      for job in batch:
        saved.add job
        job()
    doAssert false, "delivery did not settle"

  const count = 4
  var input: string
  var replies: array[count, CpsFuture[HttpResponseBuilder]]
  var writes: array[count, CpsVoidFuture]
  when canGrant:
    var credits: array[count, Credit]
  var seenReplies, seenWrites: int
  for i in 0 ..< count:
    input.add (if i mod 2 == 0: "GET " else: "POST ") & "/p" & $i &
      " HTTP/1.1\r\nHost: test\r\nX-Index: " & $i & "\r\n"
    if i mod 2 != 0: input.add "Content-Length: 3\r\n"
    input.add "\r\n"
    if i mod 2 != 0: input.add "v=" & $i
    replies[i] = newCpsFuture[HttpResponseBuilder]()
    writes[i] = newCpsVoidFuture()
    if mode == shareBefore:
      replies[i].ensureShared()
      writes[i].ensureShared()
    for _ in 0 ..< listeners:
      replies[i].addCallback(proc() = inc seenReplies)
      writes[i].addCallback(proc() = inc seenWrites)
    when canGrant: credits[i] = Credit(returnPermit: restore)

  var calls, sends: int
  var given: bool
  var head, body: pointer
  var headLen, bodyLen: int
  stream.readIntoProc = proc(s: AsyncStream, dest: pointer, cap: int): int =
    if given: return 0
    given = true
    doAssert input.len <= cap
    copyMem(dest, unsafeAddr input[0], input.len)
    input.len
  stream.writevBorrowedProc = proc(s: AsyncStream, first: pointer, size: int,
                                  second: pointer, n: int): CpsVoidFuture =
    doAssert sends < count and calls == sends + 1
    head = first
    headLen = size
    body = second
    bodyLen = n
    result = writes[sends]
    inc sends
  let handler: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    doAssert calls == sends and calls < count
    doAssert req.path.toString() == "/p" & $calls and req.getHeader("X-Index").toString() == $calls
    doAssert req.body.toString() == (if calls mod 2 == 0: "" else: "v=" & $calls)
    result = replies[calls]
    inc calls

  if worker:
    doAssert queued and isSchedulerWorker
    pinned = move(rt.pinnedCallbackDispatcher)
    rt.pinnedCallbackDispatcher = proc(workerId: int, job: sink Job): bool {.gcsafe.} =
      doAssert workerId == currentWorkerId
      enqueue(move(job))
      true
  elif queued:
    rt.callbackDispatcher = enqueue
  let task = h1.handleHttp1Connection(stream,
    HttpServerConfig(maxRequestBodySize: 128, initialReadBufferBytes: 2048), handler)
  drain()
  for i in 0 ..< count:
    let atBoundary = i == 2
    let failure = atBoundary and action == failReply
    doAssert calls == i + 1 and sends == i and not task.finished
    if mode == promoteAfter: replies[i].ensureShared()
    when canTransfer:
      let localReply = checkRegistration(replies[i])
    let text = "echo-" & $i & repeat('x', 7 * i) & (if i == 1: "\0end" else: "")
    if failure: replies[i].fail(newException(ValueError, "endpoint"))
    else: replies[i].complete(newResponse(200, text, @[("X-Round", $i)]))
    if queued:
      doAssert sends == i and jobs.len > 0
      when canTransfer:
        checkDelivery(localReply)
        if localReply: retired = jobs[0]
      if atBoundary and action == stopReply: task.cancel()
    drain()
    doAssert seenReplies == (i + 1) * listeners
    if atBoundary and action == stopReply:
      doAssert task.isCancelled and calls == i + 1 and sends == i
      break
    doAssert calls == i + 1 and sends == i + 1 and not task.finished
    let expectedHead = bytes(head, headLen)
    if failure:
      doAssert expectedHead.startsWith("HTTP/1.1 500")
      doAssert bytes(body, bodyLen) == "Internal Server Error"
    else:
      doAssert expectedHead == "HTTP/1.1 200 OK\r\nX-Round: " & $i &
        "\r\nContent-Length: " & $text.len & "\r\n\r\n"
      doAssert bytes(body, bodyLen) == text
      var copy = replies[i].read()
      copy.headers[0][1].add "changed"
      doAssert replies[i].read().headers == @[("X-Round", $i)]
      doAssert bytes(head, headLen) == expectedHead and bytes(body, bodyLen) == text
    if mode == promoteAfter: writes[i].ensureShared()
    when canTransfer:
      let localWrite = checkRegistration(writes[i])
      if localWrite and retired != nil:
        retired()
        doAssert jobs.len == 0 and not writes[i].finished and not task.finished
        doAssert calls == i + 1 and sends == i + 1
    if atBoundary and action == failWrite:
      writes[i].fail(newException(system.IOError, "write"))
    else:
      when canGrant: writes[i].grantPermit(credits[i])
      writes[i].complete()
    if queued:
      doAssert calls == i + 1 and not task.finished and jobs.len > 0
      when canTransfer:
        checkDelivery(localWrite)
        if localWrite and retired != nil:
          # Guard against bypassing a published but still queued completion.
          retired()
          doAssert jobs.len == 1 and not task.finished
          doAssert calls == i + 1 and sends == i + 1
      if atBoundary and action == stopWrite: task.cancel()
    drain()
    doAssert seenWrites == (i + 1) * listeners
    if atBoundary and action == stopWrite:
      doAssert task.isCancelled and calls == i + 1 and sends == i + 1
      when canGrant:
        doAssert credits[i].returned == 1, "cancelled owner did not return the grant"
        let probe = Continuation()
        probe.preparePermitResume(writes[i])
        probe.abandonResumePermit()
        doAssert credits[i].returned == 1, "the same grant can be claimed twice"
      break
    when canGrant:
      if not (atBoundary and action == failWrite):
        let probe = Continuation()
        probe.preparePermitResume(writes[i])
        probe.abandonResumePermit()
        doAssert credits[i].returned == 0, "write permit was not claimed"
    if atBoundary and action in {failReply, failWrite}:
      doAssert task.finished and calls == i + 1 and sends == i + 1
      break
  drain()
  doAssert jobs.len == 0 and task.finished
  if action notin {stopReply, stopWrite}:
    task.read()
    doAssert stream.closed
  if action == normal: doAssert calls == count and sends == count
  if queued: doAssert saved.len > 0
  # Early exits leave unrelated fixture futures with their own observers.
  # Settle them before dropping the dispatcher or ARC-owned environment.
  let finalCalls = calls
  let finalSends = sends
  for i in 0 ..< count:
    if not replies[i].finished: replies[i].cancel()
    if not writes[i].finished: writes[i].cancel()
  drain()
  doAssert calls == finalCalls and sends == finalSends
  doAssert seenReplies == count * listeners and seenWrites == count * listeners
  when canTransfer:
    when not defined(cpsSharedFuturesOnly):
      if queued and mode == local and listeners == 0:
        doAssert parked != nil
    parked = nil

for queued in [false, true]:
  for mode in Publication:
    for listeners in 0 .. 2:
      for action in Action:
        if not queued and action in {stopReply, stopWrite}: continue
        exercise(newCurrentThreadRuntime(), action, mode, listeners, queued)
when canTransfer and compileOption("threads") and not defined(cpsSharedFuturesOnly):
  import cps/mt
  proc exerciseWorker(index: int) {.gcsafe.} =
    {.cast(gcsafe).}:
      let rt {.cursor.} = cast[CpsRuntime](currentRuntimePointer())
      for action in Action:
        exercise(rt, action, local, 0, true)
  let workerRuntime = newMultiThreadRuntime(numWorkers = 1)
  setMainRuntime(workerRuntime)
  setCurrentRuntime(workerRuntime)
  workerRuntime.startMtIoShards(exerciseWorker)
  workerRuntime.shutdownMtRuntime()

echo "PASS: pipelined exchange with retained jobs, delayed writes and cancellation"
