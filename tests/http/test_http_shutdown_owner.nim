## An owner-local drain must yield to connections queued on the same worker.
import std/[atomics, os, monotimes, times]
import cps/runtime
import cps/mt
import cps/transform
import cps/io/[buffered, streams, tcp, timeouts]
import cps/concurrency/taskgroup
import cps/http/server/server

type Scenario = enum
  idle, completed, failedAlready, immediate, negative, readyImmediate, readyNegative,
  expires, failWhileWaiting, cancelTask, ownerYield, cancelShutdown, failedHook

var workerDone: Atomic[bool]

proc answer(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
  completedFuture(newResponse(200, "ok"))

proc holdRequest(entered: CpsVoidFuture, reply: CpsFuture[HttpResponseBuilder]): HttpHandler =
  result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    doAssert not entered.finished
    entered.complete()
    reply

type SocketCase = enum waitingHandler, partialHead, shutdownInHandler, graceful

proc checkSocket(scenario: SocketCase): CpsVoidFuture {.cps.} =
  # A drained TaskGroup alone doesn't prove that the accepted socket was
  # released. Keep a handler or a partial second request pending indefinitely.
  let entered = newCpsVoidFuture()
  let reply = newCpsFuture[HttpResponseBuilder]()
  let srv = newHttpServer(holdRequest(entered, reply), readTimeoutMs = 0)
  if scenario == shutdownInHandler:
    entered.addCallback(proc() = discard srv.shutdown(5))
  srv.bindAndListen()
  let life = srv.start()
  let peer = await tcpConnectIp("127.0.0.1", srv.getPort())
  defer: peer.close()
  await peer.write("GET / HTTP/1.1\r\nHost: local\r\n\r\nGET /next HTTP/1.1\r\n")
  await withTimeout(entered, 1000)
  # A synchronous first read can enter the handler before spawn returns.
  let deadline = getMonoTime() + initDuration(seconds = 1)
  while srv.connGroup.len == 0 and getMonoTime() < deadline:
    await cpsSleep(1)
  doAssert srv.connGroup.len == 1
  var closing: CpsVoidFuture
  if scenario == graceful:
    closing = srv.shutdown(1000)
    doAssert not closing.finished
    reply.complete(newResponse(200, "ok", @[("Connection", "close")]))
  if scenario == partialHead:
    reply.complete(newResponse(200, "ok"))
  if scenario in {partialHead, graceful}:
    let reader = newBufferedReader(peer)
    discard await withTimeout(reader.readUntilHeaderEnd(), 1000)
    let body = await withTimeout(reader.readExact(2), 1000)
    doAssert body == "ok"
  if scenario in {waitingHandler, partialHead}:
    doAssert srv.connGroup.activeCount == 1
    await srv.shutdown(5)
  if scenario == graceful: await closing
  await withTimeout(life, 1000)
  await withTimeout(srv.connGroup.wait(), 1000)
  doAssert srv.connGroup.activeCount == 0
  let eof = await withTimeout(peer.read(1), 1000)
  doAssert eof.len == 0
  # The application still owns its response and may finish it after shutdown.
  if scenario in {waitingHandler, shutdownInHandler}:
    reply.complete(newResponse(200, "late"))
    await cpsYield()

proc check(scenario: Scenario, role: string): CpsVoidFuture {.cps.} =
  if role == "worker": doAssert isSchedulerWorker and currentWorkerId == 0
  elif role == "single": doAssert not isSchedulerWorker
  let srv = newHttpServer(answer, host = "127.0.0.1", port = 0)
  srv.bindAndListen()
  var shutdownCount = 0
  srv.onShutdown(proc() =
    inc shutdownCount
    if scenario == failedHook: raise newException(ValueError, "shutdown hook")
  )
  let life = srv.start()
  doAssert srv.running and not life.finished
  let loop = getEventLoop()
  var task: CpsVoidFuture
  var delay = 200
  case scenario
  of idle: discard
  of completed:
    task = completedVoidFuture()
  of failedAlready:
    task = failedVoidFuture(newException(ValueError, "already failed"))
  of ownerYield:
    task = cpsYield()
  else:
    task = newCpsVoidFuture()
    if scenario in {immediate, readyImmediate}: delay = 0
    if scenario in {negative, readyNegative}: delay = -1
    if scenario == expires: delay = 5
    if scenario == cancelShutdown: delay = 2000
    if scenario in {readyImmediate, readyNegative}:
      loop.scheduleCallback(proc() = task.complete())
    if scenario == failWhileWaiting:
      loop.scheduleCallback(proc() = task.fail(newException(ValueError, "failed")))
    if scenario == cancelTask:
      loop.scheduleCallback(proc() = task.cancel())
  if task != nil: srv.connGroup.spawn(task)
  if role == "worker" and scenario == ownerYield:
    doAssert not task.finished and srv.connGroup.activeCount == 1
  let closing = srv.shutdown(delay)
  let async = not closing.finished
  if scenario == failedHook:
    doAssert closing.finished and closing.hasError and closing.getError() of ValueError
  elif scenario == cancelShutdown and async:
    closing.cancel()
    doAssert closing.isCancelled
  else:
    await closing
  await life
  await srv.shutdown(delay)
  doAssert not srv.running and srv.shutdownStarted and srv.listener.closed
  doAssert shutdownCount == 1
  if role == "worker": doAssert currentWorkerId == 0
  let pending = task != nil and not task.finished
  let cancelled = task != nil and task.isCancelled
  let failed = task != nil and task.hasError and not cancelled
  doAssert not pending
  doAssert cancelled == (scenario in {immediate, negative, expires, cancelTask, cancelShutdown, failedHook})
  doAssert failed == (scenario in {failedAlready, failWhileWaiting})
  if scenario in {idle, completed, failedAlready}: doAssert not async
  if scenario == ownerYield and role == "worker": doAssert async
  if scenario == cancelShutdown: doAssert async
  let groupDone = srv.connGroup.wait()
  if not groupDone.finished:
    await sleepOrSignal(1000, groupDone)
  doAssert groupDone.finished and srv.connGroup.activeCount == 0
  doAssert groupDone.hasError == (scenario in {failedAlready, failWhileWaiting})
  if role == "single":
    discard loop.hasWork()
    doAssert loop.pendingTimerCount() == 0

proc exercise(role: string): CpsVoidFuture {.cps.} =
  let last = ord(high(Scenario))
  for index in 0..last:
    await check(Scenario(index), role)
  for index in 0..ord(high(SocketCase)):
    await checkSocket(SocketCase(index))
  if role == "worker":
    workerDone.store(true, moRelease)

proc setup(id: int) {.gcsafe.} =
  {.cast(gcsafe).}:
    let checking = exercise("worker")
    if checking.finished and checking.hasError: raise checking.getError()

proc outside(role: string) =
  doAssert not isSchedulerWorker
  # Call ordinary shutdown directly and drive the result from this caller.
  # An MT runtime can dispatch the body onto one of its workers.
  let svc = newHttpServer(answer)
  let task = cpsSleep(10)
  svc.connGroup.spawn(task)
  let closing = svc.shutdown(300)
  runCps(closing)
  closing.read()
  doAssert not isSchedulerWorker and svc.shutdownStarted and task.finished
  doAssert not task.hasError
  # A separate CPS call per case also covers a dispatched initial frame.
  for scenario in Scenario:
    let checking = check(scenario, role)
    runCps(checking)
    checking.read()
  for scenario in SocketCase:
    let checking = checkSocket(scenario)
    runCps(checking)
    checking.read()

outside("single")
block:
  let loop = initMtRuntime(numWorkers = 2, pinWorkers = false)
  try:
    outside("main")
    currentRuntime().startMtIoShards(setup, numShards = 1)
    let deadline = getMonoTime() + initDuration(seconds = 5)
    while not workerDone.load(moAcquire) and getMonoTime() < deadline: sleep(1)
    doAssert workerDone.load(moAcquire)
  finally:
    shutdownMtRuntime(loop)
echo "PASS ordinary HTTP shutdown ownership"
