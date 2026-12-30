## Cancel one owner with two leased requests on the same helper. One
## app future is already tracked and the other is still being returned.
import cps/io/tcp
when declared(newLeaseTcpGroup):
  import std/[atomics, monotimes, net, os, strutils, times]
  import cps/[mt, transform]
  import cps/concurrency/taskgroup
  import cps/http/server/server

  const ExpectedPaths = ["/pending", "/returning"]
  import ./lease_policy
  var group = testLeaseGroup(2, slotsPerWorker = 4)
  var service {.threadvar.}: HttpServer
  var lifetime {.threadvar.}: CpsVoidFuture
  var replies {.threadvar.}: array[2, CpsFuture[HttpResponseBuilder]]
  var retainedPath {.threadvar.}: array[2, ByteView]
  var port, stopped: Atomic[int]
  var blocked, paused, entered, tracked, returning, revoked, drained: Atomic[bool]

  template until(condition: untyped) =
    block:
      let limit = getMonoTime() + initDuration(seconds = 15)
      while not (condition):
        doAssert getMonoTime() < limit, astToStr(condition)
        sleep(1)

  proc handler(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    if req.path.toString() == "/prime":
      doAssert currentWorkerId == 0
      return completedFuture(newResponse(204, ""))
    doAssert currentWorkerId == 1 and TcpStream(req.stream).isLeased()
    let i = ord(req.path.toString() == ExpectedPaths[1])
    doAssert req.path.toString() == ExpectedPaths[i] and replies[i] == nil
    replies[i] = newCpsFuture[HttpResponseBuilder]()
    retainedPath[i] = req.path
    if i == 0:
      entered.store(true, moRelease)
    else:
      # This callback is still on the stack. The outer helper cannot
      # install its cancellation observer until this handler returns.
      returning.store(true, moRelease)
      until revoked.load(moAcquire)
    replies[i]

  proc setup(id: int) {.gcsafe.} =
    {.cast(gcsafe).}:
      service = newHttpServer(handler, host = "127.0.0.1", port = 0,
        enableHttp2 = false, deferAcceptSeconds = 0, readTimeoutMs = 0)
      service.enableLeaseSharing(group, id, maxBatch = testLeaseBudget(1))
      service.bindAndListen()
      lifetime = service.start()
      if id == 0: port.store(service.getPort(), moRelease)

  proc verifyDrain(): CpsVoidFuture {.cps.} =
    while service.connGroup.activeCount > 0:
      await cpsSleep(1)
    for i in 0 .. 1:
      # Cancellation ends the connection but does not settle a future
      # owned by application code. Its input still belongs to this visit.
      doAssert replies[i] != nil and not replies[i].finished
      doAssert retainedPath[i].toString() == ExpectedPaths[i]
      replies[i].complete(newResponse(200, "late"))
      replies[i] = nil
      retainedPath[i] = default(ByteView)
    drained.store(true, moRelease)

  proc finish(): CpsVoidFuture {.cps.} =
    doAssert service.connGroup.activeCount == 0
    await service.shutdown(50)
    await lifetime
    lifetime = nil
    service = nil
    discard stopped.fetchAdd(1, moRelease)

  proc sendPath(client: Socket, path: string) =
    client.send("GET " & path & " HTTP/1.1\r\nHost: local\r\n\r\n")

  let rt = newMultiThreadRuntime(numWorkers = 2)
  setMainRuntime(rt)
  setCurrentRuntime(rt)
  rt.startMtIoShards(setup)
  until port.load(moAcquire) > 0
  doAssert rt.pinnedCallbackDispatcher(1, proc() =
    blocked.store(true, moRelease)
    until paused.load(moAcquire))
  until blocked.load(moAcquire)
  var clients: array[2, Socket]
  for client in clients.mitems:
    client = newSocket()
    client.connect("127.0.0.1", Port(port.load(moAcquire)), 3000)
    client.sendPath("/prime")
    doAssert client.recvLine(5000).startsWith("HTTP/1.1 204")
    while true:
      let line = client.recvLine(5000)
      if line == "\r\n": break
      doAssert line.len > 0

  doAssert rt.pinnedCallbackDispatcher(0, proc() =
    doAssert service.connGroup.activeCount == 2
    paused.store(true, moRelease)
    until returning.load(moAcquire)
    service.connGroup.cancelAll()
    revoked.store(true, moRelease))
  until paused.load(moAcquire)
  clients[0].sendPath(ExpectedPaths[0])
  until entered.load(moAcquire)
  doAssert rt.pinnedCallbackDispatcher(1, proc() =
    doAssert service.connGroup.activeCount == 1
    tracked.store(true, moRelease))
  until tracked.load(moAcquire)
  clients[1].sendPath(ExpectedPaths[1])
  until revoked.load(moAcquire)
  doAssert rt.pinnedCallbackDispatcher(1, proc() = discard verifyDrain())
  until drained.load(moAcquire)
  for client in clients:
    doAssert client.recv(1, 5000).len == 0, "late reply after cancellation"
    client.close()
  for id in 0 .. 1:
    doAssert rt.pinnedCallbackDispatcher(id, proc() = discard finish())
  until stopped.load(moAcquire) == 2
  rt.shutdownMtRuntime()
  echo "PASS: owner cancellation before and after peer registration retained input and suppressed late replies"
else:
  echo "SKIP: Linux lease backend required"
