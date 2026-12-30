## A helper answers a buffered pipeline, two failing handlers and a bad
## request while the accepting worker is frozen. Only the helper runs
## application code, including the deferred error and fairness callbacks.
import cps/io/tcp
when declared(newLeaseTcpGroup):
  import std/[atomics, monotimes, net, os, strutils, times]
  import cps/[mt, transform]
  import cps/http/server/server

  const Count = 96
  import ./lease_policy
  var group = testLeaseGroup(2, slotsPerWorker = 8)
  var service {.threadvar.}: HttpServer
  var lifetime {.threadvar.}: CpsVoidFuture
  var port, stopped, calls, atCallback, atTimer: Atomic[int]
  var blocked, paused, loaded, resume: Atomic[bool]

  template until(condition: untyped) =
    block:
      let limit = getMonoTime() + initDuration(seconds = 15)
      while not (condition):
        doAssert getMonoTime() < limit, astToStr(condition)
        sleep(1)

  proc handler(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    let path = req.path.toString()
    if path == "/prime":
      doAssert currentWorkerId == 0
      return completedFuture(newResponse(204, ""))
    doAssert currentWorkerId == 1 and TcpStream(req.stream).isLeased()
    if path == "/peer":
      return completedFuture(newResponse(200, req.remoteAddr))
    if path == "/throw":
      raise newException(ValueError, "inline failure")
    if path == "/fail":
      let reply = newCpsFuture[HttpResponseBuilder]()
      getEventLoop().scheduleCallback(proc() =
        reply.fail(newException(ValueError, "deferred failure")))
      return reply
    if path == "/last": return completedFuture(newResponse(200, "last"))
    let n = calls.fetchAdd(1, moAcquireRelease)
    doAssert n < Count and path == "/item/" & $n
    if n == 0:
      let loop = getEventLoop()
      loop.scheduleCallback(proc() =
        atCallback.store(calls.load(moAcquire), moRelease))
      loop.registerTimer(0, proc() =
        atTimer.store(calls.load(moAcquire), moRelease))
    completedFuture(newResponse(200, req.path))

  proc setup(id: int) {.gcsafe.} =
    {.cast(gcsafe).}:
      service = newHttpServer(handler, host = "127.0.0.1", port = 0,
        enableHttp2 = false, deferAcceptSeconds = 0, readTimeoutMs = 0,
        initialReadBufferBytes = 8192, trustedForwardedHeaders = true)
      service.enableLeaseSharing(group, id, maxBatch = testLeaseBudget(8))
      service.bindAndListen()
      lifetime = service.start()
      if id == 0: port.store(service.getPort(), moRelease)

  proc finish(): CpsVoidFuture {.cps.} =
    await service.shutdown(50)
    await lifetime
    lifetime = nil
    service = nil
    discard stopped.fetchAdd(1, moRelease)

  proc get(path: string): string =
    "GET " & path & " HTTP/1.1\r\nHost: local\r\n\r\n"

  proc reply(s: Socket, status: int): string =
    let line = s.recvLine(5000)
    doAssert line.startsWith("HTTP/1.1 " & $status & " "), line
    var size = -1
    while true:
      let field = s.recvLine(5000)
      if field == "\r\n": break
      doAssert field.len > 0
      if field.toLowerAscii().startsWith("content-length:"):
        doAssert size == -1
        size = parseInt(field.split(':', 1)[1].strip())
    if status == 204: doAssert size <= 0
    else:
      doAssert size >= 0
      if size > 0: result = s.recv(size, 5000)
      doAssert result.len == size

  let rt = newMultiThreadRuntime(numWorkers = 2)
  setMainRuntime(rt)
  setCurrentRuntime(rt)
  rt.startMtIoShards(setup)
  until port.load(moAcquire) > 0
  doAssert rt.pinnedCallbackDispatcher(1, proc() =
    blocked.store(true, moRelease)
    until loaded.load(moAcquire))
  until blocked.load(moAcquire)
  var clients: array[4, Socket]
  for i, s in clients.mpairs:
    s = newSocket()
    s.bindAddr(Port(0), "127.0.0." & $(i + 2))
    s.connect("127.0.0.1", Port(port.load(moAcquire)), 3000)
    s.send(get("/prime"))
    discard s.reply(204)
  doAssert rt.pinnedCallbackDispatcher(0, proc() =
    paused.store(true, moRelease)
    until resume.load(moAcquire))
  until paused.load(moAcquire)
  var pipeline = ""
  for i in 0 ..< Count: pipeline.add get("/item/" & $i)
  doAssert pipeline.len < 8192
  clients[0].send(pipeline)
  loaded.store(true, moRelease)
  for i in 0 ..< Count:
    doAssert clients[0].reply(200) == "/item/" & $i
  doAssert calls.load(moAcquire) == Count
  doAssert atCallback.load(moAcquire) in 1 ..< Count
  doAssert atTimer.load(moAcquire) in 1 ..< Count
  # Every visit has an identical request layout but a different peer.
  # Trust evaluation needs the original remote address on each lease.
  for _ in 0 ..< 2:
    for i, s in clients:
      s.send(get("/peer"))
      doAssert s.reply(200) == "127.0.0." & $(i + 2)
  clients[1].send(get("/throw"))
  clients[2].send(get("/fail"))
  clients[3].send("GET /bad HTTP/1.1\r\n\r\n")
  for i in 1 .. 2:
    doAssert clients[i].reply(500) == "Internal Server Error"
  discard clients[3].reply(400)
  clients[0].send(get("/last"))
  doAssert clients[0].reply(200) == "last"
  resume.store(true, moRelease)
  for i in 1 .. 3:
    doAssert clients[i].recv(1, 5000) == ""
  for s in clients: s.close()
  for i in 0 .. 1:
    doAssert rt.pinnedCallbackDispatcher(i, proc() = discard finish())
    until stopped.load(moAcquire) == i + 1
  rt.shutdownMtRuntime()
  echo "PASS: leased pipeline yields in order, preserves peer addresses and handles errors"
else:
  echo "SKIP: Linux lease backend required"
