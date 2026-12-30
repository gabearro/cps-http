## Keep an owner stopped throughout a burst. Three pending responses fill
## the recipient. Releasing them must permit more service without a timer.
import cps/io/tcp
when declared(watchReadyTcp):
  import std/[atomics, monotimes, nativesockets, os, strutils, times]
  from std/posix import socketpair, AF_UNIX, SOCK_STREAM, write, read, close
  import cps/[mt, transform]
  import cps/concurrency/taskgroup
  import cps/io/streams
  import cps/http/server/server
  from cps/http/server/server {.all.} as implementation import hasConnectionRoom

  const Count = 12
  const Limit = 3
  const StopAt = 10
  var group = newReadyTcpGroup(2, slotsPerWorker = Count)
  var pairs: array[Count, array[2, cint]]
  var originals {.threadvar.}: array[Count, TcpStream]
  var waits {.threadvar.}: array[Count, CpsVoidFuture]
  var responses {.threadvar.}: array[Count, CpsFuture[HttpResponseBuilder]]
  var owner {.threadvar.}: IdleTcpWorker
  var srv {.threadvar.}: HttpServer
  var lifetime {.threadvar.}: CpsVoidFuture
  var calls, replied, stopped: Atomic[int]
  var paused, releaseGate: Atomic[bool]

  template until(condition: untyped) =
    block:
      let deadline = getMonoTime() + initDuration(seconds = 10)
      while not (condition):
        doAssert getMonoTime() < deadline, astToStr(condition)
        sleep(1)

  proc arm(client: TcpStream): CpsVoidFuture {.cps.} =
    await client.waitAtMessageBoundary()

  proc handler(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    doAssert currentWorkerId == 1
    let i = calls.load(moAcquire)
    let id = parseInt(req.getHeader("X-Seq").toString())
    doAssert id == i and i < StopAt
    doAssert srv.startingConnections == 1
    doAssert srv.connGroup.activeCount == i mod Limit
    doAssert srv.hasConnectionRoom() == (i mod Limit + 1 < Limit)
    # This poll cannot claim another socket inside an unfinished admission.
    discard getEventLoop().poll()
    doAssert calls.load(moAcquire) == i
    if i + 1 == StopAt: srv.disableIdleHandoff()
    responses[i] = newCpsFuture[HttpResponseBuilder]()
    calls.store(i + 1, moRelease)
    responses[i]

  proc setup(id: int) {.gcsafe.} =
    {.cast(gcsafe).}:
      if id == 0:
        owner = group.openIdleTcpWorker(0)
        for i in 0 ..< Count:
          originals[i] = newTcpStream(SocketHandle(pairs[i][0]))
          doAssert owner.enrollIdleTcp(originals[i])
          waits[i] = originals[i].arm()
          doAssert not waits[i].finished
      else:
        srv = newHttpServer(handler, host = "127.0.0.1", port = 0,
          maxConnections = Limit, readTimeoutMs = 0)
        for bad in [0, MaxIdleTcpBatch + 1]:
          var caught = false
          try: srv.enableReadySharing(group, 1, maxBatch = bad)
          except ValueError: caught = true
          doAssert caught and srv.idleWorker == nil
        srv.enableReadySharing(group, 1, maxBatch = 16)
        srv.bindAndListen()
        lifetime = srv.start()
        doAssert srv.running and not lifetime.finished
        doAssert getEventLoop().pendingTimerCount() == 0

  proc respondToBatch() =
    let first = replied.load(moAcquire)
    let past = min(first + Limit, StopAt)
    doAssert calls.load(moAcquire) == past
    doAssert srv.startingConnections == 0
    doAssert srv.connGroup.activeCount == past - first
    if past == StopAt: doAssert srv.idleWorker == nil
    else: doAssert not srv.hasConnectionRoom()
    for i in first ..< past:
      responses[i].complete(newResponse(200, "reply-" & $i))
      responses[i] = nil
    replied.store(past, moRelease)

  proc closeRecipient(): CpsVoidFuture {.cps.} =
    await srv.shutdown(100)
    await lifetime
    doAssert srv.connGroup.activeCount == 0
    lifetime = nil
    srv = nil
    discard stopped.fetchAdd(1, moRelease)

  for pair in pairs.mitems:
    doAssert socketpair(posix.AF_UNIX, posix.SOCK_STREAM, 0, pair) == 0
    for fd in pair: setBlocking(SocketHandle(fd), false)
  let rt = newMultiThreadRuntime(numWorkers = 2)
  setMainRuntime(rt)
  setCurrentRuntime(rt)
  rt.startMtIoShards(setup)
  doAssert rt.pinnedCallbackDispatcher(0, proc() =
    paused.store(true, moRelease)
    until releaseGate.load(moAcquire)
    owner.close()
    owner = nil
    for i in 0 ..< Count:
      if i < StopAt:
        doAssert originals[i].closed
      else:
        doAssert not waits[i].finished and not originals[i].closed
        waits[i].cancel()
      originals[i].closeImmediately()
      originals[i] = nil
      waits[i] = nil
    discard stopped.fetchAdd(1, moRelease))
  until paused.load(moAcquire)
  for i in 0 ..< Count:
    let payload = "GET / HTTP/1.1\r\nHost: local\r\nX-Seq: " & $i &
      "\r\nConnection: close\r\n\r\n"
    doAssert posix.write(pairs[i][1], unsafeAddr payload[0], payload.len) == payload.len
  for past in [3, 6, 9, StopAt]:
    until calls.load(moAcquire) == past
    doAssert rt.pinnedCallbackDispatcher(1, respondToBatch)
    until replied.load(moAcquire) == past
  for i in 0 ..< StopAt:
    var bytes = ""
    var buffer: array[1024, char]
    let ending = "\r\n\r\nreply-" & $i
    let deadline = getMonoTime() + initDuration(seconds = 5)
    while not bytes.endsWith(ending):
      doAssert getMonoTime() < deadline
      let n = posix.read(pairs[i][1], addr buffer[0], buffer.len)
      if n < 0:
        sleep(1)
        continue
      doAssert n > 0 and bytes.len + n <= buffer.len
      let old = bytes.len
      bytes.setLen(old + n)
      copyMem(addr bytes[old], addr buffer[0], n)
    doAssert bytes.startsWith("HTTP/1.1 200")
  doAssert rt.pinnedCallbackDispatcher(1, proc() = discard closeRecipient())
  until stopped.load(moAcquire) == 1
  releaseGate.store(true, moRelease)
  until stopped.load(moAcquire) == 2
  rt.shutdownMtRuntime()
  for pair in pairs: discard posix.close(pair[1])
  echo "PASS: capacity, nested polls, disable during admission and deferred replies"
else:
  echo "SKIP: needs the native Linux readiness sharing API"
