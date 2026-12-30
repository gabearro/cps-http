## An established connection on a paused reactor must get a real reply
## from a peer, including when its new handler suspends or pipelines.
when defined(linux) or defined(macosx):
  import std/[atomics, monotimes, net, os, strutils, times]
  import cps/[mt, transform]
  import cps/io/tcp
  import cps/http/server/[dsl, server]
  from cps/private/socket_stream import isWriting
  from std/posix import setsockopt, SOL_SOCKET, SO_SNDBUF, SO_RCVBUF

  when declared(testReadySharing):
    var group = newReadyTcpGroup(2, slotsPerWorker = 64)
  else:
    var group = newIdleTcpGroup(2, slotsPerWorker = 64, stallMs = 8)
  var service {.threadvar.}: HttpServer
  var lifetime {.threadvar.}: CpsVoidFuture
  var held {.threadvar.}: CpsVoidFuture
  var slowStream {.threadvar.}: TcpStream
  var ports: array[2, Atomic[int]]
  var paused, resumeOwner, entered, released, detached, peerReady: Atomic[bool]
  var stopped: Atomic[int]

  template until(condition: untyped) =
    block:
      let limit = getMonoTime() + initDuration(seconds = 15)
      while not (condition):
        doAssert getMonoTime() < limit, astToStr(condition)
        sleep(1)

  proc trace(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.cps.} =
    let tag = req.getHeader("X-Tag").toString()
    let id = currentWorkerId
    if tag == "slow":
      slowStream = TcpStream(req.stream)
      var bytes = 16384.cint
      doAssert posix.setsockopt(slowStream.fd, posix.SOL_SOCKET, posix.SO_SNDBUF,
        addr bytes, posix.SockLen(sizeof(bytes))) == 0
    var reply = await next(req)
    doAssert id == currentWorkerId
    reply.headers.add ("X-Tag", tag)
    reply.headers.add ("X-Worker", $id)
    return reply

  proc largeBody(): string = repeat("ABcd\x00ef!", 131072)

  proc setup(id: int) {.gcsafe.} =
    {.cast(gcsafe).}:
      held = newCpsVoidFuture()
      let routes = router:
        use trace
        get "/item/{id}":
          respond 200, "value-" & pathParams["id"]
        post "/echo":
          let bytes = body()
          await cpsSleep(2)
          respond 200, bytes
        get "/suspend":
          entered.store(true, moRelease)
          await held
          respond 200, "resumed"
        get "/large":
          respond 200, largeBody()
      service = newHttpServer(routes, host = "127.0.0.1", port = 0,
        enableHttp2 = false, deferAcceptSeconds = 0)
      when declared(testReadySharing):
        service.enableReadySharing(group, id, maxBatch = 8)
      else:
        service.enableIdleHandoff(group, id, intervalMs = 1)
      service.bindAndListen()
      lifetime = service.start()
      ports[id].store(service.getPort(), moRelease)

  proc finish(): CpsVoidFuture {.cps.} =
    await service.shutdown(50)
    await lifetime
    doAssert service.idleWorker == nil
    lifetime = nil
    service = nil
    held = nil
    slowStream = nil
    discard stopped.fetchAdd(1, moRelease)

  proc openClient(slow = false): Socket =
    result = newSocket()
    if slow:
      var bytes = 65536.cint
      doAssert posix.setsockopt(result.getFd(), posix.SOL_SOCKET, posix.SO_RCVBUF,
        addr bytes, posix.SockLen(sizeof(bytes))) == 0
    result.connect("127.0.0.1", Port(ports[0].load(moAcquire)), 3000)

  proc request(path, tag: string, body = ""): string =
    (if body.len == 0: "GET " else: "POST ") & path &
      " HTTP/1.1\r\nHost: local\r\nX-Tag: " & tag & "\r\nContent-Length: " &
      $body.len & "\r\n\r\n" & body

  proc check(client: Socket, owner: int, tag, body: string, prefix = "") =
    let line = prefix & client.recvLine(5000)
    doAssert line.startsWith("HTTP/1.1 200"), line
    var size = -1
    var gotTag, gotOwner: string
    while true:
      let header = client.recvLine(5000)
      if header == "\r\n": break
      doAssert header.len > 0
      let kv = header.split(':', 1)
      case kv[0].toLowerAscii()
      of "content-length": size = parseInt(kv[1].strip())
      of "x-tag": gotTag = kv[1].strip()
      of "x-worker": gotOwner = kv[1].strip()
      else: discard
    doAssert gotTag == tag and gotOwner == $owner, gotTag & "/" & gotOwner
    doAssert size == body.len
    doAssert client.recv(size, 5000) == body

  let rt = newMultiThreadRuntime(numWorkers = 2)
  setMainRuntime(rt)
  setCurrentRuntime(rt)
  rt.startMtIoShards(setup)
  until ports[0].load(moAcquire) > 0 and ports[1].load(moAcquire) > 0
  # Delay the first peer probe until the deliberate interruption. The
  # setup phase itself may run under a heavily loaded or sanitized build.
  doAssert rt.pinnedCallbackDispatcher(1, proc() =
    peerReady.store(true, moRelease)
    until paused.load(moAcquire))
  until peerReady.load(moAcquire)
  let client = openClient()
  client.send(request("/item/first", "a"))
  client.check(0, "a", "value-first")
  let partial = openClient()
  partial.send(request("/item/before", "before"))
  partial.check(0, "before", "value-before")
  partial.send("POST /echo HTTP/1.1\r\nHost: local\r\nX-Tag: partial\r\n" &
    "Content-Length: 9\r\nExpect: 100-continue\r\n\r\npart-")
  # The interim reply proves this connection left its previous idle
  # wait and entered parsing on the original worker.
  doAssert partial.recvLine(5000) == "HTTP/1.1 100 Continue"
  doAssert partial.recvLine(5000) == "\r\n"
  let slow = openClient(slow = true)
  slow.send(request("/large", "slow"))
  # Read just the first byte as a barrier. The rest of the response
  # exceeds both socket buffers, so the owner must retain the write.
  let first = slow.recv(1, 5000)
  doAssert first == "H"
  let waiting = openClient()
  waiting.send(request("/suspend", "b"))
  until entered.load(moAcquire)
  doAssert rt.pinnedCallbackDispatcher(0, proc() =
    doAssert slowStream != nil and slowStream.isWriting()
    paused.store(true, moRelease)
    until resumeOwner.load(moAcquire)
    held.complete()
    released.store(true, moRelease))
  until paused.load(moAcquire)

  # A second queued message cannot make the in-flight handler transferable.
  waiting.send(request("/item/queued", "c"))
  partial.send("body" & request("/item/complete", "complete"))
  slow.send(request("/item/after", "after"))
  let payload = "alpha\x00omega"
  client.send(request("/echo", "d", payload) & request("/item/next", "e"))
  client.check(1, "d", payload)
  client.check(1, "e", "value-next")
  doAssert rt.pinnedCallbackDispatcher(1, proc() =
    for i in 1 .. 4: doAssert service.idleWorker.takeIdleTcp() == nil
    service.disableIdleHandoff()
    detached.store(true, moRelease))
  until detached.load(moAcquire)
  doAssert not released.load(moAcquire)
  resumeOwner.store(true, moRelease)
  until released.load(moAcquire)
  waiting.check(0, "b", "resumed")
  waiting.check(0, "c", "value-queued")
  waiting.close()
  partial.check(0, "partial", "part-body")
  partial.check(0, "complete", "value-complete")
  partial.close()
  slow.check(0, "slow", largeBody(), first)
  slow.check(0, "after", "value-after")
  slow.close()
  doAssert rt.pinnedCallbackDispatcher(0, proc() = discard finish())
  until stopped.load(moAcquire) == 1
  client.send(request("/item/last", "f"))
  client.check(1, "f", "value-last")
  client.close()
  doAssert rt.pinnedCallbackDispatcher(1, proc() = discard finish())
  until stopped.load(moAcquire) == 2
  rt.shutdownMtRuntime()
  echo "PASS: partial input, active handler and slow write stay pinned, peer serves idle socket across suspension and shutdown"
else:
  echo "SKIP: POSIX handoff required"
