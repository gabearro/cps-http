## A real HTTP/1 handler runs on a peer while its original reactor is paused.
## The original descriptor and parked frame remain on the first worker.
import cps/io/tcp
when declared(newLeaseTcpGroup):
  import std/[atomics, monotimes, net, os, strutils, times]
  import cps/[mt, transform]
  import cps/io/buffered
  import cps/http/server/[dsl, server]
  from cps/private/socket_stream import isWriting
  from std/posix import setsockopt, SOL_SOCKET, SO_SNDBUF, SO_RCVBUF

  import ./lease_policy
  var group = testLeaseGroup(2, slotsPerWorker = 64)
  var service {.threadvar.}: HttpServer
  var lifetime {.threadvar.}: CpsVoidFuture
  var held {.threadvar.}: CpsVoidFuture
  var reserve {.threadvar.}: CpsVoidFuture
  var savedReader {.threadvar.}: BufferedReader
  var savedClient {.threadvar.}: TcpStream
  var slowStream {.threadvar.}: TcpStream
  var ports: array[2, Atomic[int]]
  var original: array[3, Atomic[int]]
  var peerReady, paused, releaseOwner: Atomic[bool]
  var reading, writing, resumed, reserved, limited: Atomic[bool]
  var stopped: Atomic[int]

  template until(condition: untyped) =
    block:
      let deadline = getMonoTime() + initDuration(seconds = 15)
      while not (condition):
        doAssert getMonoTime() < deadline, astToStr(condition)
        sleep(1)

  proc trace(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.cps.} =
    let tag = req.getHeader("X-Tag").toString()
    let slot = parseInt(req.getHeader("X-Slot").toString())
    let view = TcpStream(req.stream)
    let owner = currentWorkerId
    doAssert view.isLeased() == (owner == 1)
    if original[slot].load(moAcquire) == 0:
      doAssert owner == 0
      original[slot].store(view.fd.int, moRelease)
    doAssert original[slot].load(moAcquire) == view.fd.int
    if tag == "keep":
      savedClient = view
      savedReader = req.reader
    elif tag == "swap":
      # A retained alias must stay closed. A new lease on another socket
      # cannot mutate that view or rebind its reader to the new client.
      doAssert savedClient.closed and savedClient != view
      doAssert savedReader.stream == savedClient and savedReader != req.reader
      savedClient = nil
      savedReader = nil
    elif tag == "slow":
      slowStream = view
      var bytes = 16384.cint
      doAssert posix.setsockopt(view.fd, posix.SOL_SOCKET, posix.SO_SNDBUF,
        addr bytes, posix.SockLen(sizeof(bytes))) == 0
    var reply = await next(req)
    doAssert owner == currentWorkerId
    reply.headers.add ("X-Tag", tag)
    reply.headers.add ("X-Worker", $owner)
    return reply

  proc largeBody(): string = repeat("ABcd\x00ef!", 131072)

  proc setup(id: int) {.gcsafe.} =
    {.cast(gcsafe).}:
      held = newCpsVoidFuture()
      reserve = newCpsVoidFuture()
      let routes = router:
        use trace
        get "/item/{id}":
          respond 200, "value-" & pathParams["id"]
        post "/echo":
          let bytes = body()
          await cpsSleep(2)
          respond 200, bytes
        get "/large":
          respond 200, largeBody()
        get "/hold":
          reading.store(true, moRelease)
          await held
          respond 200, "resumed"
        get "/reserve":
          reserved.store(true, moRelease)
          await reserve
          respond 200, "released"
      service = newHttpServer(routes, host = "127.0.0.1", port = 0,
        enableHttp2 = false, deferAcceptSeconds = 0)
      service.enableLeaseSharing(group, id, maxBatch = testLeaseBudget(4))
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
    reserve = nil
    savedReader = nil
    savedClient = nil
    slowStream = nil
    discard stopped.fetchAdd(1, moRelease)

  proc request(path, tag: string, body = "", slot = 0): string =
    (if body.len == 0: "GET " else: "POST ") & path &
      " HTTP/1.1\r\nHost: local\r\nX-Slot: " & $slot &
      "\r\nX-Tag: " & tag & "\r\nContent-Length: " &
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

  proc openClient(slot: int): Socket =
    result = newSocket()
    if slot == 2:
      var bytes = 65536.cint
      doAssert posix.setsockopt(result.getFd(), posix.SOL_SOCKET, posix.SO_RCVBUF,
        addr bytes, posix.SockLen(sizeof(bytes))) == 0
    result.connect("127.0.0.1", Port(ports[0].load(moAcquire)), 3000)
    result.send(request("/item/first", "a", slot = slot))
    result.check(0, "a", "value-first")

  let rt = newMultiThreadRuntime(numWorkers = 2)
  setMainRuntime(rt)
  setCurrentRuntime(rt)
  rt.startMtIoShards(setup)
  until ports[0].load(moAcquire) > 0 and ports[1].load(moAcquire) > 0
  doAssert rt.pinnedCallbackDispatcher(1, proc() =
    peerReady.store(true, moRelease)
    until paused.load(moAcquire))
  until peerReady.load(moAcquire)
  let client = openClient(0)
  let other = openClient(1)
  let slow = openClient(2)
  doAssert rt.pinnedCallbackDispatcher(0, proc() =
    paused.store(true, moRelease)
    until releaseOwner.load(moAcquire)
    for i in 0 ..< 4: discard getEventLoop().poll()
    resumed.store(true, moRelease))
  until paused.load(moAcquire)
  let payload = "alpha\x00omega"
  client.send(request("/echo", "b", payload) & request("/item/next", "c"))
  client.check(1, "b", payload)
  client.check(1, "c", "value-next")
  client.send(request("/item/again", "d"))
  client.check(1, "d", "value-again")
  # Keep a closed stream and its reader across two equal-width requests.
  # Later visits on both sockets must still use the correct descriptor.
  client.send(request("/item/alpha", "keep"))
  client.check(1, "keep", "value-alpha")
  other.send(request("/item/bravo", "swap", slot = 1))
  other.check(1, "swap", "value-bravo")
  for i in 0 ..< 12:
    let socket = if i mod 2 == 0: client else: other
    let tag = "r" & $i
    socket.send(request("/item/" & tag, tag, slot = i mod 2))
    socket.check(1, tag, "value-" & tag)

  # An interim reply proves that the helper has consumed only part of
  # this request before admitting unrelated input and a blocked writer.
  other.send("POST /echo HTTP/1.1\r\nHost: local\r\nX-Slot: 1\r\nX-Tag: split\r\n" &
    "Content-Length: 9\r\nExpect: 100-continue\r\n\r\npart-")
  doAssert other.recvLine(5000) == "HTTP/1.1 100 Continue"
  doAssert other.recvLine(5000) == "\r\n"
  slow.send(request("/large", "slow", slot = 2))
  let first = slow.recv(1, 5000)
  doAssert first == "H"
  doAssert rt.pinnedCallbackDispatcher(1, proc() =
    doAssert slowStream != nil and slowStream.isWriting()
    writing.store(true, moRelease))
  until writing.load(moAcquire)
  client.send(request("/item/free", "free"))
  client.check(1, "free", "value-free")
  other.send("body" & request("/item/next", "done", slot = 1))
  other.check(1, "split", "part-body")
  other.check(1, "done", "value-next")
  slow.check(1, "slow", largeBody(), first)

  # Resume the original reactor before the peer's handler finishes. Its
  # selected callback cannot consume a second message during the lease.
  client.send(request("/hold", "held"))
  until reading.load(moAcquire)
  other.send(request("/reserve", "reserve", slot = 1))
  until reserved.load(moAcquire)
  # The second pending handler occupies the helper's final place. This
  # forces the *next* request back to its original reactor after return.
  doAssert rt.pinnedCallbackDispatcher(1, proc() =
    service.config.maxConnections = 1
    limited.store(true, moRelease))
  until limited.load(moAcquire)
  client.send(request("/item/back", "back"))
  releaseOwner.store(true, moRelease)
  until resumed.load(moAcquire)
  doAssert rt.pinnedCallbackDispatcher(1, proc() = held.complete())
  client.check(1, "held", "resumed")
  client.check(0, "back", "value-back")
  doAssert rt.pinnedCallbackDispatcher(1, proc() = reserve.complete())
  other.check(1, "reserve", "released")
  slow.close()
  other.close()
  client.close()
  doAssert rt.pinnedCallbackDispatcher(0, proc() = discard finish())
  until stopped.load(moAcquire) == 1
  doAssert rt.pinnedCallbackDispatcher(1, proc() = discard finish())
  until stopped.load(moAcquire) == 2
  rt.shutdownMtRuntime()
  echo "PASS: repeated leases, descriptor identity, retained aliases, partial input, suspended middleware, backpressure and owner resumption"
else:
  echo "SKIP: Linux lease backend required"
