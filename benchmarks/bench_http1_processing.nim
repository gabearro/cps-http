## Elapsed time, process CPU time and allocations per HTTP/1 workload.
##
## Run from the repository root with
##   nim c -r --mm:arc -d:release -d:nimAllocStats benchmarks/bench_http1_processing.nim
##
## This in-memory transport avoids network and load-generator overhead.
## It returns a prebuilt handler result so the timed path includes parsing,
## response framing and byte verification. The first six rows warm up the
## cases. Each row gives the case, request count, elapsed nanoseconds,
## allocation counts and total process CPU nanoseconds.
import std/[monotimes, times, strutils]
import cps/eventloop
import cps/io/streams
import cps/http/server/[http1, types]
when not defined(nimAllocStats):
  {.error: "Compile with -d:nimAllocStats".}

type
  SampleStream = ref object of AsyncStream
    remaining, received, group: int
    wire, expected: string

proc produce(s: AsyncStream, buf: pointer, size: int): int =
  let src = SampleStream(s)
  if src.remaining <= 0: return 0
  doAssert src.remaining >= src.group and size >= src.wire.len
  copyMem(buf, unsafeAddr src.wire[0], src.wire.len)
  src.remaining -= src.group
  src.wire.len

proc verifyBytes(s: AsyncStream, head: pointer, hLen: int, body: pointer,
                 bLen: int): CpsVoidFuture =
  let src = SampleStream(s)
  doAssert hLen + bLen == src.expected.len
  doAssert equalMem(head, unsafeAddr src.expected[0], hLen)
  if bLen > 0: doAssert equalMem(body, unsafeAddr src.expected[hLen], bLen)
  inc src.received
  cachedCompletedVoidFuture()

proc writeString(s: AsyncStream, data: string): CpsVoidFuture =
  verifyBytes(s, unsafeAddr data[0], data.len, nil, 0)
proc writeSpan(s: AsyncStream, data: pointer, size: int): CpsVoidFuture =
  verifyBytes(s, data, size, nil, 0)

proc run(n, group: int, verb, label: string, response: HttpResponseBuilder) =
  let content = if verb == "POST": repeat("z\x00", 128) else: ""
  let request = verb & " /messages/a314?part=2 HTTP/1.1\r\n" &
    "Host: local\r\nAccept: application/json\r\nX-Client: server-test\r\n" &
    "Content-Length: " & $content.len & "\r\n\r\n" & content
  var expected = buildResponseString(response)
  if verb == "HEAD":
    expected.setLen(expected.find("\r\n\r\n") + 4)
  let stream = SampleStream(readIntoProc: produce, writeProc: writeString,
    writeBorrowedProc: writeSpan, writevBorrowedProc: verifyBytes,
    remaining: n, group: group, wire: request.repeat(group), expected: expected)
  let cached = completedFuture(response)
  proc handle(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    doAssert req.meth == verb and req.body == content
    cached
  let config = HttpServerConfig(initialReadBufferBytes: 8192)
  let cpuStart = cpuTime()
  let started = getMonoTime()
  let before = getAllocStats()
  let finished = handleHttp1Connection(stream, config, handle)
  # A long pipeline can yield to other work before consuming the group.
  if not finished.finished: runCps(finished)
  let delta = getAllocStats() - before
  let elapsed = (getMonoTime() - started).inNanoseconds
  let cpuNs = int64((cpuTime() - cpuStart) * 1e9)
  doAssert finished.finished and not finished.hasError()
  doAssert stream.closed and stream.remaining == 0 and stream.received == n
  echo label, " ", n, " ", elapsed, " ", delta, " cpuNs=", cpuNs

proc suite(n: int) =
  run(n, 1, "GET", "empty", newResponse(200))
  run(n, 1, "GET", "plain", newResponse(200, "a message"))
  run(n, 1, "HEAD", "head", newResponse(200, "headers only"))
  run(n, 1, "POST", "created", newResponse(201, "new", @[("X-State", "accepted"),
    ("Content-Type", "application/json"), ("Cache-Control", "no-store")]))
  run(n, 1, "GET", "binary", newResponse(200, repeat("x\0y", 1024)))
  run(n, 8, "GET", "pipeline", newResponse(202, "queued", @[("X-Id", "a314")]))
suite(4096)
suite(131072)
