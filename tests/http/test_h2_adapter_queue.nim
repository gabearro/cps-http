## Exercise HTTP/2 streaming reads without a socket or scheduler dependency.
import std/strutils
import cps/runtime
import cps/io/streams
import cps/http/shared/http2_stream_adapter

proc fresh(): Http2StreamAdapter =
  newHttp2StreamAdapter(1'u32, nil, nil)

proc testBytes() =
  let a = fresh()
  doAssert a.read(0).read() == ""
  doAssert a.read(-1).hasError
  var input = "a\0b" & repeat('x', 7)
  a.feedData(addr input[0], input.len)
  input[0] = 'z'
  # Interleaved appends cross the compaction threshold twice.
  let saved = a.read(3)
  doAssert saved.read() == "a\0b"
  a.feedData("123")
  doAssert a.read(5).read() == "xxxxx"
  a.feedData("45")
  doAssert a.read(6).read() == "xx1234"
  a.feedData("67")
  a.feedEof()
  doAssert a.read(9).read() == "567"
  doAssert a.read(9).read() == "" and saved.read() == "a\0b"

  let b = fresh()
  var original = repeat('r', 127)
  let pending = b.read(512)
  b.feedData(original)
  original[3] = 'x'
  var copy = pending.read()
  copy[2] = 'y'
  b.feedData("next")
  doAssert pending.read() == repeat('r', 127)
  doAssert b.read(4).read() == "next"
  let eof = b.read(1)
  b.close()
  doAssert eof.finished and eof.read() == ""
  doAssert b.read(1).hasError

proc testWrap() =
  let a = fresh()
  var reads: seq[CpsFuture[string]]
  var next = 0
  for round in 0 ..< 20:
    for i in 0 ..< 21: reads.add a.read(1)
    for i in 0 ..< 17:
      a.feedData($char(ord('a') + (next mod 26)))
      doAssert reads[next].finished
      inc next
    doAssert not reads[next].finished
  a.feedData(repeat('!', 45))
  a.feedEof()
  for i, reader in reads:
    doAssert reader.finished
    if i < next: doAssert reader.read() == $char(ord('a') + (i mod 26))
    elif i < next + 45: doAssert reader.read() == "!"
    else: doAssert reader.read() == ""

proc testCancelled() =
  let a = fresh()
  let first = a.read(32)
  let live = a.read(2)
  let middle = a.read(1)
  let last = a.read(1)
  let tail = a.read(1)
  first.cancel()
  middle.cancel()
  tail.cancel()
  for i in 0 ..< 75:
    let dead = a.read(10)
    dead.cancel()
  let final = a.read(8)
  a.feedData("abcdef")
  a.feedEof()
  doAssert first.isCancelled and middle.isCancelled and tail.isCancelled
  doAssert live.read() == "ab" and last.read() == "c" and final.read() == "def"

  let b = fresh()
  let only = b.read(100)
  only.cancel()
  b.feedData("kept")
  b.feedEof()
  doAssert only.isCancelled and b.read(100).read() == "kept"

  let c = fresh()
  let head = c.read(1)
  let skip = c.read(1)
  let rest = c.read(1)
  head.addCallbackOn(default(RuntimeHandle), proc() = skip.cancel())
  c.feedData("xy")
  c.feedEof()
  doAssert head.read() == "x" and skip.isCancelled and rest.read() == "y"

proc testNested() =
  let a = fresh()
  let first = a.read(2)
  let second = a.read(2)
  var late: CpsFuture[string]
  var inside, nested: bool
  first.addCallbackOn(default(RuntimeHandle), proc() =
    inside = true
    late = a.read(2)
    a.feedData("ef")
    a.feedEof()
    inside = false)
  second.addCallbackOn(default(RuntimeHandle), proc() =
    nested = inside)
  a.feedData("abcd")
  doAssert not nested
  doAssert first.read() == "ab" and second.read() == "cd"
  doAssert late != nil and late.finished and late.read() == "ef"
  doAssert a.read(1).read() == ""

  proc closeFailure(id: uint32): CpsVoidFuture =
    raise newException(system.IOError, "close failed")
  let b = newHttp2StreamAdapter(3, nil, nil, closeFailure)
  let waiting = b.read(1)
  var raised = false
  try: b.close()
  except system.IOError: raised = true
  doAssert raised and b.closed and waiting.finished and waiting.read() == ""

proc exercise(local: bool) =
  testBytes()
  testWrap()
  testCancelled()
  testNested()
  echo "PASS: HTTP/2 reads in arrival order, local default ", local

when declared(setLocalFutureDefault) and declared(localFutureDefaultEnabled):
  let previousPolicy = localFutureDefaultEnabled()
  for local in [false, true]:
    setLocalFutureDefault(local)
    exercise(local)
  setLocalFutureDefault(previousPolicy)
else:
  exercise(false)
