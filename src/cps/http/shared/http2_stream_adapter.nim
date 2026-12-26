## HTTP/2 Stream Adapter
##
## An AsyncStream subtype that maps reads/writes to HTTP/2 DATA frames
## on a single stream. This allows SSE and WebSocket handlers to work
## transparently over HTTP/2 — the same handler code works for both
## HTTP/1.1 and HTTP/2.
##
## Write: data → connection-scoped HTTP/2 writer callback
## Read: internal buffer fed by processServerFrame via feedData()

import std/deques
import cps/runtime
import cps/transform
import cps/io/streams

type
  AdapterSendHeadersProc* = proc(streamId: uint32, statusCode: int,
                                 headers: seq[(string, string)]): CpsVoidFuture {.closure.}
  AdapterSendDataProc* = proc(streamId: uint32, data: pointer,
                              len: int): CpsVoidFuture {.closure.}
  AdapterCloseWriteProc* = proc(streamId: uint32): CpsVoidFuture {.closure.}

type
  AdapterWaiter = object
    size: int
    future: CpsFuture[string]

  AdapterInput = ref object
    # Allocate input state only for streams that receive DATA or wait for
    # reads. An ordinary completed request needs only its EOF flag.
    bytes: string
    first: int
    readers: Deque[AdapterWaiter]
    draining: bool

  Http2StreamAdapter* = ref object of AsyncStream
    streamId*: uint32
    sendHeadersProc*: AdapterSendHeadersProc
    sendDataProc*: AdapterSendDataProc
    closeWriteProc*: AdapterCloseWriteProc
    responseHeadersSent*: bool
    responseHeadersFuture: CpsVoidFuture
    writeTail: CpsVoidFuture
    input: AdapterInput
    eofSignaled: bool

proc inputState(a: Http2StreamAdapter): AdapterInput {.inline.} =
  if a.input == nil: a.input = AdapterInput()
  a.input

proc remaining(q: AdapterInput): int {.inline.} =
  q.bytes.len - q.first

proc consume(q: AdapterInput, size: int): string =
  let n = min(size, q.remaining)
  if n <= 0: return ""
  if n == q.bytes.len: return move(q.bytes)
  result = q.bytes[q.first ..< q.first + n]
  q.first += n
  if q.first == q.bytes.len:
    reset(q.bytes)
    q.first = 0

proc drainReaders(a: sink Http2StreamAdapter) =
  # Retain this stream through callbacks that can detach it from its owner.
  let q {.cursor.} = a.input
  # A completion can synchronously queue more reads, deliver DATA or close
  # the stream. Detach each waiter first and let this loop own the drain.
  q.draining = true
  try:
    while q.readers.len > 0:
      if q.remaining == 0 and not a.eofSignaled:
        if not q.readers.peekFirst().future.finished: break
        discard q.readers.popFirst()
        continue
      let waiter = q.readers.popFirst()
      when compiles(waiter.future.tryClaimHandoff()) and
           compiles(waiter.future.completeHandoff("")):
        # Cancellation and byte transfer have a single winner.
        if waiter.future.tryClaimHandoff():
          waiter.future.completeHandoff(q.consume(waiter.size))
      else:
        # Older runtimes have no reservation API.
        if not waiter.future.finished:
          waiter.future.complete(q.consume(waiter.size))
  finally:
    q.draining = false

proc tryWakeWaiters(a: Http2StreamAdapter) =
  if a.input != nil and a.input.readers.len > 0 and not a.input.draining:
    drainReaders(a)

proc feedData*(a: Http2StreamAdapter, data: pointer, len: int) =
  ## Own the full borrowed span before any callback can run.
  if len > 0:
    let q = a.inputState()
    let unread = q.remaining
    if q.first > 0 and q.first >= unread:
      # Each byte moved can be charged to a byte already consumed.
      if unread > 0: moveMem(addr q.bytes[0], addr q.bytes[q.first], unread)
      q.bytes.setLen(unread)
      q.first = 0
    let oldLen = q.bytes.len
    q.bytes.setLen(oldLen + len)
    copyMem(addr q.bytes[oldLen], data, len)
  a.tryWakeWaiters()

proc feedData*(a: Http2StreamAdapter, data: string) {.inline.} =
  ## Feed owned string data without constructing an intermediate frame value.
  a.feedData(
    (if data.len > 0: cast[pointer](unsafeAddr data[0]) else: nil), data.len)

proc feedEof*(a: Http2StreamAdapter) =
  ## Called when END_STREAM or RST_STREAM is received.
  a.eofSignaled = true
  a.tryWakeWaiters()

proc adapterRead(s: AsyncStream, size: int): CpsFuture[string] =
  let a = Http2StreamAdapter(s)
  if a.input == nil and a.eofSignaled: return completedFuture("")
  let q = a.inputState()
  # Trim only cancelled ends. Newest-read cancellations must not pile up
  # behind an older live reader, even if the peer sends no more bytes.
  while q.readers.len > 0 and q.readers.peekFirst().future.finished:
    discard q.readers.popFirst()
  while q.readers.len > 1 and q.readers.peekLast().future.finished:
    discard q.readers.popLast()
  if q.readers.len == 0:
    if q.remaining > 0:
      when declared(completedFutureOwned):
        return completedFutureOwned(q.consume(size))
      else:
        return completedFuture(q.consume(size))
    if a.eofSignaled: return completedFuture("")
  result = newCpsFuture[string]()
  # Older readers imply either a drain in progress or no available data.
  q.readers.addLast(AdapterWaiter(size: size, future: result))


proc ensureAutoResponseHeaders(a: Http2StreamAdapter): CpsVoidFuture {.cps.} =
  if a.responseHeadersSent:
    return
  if a.sendHeadersProc == nil:
    raise newException(system.IOError, "HTTP/2 adapter has no sendHeaders callback")

  if a.responseHeadersFuture.isNil:
    a.responseHeadersFuture = a.sendHeadersProc(a.streamId, 200, @[])

  await a.responseHeadersFuture
  a.responseHeadersSent = true

proc adapterWrite(s: AsyncStream, data: string): CpsVoidFuture {.cps.} =
  ## Write stream data through the connection writer callback.
  let a = Http2StreamAdapter(s)
  let predecessor = a.writeTail
  let turn = newCpsVoidFuture()
  a.writeTail = turn
  if a.sendDataProc == nil:
    let err = newException(system.IOError, "HTTP/2 adapter has no sendData callback")
    turn.fail(err)
    raise err
  try:
    if not predecessor.isNil:
      await predecessor
    if not a.responseHeadersSent:
      await a.ensureAutoResponseHeaders()
    await a.sendDataProc(a.streamId,
      (if data.len > 0: cast[pointer](unsafeAddr data[0]) else: nil), data.len)
    turn.complete()
  except CatchableError as err:
    if not turn.finished:
      turn.fail(err)
    raise

proc adapterClose(s: AsyncStream) =
  let a = Http2StreamAdapter(s)
  a.eofSignaled = true
  try:
    if a.closeWriteProc != nil:
      discard a.closeWriteProc(a.streamId)
  finally:
    a.tryWakeWaiters()

proc newHttp2StreamAdapter*(streamId: uint32,
                            sendHeadersProc: AdapterSendHeadersProc,
                            sendDataProc: AdapterSendDataProc,
                            closeWriteProc: AdapterCloseWriteProc = nil): Http2StreamAdapter =
  ## Create a new http2 stream adapter.
  result = Http2StreamAdapter(
    streamId: streamId,
    sendHeadersProc: sendHeadersProc,
    sendDataProc: sendDataProc,
    closeWriteProc: closeWriteProc,
    responseHeadersSent: false,
    responseHeadersFuture: nil,
    writeTail: nil,
    eofSignaled: false
  )
  result.readProc = adapterRead
  result.writeProc = adapterWrite
  result.closeProc = adapterClose

proc sendResponseHeaders*(a: Http2StreamAdapter, statusCode: int,
                           headers: seq[(string, string)] = @[]): CpsVoidFuture {.cps.} =
  ## Send response HEADERS through the connection writer callback.
  if a.sendHeadersProc == nil:
    raise newException(system.IOError, "HTTP/2 adapter has no sendHeaders callback")
  if a.responseHeadersSent:
    raise newException(system.IOError, "HTTP/2 response headers already sent")
  if not a.responseHeadersFuture.isNil:
    await a.responseHeadersFuture
    a.responseHeadersSent = true
    raise newException(system.IOError, "HTTP/2 response headers already sent")
  a.responseHeadersFuture = a.sendHeadersProc(a.streamId, statusCode, headers)
  await a.responseHeadersFuture
  a.responseHeadersSent = true

proc hasSentResponseHeaders*(a: Http2StreamAdapter): bool {.inline.} =
  ## Return whether response headers have already been sent.
  if a.isNil:
    return false
  a.responseHeadersSent
