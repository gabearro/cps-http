## HTTP/1.1 Server Implementation
##
## Parses HTTP/1.1 requests and writes responses over an AsyncStream.
## Supports keep-alive connections and chunked/fixed-length bodies.

import std/[monotimes, strutils, tables]
from std/atomics import Atomic, load, compareExchange, moRelaxed
import cps/runtime
import cps/eventloop
import cps/transform
import cps/io/streams
import cps/io/tcp
import cps/io/buffered
import cps/io/timeouts
import ./types
from ./types {.all.} as replySlots import resetBorrowed
when declared(LeaseTcpGroup):
  from ./types {.all.} as leaseStorage import leaseSlot
import ./private/response_fields
import ./private/http1_framing
import ./private/header_name
from ./router {.all.} as routes import startParsedHttp1, ConnectionHandler, connectionHandler

# A release runtime can retain the frame with its ordinary stop closure.
# Use the private scoped driver only when its matching API is present.
const CanDrive = declared(tcp.driveReadableSignal) or declared(tcp.driveReadableFrame)
when declared(tcp.driveReadableSignal):
  import cps/private/frame_wait
  from cps/private/socket_stream import nil
  const
    CanScopeRead = declared(defineStopCheck) and declared(socket_stream.scopedReadDriver) and
      declared(socket_stream.socketReadableScoped)
    CanPackReply = declared(socket_stream.startPackedWrite)
    CanTransferResponse = compiles(replaceLocalCallback(
      default(CpsFuture[HttpResponseBuilder]), nil, nil))
else:
  const CanScopeRead = false
  const CanPackReply = false
  const CanTransferResponse = false

const CanTransferWrite = CanTransferResponse and declared(preparePermitResume) and
  compiles(replaceLocalCallback(default(CpsVoidFuture), nil, nil))

type
  Http1RequestError = object of CatchableError
    statusCode: int

  ResponsePolicy = Http1ReplyPolicy

  ParseRequestResult = object
    ok: bool
    closeConn: bool
    reply: ResponsePolicy
    requestBytes: int
    mappedGeneration: uint64
    # The request below owns this reader. Keep its identity next to
    # the storage generation so a hit need not read the transport fields.
    mappedReader {.cursor.}: BufferedReader
    req: HttpRequest
    statusCode: int
    errBody: string

  Http1ServerConnection* = object
    stream*: AsyncStream
    reader*: BufferedReader
    config*: HttpServerConfig

  Http1SpecialHeader = enum
    h1hInvalid, h1hOther, h1hHost, h1hExpect, h1hConnection,
    h1hContentLength, h1hTransferEncoding

proc classifySpecialHeader(name: ByteView): Http1SpecialHeader {.inline.} =
  ## Dispatch common semantic headers by length first. This keeps arbitrary
  ## extension headers on the generic path while avoiding five full
  ## case-insensitive comparisons for every header line.
  case name.len
  of 4:
    if matchesLiteral(name, "host"): h1hHost else: h1hOther
  of 6:
    if matchesLiteral(name, "expect"): h1hExpect else: h1hOther
  of 10:
    if matchesLiteral(name, "connection"): h1hConnection else: h1hOther
  of 14:
    if matchesLiteral(name, "content-length"): h1hContentLength else: h1hOther
  of 17:
    if matchesLiteral(name, "transfer-encoding"): h1hTransferEncoding else: h1hOther
  else:
    h1hOther

proc raiseRequestError(statusCode: int, msg: string) =
  var err = newException(Http1RequestError, msg)
  err.statusCode = statusCode
  raise err

proc applyReadTimeout[T](fut: CpsFuture[T], timeoutMs: int): CpsFuture[T] {.inline.} =
  if timeoutMs > 0:
    # Fast path: if data is already buffered, the future completes synchronously.
    # Skip the expensive timeout wrapper (timer + atomic flag + closures).
    if fut.finished():
      return fut
    return withTimeout(fut, timeoutMs)
  fut

iterator headerTokens(value: ByteView): ByteView =
  # Connection, Expect and Transfer-Encoding all use comma-separated
  # values. Each caller interprets empty or unsupported tokens itself.
  var pos = 0
  while pos < value.len:
    var stop = value.find(',', pos)
    if stop < 0: stop = value.len
    var first = pos
    var last = stop
    while first < last and value[first] in {' ', '\t'}: inc first
    while last > first and value[last - 1] in {' ', '\t'}: dec last
    yield value[first ..< last]
    pos = stop + 1

proc headerHasToken(value: ByteView, token: string): bool =
  for part in headerTokens(value):
    if eqCaseInsensitive(part, token): return true
  false

proc parseContentLengthValue(value: ByteView, parsed: var int): bool =
  if value.len == 0: return false
  var n = 0
  for ch in value:
    if ch notin Digits: return false
    let digit = ord(ch) - ord('0')
    const cutoff = high(int) div 10
    const remainder = high(int) mod 10
    if n >= cutoff and (n > cutoff or digit > remainder): return false
    n = n * 10 + digit
  parsed = n
  true

type
  ByteRange = object
    start: int
    len: int

  HeaderParseResult = object
    ok: bool
    lineLengths: Http1LineLengths
    statusCode: int
    errBody: string
    meth: ByteRange
    path: ByteRange
    httpVersion: ByteRange
    headers: ByteRange
    headerCount: int
    requestBytes: int
    hasConnectionClose: bool
    hasConnectionKeepAlive: bool
    parsedContentLength: int
    sawContentLength: bool
    hasChunkedTransfer: bool
    hasExpect100Continue: bool

proc responsePolicy(hdr: HeaderParseResult, data: ByteView): ResponsePolicy {.inline.} =
  let version = view(data.data, hdr.httpVersion.start, hdr.httpVersion.len)
  result.http10 = version == "HTTP/1.0"
  result.close = hdr.hasConnectionClose or (result.http10 and not hdr.hasConnectionKeepAlive)
  result.head = matchesLiteral(view(data.data, hdr.meth.start, hdr.meth.len), "HEAD")

# Stable keep-alive connections often send the same field names in the
# same positions. Describe one validated layout with byte ranges. Names
# and protocol syntax must match exactly. Validate variable fields and
# the byte count for a variable body again on every message.
# A layout does not include any bytes from the body.
const
  MaxLayoutBytes = 512
  LayoutBlock = 16
  SavedNames = 16
  NameBytes = MaxLayoutBytes div SavedNames - 1
static:
  doAssert NameBytes in 1 .. 31
  doAssert ord(high(Http1SpecialHeader)) <= 7
type RequestLayout = object
  # Keep the key and live request beside the connection's reply slots.
  # A replacement parse overwrites only parsed. Never reset this whole
  # object when a read, body or response operation suspends.
  bodyLen: int
  ticket: uint64
  seen, lengthStart, digits, size: uint16
  parsed: ParseRequestResult

  # Remapping and full scans need these fields. A normal ticket hit
  # reads the worker's verified plan instead of the private pattern.
  # With no active layout, the first SavedNames pattern bytes hold
  # each name's width and kind. The remaining bytes hold the names.
  pattern: array[MaxLayoutBytes, uint8]
  pathStart, pathLen, count: uint16
  reply: ResponsePolicy
  lineLengths: Http1LineLengths
  nameCount, resume: uint8

proc `=copy`(dest: var RequestLayout, source: RequestLayout) {.error.}


proc fieldLength(line: ByteView, cache: ptr RequestLayout, index: int, kind: var Http1SpecialHeader): int {.inline.} =
  if cache == nil or index >= int(cache.nameCount):
    result = http1FieldNameLength(line)
    if result > 0: kind = classifySpecialHeader(view(line.data, result))
    return
  let key = cache.pattern[index]
  let width = int(key and 31'u8)
  let start = addr cache.pattern[SavedNames + index * NameBytes]
  # Check the colon in-place so all NameBytes are available for the token.
  if width > 0 and width < line.len and line[width] == ':' and
      equalMem(start, line.data, width):
    kind = Http1SpecialHeader(key shr 5)
    return width
  result = http1FieldNameLength(line)
  if result > 0: kind = classifySpecialHeader(view(line.data, result))
  if width > 0:
    cache.nameCount = uint8(index)
    cache.resume = 16
  elif result > 0 and result <= NameBytes:
    cache.pattern[index] = (uint8(ord(kind)) shl 5) or uint8(result)
    copyMem(start, line.data, result)

proc parseHttp1Field(line: ByteView, value: ptr ByteView = nil, names: ptr RequestLayout = nil,
                     index: int = 0, checked = false): Http1SpecialHeader {.inline.} =
  # Validate the entire value. Spaces and tabs are valid even before
  # trimming. Only the special request fields need a trimmed value here.
  # Trailers and extension fields need no additional scan or stored view.
  let colon = fieldLength(line, names, index, result)
  if colon == 0: return h1hInvalid
  var first = colon + 1
  var last = line.len
  # For a short value a complete block may include a few bytes of
  # the validated name. Every token byte and the colon are legal here.
  const BlockBytes = 16
  let start = if last < BlockBytes: first else: min(first, last - BlockBytes)
  if not checked and not isValidHeaderValue(view(line.data, start, last - start)):
    return h1hInvalid
  if value == nil: return h1hOther
  if result != h1hOther:
    while first < last and line[first] in {' ', '\t'}: inc first
    while last > first and line[last - 1] in {' ', '\t'}: dec last
    value[] = view(line.data, first, last - first)

# Keep extra offsets only for the duration of a complete parse. A larger
# block can reuse the scanner's results without growing HttpRequest.
type HeaderLines = array[16, int]

proc readHeaderLines(reader: BufferedReader, lines: var HeaderLines): int {.inline.} =
  # Older runtimes and incremental fills still use the ordinary scan.
  when compiles(reader.searchHeaderEndOffset(lines)):
    reader.searchHeaderEndOffset(lines)
  else:
    lines[0] = -1
    reader.searchHeaderEndOffset()

proc lineEndAt(data: ByteView, lines: ptr HeaderLines,
               index, start: int): int {.inline.} =
  if lines != nil and index < lines[].len: return lines[][index]
  let stop = data.find("\r\n", start)
  if stop < 0: data.len else: stop

proc validFieldSpan(data: ByteView, lines: ptr HeaderLines): bool =
  # Every CRLF inside this block contributes two control bytes. The
  # scanner recorded their positions, including the final delimiter
  # just beyond this view. If the count matches, no other byte can be
  # invalid in a field value. Names and framing still need full checks.
  if lines == nil or data.len > int(high(uint16)): return false
  var paired = -1
  for i in 0 ..< lines[].len:
    if lines[][i] == data.len:
      paired = i * 2
      break
  if paired < 0: return false
  template control(i: int): uint8 =
    let c = data.data[i]
    (uint8(c < ' ') and uint8(c != '\t')) or uint8(c == '\x7f')
  var total = 0'u16
  for i in 0 ..< data.len:
    total += uint16(control(i))
  int(total) == paired

proc parseHeaderBlock(headerBlock: ByteView, config: HttpServerConfig,
                      lines: ptr HeaderLines, names: ptr RequestLayout): HeaderParseResult =
  ## Parse a complete header block (request line + headers) synchronously.
  ## The headerBlock does NOT include the trailing \r\n\r\n.
  if headerBlock.len == 0:
    return HeaderParseResult(statusCode: 0)  # signals close

  let lineEnd = lineEndAt(headerBlock, lines, 0, 0)

  let requestLineLen = lineEnd
  if config.maxRequestLineSize > 0 and requestLineLen > config.maxRequestLineSize:
    return HeaderParseResult(ok: false, statusCode: 414, errBody: "URI Too Long")

  # Parse request line: METHOD SP path SP version
  var sp1 = 0
  while sp1 < lineEnd and headerBlock[sp1] != ' ': inc sp1
  if sp1 == 0 or sp1 == lineEnd:
    return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
  var sp2 = sp1 + 1
  while sp2 < lineEnd and headerBlock[sp2] != ' ':
    let c = headerBlock[sp2]
    if ord(c) < 0x21 or ord(c) == 0x7F:
      return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
    inc sp2
  if sp2 == lineEnd or sp2 == sp1 + 1:
    return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")

  result.meth = ByteRange(start: 0, len: sp1)
  result.path = ByteRange(start: sp1 + 1, len: sp2 - sp1 - 1)
  result.httpVersion = ByteRange(start: sp2 + 1, len: lineEnd - sp2 - 1)

  let meth = headerBlock[result.meth.start ..< result.meth.start + result.meth.len]
  let httpVersion = headerBlock[result.httpVersion.start ..< result.httpVersion.start + result.httpVersion.len]
  if meth.len == 0 or not isValidHeaderName(meth):
    return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
  if httpVersion != "HTTP/1.1" and httpVersion != "HTTP/1.0":
    if httpVersion.startsWith("HTTP/") and httpVersion.find(' ') < 0:
      return HeaderParseResult(ok: false, statusCode: 505, errBody: "HTTP Version Not Supported")
    return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")

  # Parse headers from the remaining lines
  let checked = validFieldSpan(headerBlock, lines)
  var headerCount = 0
  var totalHeaderBytes = 0
  var hostHeaderCount = 0
  var pos = lineEnd + 2  # skip past \r\n of request line
  var expectTokenCount = 0
  var transferTokenCount = 0
  let headersStart = lineEnd + 2

  while pos < headerBlock.len:
    let hEnd = lineEndAt(headerBlock, lines, headerCount + 1, pos)

    let lineLen = hEnd - pos
    if lineLen == 0:
      # Empty line — end of headers (shouldn't happen since readUntilHeaderEnd
      # stops at \r\n\r\n, but handle gracefully)
      break

    if headerCount < result.lineLengths.len and lineLen <= high(uint8).int:
      result.lineLengths[headerCount] = uint8(lineLen)
    inc headerCount
    totalHeaderBytes += lineLen
    if config.maxHeaderCount > 0 and headerCount > config.maxHeaderCount:
      return HeaderParseResult(ok: false, statusCode: 431, errBody: "Request Header Fields Too Large")
    if config.maxHeaderLineSize > 0 and lineLen > config.maxHeaderLineSize:
      return HeaderParseResult(ok: false, statusCode: 431, errBody: "Request Header Fields Too Large")
    if config.maxHeaderBytes > 0 and totalHeaderBytes > config.maxHeaderBytes:
      return HeaderParseResult(ok: false, statusCode: 431, errBody: "Request Header Fields Too Large")

    var val: ByteView
    case parseHttp1Field(view(headerBlock.data, pos, lineLen), addr val, names, headerCount - 1, checked)
    of h1hInvalid:
      return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
    of h1hHost:
      if val.len == 0:
        return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
      inc hostHeaderCount
    of h1hContentLength:
      var parsedLen = 0
      if not parseContentLengthValue(val, parsedLen):
        return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
      if result.sawContentLength and parsedLen != result.parsedContentLength:
        return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
      result.sawContentLength = true
      result.parsedContentLength = parsedLen
    of h1hTransferEncoding:
      for token in headerTokens(val):
        if not matchesLiteral(token, "chunked"):
          return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
        inc transferTokenCount
    of h1hExpect:
      for token in headerTokens(val):
        if not matchesLiteral(token, "100-continue"):
          return HeaderParseResult(ok: false, statusCode: 417, errBody: "Expectation Failed")
        inc expectTokenCount
    of h1hConnection:
      for token in headerTokens(val):
        if matchesLiteral(token, "close"):
          result.hasConnectionClose = true
        elif matchesLiteral(token, "keep-alive"):
          result.hasConnectionKeepAlive = true
        if result.hasConnectionClose and result.hasConnectionKeepAlive: break
    of h1hOther:
      discard
    pos = hEnd + 2  # skip \r\n

  if httpVersion == "HTTP/1.1" and hostHeaderCount != 1:
    return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
  if httpVersion == "HTTP/1.0" and hostHeaderCount > 1:
    return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")

  # Process expect header
  if expectTokenCount > 0:
    result.hasExpect100Continue = true
    if result.hasExpect100Continue and
       result.sawContentLength and
       config.maxRequestBodySize > 0 and
       result.parsedContentLength > config.maxRequestBodySize:
      return HeaderParseResult(ok: false, statusCode: 413, errBody: "Payload Too Large")

  if transferTokenCount > 1:
    return HeaderParseResult(ok: false, statusCode: 400, errBody: "Bad Request")
  result.hasChunkedTransfer = transferTokenCount == 1
  result.headers = ByteRange(start: headersStart, len: headerBlock.len - headersStart)
  result.headerCount = headerCount
  result.requestBytes = headerBlock.len + 4

  result.ok = true

proc bindConnection(req: var HttpRequest, stream: AsyncStream, reader: BufferedReader,
                    config: HttpServerConfig, remoteAddr: string) {.inline.} =
  # Only the connection loop can supply a prior result. Its stream,
  # reader and limits are fixed for the lifetime of that connection.
  if req.reader == nil:
    req.remoteAddr = remoteAddr
    req.stream = stream
    req.reader = reader
    req.maxWsFrameBytes = config.maxWsFrameBytes
    req.maxWsMessageBytes = config.maxWsMessageBytes

proc initBorrowedRequest(req: var HttpRequest, stream: AsyncStream,
                         reader: BufferedReader, config: HttpServerConfig,
                         remoteAddr: string, hdr: HeaderParseResult,
                         bodyStart, bodyLen: int) {.inline.} =
  # A view becomes stable only after the last read, compaction or
  # resize for this request. Refresh every view, including empty ones.
  let base = reader.bufferData()
  req.meth = view(base, hdr.meth.start, hdr.meth.len)
  req.path = view(base, hdr.path.start, hdr.path.len)
  req.httpVersion = view(base, hdr.httpVersion.start, hdr.httpVersion.len)
  req.headers = rawHttp1Headers(
    view(base, hdr.headers.start, hdr.headers.len), hdr.headerCount, hdr.lineLengths)
  req.body = view(base, bodyStart, bodyLen)
  bindConnection(req, stream, reader, config, remoteAddr)

proc fillTo(reader: BufferedReader, needed, timeoutMs: int): CpsFuture[bool] {.cps.} =
  while reader.available < needed:
    try:
      let filled = await applyReadTimeout(reader.fillBuffer(), timeoutMs)
      if not filled:
        return false
    except CatchableError:
      raise
  return true

proc findBufferedCrlf(reader: BufferedReader, start: int): int {.inline.} =
  view(reader.bufferData(), reader.available).find("\r\n", start)

proc parseHexChunkSize(value: ByteView, parsed: var int): bool =
  var first = 0
  var last = value.len
  while first < last and value[first] in {' ', '\t'}: inc first
  while last > first and value[last - 1] in {' ', '\t'}: dec last
  let semi = value.find(';', first)
  if semi >= 0 and semi < last: last = semi
  if first >= last: return false
  var n: uint64 = 0
  for i in first ..< last:
    let ch = value[i]
    var digit: uint64
    if ch in {'0' .. '9'}: digit = uint64(ord(ch) - ord('0'))
    elif ch in {'a' .. 'f'}: digit = uint64(ord(ch) - ord('a') + 10)
    elif ch in {'A' .. 'F'}: digit = uint64(ord(ch) - ord('A') + 10)
    else: return false
    if n > (uint64(high(int)) shr 4): return false
    n = (n shl 4) or digit
  parsed = int(n)
  true

proc fillFixedBody(reader: BufferedReader, required: int,
                   waiting: var CpsFuture[bool]): bool =
  # True means the complete message is buffered. Otherwise return EOF
  # with an empty slot or transfer the exact first deferred/failed fill.
  assert waiting == nil
  while reader.available < required:
    var fill: CpsFuture[bool]
    when declared(fillAfterPoll) and declared(takeFillError):
      case reader.pollFillBuffer()
      of bfpData: continue
      of bfpEof: return false
      of bfpError:
        waiting = failedFuture[bool](reader.takeFillError())
        return false
      of bfpWouldBlock, bfpUnsupported:
        fill = reader.fillAfterPoll()
    else:
      fill = reader.fillBuffer()
    if not fill.finished or fill.hasError:
      waiting = move(fill)
      return false
    if not fill.read(): return false
  true

proc parseRequestResultWithBody(stream: AsyncStream, reader: BufferedReader,
                                config: HttpServerConfig,
                                remoteAddr: string,
                                hdr: HeaderParseResult,
                                firstFill: CpsFuture[bool] = nil): CpsFuture[ParseRequestResult] {.cps.} =
  ## Buffer the complete message once, then expose fields and body as views.
  ## Chunk framing is removed in place; no body strings or part sequences exist.
  if hdr.hasChunkedTransfer and hdr.sawContentLength:
    return ParseRequestResult(statusCode: 400, errBody: "Bad Request")

  if hdr.hasExpect100Continue:
    try:
      await stream.write("HTTP/1.1 100 Continue\r\n\r\n")
    except CatchableError:
      return ParseRequestResult(closeConn: true)

  var requestBytes = hdr.requestBytes
  var bodyLen = 0
  let bodyStart = hdr.requestBytes

  if hdr.hasChunkedTransfer:
    var source = bodyStart
    var destination = bodyStart
    var headerCount = hdr.headerCount
    var trailerBytes = 0
    while true:
      var lineEnd = reader.findBufferedCrlf(source)
      while lineEnd < 0:
        let chunkScan = max(source, reader.available - 1)
        try:
          let filled = await reader.fillTo(reader.available + 1, config.readTimeoutMs)
          if not filled:
            return ParseRequestResult(closeConn: true)
        except TimeoutError:
          return ParseRequestResult(statusCode: 408, errBody: "Request Timeout")
        except CatchableError:
          return ParseRequestResult(closeConn: true)
        lineEnd = reader.findBufferedCrlf(chunkScan)

      var chunkSize = 0
      let base = reader.bufferData()
      if not parseHexChunkSize(view(base, source, lineEnd - source), chunkSize):
        return ParseRequestResult(statusCode: 400, errBody: "Bad Request")
      source = lineEnd + 2

      if chunkSize == 0:
        while true:
          lineEnd = reader.findBufferedCrlf(source)
          while lineEnd < 0:
            let trailerScan = max(source, reader.available - 1)
            try:
              let filled = await reader.fillTo(reader.available + 1, config.readTimeoutMs)
              if not filled:
                return ParseRequestResult(closeConn: true)
            except TimeoutError:
              return ParseRequestResult(statusCode: 408, errBody: "Request Timeout")
            except CatchableError:
              return ParseRequestResult(closeConn: true)
            lineEnd = reader.findBufferedCrlf(trailerScan)
          if lineEnd == source:
            source += 2
            break
          let lineLen = lineEnd - source
          if parseHttp1Field(view(reader.bufferData(), source, lineLen)) == h1hInvalid:
            return ParseRequestResult(statusCode: 400, errBody: "Bad Request")
          inc headerCount
          trailerBytes += lineLen
          if (config.maxHeaderCount > 0 and headerCount > config.maxHeaderCount) or
              (config.maxHeaderLineSize > 0 and lineLen > config.maxHeaderLineSize) or
              (config.maxHeaderBytes > 0 and trailerBytes > config.maxHeaderBytes):
            return ParseRequestResult(statusCode: 431, errBody: "Request Header Fields Too Large")
          source = lineEnd + 2
        requestBytes = source
        break

      if chunkSize > high(int) - source - 2 or
          (config.maxRequestBodySize > 0 and chunkSize > config.maxRequestBodySize - bodyLen):
        return ParseRequestResult(statusCode: 413, errBody: "Payload Too Large")
      let chunkEnd = source + chunkSize + 2
      if reader.available < chunkEnd:
        try:
          let filled = await reader.fillTo(chunkEnd, config.readTimeoutMs)
          if not filled:
            return ParseRequestResult(closeConn: true)
        except TimeoutError:
          return ParseRequestResult(statusCode: 408, errBody: "Request Timeout")
        except CatchableError:
          return ParseRequestResult(closeConn: true)
      let current = reader.bufferData()
      if current[source + chunkSize] != '\r' or current[source + chunkSize + 1] != '\n':
        return ParseRequestResult(statusCode: 400, errBody: "Bad Request")
      if chunkSize > 0:
        moveMem(addr current[destination], addr current[source], chunkSize)
      destination += chunkSize
      bodyLen += chunkSize
      source = chunkEnd
  else:
    bodyLen = hdr.parsedContentLength
    requestBytes += bodyLen
    try:
      # Resume the exact fill registered by the synchronous parser. A
      # second read would compete with it for the same socket bytes.
      if firstFill != nil:
        let received = await applyReadTimeout(firstFill, config.readTimeoutMs)
        if not received:
          return ParseRequestResult(closeConn: true)
      while reader.available < requestBytes:
        var bodyWait: CpsFuture[bool] = nil
        if reader.fillFixedBody(requestBytes, bodyWait): break
        if bodyWait == nil: return ParseRequestResult(closeConn: true)
        let filled = await applyReadTimeout(bodyWait, config.readTimeoutMs)
        if not filled:
          return ParseRequestResult(closeConn: true)
    except TimeoutError:
      return ParseRequestResult(statusCode: 408, errBody: "Request Timeout")
    except CatchableError:
      return ParseRequestResult(closeConn: true)

  var req: HttpRequest
  initBorrowedRequest(req, stream, reader, config, remoteAddr, hdr, bodyStart, bodyLen)
  return ParseRequestResult(
    ok: true, req: req, reply: responsePolicy(hdr, view(reader.bufferData(), hdr.requestBytes)),
    requestBytes: requestBytes)

# Only syntax codes are shared. All offsets, flags, lengths, policies
# and input bytes belong to their original request or connection.
const PlanCount = 4
type HeaderPlans = object
  codes: array[PlanCount, array[MaxLayoutBytes, uint8]]
  tickets: array[PlanCount, uint64]
  sizes: array[PlanCount, uint16]

static: doAssert MaxLayoutBytes <= int(high(uint16))

var
  localPlans {.threadvar.}: HeaderPlans
  localNext {.threadvar.}: uint64
  localLimit {.threadvar.}: uint64
  reservedPlans: Atomic[uint64]

proc nextPlanTicket(): uint64 =
  # Reserve a range only when building plans. A parked connection may
  # migrate or outlive a worker. Tickets never repeat across workers.
  const Reserve = 4096'u64
  if localNext == localLimit:
    var prior = reservedPlans.load(moRelaxed)
    while true:
      if prior > high(uint64) - Reserve: return 0
      let limit = prior + Reserve
      if reservedPlans.compareExchange(prior, limit, moRelaxed, moRelaxed):
        localNext = prior
        localLimit = limit
        break
  inc localNext
  localNext

proc planFor(layout: var RequestLayout, size: int): uint64 {.noinline.} =
  for i in 0 ..< PlanCount:
    if int(localPlans.sizes[i]) == size and
        equalMem(addr localPlans.codes[i][0], addr layout.pattern[0], size):
      return localPlans.tickets[i]
  let ticket = nextPlanTicket()
  if ticket == 0: return 0
  let slot = int(ticket mod PlanCount.uint64)
  localPlans.tickets[slot] = 0
  localPlans.sizes[slot] = 0
  copyMem(addr localPlans.codes[slot][0], addr layout.pattern[0], size)
  localPlans.sizes[slot] = uint16(size)
  localPlans.tickets[slot] = ticket
  ticket

proc remember(layout: var RequestLayout, hdr: HeaderParseResult, data: ByteView) =
  # Avoid constructing a layout for the first message or on every change
  # in header size. A complete validated header can precede a split body.
  layout.size = 0
  let size = hdr.requestBytes
  if size notin LayoutBlock .. MaxLayoutBytes or
      hdr.hasChunkedTransfer or hdr.hasExpect100Continue: return
  if int(layout.seen) != size:
    layout.seen = uint16(size)
    return
  # Require two fresh samples before rebuilding a mismatched layout.
  layout.seen = 0
  # Invalidate every field slot before the first full-layout store.
  # A partially built layout may still fall back to individual names.
  layout.nameCount = 0
  layout.resume = 0

  template fixed(first, stop: int) =
    if stop > first:
      copyMem(addr layout.pattern[first], addr data.data[first], stop - first)
  template variable(first, stop: int, low: char) =
    for j in first ..< stop:
      layout.pattern[j] = 0x80'u8 or uint8(low)

  # The source contains only validated syntax. Draw the final delimiter
  # explicitly because data excludes the last CRLF pair and empty line.
  fixed(0, hdr.path.start)
  let afterPath = hdr.path.start + hdr.path.len
  variable(hdr.path.start, afterPath, '!')
  fixed(afterPath, min(data.len, hdr.headers.start))
  var start = hdr.headers.start
  var lengthSeen = false
  layout.digits = 0
  for i in 0 ..< hdr.headerCount:
    # Only the first few lengths fit inline in HttpHeadersView.
    # Derive any further boundaries once from the already parsed block.
    var stop: int
    if i < hdr.lineLengths.len and hdr.lineLengths[i] != 0:
      stop = start + int(hdr.lineLengths[i])
    elif i + 1 == hdr.headerCount:
      stop = data.len
    else:
      stop = data.find("\r\n", start)
      if stop < 0: return
    let line = view(data.data, start, stop - start)
    let colon = line.find(':')
    if colon < 1: return
    let name = view(line.data, colon)
    let value = start + colon + 1
    fixed(start, value)
    case classifySpecialHeader(name)
    of h1hOther:
      variable(value, stop, ' ')
    of h1hHost:
      # Host must contain at least one non-whitespace byte.
      variable(value, stop, ' ')
      var pos = value
      while pos < stop and data[pos] in {' ', '\t'}: inc pos
      if pos == stop: return
      variable(pos, pos + 1, '!')
    of h1hContentLength:
      # Keep whitespace and repeated fields byte-exact. With one
      # nonempty body we can parse the decimal value afresh, including
      # leading zeros. Delimiters and digit positions remain fixed.
      fixed(value, stop)
      if not lengthSeen and hdr.parsedContentLength > 0:
        var first = value
        var last = stop
        while first < last and data[first] in {' ', '\t'}: inc first
        while last > first and data[last - 1] in {' ', '\t'}: dec last
        layout.lengthStart = uint16(first)
        layout.digits = uint16(last - first)
      else:
        layout.digits = 0
      lengthSeen = true
    of h1hConnection:
      # Preserve the flags only for identical, recognised directives.
      # Never record an arbitrary list of hop-by-hop field names.
      for token in headerTokens(view(data.data, value, stop - value)):
        if not matchesLiteral(token, "keep-alive") and
            not matchesLiteral(token, "close"): return
      fixed(value, stop)
    else: return
    if stop < data.len: fixed(stop, stop + 2)
    start = stop + 2
  if layout.digits > 0:
    let first = int(layout.lengthStart)
    variable(first, first + int(layout.digits), '0')
  for i in 0 ..< 4:
    layout.pattern[data.len + i] = uint8("\r\n\r\n"[i])
  layout.lineLengths = hdr.lineLengths
  layout.count = uint16(hdr.headerCount)
  layout.pathStart = uint16(hdr.path.start)
  layout.pathLen = uint16(hdr.path.len)
  # The method, HTTP version and Connection fields match byte for byte.
  layout.reply = responsePolicy(hdr, data)
  layout.bodyLen = hdr.parsedContentLength
  layout.ticket = layout.planFor(size)
  layout.size = uint16(size)

proc validLayout(layout: ptr RequestLayout, data: ptr UncheckedArray[char],
                 count: int): bool {.inline.} =
  # No pointer into another thread survives a parser call. A changed
  # worker, replacement or exhausted ticket counter uses the private
  # layout. Matching a ticket selects only which bounds to check.
  let ticket = layout.ticket
  let slot = int(ticket mod PlanCount.uint64)
  let pattern =
    if ticket != 0 and localPlans.tickets[slot] == ticket:
      addr localPlans.codes[slot]
    else:
      unsafeAddr layout.pattern
  template mismatch(i: int): uint8 =
    block:
      let code = pattern[][i]
      let low = code and 0x7f'u8
      let upper = min(code, uint8('~'))
      let x = uint8(data[i])
      (x - low) or (upper - x)
  # Cover the full header with two equal spans. Each is the rounded-up
  # half, so they can overlap but neither extends beyond the delimiter.
  # Layouts shorter than one block are never admitted by remember.
  const pair = 2 * LayoutBlock
  static: doAssert (pair and (pair - 1)) == 0
  let width = ((count + pair - 1) shr 1) and not (LayoutBlock - 1)
  let second = count - width
  assert second >= 0 and second <= width
  var left, right = 0'u8
  var i = 0
  while i != width:
    left = max(left, mismatch(i))
    right = max(right, mismatch(second + i))
    inc i
  (left or right) < 0x80'u8

proc populate(parsed: ptr ParseRequestResult, stream: AsyncStream, reader: BufferedReader,
              config: HttpServerConfig, remoteAddr: string, hdr: HeaderParseResult) {.inline.} =
  let bodyLen = hdr.parsedContentLength
  parsed.mappedGeneration = 0
  parsed.mappedReader = nil
  initBorrowedRequest(parsed.req, stream, reader, config, remoteAddr, hdr,
                      hdr.requestBytes, bodyLen)
  parsed.reply = responsePolicy(hdr, view(reader.bufferData(), hdr.requestBytes))
  parsed.requestBytes = hdr.requestBytes + bodyLen
  parsed.ok = true

proc mapRequestLayout(layout: ptr RequestLayout, parsed: ptr ParseRequestResult,
                      stream: AsyncStream, reader: BufferedReader, config: HttpServerConfig,
                      remoteAddr: string, n, length: int, generation: uint64): bool {.noinline.} =
  # Every byte has just been checked against the current layout. Only
  # the positions can be reused. A full or pending parse invalidates
  # the association. New storage or a pipeline offset requires
  # rebuilding the views even if the request has the same shape.
  let base = reader.bufferData()
  template req: untyped = parsed.req
  if generation == 0 or parsed.mappedGeneration != generation or req.reader != reader:
    let pathStart = int(layout.pathStart)
    let pathLen = int(layout.pathLen)
    let version = pathStart + pathLen + 1
    let first = version + "HTTP/1.1\r\n".len
    req.meth = view(base, pathStart - 1)
    req.path = view(base, pathStart, pathLen)
    req.httpVersion = view(base, version, "HTTP/1.1".len)
    req.headers = rawHttp1Headers(view(base, first, n - 4 - first),
        int(layout.count), layout.lineLengths)
    bindConnection(req, stream, reader, config, remoteAddr)
    parsed.reply = layout.reply
    parsed.mappedGeneration = generation
    parsed.mappedReader = req.reader
  req.body = view(base, n, length)
  parsed.requestBytes = n + length
  if generation != 0:
    req.retainReplyInput(view(base, parsed.requestBytes))
  parsed.ok = true
  true

proc completeMappedBody(pending: var CpsFuture[ParseRequestResult],
                        layout: ptr RequestLayout, parsed: ptr ParseRequestResult,
                        stream: AsyncStream, reader: BufferedReader,
                        config: HttpServerConfig, remoteAddr: string,
                        n, length: int) {.noinline.} =
  # Header bytes and length have passed all layout and limit checks.
  # A fill can compact or grow the buffer. Do not retain any byte views.
  var waiting: CpsFuture[bool]
  if reader.fillFixedBody(n + length, waiting):
    let generation = when declared(startGeneration): reader.startGeneration() else: 0'u64
    discard mapRequestLayout(layout, parsed, stream, reader, config,
                             remoteAddr, n, length, generation)
  elif waiting == nil:
    parsed[] = ParseRequestResult(closeConn: true)
  else:
    # Only offsets and validated semantics cross a real suspension.
    # No pointer into the layout or the previous generation escapes.
    # The existing body continuation only needs the effective close
    # decision when it reconstructs responsePolicy after its final fill.
    let pathStart = int(layout.pathStart)
    let pathLen = int(layout.pathLen)
    let version = pathStart + pathLen + 1
    let first = version + "HTTP/1.1\r\n".len
    let hdr = HeaderParseResult(ok: true, requestBytes: n,
      lineLengths: layout.lineLengths, headerCount: int(layout.count),
      meth: ByteRange(start: 0, len: pathStart - 1),
      path: ByteRange(start: pathStart, len: pathLen),
      httpVersion: ByteRange(start: version, len: "HTTP/1.1".len),
      headers: ByteRange(start: first, len: n - 4 - first),
      hasConnectionClose: layout.reply.close,
      hasConnectionKeepAlive: not layout.reply.close,
      sawContentLength: true, parsedContentLength: length)
    pending = parseRequestResultWithBody(stream, reader, config, remoteAddr, hdr, waiting)

proc tryLayout(pending: var CpsFuture[ParseRequestResult],
               layout: ptr RequestLayout, parsed: ptr ParseRequestResult,
               stream: AsyncStream, reader: BufferedReader, config: HttpServerConfig,
               remoteAddr: string, reusedBytes: ptr int = nil): bool {.inline.} =
  if layout == nil or layout.size == 0: return false
  let n = int(layout.size)
  if reader.available < n: return false
  if not validLayout(layout, reader.bufferData(), n): return false
  var length = layout.bodyLen
  if layout.digits > 0:
    let field = view(reader.bufferData(), int(layout.lengthStart), int(layout.digits))
    if not parseContentLengthValue(field, length): return false
    if config.maxRequestBodySize > 0 and length > config.maxRequestBodySize: return false
  if length > reader.available - n:
    # Preserve the full parser's ordinary status for an unrepresentable
    # aggregate and never ask for more input before checking that bound.
    if length > high(int) - n: return false
    completeMappedBody(pending, layout, parsed, stream, reader, config,
                       remoteAddr, n, length)
    return true
  let generation = when declared(startGeneration): reader.startGeneration() else: 0'u64
  if generation != 0 and parsed.mappedGeneration == generation and
      parsed.mappedReader == reader and parsed.requestBytes == n + length:
    assert parsed.req.reader == reader
    # The validated layout, current storage and body extent all agree.
    # Only an inline driver can carry this result into the same turn.
    if reusedBytes != nil: reusedBytes[] = n + length
    parsed.ok = true
    return true
  mapRequestLayout(layout, parsed, stream, reader, config, remoteAddr, n, length, generation)

proc processHeaderBlockPoll(headerBlock: ByteView, config: HttpServerConfig,
                            stream: AsyncStream, reader: BufferedReader,
                            remoteAddr: string,
                            parsed: ptr ParseRequestResult,
                            lines: ptr HeaderLines = nil,
                            layout: ptr RequestLayout = nil): CpsFuture[ParseRequestResult] =
  ## Process a complete header block into a ParseRequestResult.
  ## Returns nil when the complete request is available synchronously.
  ## Otherwise the returned future drives the remaining I/O.
  if headerBlock.len == 0:
    parsed[] = ParseRequestResult(closeConn: true)
    return nil

  let names = if layout != nil and layout.size == 0: layout else: nil
  if names != nil:
    if names.resume > 0:
      dec names.resume
    else:
      for i in int(names.nameCount) ..< SavedNames: names.pattern[i] = 0
      names.nameCount = uint8(SavedNames)
  let hdr = parseHeaderBlock(headerBlock, config, lines, names)
  if not hdr.ok:
    if hdr.statusCode == 0:
      parsed[] = ParseRequestResult(closeConn: true)
    else:
      parsed[] = ParseRequestResult(statusCode: hdr.statusCode, errBody: hdr.errBody)
    return nil

  # Validate the fixed size before reading more or acknowledging Expect.
  # Offsets in hdr survive buffer growth. Construct views only after the
  # last fill, including when a subsequent request is already buffered.
  let bodyLen = hdr.parsedContentLength
  if not hdr.hasChunkedTransfer and
      (bodyLen > high(int) - hdr.requestBytes or
       (config.maxRequestBodySize > 0 and bodyLen > config.maxRequestBodySize)):
    parsed[] = ParseRequestResult(statusCode: 413, errBody: "Payload Too Large")
    return nil
  if hdr.hasChunkedTransfer or hdr.hasExpect100Continue:
    return parseRequestResultWithBody(stream, reader, config, remoteAddr, hdr)

  if layout != nil:
    layout[].remember(hdr, headerBlock)
  let required = hdr.requestBytes + bodyLen
  if reader.available < required:
    var waiting: CpsFuture[bool]
    if not reader.fillFixedBody(required, waiting):
      if waiting != nil:
        return parseRequestResultWithBody(stream, reader, config, remoteAddr, hdr, waiting)
      parsed[] = ParseRequestResult(closeConn: true)
      return nil

  # Populate the caller's slot after the last possible buffer growth.
  populate(parsed, stream, reader, config, remoteAddr, hdr)
  return nil

proc headerEndFrom(reader: BufferedReader, offset: int): int {.inline.} =
  when compiles(reader.searchHeaderEndOffset(offset)):
    reader.searchHeaderEndOffset(offset)
  else:
    # Compatibility with the 2.0.2 runtime.
    reader.searchHeaderEndOffset()

proc parseRequestPending(stream: AsyncStream, reader: BufferedReader,
                         config: HttpServerConfig,
                         remoteAddr: string,
                         initialFill: CpsFuture[bool] = nil): CpsFuture[ParseRequestResult] {.cps.} =
  let maxHeaderSize =
    if config.maxHeaderBytes > 0: config.maxHeaderBytes
    else: 65536
  if initialFill != nil:
    try:
      let filled = await applyReadTimeout(initialFill, config.readTimeoutMs)
      if not filled:
        return ParseRequestResult(closeConn: true)
    except TimeoutError:
      return ParseRequestResult(statusCode: 408, errBody: "Request Timeout")
    except CatchableError:
      return ParseRequestResult(closeConn: true)
  var scanFrom = 0
  while true:
    let headerEnd = reader.headerEndFrom(scanFrom)
    if headerEnd >= 0:
      var parsed: ParseRequestResult
      let headerBlock = view(reader.bufferData(), headerEnd)
      let bodyFut = processHeaderBlockPoll(
        headerBlock, config, stream, reader, remoteAddr, addr parsed)
      if bodyFut.isNil: return parsed
      return await bodyFut
    if reader.available > maxHeaderSize:
      return ParseRequestResult(
        statusCode: 431, errBody: "Request Header Fields Too Large")
    if reader.atEof():
      return ParseRequestResult(closeConn: true)
    # Only a three-byte suffix can begin a delimiter split across reads.
    # The relative offset survives compaction and buffer growth.
    scanFrom = max(0, reader.available - 3)
    try:
      let filled = await applyReadTimeout(reader.fillBuffer(), config.readTimeoutMs)
      if not filled:
        return ParseRequestResult(closeConn: true)
    except TimeoutError:
      return ParseRequestResult(statusCode: 408, errBody: "Request Timeout")
    except CatchableError:
      return ParseRequestResult(closeConn: true)

proc scanRequestHeader(pending: var CpsFuture[ParseRequestResult],
                       parsed: ptr ParseRequestResult, stream: AsyncStream,
                       reader: BufferedReader, config: HttpServerConfig,
                       remoteAddr: string, layout: ptr RequestLayout): bool {.noinline.} =
  # Reserve line offsets only when the complete header needs parsing.
  # A partial scan leaves the reader positioned for the next fill.
  var ends: HeaderLines
  let idx = reader.readHeaderLines(ends)
  if idx >= 0:
    let lines = if ends[0] >= 0: addr ends else: nil
    pending = processHeaderBlockPoll(
      view(reader.bufferData(), idx), config, stream, reader, remoteAddr, parsed, lines, layout)
    return true
  false

proc continueRequest(pending: var CpsFuture[ParseRequestResult],
                       parsed: ptr ParseRequestResult, stream: AsyncStream,
                       reader: BufferedReader, config: HttpServerConfig,
                       remoteAddr: string, filled = false,
                       layout: ptr RequestLayout = nil,
                       polled = false, first = bfpData) {.noinline.} =
  # The connection consumes bytes logically after parsing. The next fill
  # or compaction waits for the response, keeping all borrowed views valid.
  template parseAvailable(checked: bool = false) =
    if not checked and tryLayout(pending, layout, parsed, stream, reader, config, remoteAddr): return
    if scanRequestHeader(pending, parsed, stream, reader, config, remoteAddr, layout):
      return

  if not polled and reader.available > 0:
    parseAvailable()

  # A partial initial fill must go through the same size check as a
  # partial later fill before asking the stream for additional bytes.
  if polled or (not filled and not reader.atEof()):
    let state = if polled: first else: reader.pollFillBuffer()
    case state
    of bfpData:
      parseAvailable(polled)
    of bfpEof, bfpError:
      parsed[] = ParseRequestResult(closeConn: true)
      return
    of bfpWouldBlock:
      # The non-blocking read already established EAGAIN. Arm readiness
      # directly instead of repeating the same syscall in fillBuffer().
      when declared(fillAfterPoll):
        let fill = reader.fillAfterPoll()
      else:
        let fill = reader.waitFillBuffer()
      pending = parseRequestPending(stream, reader, config, remoteAddr, fill)
      return
    of bfpUnsupported:
      let fillFut = reader.fillBuffer()
      if fillFut.finished():
        if fillFut.hasError() or not fillFut.read():
          parsed[] = ParseRequestResult(closeConn: true)
          return
        parseAvailable()
      else:
        # Continue the read already registered by fillBuffer(). Starting
        # another pending fill would orphan the first future chain.
        pending = parseRequestPending(stream, reader, config, remoteAddr, fillFut)
        return

  # EOF with no data
  if reader.atEof():
    parsed[] = ParseRequestResult(closeConn: true)
    return

  pending = parseRequestPending(stream, reader, config, remoteAddr)

proc parseAfterPoll(pending: var CpsFuture[ParseRequestResult],
                    parsed: ptr ParseRequestResult, stream: AsyncStream,
                    reader: BufferedReader, config: HttpServerConfig,
                    remoteAddr: string, layout: ptr RequestLayout,
                    first: BufferFillPoll, reusedBytes: ptr int = nil) {.inline.} =
  if first == bfpData and tryLayout(pending, layout, parsed, stream, reader, config, remoteAddr, reusedBytes):
    return
  # The general parser consumes that exact result. Do not retry a blocked
  # read, repeat a layout miss, or bypass a partial header's size check.
  continueRequest(pending, parsed, stream, reader, config, remoteAddr,
                  false, layout, polled = true, first = first)

proc startParseRequest(pending: var CpsFuture[ParseRequestResult],
                       parsed: ptr ParseRequestResult, stream: AsyncStream,
                       reader: BufferedReader, config: HttpServerConfig,
                       remoteAddr: string, filled = false,
                       layout: ptr RequestLayout = nil) {.inline.} =
  # An immediate parse leaves the pending slot untouched. The driver owns
  # any operation installed there until it settles.
  assert pending == nil
  # Skip the full parser frame only when starting with an empty reader.
  # Buffered or previously supplied bytes have to be examined first.
  # On an empty reader pollFillBuffer handles EOF without a read.
  # Its EOF result goes straight to the same close path below.
  if filled or reader.available > 0:
    continueRequest(pending, parsed, stream, reader, config, remoteAddr, filled, layout)
    return
  let first = reader.pollFillBuffer()
  parseAfterPoll(pending, parsed, stream, reader, config, remoteAddr, layout, first)

proc parseRequestResult(stream: AsyncStream, reader: BufferedReader,
                        config: HttpServerConfig,
                        remoteAddr: string = ""): CpsFuture[ParseRequestResult] =
  ## Future-returning compatibility API used outside the connection driver.
  var parsed: ParseRequestResult
  startParseRequest(result, addr parsed, stream, reader, config, remoteAddr)
  if result.isNil:
    result = completedFuture(parsed)

proc parseRequest*(stream: AsyncStream, reader: BufferedReader,
                   config: HttpServerConfig,
                   remoteAddr: string = ""): CpsFuture[HttpRequest] {.cps.} =
  ## Parse an HTTP/1.1 request from the stream.
  let parsed = await parseRequestResult(stream, reader, config, remoteAddr)
  if parsed.ok:
    return parsed.req
  if parsed.statusCode != 0:
    raiseRequestError(parsed.statusCode, parsed.errBody)
  raise newException(streams.AsyncIoError, "Connection closed")

proc addInt(s: var string, n: int) {.inline.} =
  if n in 0 .. 9: s.add(char(ord('0') + n))
  elif n > 9: system.addInt(s, n)

proc addView(s: var string, value: ByteView) {.inline.} =
  let oldLen = s.len
  s.setLen(oldLen + value.len)
  if value.len > 0:
    copyMem(addr s[oldLen], value.data, value.len)

proc buildResponseHead(resp: HttpResponseBuilder, sendBody: bool,
                       bodyLengthHint: int, output: var string,
                       closeAfter: var bool, http10 = false): ByteView =
  ## Serialize the headers once and return the body permitted on the wire.
  ## Both contiguous responses and scatter/gather writes use this decision.
  output.setLen(0)
  if not validateResponseHeaders(resp.headers):
    closeAfter = true
    let body = "Internal Server Error"
    output.add "HTTP/1.1 500 Internal Server Error\r\nContent-Length: "
    output.addInt(body.len)
    output.add "\r\nConnection: close\r\n\r\n"
    if sendBody:
      output.add body
    return

  let noBody = statusProhibitsBody(resp.statusCode)
  let resetContentNoPayload = resp.statusCode == 205
  let representationLen =
    if bodyLengthHint >= 0: bodyLengthHint
    else: resp.body.len
  if sendBody and not noBody and not resetContentNoPayload:
    result = resp.body

  output.addStatusLine(resp.statusCode)

  # A request that forces close overrides every Connection field. Fold
  # this check into serialization without copying or editing the headers.
  let forceClose = closeAfter
  var sawConnection = false
  for (k, v) in resp.headers:
    if eqCaseInsensitive(k, "content-length") or eqCaseInsensitive(k, "transfer-encoding"):
      continue
    if eqCaseInsensitive(k, "connection"):
      if forceClose: continue
      sawConnection = true
      if headerHasToken(view(v), "close"): closeAfter = true
    output.add k
    output.add ": "
    output.add v
    output.add "\r\n"
  if forceClose:
    output.add "Connection: close\r\n"
  elif http10 and not sawConnection:
    output.add "Connection: keep-alive\r\n"
  output.addPayloadLength(noBody, resetContentNoPayload, representationLen)

proc buildResponseStringImpl(resp: HttpResponseBuilder,
                             sendBody: bool,
                             bodyLengthHint: int): string =
  result = newStringOfCap(256 + resp.body.len)
  var closeAfter = false
  let body = buildResponseHead(resp, sendBody, bodyLengthHint, result, closeAfter)
  result.addView(body)

proc buildResponseString*(resp: HttpResponseBuilder): string =
  ## Build the HTTP/1.1 response string from a response builder.
  buildResponseStringImpl(resp, sendBody = true, bodyLengthHint = -1)

proc writeResponse*(stream: AsyncStream, resp: HttpResponseBuilder,
                    sendBody: bool = true,
                    bodyLengthHint: int = -1): CpsVoidFuture =
  ## Write an HTTP/1.1 response to the stream.
  let respStr = buildResponseStringImpl(resp, sendBody, bodyLengthHint)
  stream.write(respStr)

proc headBodyLengthHint(resp: HttpResponseBuilder): int =
  ## For HEAD requests, extract Content-Length from headers if present
  ## (e.g. set by router HEAD auto-gen), else fall back to body length.
  for (key, value) in resp.headers:
    if eqCaseInsensitive(key, "content-length"):
      var parsed = 0
      if parseContentLengthValue(view(value), parsed): return parsed
      break
  resp.body.len

type
  ExchangePhase = enum
    readHead, dispatch, sendReply, finishReply, finishClose, nextRequest, done, sentClose,
    heldReply, heldClose
  ResponseHead = object
    bytes: string
    status, bodyLen: int
    http10, admitsBody: bool

proc formatMessage(output: var ResponseHead, resp: HttpResponseBuilder,
                   flags: ResponsePolicy, simple: bool,
                   phase: var ExchangePhase): ByteView {.noinline.} =
  var closeAfter = flags.close
  let isHead = flags.head
  let http10 = flags.http10
  let hint = if isHead: headBodyLengthHint(resp) else: -1
  result = buildResponseHead(resp, not isHead, hint, output.bytes, closeAfter, http10)
  output.status = if simple: resp.statusCode else: 0
  output.http10 = http10
  output.admitsBody = not statusProhibitsBody(resp.statusCode) and resp.statusCode != 205
  output.bodyLen = resp.body.len
  # Keep this decision through a partial write. Only a successful finish
  # authorizes an immediate close of the transport.
  phase = if closeAfter: finishClose else: finishReply

proc parseNextRequest(layout: var RequestLayout,
                      pending: var CpsFuture[ParseRequestResult],
                      stream: AsyncStream, reader: BufferedReader,
                      config: HttpServerConfig, filled: bool) {.inline.} =
  # Put all mutable slots first. A trailing var argument can force a
  # temporary copy of the configuration from this same continuation.
  startParseRequest(pending, addr layout.parsed, stream, reader, config, "",
    filled = filled, layout = addr layout)

proc initialReadWouldBlock(reader: BufferedReader, parsed: var ParseRequestResult): bool =
  # Data may already have arrived with the new connection. Only arm
  # readiness after actually observing that the read would block.
  case reader.pollFillBuffer()
  of bfpWouldBlock: true
  of bfpEof, bfpError:
    parsed.closeConn = true
    false
  of bfpData, bfpUnsupported: false

proc waitForNextRequest(stream: AsyncStream, timeoutMs: int): auto {.inline.} =
  when declared(tcp.waitReadableFrame):
    return TcpStream(stream).waitReadableFrame(timeoutMs)
  elif declared(tcp.waitReadable):
    return TcpStream(stream).waitReadable(timeoutMs)
  else:
    # Compatibility with the 2.0.2 runtime.
    let ready = stream.waitReadableProc(stream)
    if timeoutMs > 0: return withTimeout(ready, timeoutMs)
    return ready

# Bound the work on a connection when reads, handlers and writes
# can all complete immediately, leaving no natural scheduling point.
const
  MaxBufferedRequests = 32
  PipelineTargetNs = 150_000'i64

type PipelineTurn = object
  first: int64
  requests: int

proc startRequest(turn: var PipelineTurn, more: bool) {.inline.} =
  # Ordinary requests never read the clock. Start timing before invoking
  # the handler only when there are bytes for another request.
  if more:
    if turn.requests == 0: turn.first = getMonoTime().ticks
    inc turn.requests
  else:
    turn.requests = 0

proc timeToYield(turn: var PipelineTurn): bool {.inline.} =
  if turn.requests > 0 and
      (turn.requests >= MaxBufferedRequests or
       getMonoTime().ticks - turn.first >= PipelineTargetNs):
    turn.requests = 0
    return true

when declared(nextReactorTurn):
  template yieldPipeline(): untyped = nextReactorTurn()
else:
  proc yieldPipeline(): CpsVoidFuture =
    let ready = newCpsVoidFuture()
    getEventLoop().scheduleCallback(proc() = ready.complete())
    ready

proc callHandler(parsed: var ParseRequestResult, handler: var ConnectionHandler,
                 response: var CpsFuture[HttpResponseBuilder],
                 immediate: var HttpResponseBuilder, fixed: ptr Http1ReplyPolicy) {.inline.} =
  # Keep the borrowed request in its slot even when the response
  # and request are fields of the same continuation.
  startParsedHttp1(handler, parsed.req, immediate, response, fixed)

proc failedHandler(response: var CpsFuture[HttpResponseBuilder],
                   immediate: var HttpResponseBuilder, req: HttpRequest): bool =
  if req.context != nil and req.context.getOrDefault("ws_upgraded") == "1":
    return true
  response = nil
  immediate = newResponse(500, "Internal Server Error", @[("Connection", "close")])

proc finishMessage(response: var CpsFuture[HttpResponseBuilder],
                   value: var HttpResponseBuilder, direct: static bool) {.inline.} =
  if direct or response == nil:
    if value.resetBorrowed(): return
    retireFields(value.headers)
    when declared(recycleBody): value.recycleBody()
  else:
    when declared(releaseWritten): response.releaseWritten()
    response = nil
  reset(value)

type
  # An exchange is a single, address-stable value inside the driver's
  # closure. A ready read, a pending reply and the suspended connection
  # all keep that same owner alive. No pointer into it crosses an await.
  Exchange = object
    # From the transport through the current method and path, all common
    # decisions are consecutive. The bulk of the request, scratch pattern,
    # response formatting state and configuration follow that prefix.
    stream: AsyncStream
    reader: BufferedReader
    writing: CpsVoidFuture
    parsedFut: CpsFuture[ParseRequestResult]
    response: CpsFuture[HttpResponseBuilder]
    phase: ExchangePhase
    tcpTransport: bool
    turn: PipelineTurn
    handler: ConnectionHandler
    layout: RequestLayout
    output: ResponseHead
    immediate: HttpResponseBuilder
    config: HttpServerConfig
    peer: string
    failure: ref CatchableError
    when CanTransferResponse:
      waiter: Continuation
      resume: FrameResume

proc initExchange(x: var Exchange, stream: AsyncStream, config: HttpServerConfig,
                  handler: HttpHandler, remoteAddr: string) =
  let size = if config.initialReadBufferBytes > 0: config.initialReadBufferBytes
             else: 2048
  x.stream = stream
  x.reader = newBufferedReader(stream, size)
  x.config = config
  x.handler = connectionHandler(handler)
  x.peer = remoteAddr
  x.tcpTransport = stream of TcpStream
  x.output.bytes = newStringOfCap(256)

proc hasPriorRequest(x: var Exchange): bool {.inline.} =
  # A successful parse binds the reader before entering the handler.
  # A pending parse leaves the previous request in place until it settles.
  x.layout.parsed.req.reader != nil

proc canWait(x: var Exchange): bool {.inline.} =
  # TLS can already hold plaintext internally. Buffered input is also
  # immediately readable and goes through the pipelining budget instead.
  x.reader.available == 0 and not x.stream.closed and x.tcpTransport and
    x.stream.waitReadableProc != nil and
    (x.hasPriorRequest() or initialReadWouldBlock(x.reader, x.layout.parsed))

proc startMessage(x: var Exchange, filled = false) {.inline.} =
  # The initial probe can already have observed EOF or a read error.
  x.layout.parsed.ok = false
  if not x.layout.parsed.closeConn:
    parseNextRequest(x.layout, x.parsedFut, x.stream, x.reader, x.config, filled)

when declared(tryPollEmpty):
  proc startReadyMessage(x: var Exchange, reader: BufferedReader): int {.inline.} =
    # Only a live, empty reader can be parked. An alias can still supply
    # bytes or transfer storage before this delivery. A declined probe
    # leaves both the reader and the current message untouched.
    assert reader == x.reader and x.parsedFut == nil and not x.layout.parsed.closeConn
    var first: BufferFillPoll
    if unlikely(not reader.tryPollEmpty(first)):
      x.startMessage()
      return
    # The reader is stable for the connection. Invalidate the previous
    # result before parsing or dispatching anything from this new fill.
    # Form the mutable layout reference before borrowing the immutable
    # configuration. Passing addr x.layout after x.config makes Nim
    # snapshot the entire configuration on every ready read.
    let layout = addr x.layout
    layout.parsed.ok = false
    parseAfterPoll(x.parsedFut, addr layout.parsed, x.stream, reader,
                   x.config, "", layout, first, addr result)

proc startResponse(x: var Exchange, reusedBytes = 0): ExchangePhase {.inline.} =
  # A nonzero extent comes from the same invocation, before any user
  # code. All fallback and resumed parses use the complete result.
  if reusedBytes == 0 and not x.layout.parsed.ok: return done
  if reusedBytes == 0 and x.layout.parsed.mappedGeneration == 0:
    # The first parse and every awaited parse build fresh request views.
    # A mapped request already has the peer bound to this reader.
    if x.peer.len > 0: x.layout.parsed.req.remoteAddr = move(x.peer)
    x.layout.parsed.req.retainReplyInput(view(x.reader.bufferData(), x.layout.parsed.requestBytes))
  # Give this request the same pipeline budget without fetching
  # the reader and both of its offsets again after consumption.
  let consumed = if reusedBytes != 0: reusedBytes else: x.layout.parsed.requestBytes
  let more = x.reader.available > consumed
  x.reader.consumeBuffered(consumed)
  x.turn.startRequest(more)
  try:
    var target: ptr Http1ReplyPolicy
    when CanPackReply:
      # Only direct literal actions need to inspect the framing rules.
      assert x.layout.parsed.reply.prepared == nil
      if x.tcpTransport: target = addr x.layout.parsed.reply
    callHandler(x.layout.parsed, x.handler, x.response, x.immediate, target)
  except CatchableError:
    if failedHandler(x.response, x.immediate, x.layout.parsed.req): return done
  sendReply

proc writeStreamValue(x: var Exchange, body: ByteView) {.noinline.} =
  # Keep the generic future temporary off the direct TCP path. The exchange
  # owns both spans until the generic stream operation settles.
  x.writing = x.stream.writevBorrowed(addr x.output.bytes[0], x.output.bytes.len,
                                    body.data, body.len)

proc writeConnectionValue(x: var Exchange, resp: HttpResponseBuilder): ExchangePhase =
  if resp.control == rcHandled or resp.statusCode == 0:
    return done  # A streaming or upgraded handler already wrote to the socket.
  # The connection owns the head until its previous write settles. Always
  # take the current body, even if its length or the HEAD policy is unchanged.
  let simple = resp.headers.len == 0 and not x.layout.parsed.reply.close
  var body {.noinit.}: ByteView
  if simple and x.output.status == resp.statusCode and
      x.output.bodyLen == resp.body.len and x.output.http10 == x.layout.parsed.reply.http10:
    result = finishReply
    if x.output.admitsBody and not x.layout.parsed.reply.head:
      body = resp.body
    else:
      body.data = nil
      body.len = 0
  else:
    body = formatMessage(x.output, resp, x.layout.parsed.reply, simple, result)

  if x.tcpTransport:
    let client {.cursor.} = TcpStream(x.stream)
    when declared(tcp.startWritevBorrowed):
      client.startWritevBorrowed(x.output.bytes, body.data, body.len, x.writing)
      return
    elif declared(tcp.pollWritevBorrowed):
      x.writing = client.pollWritevBorrowed(x.output.bytes, body.data, body.len)
      return
  x.writeStreamValue(body)

proc sendValue(x: var Exchange, reply: HttpResponseBuilder): ExchangePhase {.inline.} =
  # Never try a fallback response after the transport has started a write.
  try:
    result = x.writeConnectionValue(reply)
  except CatchableError:
    result = done

when CanPackReply:
  proc sendFixed(x: var Exchange, message: ptr FixedHttp1Reply): ExchangePhase {.inline.} =
    assert x.tcpTransport and x.response == nil
    # The descriptor owns no request state. Consume it exactly once,
    # including on errors. The bytes are static even after suspension.
    x.layout.parsed.reply.prepared = nil
    let client {.cursor.} = TcpStream(x.stream)
    try:
      socket_stream.startPackedWrite(client, message.bytes.data, message.bytes.len,
                                     message.headLen, x.writing)
      # No builder or response owner was created for a complete write.
      # Pending writes take the usual hold and resume path.
      if x.writing == nil: return nextRequest
      return finishReply
    except CatchableError:
      return done

template sendImmediate(x: var Exchange): ExchangePhase =
  # Keep the existing dynamic writer directly in the driver's call site.
  when CanPackReply:
    block:
      let message = x.layout.parsed.reply.prepared
      if message == nil: x.sendValue(x.immediate)
      else: x.sendFixed(message)
  else:
    x.sendValue(x.immediate)

proc writeFuture(x: var Exchange, parked: static bool): ExchangePhase =
  # Both call sites know the result has settled. A failed result becomes
  # an error reply directly, without reraising a stored exception.
  if x.response.hasError:
    if failedHandler(x.response, x.immediate, x.layout.parsed.req): return done
    when parked:
      # Preserve the handoff to the continuation for a failed ready reply.
      return sendReply
    else:
      return x.sendValue(x.immediate)
  # The response stays in its slot through a deferred write.
  when declared(readBorrowed):
    let reply {.cursor.} = x.response.readBorrowed()
  else:
    let reply = x.response.read()
  x.sendValue(reply)

proc startWriting(x: var Exchange): ExchangePhase {.inline.} =
  if x.response == nil: return x.sendImmediate()
  x.writeFuture(false)

proc finishWriting(x: var Exchange, phase: ExchangePhase,
                   direct: static bool = false): ExchangePhase {.inline.} =
  assert phase in {finishReply, finishClose}
  finishMessage(x.response, x.immediate, direct)
  if phase == finishClose: return sentClose
  nextRequest

when CanDrive:
  type
    DriveRead = object
      # For the continuation only. The ready callback accesses the same
      # captured variable directly without another reference lookup.
      current: proc(): var Exchange {.closure.}
      when CanScopeRead:
        input: socket_stream.ScopedReadDriver
      elif declared(tcp.driveReadableSignal):
        input: tcp.SignalReadDriver
      else:
        input: proc(stopped: proc(): bool {.closure.}): bool {.closure.}
      keep: proc() {.closure.}
      when CanTransferResponse:
        ready: proc() {.closure.}

  when CanTransferResponse:
    proc armResponse(ctx: DriveRead, frame: Continuation,
                     resume: FrameResume): CpsVoidFuture {.nimcall.} =
      let x = addr ctx.current()
      assert x.waiter == nil and x.resume == nil
      x.waiter = frame
      x.resume = resume
      # A parked read already registered a callback to hold the input.
      # This new callback keeps the same owner through response delivery.
      # A shared or already completed future uses normal registration.
      if not x.response.replaceLocalCallback(ctx.keep, ctx.ready):
        x.response.addCallback(ctx.ready)

    proc awaitResponse(drive: DriveRead): FrameWait[DriveRead] =
      FrameWait[DriveRead](context: drive, arm: armResponse)
  else:
    template awaitResponse(drive: DriveRead): untyped = drive.current().response

  proc holdWrite(x: var Exchange, phase: ExchangePhase,
                 keepInput: proc() {.closure.}): ExchangePhase =
    if x.writing.finished: return phase
    x.writing.addCallback(keepInput)
    # Only a local write with this exact registration can transfer it.
    # A later promotion still declines in armWrite without losing the hold.
    when CanTransferWrite:
      if x.writing.isLocalFast:
        if phase == finishReply: return heldReply
        if phase == finishClose: return heldClose
    phase

  template service(x, probeSource, keepInput, interrupted: untyped): bool =
    # Publish only the phase needed on return. Keep entry and exit
    # cancellation outside the HTTP error handler. Neither an exception
    # nor a pending write may rearm a socket.
    block:
      var again = false
      try:
        block choosePhase:
          template finishAt(nextPhase: untyped) =
            x.phase = nextPhase
            break choosePhase
          when declared(tryPollEmpty):
            let knownBytes = x.startReadyMessage(probeSource)
          else:
            const knownBytes = 0
            x.startMessage()
          if x.parsedFut != nil or interrupted(): finishAt(dispatch)
          let responsePhase = x.startResponse(knownBytes)
          template submitReply(direct: static bool) =
            if responsePhase == done or interrupted(): finishAt(responsePhase)
            let writePhase =
              when direct: x.sendImmediate()
              else: x.writeFuture(true)
            if x.writing != nil:
              finishAt(x.holdWrite(writePhase, keepInput))
            if writePhase notin {finishReply, finishClose}: finishAt(writePhase)
            finishAt(x.finishWriting(writePhase, direct))
          if x.response == nil:
            submitReply(true)
          elif not x.response.finished:
            x.response.addCallback(keepInput)
            finishAt(responsePhase)
          else:
            submitReply(false)
        # Both runtime drivers recheck the live stream, hook, stop
        # and reactor before renewing interest on this socket.
        again = x.phase == nextRequest and x.reader.available == 0
      except CatchableError as err:
        x.failure = err
      again

  proc driveInput(stream: AsyncStream, config: HttpServerConfig, handler: HttpHandler,
                  remoteAddr: string): DriveRead =
    var x: Exchange
    x.initExchange(stream, config, handler, remoteAddr)
    proc current(): var Exchange = x
    result.current = current
    # Cancellation can reach the connection before its frame attaches to a
    # pending operation. The keepalive owns the input and both reply slots.
    proc keepInput() = discard x.stream
    result.keep = keepInput
    when CanTransferResponse:
      proc exchangeReady() =
        # A resumed continuation may synchronously enter the next request.
        # Release its slot before running it and never touch it afterwards.
        let waiter = move(x.waiter)
        let resume = x.resume
        x.resume = nil
        when CanTransferWrite:
          if x.writing != nil:
            # Successful void waits can convey a permit from a custom
            # stream. Preserve the same handoff as an ordinary await.
            let error = x.writing.getError()
            if error == nil: preparePermitResume(waiter, x.writing)
            resume(waiter, error)
            return
        resume(waiter, x.response.getError())
      result.ready = exchangeReady
    when CanScopeRead:
      template step(input, interrupted: untyped): bool =
        service(x, x.reader, keepInput, interrupted)
      result.input = socket_stream.scopedReadDriver(step)
    elif declared(tcp.driveReadableSignal):
      result.input = proc(signal: tcp.FrameSignal): bool =
        when declared(defineStopCheck):
          defineStopCheck(interrupted, signal)
        else:
          template interrupted(): bool = signal.stopped
        service(x, x.reader, keepInput, interrupted)
    else:
      result.input = proc(stopped: proc(): bool {.closure.}): bool =
        service(x, x.reader, keepInput, stopped)

else:
  type DriveRead = object
    current: proc(): var Exchange {.closure.}
    keep: proc() {.closure.}
  template awaitResponse(drive: DriveRead): untyped = drive.current().response
  proc driveInput(stream: AsyncStream, config: HttpServerConfig, handler: HttpHandler,
                  remoteAddr: string): DriveRead =
    var x: Exchange
    x.initExchange(stream, config, handler, remoteAddr)
    result.current = proc(): var Exchange = x
    result.keep = proc() = discard x.stream

when CanTransferWrite:
  proc armWrite(ctx: DriveRead, frame: Continuation,
                resume: FrameResume): CpsVoidFuture {.nimcall.} =
    let x = addr ctx.current()
    assert x.waiter == nil and x.resume == nil
    # The parked read has already registered a callback to hold both
    # spans through completion. On this owner, transfer it in place.
    # Completed, shared and independently initiated writes fall back to
    # an ordinary await. A failed transfer changes neither callback.
    if not x.writing.replaceLocalCallback(ctx.keep, ctx.ready):
      return x.writing
    x.waiter = frame
    x.resume = resume

  proc awaitWrite(drive: DriveRead): FrameWait[DriveRead] =
    FrameWait[DriveRead](context: drive, arm: armWrite)
else:
  template awaitWrite(drive: DriveRead): untyped = drive.current().writing

# Borrow the driver's exchange only for a synchronous phase. A suspension
# retains the owning closures in the frame and looks up the exchange again
# when the frame resumes. None of these helpers can itself suspend.
proc beginTurn(x: var Exchange): bool {.inline.} =
  x.phase = readHead
  x.turn.timeToYield()

proc readFailed(x: var Exchange, timeout: bool) =
  if timeout:
    x.layout.parsed = ParseRequestResult(statusCode: 408, errBody: "Request Timeout")
  x.phase = done

proc needsParser(x: var Exchange): bool =
  if x.failure != nil: raise x.failure
  if x.phase == readHead:
    # Only the initial probe in canWait can have filled the reader.
    # An armed read driver starts with no prefetched data.
    x.startMessage(not x.hasPriorRequest() and x.reader.available > 0)
    x.phase = dispatch
  if x.parsedFut == nil: return false
  if x.turn.requests > 0 and not x.parsedFut.finished: x.turn.requests = 0
  if x.hasPriorRequest(): x.peer = move(x.layout.parsed.req.remoteAddr)
  true

proc finishParse(x: var Exchange) =
  when declared(readBorrowed):
    x.layout.parsed = x.parsedFut.readBorrowed()
  else:
    x.layout.parsed = x.parsedFut.read()
  x.parsedFut = nil

proc dispatchFromFrame(x: var Exchange, drive: DriveRead): bool =
  if x.phase == dispatch:
    # The handler may cancel this task before returning a pending operation.
    # Protect the request before the next generated cancellation check.
    x.phase = x.startResponse()
    if x.response != nil and not x.response.finished:
      x.response.addCallback(drive.keep)
  x.response != nil and x.phase == sendReply

proc pendingResponse(x: var Exchange): bool {.inline.} =
  if x.response.finished: return false
  x.turn.requests = 0
  true

proc responseFailed(x: var Exchange) =
  if failedHandler(x.response, x.immediate, x.layout.parsed.req): x.phase = done

proc writeFromFrame(x: var Exchange, drive: DriveRead): bool =
  if x.phase == sendReply:
    x.phase = x.startWriting()
    # Protect both spans before the next cancellation check. A local
    # write may transfer this hold to its real waiter.
    if x.writing != nil:
      when CanDrive:
        x.phase = x.holdWrite(x.phase, drive.keep)
      else:
        if not x.writing.finished:
          x.writing.addCallback(drive.keep)
  x.writing != nil

proc takeWriteHold(x: var Exchange): bool {.inline.} =
  if x.turn.requests > 0 and not x.writing.finished: x.turn.requests = 0
  case x.phase
  of heldReply: x.phase = finishReply
  of heldClose: x.phase = finishClose
  else: return false
  true

proc endTurn(x: var Exchange): bool {.inline.} =
  if x.phase in {finishReply, finishClose}:
    x.phase = x.finishWriting(x.phase)
  x.phase in {done, sentClose}

proc sendParseError(x: var Exchange): CpsVoidFuture =
  let msg = addr x.layout.parsed
  writeResponse(x.stream,
    newResponse(msg.statusCode, view(msg.errBody), @[("Connection", "close")]))

proc readNext(stream: AsyncStream, timeoutMs: int, drive: DriveRead): auto {.inline.} =
  when CanScopeRead and declared(socket_stream.socketReadableBoundary):
    # canWait and each successful renewal guarantee an empty reader and a
    # finished response. Only explicitly enrolled streams can be handed off.
    socket_stream.socketReadableBoundary(TcpStream(stream), timeoutMs, drive.input)
  elif CanScopeRead:
    socket_stream.socketReadableScoped(TcpStream(stream), timeoutMs, drive.input)
  elif declared(tcp.driveReadableSignal):
    TcpStream(stream).driveReadableSignal(timeoutMs, drive.input)
  elif declared(tcp.driveReadableFrame):
    TcpStream(stream).driveReadableFrame(timeoutMs, drive.input)
  else:
    waitForNextRequest(stream, timeoutMs)

proc handleHttp1Connection*(stream: AsyncStream, config: HttpServerConfig,
                            handler: HttpHandler,
                            remoteAddr: string = ""): CpsVoidFuture {.cps.} =
  ## Handle an HTTP/1.1 connection: parse requests in a loop, call the
  ## handler, and write responses. Honors Connection: close.
  let drive = driveInput(stream, config, handler, remoteAddr)
  while true:
    if drive.current().beginTurn():
      await yieldPipeline()
    if drive.current().canWait():
      try:
        await readNext(stream, config.readTimeoutMs, drive)
      except TimeoutError:
        drive.current().readFailed(true)
      except CatchableError:
        drive.current().readFailed(false)

    if drive.current().needsParser():
      # The exchange owns the result until the single reader resumes.
      discard await drive.current().parsedFut
      drive.current().finishParse()
    if drive.current().dispatchFromFrame(drive):
      try:
        if drive.current().pendingResponse():
          await awaitResponse(drive)
      except CatchableError:
        drive.current().responseFailed()
    if drive.current().writeFromFrame(drive):
      try:
        if drive.current().takeWriteHold():
          await awaitWrite(drive)
        else:
          # Includes a ready ordinary write. The generated await claims
          # its permit and applies the same failure and cancellation guards.
          await drive.current().writing
        drive.current().writing = nil
      except CatchableError:
        drive.current().phase = done
    if drive.current().endTurn(): break

  if drive.current().layout.parsed.statusCode != 0:
    try:
      await drive.current().sendParseError()
    except CatchableError:
      discard
  if drive.current().phase == sentClose and stream of TcpStream:
    TcpStream(stream).closeImmediately()
  else:
    stream.close()

when declared(LeaseTcpGroup):
  type LeaseInput = ref object of RootObj
    drive: DriveRead
    entry: HttpHandler
    initialStorage: uint64

  proc resumeLease(client: TcpStream, drive: DriveRead): CpsVoidFuture {.cps.} =
    # The inline driver has already consumed the first read and published
    # its exact phase. Start there, including a partial parse or write.
    # The peer owns every outstanding operation through completion. Further
    # reads in this lease are only for bytes already in the pipeline.
    while true:
      if client.closed or client.leaseStopped(): return
      if drive.current().needsParser():
        discard await drive.current().parsedFut
        if client.closed or client.leaseStopped(): return
        drive.current().finishParse()
      if drive.current().dispatchFromFrame(drive):
        if client.closed or client.leaseStopped(): return
        try:
          if drive.current().pendingResponse():
            await awaitResponse(drive)
        except CatchableError:
          drive.current().responseFailed()
      if client.closed or client.leaseStopped(): return
      if drive.current().writeFromFrame(drive):
        try:
          if drive.current().takeWriteHold():
            await awaitWrite(drive)
          else:
            await drive.current().writing
          drive.current().writing = nil
        except CatchableError:
          drive.current().phase = done
      if client.closed or client.leaseStopped(): return
      if drive.current().endTurn(): break
      if drive.current().reader.available == 0:
        client.returnLease()
        return
      if drive.current().beginTurn():
        await yieldPipeline()

    if drive.current().layout.parsed.statusCode != 0:
      try:
        await drive.current().sendParseError()
      except CatchableError:
        discard
    if drive.current().phase == sentClose:
      client.closeImmediately()
    else:
      client.close()

  proc prepareLease(server: HttpServer, client: TcpStream, peerIp: string): LeaseInput =
    # Remove the spare before invoking application code. A nested callback
    # cannot reuse this exchange, even when it disables the service.
    if server.leaseSlot() != nil:
      result = LeaseInput(move(server.leaseSlot()))
    if result != nil and result.entry == server.handler and peerIp.len == 0 and
        result.drive.current().config == server.config:
      let x = addr result.drive.current()
      x.stream = client
      x.reader.stream = client
      return
    result = LeaseInput(entry: server.handler,
      drive: driveInput(client, server.config, server.handler, peerIp))
    result.initialStorage = result.drive.current().reader.startGeneration()

  proc recycleLease(server: HttpServer, spare: LeaseInput) =
    when declared(isUniqueRef):
      if server.idleWorker == nil or server.leaseSlot() != nil: return
      let x = addr spare.drive.current()
      assert x.phase == nextRequest and x.reader.available == 0
      assert x.writing == nil and x.response == nil and x.parsedFut == nil
      assert x.failure == nil
      # One unusually large request or response must not permanently
      # enlarge the worker's spare. A changed input generation means
      # the initial storage grew or was given to another operation.
      if x.reader.startGeneration() != spare.initialStorage: return
      when compiles(x.output.bytes.capacity):
        if x.output.bytes.capacity > 8 * 1024: return
      else:
        if x.output.bytes.len > 8 * 1024: return
      # Retain only the validated pattern, input storage, router and
      # formatting scratch. The packet, peer and request references belong
      # to this lease. An escaped reader must keep its own closed view.
      reset(x.layout.parsed)
      x.stream = nil
      if not isUniqueRef(x.reader) or x.reader.atEof(): return
      x.reader.stream = nil
      x.turn = default(PipelineTurn)
      server.leaseSlot() = spare

  proc startLeasedHttp1(server: HttpServer, client: TcpStream,
                        peerIp: string): CpsVoidFuture =
    # Normal leases enter the same parser, dispatch and send routine as an
    # owner read callback. A nil result means this entire visit ended here.
    template interrupted(): bool = client.closed or client.leaseStopped()
    if interrupted(): return
    let spare = server.prepareLease(client, peerIp)
    let x = addr spare.drive.current()
    let complete = service(x[], x.reader, spare.drive.keep, interrupted)
    if interrupted(): return
    if not complete:
      return resumeLease(client, spare.drive)
    client.returnLease()
    if peerIp.len == 0: server.recycleLease(spare)
