## HTTP/1.1 Server Implementation
##
## Parses HTTP/1.1 requests and writes responses over an AsyncStream.
## Supports keep-alive connections and chunked/fixed-length bodies.

import std/[monotimes, strutils, tables]
import cps/runtime
import cps/eventloop
import cps/transform
import cps/io/streams
import cps/io/tcp
import cps/io/buffered
import cps/io/timeouts
import ./types
import ./private/response_fields
import ./private/header_name
from ./router import startHttpHandler, ConnectionHandler, connectionHandler

type
  Http1RequestError = object of CatchableError
    statusCode: int

  ResponsePolicy = object
    close, http10, head: bool

  ParseRequestResult = object
    ok: bool
    req: HttpRequest
    statusCode: int
    errBody: string
    closeConn: bool
    reply: ResponsePolicy
    requestBytes: int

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
    if n > (high(int) - digit) div 10: return false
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

proc parseHttp1Field(line: ByteView, value: ptr ByteView = nil): Http1SpecialHeader {.inline.} =
  # Validate the entire value. Spaces and tabs are valid even before
  # trimming. Only the special request fields need a trimmed value here.
  # Trailers and extension fields need no additional scan or stored view.
  let colon = http1FieldNameLength(line)
  if colon == 0: return h1hInvalid
  var first = colon + 1
  var last = line.len
  # For a short value a complete block may include a few bytes of
  # the validated name. Every token byte and the colon are legal here.
  const BlockBytes = 16
  let start = if last < BlockBytes: first else: min(first, last - BlockBytes)
  if not isValidHeaderValue(view(line.data, start, last - start)): return h1hInvalid
  if value == nil: return h1hOther
  result = classifySpecialHeader(view(line.data, colon))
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

proc parseHeaderBlock(headerBlock: ByteView, config: HttpServerConfig,
                      lines: ptr HeaderLines): HeaderParseResult =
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
    case parseHttp1Field(view(headerBlock.data, pos, lineLen), addr val)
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
        let filled = await applyReadTimeout(reader.fillBuffer(), config.readTimeoutMs)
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

# Stable keep-alive connections often send the same field names in the
# same positions. Describe one validated layout with byte ranges. Names
# and protocol syntax must match exactly. Validate variable fields and
# the byte count for a variable body again on every message.
# A layout does not include any bytes from the body.
const
  MaxLayoutBytes = 512
  LayoutBlock = 16
type RequestLayout = object
  bodyLen: int
  seen, size, pathStart, pathLen, count, lengthStart, digits: uint16
  reply: ResponsePolicy
  lineLengths: Http1LineLengths
  pattern: array[MaxLayoutBytes, uint8]

proc remember(layout: var RequestLayout, hdr: HeaderParseResult, data: ByteView) =
  # Avoid constructing a layout for the first message or on every change
  # in header size. Only fully buffered messages may use the shortcut.
  layout.size = 0
  let size = hdr.requestBytes
  if size notin LayoutBlock .. MaxLayoutBytes or
      hdr.hasChunkedTransfer or hdr.hasExpect100Continue: return
  if int(layout.seen) != size:
    layout.seen = uint16(size)
    return
  # Require two fresh samples before rebuilding a mismatched layout.
  layout.seen = 0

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
  layout.size = uint16(size)

proc validLayout(layout: RequestLayout, data: ptr UncheckedArray[char],
                 count: int): bool {.inline.} =
  # Each fixed byte is its own upper and lower bound. The high bit
  # marks a variable field whose upper bound is the last printable
  # ASCII byte. Check both bounds before reusing a field offset.
  var mismatch = 0'u8
  template check(i: int) =
    let code = layout.pattern[i]
    let low = code and 0x7f'u8
    let upper = min(code, uint8('~'))
    let x = uint8(data[i])
    mismatch = mismatch or uint8(x < low) or uint8(x > upper)
  # Give the compiler complete blocks. The last may overlap the
  # previous one, but neither load can extend beyond the delimiter.
  let stop = count - count mod LayoutBlock
  for i in 0 ..< stop: check(i)
  if stop != count:
    for j in 0 ..< LayoutBlock: check(count - LayoutBlock + j)
  mismatch == 0

proc populate(parsed: ptr ParseRequestResult, stream: AsyncStream, reader: BufferedReader,
              config: HttpServerConfig, remoteAddr: string, hdr: HeaderParseResult) {.inline.} =
  let bodyLen = hdr.parsedContentLength
  initBorrowedRequest(parsed.req, stream, reader, config, remoteAddr, hdr,
                      hdr.requestBytes, bodyLen)
  parsed.reply = responsePolicy(hdr, view(reader.bufferData(), hdr.requestBytes))
  parsed.requestBytes = hdr.requestBytes + bodyLen
  parsed.ok = true

proc tryLayout(layout: ptr RequestLayout, parsed: ptr ParseRequestResult,
               stream: AsyncStream, reader: BufferedReader, config: HttpServerConfig,
               remoteAddr: string): bool {.inline.} =
  if layout == nil or layout.size == 0: return false
  let n = int(layout.size)
  if reader.available < n: return false
  if not validLayout(layout[], reader.bufferData(), n): return false
  var length = layout.bodyLen
  if layout.digits > 0:
    let field = view(reader.bufferData(), int(layout.lengthStart), int(layout.digits))
    if not parseContentLengthValue(field, length): return false
    if config.maxRequestBodySize > 0 and length > config.maxRequestBodySize: return false
  if length > reader.available - n: return false
  let pathStart = int(layout.pathStart)
  let pathLen = int(layout.pathLen)
  let version = pathStart + pathLen + 1
  let first = version + "HTTP/1.1\r\n".len
  let base = reader.bufferData()
  template req: untyped = parsed.req
  req.meth = view(base, pathStart - 1)
  req.path = view(base, pathStart, pathLen)
  req.httpVersion = view(base, version, "HTTP/1.1".len)
  req.headers = rawHttp1Headers(view(base, first, n - 4 - first),
      int(layout.count), layout.lineLengths)
  req.body = view(base, n, length)
  bindConnection(req, stream, reader, config, remoteAddr)
  parsed.reply = layout.reply
  parsed.requestBytes = n + length
  parsed.ok = true
  true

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

  let hdr = parseHeaderBlock(headerBlock, config, lines)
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
  while reader.available < required:
    let fill = reader.fillBuffer()
    if not fill.finished() or fill.hasError():
      return parseRequestResultWithBody(stream, reader, config, remoteAddr, hdr, fill)
    if not fill.read():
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

proc startParseRequest(pending: var CpsFuture[ParseRequestResult],
                       parsed: ptr ParseRequestResult, stream: AsyncStream,
                       reader: BufferedReader, config: HttpServerConfig,
                       remoteAddr: string, filled = false,
                       layout: ptr RequestLayout = nil) =
  # An immediate parse leaves the pending slot untouched. The driver owns
  # any operation installed there until it settles.
  assert pending == nil
  # The connection consumes bytes logically after parsing. The next fill
  # or compaction waits for the response, keeping all borrowed views valid.
  template parseAvailable() =
    if tryLayout(layout, parsed, stream, reader, config, remoteAddr): return
    var ends: HeaderLines
    let idx = reader.readHeaderLines(ends)
    if idx >= 0:
      let lines = if ends[0] >= 0: addr ends else: nil
      pending = processHeaderBlockPoll(
        view(reader.bufferData(), idx), config, stream, reader, remoteAddr, parsed, lines, layout)
      return

  if reader.available > 0:
    parseAvailable()

  # A partial initial fill must go through the same size check as a
  # partial later fill before asking the stream for additional bytes.
  if not filled and not reader.atEof():
    case reader.pollFillBuffer()
    of bfpData:
      parseAvailable()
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

proc statusProhibitsBody(statusCode: int): bool {.inline.} =
  (statusCode >= 100 and statusCode < 200) or statusCode == 204 or statusCode == 304

proc addInt(s: var string, n: int) {.inline.} =
  if n in 0 .. 9: s.add(char(ord('0') + n))
  elif n > 9: system.addInt(s, n)

proc addView(s: var string, value: ByteView) {.inline.} =
  let oldLen = s.len
  s.setLen(oldLen + value.len)
  if value.len > 0:
    copyMem(addr s[oldLen], value.data, value.len)

proc addStatusLine(s: var string, code: int) {.inline.} =
  ## Append uncommon status lines directly to the same header buffer.
  case code
  of 200: s.add "HTTP/1.1 200 OK\r\n"
  of 201: s.add "HTTP/1.1 201 Created\r\n"
  of 204: s.add "HTTP/1.1 204 No Content\r\n"
  of 301: s.add "HTTP/1.1 301 Moved Permanently\r\n"
  of 302: s.add "HTTP/1.1 302 Found\r\n"
  of 304: s.add "HTTP/1.1 304 Not Modified\r\n"
  of 400: s.add "HTTP/1.1 400 Bad Request\r\n"
  of 404: s.add "HTTP/1.1 404 Not Found\r\n"
  of 405: s.add "HTTP/1.1 405 Method Not Allowed\r\n"
  of 500: s.add "HTTP/1.1 500 Internal Server Error\r\n"
  else:
    s.add "HTTP/1.1 "
    s.addInt(code)
    s.add ' '
    s.add statusMessage(code)
    s.add "\r\n"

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
  if noBody:
    output.add "\r\n"
  elif resetContentNoPayload or representationLen == 0:
    output.add "Content-Length: 0\r\n\r\n"
  else:
    output.add "Content-Length: "
    output.addInt(representationLen)
    output.add "\r\n\r\n"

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

type ResponseHead = object
  bytes: string
  status, bodyLen: int
  http10, admitsBody: bool

proc writeConnectionValue(stream: AsyncStream, parsed: ParseRequestResult,
                          resp: HttpResponseBuilder, output: var ResponseHead,
                          closeAfter, stop: var bool, writing: var CpsVoidFuture) =
  if resp.control == rcHandled or resp.statusCode == 0:
    stop = true  # A streaming or upgraded handler already wrote to the socket.
    return
  let http10 = parsed.reply.http10
  closeAfter = parsed.reply.close
  let isHead = parsed.reply.head
  # A field-free response head is fully determined by the status,
  # representation length and connection semantics. The bytes are owned
  # by this connection until its previous write has settled. Always take
  # the body from the current response, including a change to or from HEAD.
  let simple = resp.headers.len == 0 and not closeAfter
  var body: ByteView
  if simple and output.status == resp.statusCode and
      output.bodyLen == resp.body.len and output.http10 == http10:
    if not isHead and output.admitsBody: body = resp.body
  else:
    let hint = if isHead: headBodyLengthHint(resp) else: -1
    body = buildResponseHead(resp, not isHead, hint, output.bytes, closeAfter, http10)
    output.status = if simple: resp.statusCode else: 0
    output.http10 = http10
    output.admitsBody = not statusProhibitsBody(resp.statusCode) and resp.statusCode != 205
    output.bodyLen = resp.body.len
  when declared(tcp.startWritevBorrowed):
    if stream of TcpStream:
      TcpStream(stream).startWritevBorrowed(output.bytes, body.data, body.len, writing)
      return
  elif declared(tcp.pollWritevBorrowed):
    if stream of TcpStream:
      writing = TcpStream(stream).pollWritevBorrowed(output.bytes, body.data, body.len)
      return
  writing = stream.writevBorrowed(addr output.bytes[0], output.bytes.len, body.data, body.len)

proc writeConnectionResponse(stream: AsyncStream, parsed: var ParseRequestResult,
                              future: CpsFuture[HttpResponseBuilder],
                              value: var HttpResponseBuilder, output: var ResponseHead,
                              closeAfter, stop: var bool, writing: var CpsVoidFuture) =
  # Both potential owners stay in the connection frame until the write
  # completes. Borrow a future's response instead of copying its headers.
  if future == nil:
    writeConnectionValue(stream, parsed, value, output, closeAfter, stop, writing)
    return
  when declared(readBorrowed):
    let resp {.cursor.} = future.readBorrowed()
  else:
    let resp = future.read()
  writeConnectionValue(stream, parsed, resp, output, closeAfter, stop, writing)

proc parseNextRequest(parsed: var ParseRequestResult, layout: var RequestLayout,
                      pending: var CpsFuture[ParseRequestResult],
                      stream: AsyncStream, reader: BufferedReader,
                      config: HttpServerConfig, keepAlive: bool) {.inline.} =
  # Put all mutable slots first. A trailing var argument can force a
  # temporary copy of the configuration from this same continuation.
  startParseRequest(pending, addr parsed, stream, reader, config, "",
    filled = not keepAlive and reader.available > 0, layout = addr layout)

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
                 immediate: var HttpResponseBuilder) {.inline.} =
  # Keep the borrowed request in its slot even when the response
  # and request are fields of the same continuation.
  startHttpHandler(handler, parsed.req, immediate, response)

proc failedHandler(response: var CpsFuture[HttpResponseBuilder],
                   immediate: var HttpResponseBuilder, req: HttpRequest): bool =
  if req.context != nil and req.context.getOrDefault("ws_upgraded") == "1":
    return true
  response = nil
  immediate = newResponse(500, "Internal Server Error", @[("Connection", "close")])

proc finishMessage(response: var CpsFuture[HttpResponseBuilder],
                   value: var HttpResponseBuilder) {.inline.} =
  if response == nil:
    retireFields(value.headers)
    when declared(recycleBody): value.recycleBody()
  else:
    when declared(releaseWritten): response.releaseWritten()
    response = nil
  reset(value)

type
  ExchangePhase = enum
    readHead, dispatch, sendReply, finishReply, nextRequest, done
  Exchange = ref object
    phase: ExchangePhase
    stream: AsyncStream
    reader: BufferedReader
    config: HttpServerConfig
    handler: ConnectionHandler
    peer: string
    keepAlive, closeAfter, canCloseImmediately: bool
    turn: PipelineTurn
    layout: RequestLayout
    parsed: ParseRequestResult
    immediate: HttpResponseBuilder
    output: ResponseHead
    parsedFut: CpsFuture[ParseRequestResult]
    response: CpsFuture[HttpResponseBuilder]
    writing: CpsVoidFuture
    failure: ref CatchableError

proc newExchange(stream: AsyncStream, config: HttpServerConfig,
                 handler: HttpHandler, remoteAddr: string): Exchange =
  let size = if config.initialReadBufferBytes > 0: config.initialReadBufferBytes
             else: 2048
  Exchange(stream: stream, reader: newBufferedReader(stream, size),
    config: config, handler: connectionHandler(handler), peer: remoteAddr,
    output: ResponseHead(bytes: newStringOfCap(256)))

proc canWait(x: Exchange): bool {.inline.} =
  # TLS can already hold plaintext internally. Buffered input is also
  # immediately readable and goes through the pipelining budget instead.
  x.reader.available == 0 and not x.stream.closed and x.stream of TcpStream and
    x.stream.waitReadableProc != nil and
    (x.keepAlive or initialReadWouldBlock(x.reader, x.parsed))

proc startMessage(x: Exchange) {.inline.} =
  x.phase = dispatch
  if not x.parsed.closeConn:
    parseNextRequest(x.parsed, x.layout, x.parsedFut, x.stream, x.reader, x.config, x.keepAlive)

proc startResponse(x: Exchange) {.inline.} =
  if not x.parsed.ok:
    x.phase = done
    return
  if x.peer.len > 0: x.parsed.req.remoteAddr = move(x.peer)
  x.parsed.req.retainReplyInput(view(x.reader.bufferData(), x.parsed.requestBytes))
  x.reader.consumeBuffered(x.parsed.requestBytes)
  x.turn.startRequest(x.reader.available > 0)
  x.phase = sendReply
  try:
    callHandler(x.parsed, x.handler, x.response, x.immediate)
  except CatchableError:
    if failedHandler(x.response, x.immediate, x.parsed.req):
      x.phase = done

proc startWriting(x: Exchange) {.inline.} =
  var stop = false
  x.closeAfter = false
  try:
    writeConnectionResponse(x.stream, x.parsed, x.response, x.immediate,
      x.output, x.closeAfter, stop, x.writing)
  except CatchableError:
    stop = true
  x.phase = if stop: done else: finishReply

proc finishWriting(x: Exchange) {.inline.} =
  finishMessage(x.response, x.immediate)
  if x.closeAfter:
    x.canCloseImmediately = true
    x.phase = done
  else:
    x.keepAlive = true
    x.phase = nextRequest

type DriveRead = proc(stopped: proc(): bool {.closure.}): bool {.closure.}

proc service(x: Exchange, stopped: proc(): bool {.closure.},
             keepInput: proc() {.closure.}): bool =
  x.parsed.ok = false
  x.startMessage()
  if x.parsedFut != nil or stopped(): return
  x.startResponse()
  if x.response != nil:
    if not x.response.finished:
      x.response.addCallback(keepInput)
      return
    # An ordinary handler may return a completed future. Keep the
    # response there and let the writer borrow it as on a resumed call.
    if x.response.hasError: return
  if x.phase == done or stopped(): return
  x.startWriting()
  if x.writing != nil:
    if not x.writing.finished: x.writing.addCallback(keepInput)
    return
  if x.phase == done or stopped(): return
  x.finishWriting()
  x.phase == nextRequest and x.canWait()

proc driveInput(x: Exchange): DriveRead =
  when declared(tcp.driveReadableFrame):
    # Cancellation can reach the connection before its frame can attach
    # to the next operation. Share one keepalive for borrowed request bytes
    # and both possible response owners, including a partial write.
    proc keepInput() = discard x.stream
    result = proc(stopped: proc(): bool {.closure.}): bool =
      try:
        result = service(x, stopped, keepInput)
      except CatchableError as err:
        x.failure = err

proc readNext(stream: AsyncStream, timeoutMs: int, drive: DriveRead): auto {.inline.} =
  when declared(tcp.driveReadableFrame):
    TcpStream(stream).driveReadableFrame(timeoutMs, drive)
  else:
    waitForNextRequest(stream, timeoutMs)

proc handleHttp1Connection*(stream: AsyncStream, config: HttpServerConfig,
                            handler: HttpHandler,
                            remoteAddr: string = ""): CpsVoidFuture {.cps.} =
  ## Handle an HTTP/1.1 connection: parse requests in a loop, call the
  ## handler, and write responses. Honors Connection: close.
  let x = newExchange(stream, config, handler, remoteAddr)
  let drive = driveInput(x)
  while true:
    x.parsed.ok = false
    x.phase = readHead
    if x.turn.timeToYield():
      await yieldPipeline()
    if x.canWait():
      try:
        await readNext(stream, config.readTimeoutMs, drive)
      except TimeoutError:
        x.parsed = ParseRequestResult(statusCode: 408, errBody: "Request Timeout")
        x.phase = done
      except CatchableError:
        x.phase = done

    if x.failure != nil: raise x.failure
    if x.phase == readHead: x.startMessage()
    if x.parsedFut != nil:
      if x.turn.requests > 0 and not x.parsedFut.finished: x.turn.requests = 0
      if x.keepAlive: x.peer = move(x.parsed.req.remoteAddr)
      x.parsed = await x.parsedFut
      x.parsedFut = nil
    if x.phase == dispatch: x.startResponse()
    if x.response != nil and x.phase == sendReply:
      try:
        if x.turn.requests > 0 and not x.response.finished: x.turn.requests = 0
        await x.response
      except CatchableError:
        if failedHandler(x.response, x.immediate, x.parsed.req):
          x.phase = done
    if x.phase == sendReply: x.startWriting()
    if x.writing != nil:
      try:
        if x.turn.requests > 0 and not x.writing.finished: x.turn.requests = 0
        await x.writing
        x.writing = nil
      except CatchableError:
        x.phase = done
    if x.phase == finishReply: x.finishWriting()
    if x.phase == done: break

  if x.parsed.statusCode != 0:
    try:
      await writeResponse(stream,
        newResponse(x.parsed.statusCode, view(x.parsed.errBody), @[("Connection", "close")]))
    except CatchableError:
      discard
  if x.canCloseImmediately and stream of TcpStream:
    TcpStream(stream).closeImmediately()
  else:
    stream.close()
