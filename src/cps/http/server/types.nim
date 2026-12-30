## HTTP Server Types
##
## Core types for the HTTP server: HttpRequest, HttpResponseBuilder,
## HttpHandler, HttpServerConfig, HttpServer.

import std/[strutils, nativesockets, tables, json, hashes]
when not (defined(js) or defined(nimdoc) or defined(nimscript)):
  from system/ansi_c import c_memchr
import cps/private/platform
import cps/runtime
import cps/eventloop
import cps/concurrency/taskgroup
import cps/io/tcp
import cps/io/streams
import cps/io/buffered
import ./private/header_name

when declared(onThreadDestruction):
  proc onCacheExit(drop: proc() {.nimcall, gcsafe, raises: [].}): bool =
    # Older runtime versions use Nim's native thread-exit registry.
    when declared(tryRegisterThreadCache):
      tryRegisterThreadCache(drop)
    else:
      onThreadDestruction(drop)
      true

when not declared(cpsAwaitVia):
  template cpsAwaitVia(adapter: typed) {.pragma.}

template callThrough(handler, request: untyped): untyped =
  mixin pollInlineHttpCall
  when declared(pollInlineHttpCall): pollInlineHttpCall(handler, request)
  else: handler(request)

type
  ByteView* = object
    ## Ephemeral, non-owning view over request bytes. The view is valid only
    ## while the request handler is running. Call `toString` to retain it.
    data*: ptr UncheckedArray[char]
    len*: int

  HttpHeaderView* = tuple[name: ByteView, value: ByteView]

  HttpHeadersStorage = enum
    hhsRawHttp1, hhsPairs

  # Cache short line lengths in the space before the pointer-aligned union.
  # A zero length requests the ordinary scan, as do fields past this prefix.
  Http1LineLengths* = array[7, uint8]
    ## Lengths of leading HTTP/1 fields without CRLF. Zero means scan the line.

  HttpHeadersView* = object
    ## Allocation-free request-header view. HTTP/1 headers are scanned from
    ## the wire buffer; HTTP/2 and HTTP/3 share their decoder-owned field list.
    lineLengths: Http1LineLengths
    case storage: HttpHeadersStorage
    of hhsRawHttp1:
      raw: ByteView
      rawCount: int
    of hhsPairs:
      pairsData: ptr UncheckedArray[(string, string)]
      pairsLen: int
      pairCount: int

  RequestOwnedStorage = ref object
    methodValue: string
    pathValue: string
    versionValue: string
    authorityValue: string
    schemeValue: string
    body: string
    headers: seq[(string, string)]

  ResponseControl* = enum
    rcNone,          ## Normal HTTP response
    rcPassRoute,     ## Internal router control: continue to next matching route
    rcContinue,      ## Internal middleware control: continue chain
    rcHandled        ## Response already written directly to transport

  TemplateRenderer* = proc(name: string, vars: JsonNode): string {.closure.}

  HttpRequest* = object
    ## Parsed request data is borrowed. It must not escape the handler unless
    ## explicitly copied with `toString`/`toSeq`.
    meth*: ByteView
    path*: ByteView
    httpVersion*: ByteView
    headers*: HttpHeadersView
    body*: ByteView
    remoteAddr*: string     ## Remote peer IP address.
    streamId*: uint32       ## HTTP/2 stream ID (0 for HTTP/1.1)
    authority*: ByteView    ## HTTP/2 :authority pseudo-header
    scheme*: ByteView       ## HTTP/2 :scheme pseudo-header
    stream*: AsyncStream    ## Underlying transport (for SSE/WebSocket). nil for HTTP/2.
    reader*: BufferedReader  ## HTTP/1.1 buffered reader (for WebSocket). nil for HTTP/2.
    templateRenderer*: TemplateRenderer  ## Router-scoped template renderer (if configured).
    context*: TableRef[string, string]  ## Shared per-request context across request copies
    appState*: RootRef      ## Typed app state injected by router dispatch
    maxWsFrameBytes*: int   ## Per-request WebSocket frame limit inherited from the server.
    maxWsMessageBytes*: int ## Per-request WebSocket message limit inherited from the server.

    ownedStorage: RequestOwnedStorage
    replyInput: ByteView     # The HTTP/1 driver retains only these bytes through write completion.

  HttpResponseBuilder* = object
    statusCode*: int
    headers*: seq[(string, string)]
    body*: ByteView
    control*: ResponseControl
    # A response is copied through futures and middleware. Keep the bytes
    # behind a stable owner so copying the view also retains its backing store.
    bodyStorage: ref string

  HttpHandler* {.cpsAwaitVia: callThrough.} = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.}

  HttpServerConfig* = object
    host*: string
    port*: int
    certFile*: string
    keyFile*: string
    useTls*: bool
    enableHttp2*: bool
    enableHttp3*: bool
    quicIdleTimeoutMs*: int
    quicUseRetry*: bool
    quicEnableMigration*: bool
    quicEnableDatagram*: bool
    quicMaxDatagramFrameSize*: int
    quicInitialMaxData*: uint64
    quicInitialMaxStreamDataBidiLocal*: uint64
    quicInitialMaxStreamDataBidiRemote*: uint64
    quicInitialMaxStreamDataUni*: uint64
    quicInitialMaxStreamsBidi*: uint64
    quicInitialMaxStreamsUni*: uint64
    maxConnections*: int
    reusePort*: bool
    deferAcceptSeconds*: int
    tcpNoDelay*: bool
    initialReadBufferBytes*: int
    maxRequestBodySize*: int
    readTimeoutMs*: int
    maxRequestLineSize*: int
    maxHeaderLineSize*: int
    maxHeaderBytes*: int
    maxHeaderCount*: int
    maxWsFrameBytes*: int
    maxWsMessageBytes*: int
    trustedProxyCidrs*: seq[string]
    trustedForwardedHeaders*: bool

  HttpServer* = ref object
    config*: HttpServerConfig
    listener*: TcpListener
    handler*: HttpHandler
    running*: bool
    boundPort*: int
    connGroup*: TaskGroup
    startingConnections*: int  # synchronous handlers entered before spawn
    acceptStopSignal*: CpsVoidFuture
    shutdownStarted*: bool
    onStartCallbacks*: seq[proc()]
    onShutdownCallbacks*: seq[proc()]
    when declared(IdleTcpWorker):
      idleWorker*: IdleTcpWorker
      idleTimer*: TimerHandle
      idleIntervalMs*: int
      when declared(watchReadyTcp):
        idleMaxBatch*: int
      when declared(LeaseTcpGroup):
        # A local, empty HTTP/1 exchange. Its concrete type belongs to
        # http1, which imports this module. Only that driver fills the slot.
        spareLease: RootRef

when declared(LeaseTcpGroup):
  proc leaseSlot(server: HttpServer): var RootRef {.inline.} =
    server.spareLease

template initView(dest: var ByteView, size: int, first: untyped) =
  # Every exit initializes both scalar fields. Keep the address expression
  # inside the positive-length branch so empty arrays need no first element.
  if size > 0:
    dest.data = first
    dest.len = size
  else:
    dest.data = nil
    dest.len = 0

proc view*(s: openArray[char]): ByteView {.inline, noinit.} =
  ## Borrow a string's storage. The caller must keep `s` alive and unchanged.
  initView(result, s.len, cast[ptr UncheckedArray[char]](unsafeAddr s[0]))

proc view*(bytes: openArray[byte]): ByteView {.inline, noinit.} =
  ## Borrow a byte sequence's storage. The caller must keep it alive unchanged.
  initView(result, bytes.len, cast[ptr UncheckedArray[char]](unsafeAddr bytes[0]))

proc view*(data: ptr UncheckedArray[char], len: int): ByteView {.inline, noinit.} =
  ## Borrow `len` characters beginning at `data`.
  initView(result, len, data)

proc view*(data: ptr UncheckedArray[char], start, len: int): ByteView {.inline, noinit.} =
  ## Borrow a subrange of pointer-backed character storage.
  initView(result, len, cast[ptr UncheckedArray[char]](addr data[start]))

proc toString*(v: ByteView): string =
  ## Materialize request bytes for storage beyond the handler lifetime.
  when declared(newStringUninit):
    result = newStringUninit(v.len)
  else:
    result = newString(v.len)
  if v.len > 0:
    copyMem(addr result[0], v.data, v.len)

proc `$`*(v: ByteView): string =
  ## Materialize a borrowed view as an owned string.
  v.toString()

proc `%`*(v: ByteView): JsonNode =
  ## Materialize only when an owning JSON string node is requested.
  %(v.toString())

proc concatenate(a, b: ByteView): string {.inline.} =
  when declared(newStringUninit):
    result = newStringUninit(a.len + b.len)
  else:
    result = newString(a.len + b.len)
  if a.len > 0: copyMem(addr result[0], a.data, a.len)
  if b.len > 0: copyMem(addr result[a.len], b.data, b.len)

proc `&`*(a: ByteView, b: string): string =
  ## Concatenate a borrowed view and owned string into new storage.
  concatenate(a, view(b))

proc `&`*(a: string, b: ByteView): string =
  ## Concatenate an owned string and borrowed view into new storage.
  concatenate(view(a), b)

proc setMethod*(req: var HttpRequest, value: sink string) {.inline.} =
  ## Replace the borrowed method with request-owned storage.
  if req.ownedStorage.isNil: req.ownedStorage = RequestOwnedStorage()
  req.ownedStorage.methodValue = value
  req.meth = view(req.ownedStorage.methodValue)

proc setBodyStorage*(req: var HttpRequest, value: sink string) {.inline.} =
  ## Retain an owned decoder body while exposing it through a byte view.
  if req.ownedStorage.isNil: req.ownedStorage = RequestOwnedStorage()
  req.ownedStorage.body = value
  req.body = view(req.ownedStorage.body)

## Borrow a decoder-owned header field sequence.
proc sharedHeaders*(pairs: openArray[(string, string)]): HttpHeadersView {.inline.}

proc newOwnedRequest*(meth, path: string,
                      headers: seq[(string, string)] = @[],
                      body: string = "",
                      httpVersion: string = "HTTP/1.1",
                      authority: string = "",
                      scheme: string = ""): HttpRequest =
  ## Construct a request whose byte views remain valid for the request value's
  ## lifetime. Network servers use borrowed transport storage instead.
  let storage = RequestOwnedStorage(
    methodValue: meth,
    pathValue: path,
    versionValue: httpVersion,
    authorityValue: authority,
    schemeValue: scheme,
    body: body,
    headers: headers
  )
  result.meth = view(storage.methodValue)
  result.path = view(storage.pathValue)
  result.httpVersion = view(storage.versionValue)
  result.authority = view(storage.authorityValue)
  result.scheme = view(storage.schemeValue)
  result.body = view(storage.body)
  result.headers = sharedHeaders(storage.headers)
  result.ownedStorage = storage

proc `[]`*(v: ByteView, i: int): char {.inline.} =
  ## Return the character at `i` without bounds or ownership conversion.
  v.data[i]

proc `[]`*(v: ByteView, i: BackwardsIndex): char {.inline.} =
  ## Return a character indexed from the end of the borrowed view.
  v.data[v.len - int(i)]

proc `[]`*(v: ByteView, slice: HSlice[int, int]): ByteView {.inline.} =
  ## Borrow an inclusive forward-indexed slice.
  let first = max(0, slice.a)
  let last = min(v.len - 1, slice.b)
  if first <= last:
    result = view(v.data, first, last - first + 1)

proc `[]`*(v: ByteView,
           slice: HSlice[int, BackwardsIndex]): ByteView {.inline.} =
  ## Borrow a slice whose upper bound is indexed from the end.
  let first = max(0, slice.a)
  let last = v.len - int(slice.b)
  if first <= last:
    result = view(v.data, first, last - first + 1)

iterator items*(v: ByteView): char =
  ## Iterate characters in a borrowed view without materializing a string.
  for i in 0 ..< v.len:
    yield v.data[i]

iterator pairs*(v: ByteView): (int, char) =
  ## Iterate borrowed characters together with their zero-based indexes.
  for i in 0 ..< v.len:
    yield (i, v.data[i])

proc `==`*(a, b: ByteView): bool {.inline.} =
  ## Compare two byte views without allocating.
  if a.len != b.len: return false
  a.len == 0 or equalMem(addr a.data[0], addr b.data[0], a.len)

proc `==`*(a: ByteView, b: string): bool {.inline.} =
  ## Compare a byte view with a string without materializing the view.
  if a.len != b.len: return false
  a.len == 0 or equalMem(addr a.data[0], unsafeAddr b[0], a.len)

proc `==`*(a: string, b: ByteView): bool {.inline.} =
  ## Compare a string with a byte view without materializing the view.
  b == a
proc `!=`*(a: ByteView, b: string): bool {.inline.} =
  ## Return whether a byte view differs from a string.
  not (a == b)
proc `!=`*(a: string, b: ByteView): bool {.inline.} =
  ## Return whether a string differs from a byte view.
  not (b == a)

proc cmpIgnoreCase*(a: ByteView, b: string): int {.inline.} =
  ## Compare borrowed bytes with a string using ASCII case folding.
  let common = min(a.len, b.len)
  for i in 0 ..< common:
    let ac = toLowerAscii(a.data[i])
    let bc = toLowerAscii(b[i])
    if ac < bc: return -1
    if ac > bc: return 1
  cmp(a.len, b.len)

proc equalIgnoreAsciiCase[A, B: ByteView | string](a: A, b: B): bool {.inline.} =
  if a.len != b.len: return false
  for i in 0 ..< a.len:
    if toLowerAscii(a[i]) != toLowerAscii(b[i]): return false
  true

proc eqCaseInsensitive*(a: ByteView, b: string): bool {.inline.} =
  ## Test borrowed bytes and a string for ASCII case-insensitive equality.
  equalIgnoreAsciiCase(a, b)

proc eqCaseInsensitive*(a, b: ByteView): bool {.inline.} =
  ## Test two borrowed views for ASCII case-insensitive equality.
  equalIgnoreAsciiCase(a, b)

proc startsWith*(v: ByteView, prefix: string): bool {.inline.} =
  ## Test whether a borrowed view starts with `prefix`.
  if prefix.len > v.len: return false
  prefix.len == 0 or equalMem(addr v.data[0], unsafeAddr prefix[0], prefix.len)

proc find*(v: ByteView, needle: char, start = 0): int {.inline.} =
  ## Find a byte in the remaining range, including embedded NULs.
  let first = max(0, start)
  if first >= v.len: return -1
  when not declared(c_memchr):
    for i in first ..< v.len:
      if v.data[i] == needle: return i
  else:
    let hit = c_memchr(addr v.data[first], cint(needle), csize_t(v.len - first))
    if hit != nil: return cast[int](hit) -% cast[int](v.data)
  -1

proc find*(v: ByteView, needle: string, start = 0): int {.inline.} =
  ## Search only within the borrowed bytes. No terminator is required.
  if needle.len == 0: return min(max(0, start), v.len)
  var i = max(0, start)
  let last = v.len - needle.len
  while i <= last:
    i = v.find(needle[0], i)
    if i < 0 or i > last: return -1
    if needle.len == 1 or
        equalMem(addr v.data[i + 1], unsafeAddr needle[1], needle.len - 1):
      return i
    inc i
  -1

proc contains*(v: ByteView, needle: string): bool {.inline.} =
  ## Return whether a borrowed view contains `needle`.
  v.find(needle) >= 0

proc hash*(v: ByteView): Hash =
  ## Hash borrowed bytes using the same character-wise combination semantics.
  var h: Hash = 0
  for i in 0 ..< v.len:
    h = h !& hash(v.data[i])
  !$h

proc rawHttp1Headers*(raw: ByteView, count: int): HttpHeadersView {.inline.} =
  ## Construct a header view over an HTTP/1 wire block.
  HttpHeadersView(storage: hhsRawHttp1, raw: raw, rawCount: count)

proc rawHttp1Headers*(raw: ByteView, count: int,
                      lengths: Http1LineLengths): HttpHeadersView {.inline.} =
  ## The parser has already located the first few CRLF boundaries.
  result = rawHttp1Headers(raw, count)
  result.lineLengths = lengths

proc sharedHeaders*(pairs: openArray[(string, string)]): HttpHeadersView {.inline.} =
  ## Construct a view over decoder-owned HTTP/2 or HTTP/3 header pairs.
  var visible = 0
  for (name, _) in pairs:
    if name.len == 0 or name[0] != ':' or name == ":protocol":
      inc visible
  HttpHeadersView(
    storage: hhsPairs,
    pairsData: (if pairs.len > 0:
      cast[ptr UncheckedArray[(string, string)]](unsafeAddr pairs[0])
    else: nil),
    pairsLen: pairs.len,
    pairCount: visible)

proc len*(headers: HttpHeadersView): int {.inline.} =
  ## Return the number of visible, non-pseudo header fields.
  case headers.storage
  of hhsRawHttp1: headers.rawCount
  of hhsPairs: headers.pairCount

iterator rawHeaderLines(headers: HttpHeadersView): tuple[first, last: int] =
  let raw = headers.raw
  var pos = 0
  var index = 0
  while pos < raw.len:
    let size = if index < headers.lineLengths.len: int(headers.lineLengths[index]) else: 0
    var stop: int
    if size != 0 and size <= raw.len - pos:
      stop = pos + size
    else:
      stop = raw.find("\r\n", pos)
      if stop < 0: stop = raw.len
    yield (pos, stop)
    pos = stop + 2
    inc index

proc rawHeaderValue(raw: ByteView, colon, stop: int): ByteView {.inline.} =
  var first = colon + 1
  var last = stop
  while first < last and raw[first] in {' ', '\t'}: inc first
  while last > first and raw[last - 1] in {' ', '\t'}: dec last
  raw[first ..< last]

iterator items*(headers: HttpHeadersView): HttpHeaderView =
  ## Iterate visible headers as borrowed name/value views.
  case headers.storage
  of hhsRawHttp1:
    for (first, last) in rawHeaderLines(headers):
      var colon = first
      while colon < last and headers.raw[colon] != ':': inc colon
      if colon < last:
        yield (headers.raw[first ..< colon], rawHeaderValue(headers.raw, colon, last))
  of hhsPairs:
    for i in 0 ..< headers.pairsLen:
      let name {.cursor.} = headers.pairsData[i][0]
      let value {.cursor.} = headers.pairsData[i][1]
      if name.len == 0 or name[0] != ':' or name == ":protocol":
        yield (view(name), view(value))

proc `[]`*(headers: HttpHeadersView, index: int): HttpHeaderView =
  ## Return the visible header at `index` as borrowed views.
  var i = 0
  for header in headers:
    if i == index: return header
    inc i
  raise newException(IndexDefect, "header index out of bounds")

when declared(completeOwned):
  proc complete*(fut: CpsFuture[HttpResponseBuilder],
                 val: sink HttpResponseBuilder) {.inline.} =
    ## Publish a response when the application finishes its own future.
    ## A last use transfers its header list; retained values remain independent.
    fut.completeOwned(val)

# A failed generic probe can appear to succeed if another module already
# tried the same type on older Nim. Give the sequence probe a private type.
const canReuseResponseFields = block:
  type ProbeField = distinct (string, string)
  declared(capacity) and compiles(default(seq[ProbeField]).capacity >= 0)

proc resetBorrowed(resp: var HttpResponseBuilder): bool {.inline.} =
  ## A builder with only non-owning values can be cleared in place.
  ## Even an empty list can own spare capacity, so check both.
  when canReuseResponseFields:
    if resp.bodyStorage == nil and resp.headers.len == 0 and resp.headers.capacity == 0:
      resp.statusCode = 0
      resp.control = rcNone
      resp.body.data = nil
      resp.body.len = 0
      return true

proc clearBody*(resp: var HttpResponseBuilder) {.inline.} =
  ## Release this response's ownership without changing other copies.
  resp.body = ByteView()
  resp.bodyStorage = nil

when declared(isUniqueRef):
  # One spare on the thread, shared by all connections. Bound idle
  # memory independently of request size and concurrent connection count.
  const SpareBodyLimit = 8 * 1024
  type BodyCleanup = enum bcUnused, bcRegistered, bcReleased
  var
    spareBody {.threadvar.}: ref string
    bodyCleanup {.threadvar.}: BodyCleanup

  proc dropBodySlot() {.gcsafe, raises: [].} =
    # Do not keep another reply from a later application cleanup hook.
    bodyCleanup = bcReleased
    spareBody = nil

  proc keepStorage(storage: var ref string, fromFuture: static bool = false): bool {.inline.} =
    if storage == nil or spareBody != nil or bodyCleanup == bcReleased: return false
    # A callback may be unwinding while its result is written. Keep
    # one small candidate without changing any bytes. The next producer
    # checks ownership again before it can modify that storage.
    let unique = isUniqueRef(storage)
    when not fromFuture:
      if not unique: return false
    when compiles(storage[].capacity):
      if storage[].capacity > SpareBodyLimit:
        if not unique: return false
        storage[] = ""
    else:
      if not unique: return false
      storage[] = ""
    when declared(onThreadDestruction):
      if bodyCleanup == bcUnused:
        if not onCacheExit(dropBodySlot):
          bodyCleanup = bcReleased
          return false
        bodyCleanup = bcRegistered
    spareBody = move(storage)
    true

  proc recycleBody*(resp: var HttpResponseBuilder) {.inline.} =
    ## After the last write, keep at most one spare owner per thread.
    ## Cap its spare capacity at 8 KiB. Release large buffers immediately
    ## and leave bodies retained by middleware or other callers untouched.
    if keepStorage(resp.bodyStorage): resp.body = ByteView()

  when declared(readBorrowed):
    proc releaseWritten*(response: var CpsFuture[HttpResponseBuilder]) {.inline.} =
      ## Give up the driver's reference after a successful write. Never
      ## change a published result. A new response can reuse the storage
      ## only once the old future and every copy have released it.
      if response != nil and spareBody == nil and response.isLocalFast and
          response.finished and not response.hasError:
        var storage = response.readBorrowed().bodyStorage
        response = nil
        discard keepStorage(storage, true)

proc bodyOwner(): ref string {.inline.} =
  when declared(isUniqueRef):
    if spareBody != nil:
      if isUniqueRef(spareBody):
        result = move(spareBody)
        result[].setLen(0)
      else:
        spareBody = nil
  if result == nil: new(result)

proc setBody*(resp: var HttpResponseBuilder, body: sink string) {.inline.} =
  ## Replace the body. Published storage may still be shared by other copies.
  if body.len == 0:
    resp.clearBody()
  else:
    let storage = bodyOwner()
    storage[] = body
    resp.bodyStorage = storage
    resp.body = view(storage[])

proc copyBody*(resp: var HttpResponseBuilder, body: ByteView) {.inline.} =
  ## Make an owned copy of a view before exposing the response to a caller
  ## that can retain it. The source may be a slice of this response itself.
  if body.len <= 0:
    resp.clearBody()
    return
  let storage = bodyOwner()
  when compiles(storage[].capacity):
    if storage[].capacity >= body.len:
      storage[].setLen(body.len)
      copyMem(addr storage[][0], body.data, body.len)
    else:
      storage[] = body.toString()
  else:
    storage[] = body.toString()
  resp.bodyStorage = storage
  resp.body = view(storage[])

proc newResponse*(statusCode: int, body: sink string = "",
                  headers: sink seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Create a response that owns its body across copies and asynchronous writes.
  result = HttpResponseBuilder(statusCode: statusCode, headers: headers)
  if body.len > 0:
    result.setBody(body)

proc newResponse*(statusCode: int, body: ByteView,
                  headers: sink seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Create a response that borrows its body through write completion.
  HttpResponseBuilder(
    statusCode: statusCode,
    headers: headers,
    body: body,
    control: rcNone)

# A sink is a distinct parameter type on a procedure value. Keep the
# original types selectable by callers that store a constructor. Ordinary
# calls prefer the concrete overloads above and can transfer temporaries.
proc newResponse*[H: seq[(string, string)]](statusCode: int, body: sink string,
                                            headers: H): HttpResponseBuilder =
  ## Build an owned response using the original header parameter type.
  result = newResponse(statusCode, body)
  result.headers = headers

proc newResponse*[H: seq[(string, string)]](statusCode: int, body: ByteView,
                                            headers: H): HttpResponseBuilder =
  ## Build a borrowed response using the original header parameter type.
  result = newResponse(statusCode, body)
  result.headers = headers

proc hasReplyInput*(req: HttpRequest): bool {.inline.} =
  ## Whether the connection has offered request bytes through write completion.
  req.replyInput.len > 0

proc retainReplyInput*(req: var HttpRequest, bytes: ByteView) {.inline.} =
  ## The connection driver keeps this input unchanged until the write settles.
  ## Only a handler running under that driver may borrow from it for a reply.
  req.replyInput = bytes

proc inReplyInput*(req: HttpRequest, body: ByteView): bool {.inline.} =
  ## Test the actual retained range. A decoded parameter or a replacement
  ## body need not point into the connection's request buffer.
  let input = req.replyInput
  if body.len <= 0 or body.len > input.len: return false
  let base = cast[uint](input.data)
  let start = cast[uint](body.data)
  start >= base and start - base <= uint(input.len - body.len)

proc copyResponseView(statusCode: int, body: ByteView): HttpResponseBuilder {.noinline.} =
  # Keep allocation, storage reuse and copying in one shared routine.
  # A route that borrows a retained slice needs none of this machinery.
  result.statusCode = statusCode
  result.copyBody(body)

proc newResponse*(req: HttpRequest, statusCode: int,
                  body: ByteView): HttpResponseBuilder {.inline.} =
  ## Borrow an input slice through the write. Own any other nonempty view.
  if body.len <= 0 or req.inReplyInput(body): return newResponse(statusCode, body)
  copyResponseView(statusCode, body)

proc passRouteResponse*(headers: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Internal control response used by router `pass()`.
  HttpResponseBuilder(
    statusCode: 204,
    headers: headers,
    body: ByteView(),
    control: rcPassRoute
  )

proc continueResponse*(): HttpResponseBuilder =
  ## Internal control response used by `before` middleware to continue.
  HttpResponseBuilder(
    statusCode: 204,
    headers: @[],
    body: ByteView(),
    control: rcContinue
  )

proc handledResponse*(): HttpResponseBuilder =
  ## Internal control response used by SSE/WebSocket/chunked handlers.
  HttpResponseBuilder(
    statusCode: 200,
    headers: @[],
    body: ByteView(),
    control: rcHandled
  )

proc eqCaseInsensitive*(a, b: string): bool {.inline.} =
  ## Zero-allocation case-insensitive string comparison.
  equalIgnoreAsciiCase(a, b)

proc ensureContext*(req: var HttpRequest) {.inline.} =
  ## Lazily allocate the context table on first use.
  if req.context.isNil:
    req.context = newTable[string, string]()

template findHeader(req: HttpRequest, name: string): untyped =
  template matches(key: untyped): bool =
    when name is static[string]:
      when name.len <= 32: matchesLiteral(key, name)
      else: eqCaseInsensitive(key, name)
    else:
      eqCaseInsensitive(key, name)
  if not req.ownedStorage.isNil:
    # Re-derive the pointer from the retained owner. This also keeps manually
    # constructed requests sound when ARC chooses to copy an aggregate while
    # passing it through a closure.
    for i in 0 ..< req.ownedStorage.headers.len:
      if matches(req.ownedStorage.headers[i][0]):
        return view(req.ownedStorage.headers[i][1])
    return ByteView()
  if req.headers.storage == hhsRawHttp1:
    # The requested length predicts the only possible colon position.
    # Skip value trimming for fields the caller is not looking up.
    let raw = req.headers.raw
    for (first, last) in rawHeaderLines(req.headers):
      if name.len < last - first and raw[first + name.len] == ':' and
          matches(raw[first ..< first + name.len]) and
          ':' notin name:
        return rawHeaderValue(raw, first + name.len, last)
    return ByteView()
  for (k, v) in req.headers:
    if matches(k):
      return v
  return ByteView()

proc getHeader*(req: HttpRequest, name: string): ByteView =
  ## Return a request header by case-insensitive name.
  findHeader(req, name)

proc getHeader*(req: HttpRequest, name: static[string]): ByteView =
  ## Precompute the ASCII case mask for a literal field name.
  findHeader(req, name)

proc getResponseHeader*(resp: HttpResponseBuilder, name: string): string =
  ## Return a response header by case-insensitive name.
  for (k, v) in resp.headers:
    if eqCaseInsensitive(k, name):
      return v
  return ""

const headerTokenChars = {'!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^',
                          '_', '`', '|', '~'} + Digits + Letters

# Compile the RFC token grammar once. Byte indexing avoids shifting
# a set membership mask for each character of every field and trailer.
const tokenByte = block:
  var valid: array[char, bool]
  for ch in headerTokenChars: valid[ch] = true
  valid

proc isValidHeaderName*(name: string): bool =
  ## RFC token validation for header names.
  if name.len == 0:
    return false
  for c in name:
    if not tokenByte[c]:
      return false
  true

proc http1FieldNameLength*(line: ByteView): int {.inline.} =
  ## Return the length of the initial token followed by a colon, or zero.
  ## Validate as we find the separator, including on trailer fields.
  for i in 0 ..< line.len:
    let ch = line.data[i]
    if not tokenByte[ch]:
      if ch == ':': return i
      return 0
  0

proc isValidHeaderName*(name: ByteView): bool =
  ## Validate a borrowed header name as an RFC token.
  if name.len == 0: return false
  for c in name:
    if not tokenByte[c]: return false
  true

proc isValidLowercaseHeaderName*(name: string): bool =
  ## Validate the lowercase token form required on HTTP/2 and HTTP/3 wires.
  if name.len == 0:
    return false
  for c in name:
    if not tokenByte[c] or c in {'A' .. 'Z'}:
      return false
  true

proc validFieldBytes(value: ByteView | string): bool {.inline.} =
  # HTAB is the only allowed control byte below space. Combining the
  # tests with bitwise operations lets the compiler check bytes in parallel.
  var invalid = 0'u8
  template check(i: int) =
    let c = value[i]
    let control = uint8(c < ' ') and uint8(c != '\t')
    invalid = invalid or control or uint8(c == '\x7f')
  const width = 16
  if value.len < width:
    for i in 0 ..< value.len: check(i)
  else:
    # Validate complete blocks. The tail may repeat bytes but all loads
    # are in bounds, including an unaligned field ending at a page edge.
    let stop = value.len - value.len mod width
    for i in 0 ..< stop: check(i)
    if stop < value.len:
      for i in 0 ..< width: check(value.len - width + i)
  invalid == 0

proc isValidHeaderValue*(value: ByteView): bool =
  ## Validate a borrowed field without copying it. Check one block at a
  ## time so a bad byte in a long field can stop the scan early.
  const BlockSize = 128
  var remaining = value
  while remaining.len > BlockSize:
    if not validFieldBytes(view(remaining.data, BlockSize)): return false
    remaining = view(remaining.data, BlockSize, remaining.len - BlockSize)
  validFieldBytes(remaining)

proc isValidHeaderValue*(value: string): bool =
  ## Apply the same field value rules to owned and borrowed bytes.
  when nimvm:
    # Constant expressions cannot dereference a pointer-backed view.
    validFieldBytes(value)
  else:
    isValidHeaderValue(view(value))

proc validateHeaderPair*(name, value: ByteView): bool =
  ## Validate a borrowed header name/value pair.
  isValidHeaderName(name) and isValidHeaderValue(value)

proc validateHeaderPair*(name, value: string): bool =
  ## Validate header pair and reject malformed state.
  isValidHeaderName(name) and isValidHeaderValue(value)

proc validateResponseHeaders*(headers: seq[(string, string)]): bool =
  ## Validate response headers and reject malformed state.
  for (k, v) in headers:
    if not validateHeaderPair(k, v):
      return false
  true

proc parseIpv4(ip: string, value: var uint32): bool =
  let parts = ip.split('.')
  if parts.len != 4:
    return false
  var parsed: uint32 = 0
  for part in parts:
    if part.len == 0:
      return false
    var n = -1
    try:
      n = parseInt(part)
    except ValueError:
      return false
    if n < 0 or n > 255:
      return false
    parsed = (parsed shl 8) or uint32(n)
  value = parsed
  true

proc ipInCidr(ip: string, cidr: string): bool =
  if cidr == "*":
    return true
  let slash = cidr.find('/')
  if slash < 0:
    return ip == cidr

  let networkIp = cidr[0 ..< slash]
  let maskStr = cidr[slash + 1 .. ^1]
  var maskBits = -1
  try:
    maskBits = parseInt(maskStr)
  except ValueError:
    return false
  if maskBits < 0 or maskBits > 32:
    return false

  var ipVal, netVal: uint32
  if not parseIpv4(ip, ipVal):
    return false
  if not parseIpv4(networkIp, netVal):
    return false

  let mask: uint32 =
    if maskBits == 0: 0'u32
    else: 0xFFFF_FFFF'u32 shl (32 - maskBits)
  (ipVal and mask) == (netVal and mask)

proc isTrustedProxyAddress*(ip: string, cidrs: seq[string]): bool =
  ## Returns true when the remote peer is trusted to provide forwarded headers.
  if ip.len == 0:
    return false
  if cidrs.len == 0:
    return false
  for cidr in cidrs:
    if ipInCidr(ip, cidr.strip()):
      return true
  false

proc statusMessage*(code: int): string =
  ## Build the status message wire value.
  case code
  of 200: "OK"
  of 201: "Created"
  of 204: "No Content"
  of 205: "Reset Content"
  of 301: "Moved Permanently"
  of 302: "Found"
  of 304: "Not Modified"
  of 400: "Bad Request"
  of 403: "Forbidden"
  of 404: "Not Found"
  of 405: "Method Not Allowed"
  of 406: "Not Acceptable"
  of 408: "Request Timeout"
  of 409: "Conflict"
  of 414: "URI Too Long"
  of 411: "Length Required"
  of 413: "Payload Too Large"
  of 415: "Unsupported Media Type"
  of 417: "Expectation Failed"
  of 431: "Request Header Fields Too Large"
  of 429: "Too Many Requests"
  of 500: "Internal Server Error"
  of 502: "Bad Gateway"
  of 503: "Service Unavailable"
  of 505: "HTTP Version Not Supported"
  else: "Unknown"

proc newHttpServer*(handler: HttpHandler,
                    host: string = "127.0.0.1",
                    port: int = 0,
                    useTls: bool = false,
                    certFile: string = "",
                    keyFile: string = "",
                    enableHttp2: bool = true,
                    enableHttp3: bool = false,
                    quicIdleTimeoutMs: int = 30_000,
                    quicUseRetry: bool = true,
                    quicEnableMigration: bool = true,
                    quicEnableDatagram: bool = true,
                    quicMaxDatagramFrameSize: int = 1200,
                    quicInitialMaxData: uint64 = 1_048_576'u64,
                    quicInitialMaxStreamDataBidiLocal: uint64 = 262_144'u64,
                    quicInitialMaxStreamDataBidiRemote: uint64 = 262_144'u64,
                    quicInitialMaxStreamDataUni: uint64 = 262_144'u64,
                    quicInitialMaxStreamsBidi: uint64 = 100'u64,
                    quicInitialMaxStreamsUni: uint64 = 100'u64,
                    maxConnections: int = 1000,
                    reusePort: bool = false,
                    deferAcceptSeconds: int = 1,
                    tcpNoDelay: bool = true,
                    initialReadBufferBytes: int = 2048,
                    maxRequestBodySize: int = 10 * 1024 * 1024,
                    readTimeoutMs: int = 30000,
                    maxRequestLineSize: int = 8 * 1024,
                    maxHeaderLineSize: int = 8 * 1024,
                    maxHeaderBytes: int = 64 * 1024,
                    maxHeaderCount: int = 100,
                    maxWsFrameBytes: int = 1024 * 1024,
                    maxWsMessageBytes: int = 16 * 1024 * 1024,
                    trustedProxyCidrs: seq[string] = @[],
                    trustedForwardedHeaders: bool = false): HttpServer =
  ## Create a new HTTP server.
  let config = HttpServerConfig(
    host: host,
    port: port,
    certFile: certFile,
    keyFile: keyFile,
    useTls: useTls,
    enableHttp2: enableHttp2,
    enableHttp3: enableHttp3,
    quicIdleTimeoutMs: quicIdleTimeoutMs,
    quicUseRetry: quicUseRetry,
    quicEnableMigration: quicEnableMigration,
    quicEnableDatagram: quicEnableDatagram,
    quicMaxDatagramFrameSize: quicMaxDatagramFrameSize,
    quicInitialMaxData: quicInitialMaxData,
    quicInitialMaxStreamDataBidiLocal: quicInitialMaxStreamDataBidiLocal,
    quicInitialMaxStreamDataBidiRemote: quicInitialMaxStreamDataBidiRemote,
    quicInitialMaxStreamDataUni: quicInitialMaxStreamDataUni,
    quicInitialMaxStreamsBidi: quicInitialMaxStreamsBidi,
    quicInitialMaxStreamsUni: quicInitialMaxStreamsUni,
    maxConnections: maxConnections,
    reusePort: reusePort,
    deferAcceptSeconds: deferAcceptSeconds,
    tcpNoDelay: tcpNoDelay,
    initialReadBufferBytes: initialReadBufferBytes,
    maxRequestBodySize: maxRequestBodySize,
    readTimeoutMs: readTimeoutMs,
    maxRequestLineSize: maxRequestLineSize,
    maxHeaderLineSize: maxHeaderLineSize,
    maxHeaderBytes: maxHeaderBytes,
    maxHeaderCount: maxHeaderCount,
    maxWsFrameBytes: maxWsFrameBytes,
    maxWsMessageBytes: maxWsMessageBytes,
    trustedProxyCidrs: trustedProxyCidrs,
    trustedForwardedHeaders: trustedForwardedHeaders
  )
  HttpServer(
    config: config,
    handler: handler,
    running: false,
    boundPort: 0,
    connGroup: newTaskGroup(epCollectAll),
    acceptStopSignal: nil,
    shutdownStarted: false
  )

proc getPort*(server: HttpServer): int =
  ## Return the effective server port.
  server.boundPort

proc bindAndListen*(server: HttpServer) =
  ## Bind and listen. Call before start().
  server.listener = tcpListen(
    server.config.host,
    server.config.port,
    reusePort = server.config.reusePort,
    deferAcceptSeconds = server.config.deferAcceptSeconds,
    noDelay = server.config.tcpNoDelay
  )
  # Get the actual bound port
  var localAddr: Sockaddr_in
  var addrLen: SockLen = sizeof(localAddr).SockLen
  let rc = getsockname(server.listener.fd, cast[ptr SockAddr](addr localAddr), addr addrLen)
  if rc == 0:
    server.boundPort = nativesockets.ntohs(localAddr.sin_port).int
  else:
    server.boundPort = server.config.port

when declared(IdleTcpWorker):
  proc enableIdleHandoff*(server: HttpServer, group: IdleTcpGroup,
                          worker: int, intervalMs = 2) =
    ## Before start, opt in one equivalent plain HTTP/1 listener per worker.
    ## Parked connections may change worker between requests. All shards
    ## must use the same service, limits and request semantics. A handler
    ## must not retain a stream, reader or connection-local state after its
    ## response. The group is unsuitable for connection-bound authentication.
    if server.running or server.shutdownStarted or server.idleWorker != nil or
        server.config.useTls or server.config.enableHttp3 or intervalMs < 1:
      raise newException(ValueError, "Invalid idle HTTP/1 handoff configuration")
    server.idleWorker = group.openIdleTcpWorker(worker)
    server.idleIntervalMs = intervalMs
    when declared(watchReadyTcp):
      server.idleMaxBatch = 0

  when declared(watchReadyTcp):
    proc enableReadySharing*(server: HttpServer, group: ReadyTcpGroup,
                             worker: int, maxBatch = 1) =
      ## Before start, opt in interchangeable plain HTTP/1 workers. A
      ## worker about to sleep may take readable sockets at clean message
      ## boundaries. No timer is installed. The same ownership constraints
      ## as enableIdleHandoff apply. Each MT worker supports one such group.
      if server.running or server.shutdownStarted or server.idleWorker != nil or
          server.config.useTls or server.config.enableHttp3 or
          maxBatch notin 1 .. MaxIdleTcpBatch:
        raise newException(ValueError, "Invalid HTTP/1 readiness sharing configuration")
      server.idleWorker = group.openIdleTcpWorker(worker)
      server.idleIntervalMs = 0
      server.idleMaxBatch = maxBatch

    when declared(LeaseTcpGroup):
      proc enableLeaseSharing*(server: HttpServer, group: LeaseTcpGroup,
                               worker: int, maxBatch = 1) =
        ## Opt in interchangeable plain HTTP/1 workers. A peer can serve
        ## a message and any buffered pipeline at a clean boundary. The
        ## original worker keeps the socket. Handlers must finish all
        ## stream operations before returning and keep no connection state
        ## between requests. Install before start on every participating
        ## MT reactor. Each reactor can join one readiness sharing group.
        if server.running or server.shutdownStarted or server.idleWorker != nil or
            server.config.useTls or server.config.enableHttp3 or
            maxBatch notin 1 .. MaxIdleTcpBatch:
          raise newException(ValueError, "Invalid HTTP/1 lease configuration")
        server.idleWorker = group.openIdleTcpWorker(worker)
        server.idleIntervalMs = 0
        server.idleMaxBatch = maxBatch

  proc disableIdleHandoff*(server: HttpServer) =
    ## Stop sharing. Migrated connections stay on their current workers.
    ## Active execution leases on this worker are revoked during teardown.
    server.idleTimer.cancel()
    let worker = move(server.idleWorker)
    when declared(LeaseTcpGroup): server.spareLease = nil
    if worker != nil: worker.close()

proc stop*(server: HttpServer) =
  ## Stop accepting and wake the server lifecycle task.
  server.running = false
  when declared(IdleTcpWorker):
    if server.idleWorker != nil: server.disableIdleHandoff()
  if server.listener != nil and not server.listener.closed:
    server.listener.close()
  if server.acceptStopSignal != nil and not server.acceptStopSignal.finished:
    server.acceptStopSignal.complete()

proc onStart*(server: HttpServer, cb: proc()) =
  ## Register a callback invoked once when the server starts accepting.
  server.onStartCallbacks.add cb

proc onShutdown*(server: HttpServer, cb: proc()) =
  ## Register a callback invoked once when graceful shutdown begins.
  server.onShutdownCallbacks.add cb
