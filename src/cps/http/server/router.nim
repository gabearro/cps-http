## HTTP Router
##
## Route matching, middleware chaining, response helpers, cookie helpers,
## static file serving, content negotiation, and utility middleware for
## the CPS HTTP server.

import std/[tables, strutils, parseutils, os, uri, json, algorithm, times, base64, atomics]
import cps/runtime
from cps/transform import nil
import cps/eventloop
import cps/io/files
import ./types
from ./types {.all.} as replySlots import resetBorrowed
when declared(onThreadDestruction):
  from ./types {.all.} as routeLifetime import onCacheExit
import ./private/response_fields
import ./private/http1_framing
import ../shared/compression

type
  RouteParamEntry = tuple[name: ByteView, value: ByteView]

  RouteParamsOverflow = ref object
    entries: seq[RouteParamEntry]
    owned: seq[string]
    decoded: string
    backing: RouteParamsOverflow

  RouteParams* = object
    ## Small, borrowed parameter collection. Up to two path captures live
    ## inline; query parameters are found directly in the request target.
    entries: array[2, RouteParamEntry]
    count: uint8
    query: ByteView
    extra: RouteParamsOverflow

  RequestParts = object
    # Ordinary short paths borrow the request. Escaped parts instead
    # borrow one buffer, shared by every matching route in this scan.
    local: array[8, ByteView]
    extra: seq[ByteView]
    len: int
    decoded: RouteParamsOverflow

  MethodName = enum
    amGet, amHead, amPost, amPut, amDelete, amPatch, amOptions, amOther

  AllowedMethods = object
    seen: set[MethodName]
    other: seq[string]
    text: string

  RouteSelector = proc(verb: ByteView, parts: RequestParts,
                       captures: var RouteParams,
                       allowed: ptr AllowedMethods): int {.nimcall.}

  PathSegmentKind* = enum
    pskLiteral   ## Fixed path segment, e.g. "users"
    pskParam     ## Named parameter, e.g. "{id}" or "{id:int}"
    pskWildcard  ## Matches rest of path, e.g. "*"

  PathSegment* = object
    case kind*: PathSegmentKind
    of pskLiteral:
      value*: string
    of pskParam:
      paramName*: string
      paramType*: string  ## "string", "int", "float", "uuid", "" for untyped
      optional*: bool     ## true if {param?} — only valid as last segment
    of pskWildcard:
      discard

  RouteHandler* = proc(req: HttpRequest, pp: RouteParams,
                        qp: RouteParams): CpsFuture[HttpResponseBuilder] {.closure.}

when declared(CpsPoll):
  type
    RouteOutcome* = CpsPoll[HttpResponseBuilder]
    AfterAction* = proc(req: HttpRequest, resp: sink HttpResponseBuilder): RouteOutcome {.closure.}
else:
  type
    RouteOutcome* = CpsFuture[HttpResponseBuilder]
    AfterAction* = proc(req: HttpRequest, resp: HttpResponseBuilder): RouteOutcome {.closure.}

type
  InlineRoute* = proc(req: HttpRequest, pp, qp: RouteParams): RouteOutcome {.closure.}

  InlineAfter* = proc(req: HttpRequest, resp: HttpResponseBuilder,
                      headers: seq[(string, string)], unchanged: var bool): HttpResponseBuilder {.closure.}

  Middleware* = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.}

  ErrorAction* = proc(req: HttpRequest, err: ref CatchableError,
                      pp, qp: RouteParams): RouteOutcome {.closure.}
  ErrorHandler* = proc(req: HttpRequest, err: ref CatchableError):
                    CpsFuture[HttpResponseBuilder] {.closure.}

  InlineMiddleware* = proc(req: HttpRequest, next: HttpHandler): RouteOutcome {.closure.}

  HookPlan* = object
    entries: seq[tuple[wrapper: Middleware, action: InlineMiddleware]]
    before: seq[tuple[wrapper: Middleware, action: InlineRoute]]
    after: seq[tuple[wrapper: Middleware, immediate: InlineAfter, action: AfterAction]]

  NextPlan = ref object
    run: InlineRoute
    layers: seq[tuple[wrapper: Middleware, action: InlineMiddleware]]

  NextBinding = proc(selected: NextPlan, path, query: RouteParams, depth: int): HttpHandler {.closure.}

  PreparedNext = ref object
    handler: RouteHandler
    suffix: seq[Middleware]
    invoke: HttpHandler

  BoundAction = enum
    checkAction, directAction, hookAction

  RouteEntry* = object
    meth*: string                  ## "GET", "POST", etc. or "*" for any
    segments*: seq[PathSegment]
    handler*: RouteHandler
    immediate: InlineRoute
    adapter: RouteHandler
    prepared: PreparedNext
    sharedNextPlan: NextPlan
    actions: seq[InlineMiddleware]
    middlewares*: seq[Middleware]
    compiledMiddlewares*: seq[Middleware]  ## Precomputed chain inputs including before/after.
    hasCompiledMiddlewares*: bool
    bound: BoundAction
    name*: string                  ## Optional route name for URL generation

  TrailingSlashBehavior* = enum
    tsbIgnore    ## No normalization (default)
    tsbRedirect  ## 301 redirect to canonical form
    tsbStrip     ## Silently strip trailing slash

  BeforeResume = ref object
    # Allocate only when a hook actually suspends before the handler.
    # Retain exactly the invocation selected by the original match.
    next: int
    case preset: bool
    of true: reply: HttpResponseBuilder
    of false:
      pp, qp: RouteParams
      immediate: InlineRoute
      handler: RouteHandler

  RouteStep = object
    next: int                   # A negative index marks a fallback.
    implicitHead, passed, recovering: bool
    before: BeforeResume
    after: int                  # Count of remaining after hooks, in reverse order.
    response: CpsFuture[HttpResponseBuilder]

  RouteStatus = enum
    rsDone, rsPass, rsWait

  CanonicalSelector = proc(router: Router, req: HttpRequest, value: var HttpResponseBuilder,
                           pending: var CpsFuture[HttpResponseBuilder],
                           fixed: ptr Http1ReplyPolicy) {.closure.}

  Router* = ref object
    ## Compiled routers are shared, immutable dispatch plans. Keeping the plan
    ## behind one reference is important under atomic ARC: passing a value
    ## router through a handler otherwise deep-copies every route/segment
    ## sequence for every request.
    selectRoute: RouteSelector
    canonical: CanonicalSelector
    emptyParams: RouteParams
    routes*: seq[RouteEntry]
    globalMiddlewares*: seq[Middleware]  ## Applied to fallback responses (404/auto OPTIONS/etc.).
    notFoundHandler*: HttpHandler
    errorHandler*: ErrorHandler
    missing: tuple[adapter: HttpHandler, action: InlineRoute]
    recovery: tuple[adapter: ErrorHandler, action: ErrorAction]
    beforeMiddlewares*: seq[Middleware]
    afterMiddlewares*: seq[Middleware]
    hooks: HookPlan
    trailingSlash*: TrailingSlashBehavior
    appState*: RootRef  ## Typed application state (cast at retrieval)
    templateRenderer*: TemplateRenderer  ## Router-scoped renderer used by DSL `render`.
    methodOverrideEnabled*: bool  ## Apply method override before routing

  AcceptEntry* = object
    mediaType*: string
    quality*: float

proc addEntry(params: var RouteParams, entry: RouteParamEntry) {.inline.} =
  if int(params.count) < params.entries.len:
    params.entries[int(params.count)] = entry
    inc params.count
  else:
    if params.extra.isNil: params.extra = RouteParamsOverflow()
    params.extra.entries.add entry

proc addParam(params: var RouteParams, name: string, value: ByteView) {.inline.} =
  params.addEntry((view(name), value))

proc addOwnedParam(params: var RouteParams, name: string,
                   value: sink string) {.inline.} =
  if params.extra.isNil: params.extra = RouteParamsOverflow()
  params.extra.owned.add value
  params.addParam(name, view(params.extra.owned[^1]))

proc addOwnedPair(params: var RouteParams, name, value: sink string) {.inline.} =
  if params.extra.isNil: params.extra = RouteParamsOverflow()
  params.extra.owned.add name
  let nameIdx = params.extra.owned.high
  params.extra.owned.add value
  params.addParam(params.extra.owned[nameIdx], view(params.extra.owned[^1]))

proc hexValue(c: char): int {.inline.} =
  case c
  of '0' .. '9': ord(c) - ord('0')
  of 'a' .. 'f': ord(c) - ord('a') + 10
  of 'A' .. 'F': ord(c) - ord('A') + 10
  else: -1

proc decodePart(source: ByteView, buffer: RouteParamsOverflow, pos: var int): ByteView =
  # Split the path or query before decoding so escaped delimiters remain
  # data. As in uri.decodeUrl, a malformed escape leaves the percent intact.
  # The buffer has room for the original bytes and is never resized.
  let start = pos
  var i = 0
  while i < source.len:
    var ch = source[i]
    if ch == '+':
      ch = ' '
    elif ch == '%' and i + 2 < source.len:
      let high = hexValue(source[i + 1])
      let low = hexValue(source[i + 2])
      if high >= 0 and low >= 0:
        ch = char(high * 16 + low)
        inc i, 2
    buffer.decoded[pos] = ch
    inc pos
    inc i
  if pos > start: result = view(buffer.decoded)[start ..< pos]

proc decodedBuffer(size: int): RouteParamsOverflow =
  RouteParamsOverflow(decoded: newString(size))

when declared(isUniqueRef):
  type CaptureCleanup = enum ccUnused, ccRegistered, ccReleased
  var
    captureSlots {.threadvar.}: array[4, RouteParamsOverflow]
    captureCleanup {.threadvar.}: CaptureCleanup

  proc dropCaptures() {.gcsafe, raises: [].} =
    captureCleanup = ccReleased
    reset(captureSlots)

proc captureBytes(count, spill: int): RouteParamsOverflow =
  # The worker may reuse a buffer only when every closure
  # and suspended step has released its reference.
  # Reentrant calls and callbacks retained by user code get their own bytes.
  when declared(isUniqueRef) and compiles(captureSlots[0].decoded.capacity) and
      compiles(captureSlots[0].entries.capacity):
    if count <= 2048 and spill <= 16:
      when declared(onThreadDestruction):
        case captureCleanup
        of ccRegistered: discard
        of ccReleased: return decodedBuffer(count)
        of ccUnused:
          if not onCacheExit(dropCaptures):
            captureCleanup = ccReleased
            return decodedBuffer(count)
          captureCleanup = ccRegistered
      # A callback may deliver another request before it unwinds.
      # Use independent storage if all the slots are busy.
      for slot in captureSlots.mitems:
        if slot == nil:
          slot = decodedBuffer(count)
        elif isUniqueRef(slot):
          slot.entries.setLen(0)
          if slot.decoded.capacity < count:
            slot.decoded = newString(count)
          else:
            slot.decoded.setLen(count)
        else:
          continue
        if slot.entries.capacity < spill:
          slot.entries = newSeqOfCap[RouteParamEntry](spill)
        return slot
  decodedBuffer(count)

proc reserveFields(bytes: RouteParamsOverflow, count: int) =
  # The first spill establishes the total number of extra entries.
  # Never leave a large allocation in thread-local storage.
  when declared(isUniqueRef) and compiles(bytes.entries.capacity):
    if count > 16:
      for slot in captureSlots.mitems:
        if slot == bytes:
          slot = nil
          break
    if bytes.entries.capacity >= count: return
  bytes.entries = newSeqOfCap[RouteParamEntry](count)

proc queryParamsAt(path: ByteView, q: int): RouteParams =
  if q >= 0 and q + 1 < path.len:
    let query = path[q + 1 ..< path.len]
    if query.find('%') < 0 and query.find('+') < 0:
      # The overwhelmingly common form can be searched in the request buffer.
      result.query = query
      return

    # All fields use one stable buffer, even if a hook suspends.
    let bytes = captureBytes(query.len, 0)
    result.extra = bytes
    var written = 0
    var pos = 0
    while pos < query.len:
      let pairStart = pos
      while pos < query.len and query[pos] != '&': inc pos
      let pairEnd = pos
      if pairEnd > pairStart:
        var equals = pairStart
        while equals < pairEnd and query[equals] != '=': inc equals
        let name = decodePart(query[pairStart ..< equals], bytes, written)
        let value = if equals < pairEnd:
                      decodePart(query[equals + 1 ..< pairEnd], bytes, written)
                    else: ByteView()
        if int(result.count) == result.entries.len and bytes.entries.len == 0:
          # Reserve exactly the remaining nonempty pairs on the first
          # spill. One or two fields need neither a scan nor an allocation.
          var needed = 1
          for i in pairEnd + 1 ..< query.len:
            if query[i - 1] == '&' and query[i] != '&': inc needed
          reserveFields(bytes, needed)
        result.addEntry((name, value))
      inc pos

proc queryParamsView*(path: ByteView): RouteParams =
  ## Borrow the query fields in a request target, decoding only escaped input.
  queryParamsAt(path, path.find('?'))

proc rawQueryValue(query: ByteView, key: string): ByteView =
  var pos = 0
  while pos < query.len:
    let pairStart = pos
    while pos < query.len and query[pos] != '&': inc pos
    let pairEnd = pos
    var equals = pairStart
    while equals < pairEnd and query[equals] != '=': inc equals
    if equals - pairStart == key.len:
      var matched = true
      for i in 0 ..< key.len:
        if query[pairStart + i] != key[i]:
          matched = false
          break
      if matched:
        if equals < pairEnd:
          return query[equals + 1 ..< pairEnd]
        return ByteView()
    inc pos

proc lookupParam(params: RouteParams, key: string): ByteView {.noinline.} =
  if params.query.len > 0:
    return rawQueryValue(params.query, key)
  let inlineCount = int(params.count)
  for i in 0 ..< inlineCount:
    if params.entries[i].name == key: return params.entries[i].value
  if not params.extra.isNil:
    for entry in params.extra.entries:
      if entry.name == key: return entry.value

proc `[]`*(params: RouteParams, key: string): ByteView {.noinit.} =
  ## Return a borrowed route or query parameter, or an empty view if absent.
  # Keep the first capture visible to the caller. A selector with
  # constant names can often resolve a literal key during compilation.
  if params.query.len == 0 and params.count > 0 and params.entries[0].name == key:
    return params.entries[0].value
  result = lookupParam(params, key)

proc contains*(params: RouteParams, key: string): bool =
  ## Return whether the borrowed parameter collection contains `key`.
  if params.query.len > 0:
    var pos = 0
    while pos < params.query.len:
      let pairStart = pos
      while pos < params.query.len and params.query[pos] != '&': inc pos
      var equals = pairStart
      while equals < pos and params.query[equals] != '=': inc equals
      if equals - pairStart == key.len:
        var matched = true
        for i in 0 ..< key.len:
          if params.query[pairStart + i] != key[i]: matched = false
        if matched: return true
      inc pos
    return false
  let inlineCount = int(params.count)
  for i in 0 ..< inlineCount:
    if params.entries[i].name == key: return true
  if not params.extra.isNil:
    for entry in params.extra.entries:
      if entry.name == key: return true

proc getOrDefault*(params: RouteParams, key: string,
                   default = ByteView()): ByteView {.inline.} =
  ## Return a borrowed parameter or `default` when the key is absent.
  if key in params: params[key] else: default

type RequestExtractionError* = object of CatchableError
    statusCode*: int

proc raiseRequestExtractionError*(statusCode: int, msg: string) {.noreturn.} =
  ## Raise a request-extraction error with the supplied status.
  var err = newException(RequestExtractionError, msg)
  err.statusCode = statusCode
  raise err

# ============================================================
# Path parsing and matching
# ============================================================

proc parsePath*(pattern: string): seq[PathSegment] =
  ## Parse a route pattern like "/users/{id}/posts" or "/users/{id:int}" into segments.
  let cleaned = pattern.strip(chars = {'/'})
  if cleaned.len == 0:
    return @[]
  let parts = cleaned.split('/')
  for i, part in parts:
    if part.len == 0:
      continue
    if part == "*":
      if i != parts.high:
        raise newException(ValueError, "Wildcard '*' is only allowed as the final route segment: " & pattern)
      result.add PathSegment(kind: pskWildcard)
    elif part.len > 2 and part[0] == '{' and part[^1] == '}':
      var inner = part[1..^2]
      var isOptional = false
      if inner.endsWith("?"):
        isOptional = true
        inner = inner[0..^2]
      if isOptional and i != parts.high:
        raise newException(ValueError, "Optional path params are only allowed as the final segment: " & pattern)
      let colonIdx = inner.find(':')
      if colonIdx >= 0:
        let pName = inner[0 ..< colonIdx]
        let pType = inner[colonIdx + 1 .. ^1].toLowerAscii
        if pName.len == 0:
          raise newException(ValueError, "Path param name cannot be empty in route: " & pattern)
        if pType notin ["", "int", "float", "uuid", "alpha", "alnum", "bool"]:
          raise newException(ValueError, "Unsupported path param type '" & pType & "' in route: " & pattern)
        result.add PathSegment(kind: pskParam, paramName: pName, paramType: pType, optional: isOptional)
      else:
        if inner.len == 0:
          raise newException(ValueError, "Path param name cannot be empty in route: " & pattern)
        result.add PathSegment(kind: pskParam, paramName: inner, paramType: "", optional: isOptional)
    else:
      result.add PathSegment(kind: pskLiteral, value: part)

proc segmentsToPattern*(segments: seq[PathSegment]): string =
  ## Reconstruct a route pattern string from segments.
  if segments.len == 0:
    return "/"
  result = ""
  for seg in segments:
    result.add "/"
    case seg.kind
    of pskLiteral:
      result.add seg.value
    of pskParam:
      if seg.paramType.len > 0:
        result.add "{" & seg.paramName & ":" & seg.paramType & "}"
      else:
        result.add "{" & seg.paramName & "}"
    of pskWildcard:
      result.add "*"

template validParameter(part: ByteView, paramType: string): bool =
  # Standalone matching, direct dispatch and middleware must agree with
  # parameter extraction, including integer bounds and normalized Booleans.
  case paramType
  of "int":
    if part.len == 0: return false
    var value: int
    try:
      parseutils.parseInt(part.data.toOpenArray(0, part.len - 1), value) == part.len
    except ValueError:
      false
  of "float":
    if part.len == 0: return false
    var value: float
    parseutils.parseFloat(part.data.toOpenArray(0, part.len - 1), value) == part.len
  of "uuid":
    if part.len != 36: return false
    for i, c in part:
      if i in {8, 13, 18, 23}:
        if c != '-': return false
      elif c notin HexDigits: return false
    true
  of "alpha":
    for c in part:
      if c notin Letters: return false
    part.len > 0
  of "alnum":
    for c in part:
      if c notin Letters + Digits: return false
    part.len > 0
  of "bool":
    if part.find('_') >= 0:
      # parseBool also removes underscores when normalizing its input.
      try:
        discard parseBool(part.toString())
        return true
      except ValueError:
        return false
    case part.len
    of 1: part[0] in {'0', '1', 'y', 'Y', 'n', 'N'}
    of 2: eqCaseInsensitive(part, "no") or eqCaseInsensitive(part, "on")
    of 3: eqCaseInsensitive(part, "yes") or eqCaseInsensitive(part, "off")
    of 4: eqCaseInsensitive(part, "true")
    of 5: eqCaseInsensitive(part, "false")
    else: false
  of "": true
  else: false

proc validateParamType(part: ByteView, paramType: string): bool =
  validParameter(part, paramType)

proc validateFixedType(part: ByteView, paramType: static[string]): bool =
  # Compile one check per parameter type used in generated matchers.
  validParameter(part, paramType)

proc validateParamType(part, paramType: string): bool {.inline.} =
  validateParamType(view(part), paramType)

proc decodeUrlIfNeeded(value: string): string {.inline.} =
  ## Preserve the caller's string when URL decoding cannot change it. This is
  ## the common route/query case and avoids allocating an identical copy.
  for ch in value:
    if ch == '%' or ch == '+':
      return decodeUrl(value)
  value

proc `[]`(parts: RequestParts, i: int): ByteView {.inline.} =
  if i < parts.local.len: parts.local[i]
  else: parts.extra[i - parts.local.len]

proc splitRequestPath(path: ByteView): RequestParts =
  var pos = 0
  var stop = path.len
  while pos < stop and path[pos] == '/': inc pos
  while stop > pos and path[stop - 1] == '/': dec stop
  var written = 0
  while pos < stop:
    let first = pos
    var escaped = false
    while pos < stop and path[pos] != '/':
      if path[pos] in {'%', '+'}: escaped = true
      inc pos
    var part = path[first ..< pos]
    if escaped:
      if result.decoded == nil: result.decoded = captureBytes(stop - first, 0)
      part = decodePart(part, result.decoded, written)
    if result.len < result.local.len: result.local[result.len] = part
    else: result.extra.add part
    inc result.len
    inc pos

proc retainCaptures(params: var RouteParams, parts: RequestParts) {.inline.} =
  # Failed candidates need no owner. The successful captures must
  # remain valid after the scan, including in retained middleware.
  if parts.decoded != nil and params.count != 0:
    # Never append route-specific entries to the shared buffer. A
    # previous middleware can retain its captures and call next again.
    if params.extra == nil: params.extra = parts.decoded
    else: params.extra.backing = parts.decoded

proc matchParts[T: seq[string] | RequestParts](segments: seq[PathSegment], parts: T,
                                      params: var RouteParams, retain: static bool): bool =
  if segments.len == 0: return parts.len == 0
  let last {.cursor.} = segments[segments.high]
  let wildcard = last.kind == pskWildcard
  let optional = last.kind == pskParam and last.optional
  let required = segments.len - ord(wildcard or optional)
  if parts.len < required or (not wildcard and parts.len > segments.len):
    return false

  let checked = if wildcard: required else: parts.len
  for i in 0 ..< checked:
    let segment {.cursor.} = segments[i]
    let part {.cursor.} = parts[i]
    when T is seq[string]:
      var decoded: string
      let escaped = part.find({'%', '+'}) >= 0
      if escaped: decoded = decodeUrl(part)
      let value {.cursor.} = if escaped: decoded else: part
    else:
      let value = part
    case segment.kind
    of pskLiteral:
      if value != segment.value: return false
    of pskParam:
      if not validateParamType(value, segment.paramType): return false
      when retain:
        # The split path and route pattern can both be temporary.
        params.addOwnedPair(segment.paramName, value)
      elif T is seq[string]:
        if escaped: params.addOwnedParam(segment.paramName, move(decoded))
        else: params.addParam(segment.paramName, view(part))
      else:
        params.addParam(segment.paramName, part)
    of pskWildcard:
      break
  when T is RequestParts: retainCaptures(params, parts)
  true

proc matchRouteWithParts*(segments: seq[PathSegment], parts: seq[string],
                          params: var RouteParams): bool =
  ## Match an already split path. Keep both inputs alive while using the
  ## returned parameter views. Decoded values have their own storage.
  matchParts(segments, parts, params, false)

proc matchRoute*(segments: seq[PathSegment], path: string): (bool, RouteParams) =
  ## Match a path and retain the captured names and values in the result.
  var params: RouteParams
  let cleaned = path.strip(chars = {'/'})
  var parts: seq[string]
  if cleaned.len > 0:
    parts = cleaned.split('/')
  else:
    parts = @[]
  let matched = matchParts(segments, parts, params, true)
  return (matched, params)

proc splitPathParts*(path: string): seq[string] =
  ## Split a cleaned path into parts (pre-compute once per request).
  let cleaned = path.strip(chars = {'/'})
  if cleaned.len > 0:
    result = cleaned.split('/')
  else:
    result = @[]

proc pathWithoutQuery*(path: string): string =
  ## Strip query string from path: "/foo?bar=1" -> "/foo"
  let idx = path.find('?')
  if idx >= 0:
    return path[0 ..< idx]
  return path

proc parseQueryString*(path: string): Table[string, string] =
  ## Parse query parameters from a path or query string with URL decoding.
  ## "/search?q=hello%20world&page=2" -> {"q": "hello world", "page": "2"}
  result = initTable[string, string]()
  let idx = path.find('?')
  if idx < 0:
    return
  let qs = path[idx + 1 .. ^1]
  if qs.len == 0:
    return
  for pair in qs.split('&'):
    if pair.len == 0:
      continue
    let eqIdx = pair.find('=')
    if eqIdx >= 0:
      let key = decodeUrlIfNeeded(pair[0 ..< eqIdx])
      let val = decodeUrlIfNeeded(pair[eqIdx + 1 .. ^1])
      result[key] = val
    else:
      result[decodeUrlIfNeeded(pair)] = ""

proc parseFormBody*(body: string): Table[string, string] =
  ## Parse URL-encoded form body (application/x-www-form-urlencoded).
  ## "name=John%20Doe&age=30" -> {"name": "John Doe", "age": "30"}
  result = initTable[string, string]()
  if body.len == 0:
    return
  for pair in body.split('&'):
    if pair.len == 0:
      continue
    let eqIdx = pair.find('=')
    if eqIdx >= 0:
      let key = decodeUrlIfNeeded(pair[0 ..< eqIdx])
      let val = decodeUrlIfNeeded(pair[eqIdx + 1 .. ^1])
      result[key] = val
    else:
      result[decodeUrlIfNeeded(pair)] = ""

proc parseFormBody*(body: ByteView): Table[string, string] {.inline.} =
  ## Form decoding creates owned decoded values by definition.
  parseFormBody(body.toString())

# ============================================================
# JSON body parsing
# ============================================================

proc parseJsonBody*(body: string): JsonNode =
  ## Parse JSON from request body. Raises on invalid JSON.
  parseJson(body)

proc parseJsonBody*(body: ByteView): JsonNode {.inline.} =
  ## The stdlib JSON parser consumes an owned string.
  parseJson(body.toString())

proc parseIntParam(value: string, source: string, key: string): int =
  if value.len == 0:
    raiseRequestExtractionError(400, "Missing " & source & " parameter: " & key)
  try:
    result = parseInt(value)
  except ValueError:
    raiseRequestExtractionError(400, "Invalid " & source & " parameter '" & key & "'")

proc parseFloatParam(value: string, source: string, key: string): float =
  if value.len == 0:
    raiseRequestExtractionError(400, "Missing " & source & " parameter: " & key)
  try:
    result = parseFloat(value)
  except ValueError:
    raiseRequestExtractionError(400, "Invalid " & source & " parameter '" & key & "'")

proc parseBoolParam(value: string, source: string, key: string): bool =
  if value.len == 0:
    raiseRequestExtractionError(400, "Missing " & source & " parameter: " & key)
  try:
    result = parseBool(value)
  except ValueError:
    raiseRequestExtractionError(400, "Invalid " & source & " parameter '" & key & "'")

proc pathParamValue*(pp: RouteParams, key: string): ByteView =
  ## Return a required path parameter, raising 400 when missing.
  if key notin pp:
    raiseRequestExtractionError(400, "Missing path parameter: " & key)
  result = pp[key]

proc pathParamInt*(pp: RouteParams, key: string): int =
  ## Parse a required path parameter as int (400 on invalid/missing).
  parseIntParam(pathParamValue(pp, key).toString(), "path", key)

proc pathParamFloat*(pp: RouteParams, key: string): float =
  ## Parse a required path parameter as float (400 on invalid/missing).
  parseFloatParam(pathParamValue(pp, key).toString(), "path", key)

proc pathParamBool*(pp: RouteParams, key: string): bool =
  ## Parse a required path parameter as bool (400 on invalid/missing).
  parseBoolParam(pathParamValue(pp, key).toString(), "path", key)

proc queryParamRequired*(qp: RouteParams, key: string): ByteView =
  ## Return a required query parameter, raising 400 when missing.
  if key notin qp:
    raiseRequestExtractionError(400, "Missing query parameter: " & key)
  result = qp[key]

proc queryParamInt*(qp: RouteParams, key: string): int =
  ## Parse a required query parameter as int (400 on invalid/missing).
  parseIntParam(queryParamRequired(qp, key).toString(), "query", key)

proc queryParamInt*(qp: RouteParams, key: string, defaultVal: int): int =
  ## Parse a query parameter as int, falling back to `defaultVal` when missing.
  if key notin qp or qp[key].len == 0:
    return defaultVal
  parseIntParam(qp[key].toString(), "query", key)

proc queryParamInt*(qp: RouteParams, key: string, defaultVal: string): int =
  ## Parse a query parameter as int, using a string default when missing.
  if key notin qp or qp[key].len == 0:
    return parseIntParam(defaultVal, "query", key)
  parseIntParam(qp[key].toString(), "query", key)

proc queryParamFloat*(qp: RouteParams, key: string): float =
  ## Parse a required query parameter as float (400 on invalid/missing).
  parseFloatParam(queryParamRequired(qp, key).toString(), "query", key)

proc queryParamFloat*(qp: RouteParams, key: string, defaultVal: float): float =
  ## Parse a query parameter as float, falling back to `defaultVal` when missing.
  if key notin qp or qp[key].len == 0:
    return defaultVal
  parseFloatParam(qp[key].toString(), "query", key)

proc queryParamFloat*(qp: RouteParams, key: string, defaultVal: string): float =
  ## Parse a query parameter as float, using a string default when missing.
  if key notin qp or qp[key].len == 0:
    return parseFloatParam(defaultVal, "query", key)
  parseFloatParam(qp[key].toString(), "query", key)

proc queryParamBool*(qp: RouteParams, key: string): bool =
  ## Parse a required query parameter as bool (400 on invalid/missing).
  parseBoolParam(queryParamRequired(qp, key).toString(), "query", key)

proc queryParamBool*(qp: RouteParams, key: string, defaultVal: bool): bool =
  ## Parse a query parameter as bool, falling back to `defaultVal` when missing.
  if key notin qp or qp[key].len == 0:
    return defaultVal
  parseBoolParam(qp[key].toString(), "query", key)

proc queryParamBool*(qp: RouteParams, key: string, defaultVal: string): bool =
  ## Parse a query parameter as bool, using a string default when missing.
  if key notin qp or qp[key].len == 0:
    return parseBoolParam(defaultVal, "query", key)
  parseBoolParam(qp[key].toString(), "query", key)

# ============================================================
# Request extraction helpers
# ============================================================

proc extractClientIp*(req: HttpRequest): string =
  ## Extract client IP. Forwarded headers are trusted only when request context
  ## marks the remote peer as a trusted proxy.
  let remoteIp =
    if req.remoteAddr.len > 0: req.remoteAddr
    elif req.context.isNil: ""
    else: req.context.getOrDefault("remote_addr")

  var trustedProxy = false
  if not req.context.isNil and req.context.getOrDefault("trusted_proxy") == "1":
    trustedProxy = true

  if trustedProxy:
    let forwarded = req.getHeader("x-forwarded-for")
    if forwarded.len > 0:
      return forwarded.toString().split(',')[0].strip()
    let realIp = req.getHeader("x-real-ip")
    if realIp.len > 0:
      return realIp.toString()

  if remoteIp.len > 0:
    return remoteIp
  "unknown"

proc extractBearerToken*(req: HttpRequest): string =
  ## Extract Bearer token from Authorization header. Returns "" if not present.
  let auth = req.getHeader("authorization")
  let ownedAuth = auth.toString()
  if ownedAuth.toLowerAscii.startsWith("bearer "):
    return ownedAuth[7 .. ^1].strip()
  return ""

proc parseBasicAuth*(req: HttpRequest): (string, string) =
  ## Parse Basic auth credentials from Authorization header.
  ## Returns (username, password). Returns ("", "") if not present or invalid.
  let auth = req.getHeader("authorization")
  let ownedAuth = auth.toString()
  if not ownedAuth.toLowerAscii.startsWith("basic "):
    return ("", "")
  let encoded = ownedAuth[6 .. ^1].strip()
  try:
    let decoded = base64.decode(encoded)
    let colonIdx = decoded.find(':')
    if colonIdx < 0:
      return ("", "")
    return (decoded[0 ..< colonIdx], decoded[colonIdx + 1 .. ^1])
  except ValueError:
    return ("", "")

proc escapeHtml*(s: string): string =
  ## Escape HTML special characters to prevent XSS.
  result = newStringOfCap(s.len)
  for c in s:
    case c
    of '&': result.add "&amp;"
    of '<': result.add "&lt;"
    of '>': result.add "&gt;"
    of '"': result.add "&quot;"
    of '\'': result.add "&#x27;"
    else: result.add c

proc escapeHtml*(s: ByteView): string =
  ## Escape borrowed bytes directly into the owned encoded result.
  result = newStringOfCap(s.len)
  for c in s:
    case c
    of '&': result.add "&amp;"
    of '<': result.add "&lt;"
    of '>': result.add "&gt;"
    of '"': result.add "&quot;"
    of '\'': result.add "&#x27;"
    else: result.add c

proc checkEtag*(req: HttpRequest, etag: string): bool =
  ## Check If-None-Match header against an ETag. Returns true if client has fresh copy.
  let ifNoneMatch = req.getHeader("if-none-match")
  if ifNoneMatch.len > 0:
    # Handle comma-separated list of ETags
    for part in ifNoneMatch.toString().split(','):
      if part.strip() == etag or part.strip() == "*":
        return true
  return false

# ============================================================
# Content negotiation
# ============================================================

proc parseAcceptHeader*(header: string): seq[AcceptEntry] =
  ## Parse an Accept header into entries sorted by quality (descending).
  if header.len == 0:
    return @[]
  for part in header.split(','):
    let trimmed = part.strip()
    if trimmed.len == 0:
      continue
    let semiIdx = trimmed.find(';')
    var mediaType: string
    var quality = 1.0
    if semiIdx >= 0:
      mediaType = trimmed[0 ..< semiIdx].strip().toLowerAscii
      let params = trimmed[semiIdx + 1 .. ^1].strip()
      for param in params.split(';'):
        let p = param.strip()
        if p.startsWith("q="):
          try:
            quality = parseFloat(p[2 .. ^1])
          except ValueError:
            quality = 1.0
    else:
      mediaType = trimmed.toLowerAscii
    if mediaType.len == 0:
      continue
    if quality < 0.0:
      quality = 0.0
    elif quality > 1.0:
      quality = 1.0
    result.add AcceptEntry(mediaType: mediaType, quality: quality)
  result.sort(proc(a, b: AcceptEntry): int = cmp(b.quality, a.quality))

proc negotiateContentType*(acceptHeader: string, available: seq[string]): string =
  ## Match the best content type from `available` based on an Accept header.
  ## Returns "" if no match (406 Not Acceptable).
  if available.len == 0:
    return ""
  let entries = parseAcceptHeader(acceptHeader)
  if entries.len == 0:
    return available[0]
  var availableLower: seq[string]
  for avail in available:
    availableLower.add avail.toLowerAscii
  for entry in entries:
    if entry.quality <= 0.0:
      continue
    for i in 0 ..< availableLower.len:
      let availLower = availableLower[i]
      if entry.mediaType == availLower or entry.mediaType == "*/*":
        return available[i]
      # Partial match: text/* matches text/html
      if entry.mediaType.endsWith("/*"):
        let prefix = entry.mediaType[0 ..< entry.mediaType.len - 2]
        if availLower.startsWith(prefix & "/"):
          return available[i]
  return ""

proc negotiateContentType*(acceptHeader: ByteView,
                           available: seq[string]): string {.inline.} =
  ## Negotiate an owned content type from a borrowed Accept header.
  negotiateContentType(acceptHeader.toString(), available)

# ============================================================
# Middleware chaining
# ============================================================

proc makeWrapped(mw: Middleware, inner: HttpHandler): HttpHandler =
  result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
    mw(req, inner)

proc wrapMiddleware(middlewares: seq[Middleware], first: int,
                    finalHandler: HttpHandler): HttpHandler =
  var current = finalHandler

  for i in countdown(middlewares.len - 1, first):
    current = makeWrapped(middlewares[i], current)
  current

proc chainMiddleware*(middlewares: seq[Middleware], finalHandler: HttpHandler): HttpHandler =
  ## Wrap a final handler in middleware, building from inside out.
  wrapMiddleware(middlewares, 0, finalHandler)

# ============================================================
# Response helpers
# ============================================================

proc jsonResponse*(code: int, body: string,
                    extraHeaders: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Build a JSON HTTP response.
  typedReply(code, body, rtJson, extraHeaders)

proc htmlResponse*(code: int, body: string,
                    extraHeaders: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Build an HTML HTTP response.
  typedReply(code, body, rtHtml, extraHeaders)

proc textResponse*(code: int, body: string,
                    extraHeaders: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Build a plain-text HTTP response.
  typedReply(code, body, rtText, extraHeaders)

proc redirectResponse*(location: string, code: int = 302): HttpResponseBuilder =
  ## Build an HTTP redirect response.
  routeRedirect(location, code)

# ============================================================
# Template engine hook
# ============================================================

var activeTemplateRenderer*: TemplateRenderer = nil

proc setTemplateRenderer*(renderer: TemplateRenderer) =
  ## Set a process-global template renderer fallback.
  activeTemplateRenderer = renderer

proc setTemplateRenderer*(router: var Router, renderer: TemplateRenderer) =
  ## Set a router-scoped template renderer.
  router.templateRenderer = renderer

proc renderTemplate*(req: HttpRequest, name: string,
                     extraHeaders: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Render a template by name with no variables, returning an HTML response.
  let renderer =
    if req.templateRenderer != nil: req.templateRenderer
    else: activeTemplateRenderer
  if renderer != nil:
    let body = renderer(name, newJObject())
    return htmlResponse(200, body, extraHeaders)
  return newResponse(500, "No template renderer configured")

proc renderTemplate*(req: HttpRequest, name: string, vars: JsonNode,
                     extraHeaders: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Render a template by name with variables, returning an HTML response.
  let renderer =
    if req.templateRenderer != nil: req.templateRenderer
    else: activeTemplateRenderer
  if renderer != nil:
    let body = renderer(name, vars)
    return htmlResponse(200, body, extraHeaders)
  return newResponse(500, "No template renderer configured")

# ============================================================
# Cookie helpers
# ============================================================

proc getCookie*(req: HttpRequest, name: string): string =
  ## Parse a named cookie from the Cookie header.
  let cookieHeader = req.getHeader("cookie")
  if cookieHeader.len == 0:
    return ""
  for pair in cookieHeader.toString().split(';'):
    let trimmed = pair.strip()
    let eqIdx = trimmed.find('=')
    if eqIdx >= 0:
      let key = trimmed[0 ..< eqIdx].strip()
      if key == name:
        return trimmed[eqIdx + 1 .. ^1].strip()
  return ""

proc setCookieHeader*(name: string, value: string,
                       maxAge: int = -1, path: string = "/",
                       httpOnly: bool = false, secure: bool = false,
                       sameSite: string = ""): (string, string) =
  ## Build a Set-Cookie header tuple.
  if not isValidHeaderName(name):
    raise newException(ValueError, "Invalid cookie name")
  if not isValidHeaderValue(value) or ';' in value:
    raise newException(ValueError, "Invalid cookie value")
  if sameSite.len > 0 and sameSite notin ["Lax", "Strict", "None"]:
    raise newException(ValueError, "Invalid SameSite value")
  if path.len > 0 and not isValidHeaderValue(path):
    raise newException(ValueError, "Invalid cookie path")

  var cookie = name & "=" & value
  if path.len > 0:
    cookie &= "; Path=" & path
  if maxAge >= 0:
    cookie &= "; Max-Age=" & $maxAge
  if httpOnly:
    cookie &= "; HttpOnly"
  if secure:
    cookie &= "; Secure"
  if sameSite.len > 0:
    cookie &= "; SameSite=" & sameSite
  result = ("Set-Cookie", cookie)

# ============================================================
# Static file serving
# ============================================================

proc guessContentType*(path: string): string =
  ## Guess MIME type from file extension.
  let ext = path.splitFile().ext.toLowerAscii
  case ext
  of ".html", ".htm": "text/html; charset=utf-8"
  of ".css": "text/css; charset=utf-8"
  of ".js", ".mjs": "application/javascript; charset=utf-8"
  of ".json": "application/json"
  of ".xml": "application/xml"
  of ".txt": "text/plain; charset=utf-8"
  of ".png": "image/png"
  of ".jpg", ".jpeg": "image/jpeg"
  of ".gif": "image/gif"
  of ".svg": "image/svg+xml"
  of ".ico": "image/x-icon"
  of ".woff": "font/woff"
  of ".woff2": "font/woff2"
  of ".ttf": "font/ttf"
  of ".pdf": "application/pdf"
  of ".zip": "application/zip"
  of ".wasm": "application/wasm"
  of ".mp4": "video/mp4"
  of ".webm": "video/webm"
  of ".mp3": "audio/mpeg"
  of ".ogg": "audio/ogg"
  of ".webp": "image/webp"
  of ".avif": "image/avif"
  else: "application/octet-stream"

proc hasFileExtension(path: string): bool =
  ## Check if a path has a file extension (e.g., .html, .js).
  let (_, _, ext) = path.splitFile()
  ext.len > 0

proc serveStaticFile*(fsDir: string, urlPrefix: string,
                       reqPath: string, req: HttpRequest = HttpRequest(),
                       maxAge: int = 3600,
                       fallbackFile: string = ""): CpsFuture[HttpResponseBuilder] =
  ## Serve a static file with ETag/Last-Modified/Cache-Control support.
  ## Returns 404 if not found. Blocks ".." traversal.
  ## If fallbackFile is set and the requested file doesn't exist and the
  ## request has no file extension, serves the fallback (SPA mode).
  let fut = newCpsFuture[HttpResponseBuilder]()

  # Strip URL prefix from request path
  var relPath = reqPath
  if relPath.startsWith(urlPrefix):
    relPath = relPath[urlPrefix.len .. ^1]
  relPath = relPath.strip(chars = {'/'})

  # Block path traversal
  if ".." in relPath:
    fut.complete(newResponse(403, "Forbidden"))
    return fut

  var filePath = fsDir / relPath

  if not fileExists(filePath):
    # SPA fallback: if no file extension, try serving fallback file
    if fallbackFile.len > 0 and not hasFileExtension(relPath):
      let fallbackPath = fsDir / fallbackFile
      if fileExists(fallbackPath):
        filePath = fallbackPath
      else:
        fut.complete(newResponse(404, "Not Found"))
        return fut
    else:
      fut.complete(newResponse(404, "Not Found"))
      return fut

  let contentType = guessContentType(filePath)

  # Generate ETag from file info
  var etag = ""
  var lastModified = ""
  try:
    let info = getFileInfo(filePath)
    let size = info.size
    let mtime = info.lastWriteTime.toUnix()
    etag = "W/\"" & toHex(size) & "-" & toHex(mtime) & "\""
    lastModified = $info.lastWriteTime.utc().format("ddd, dd MMM yyyy HH:mm:ss 'GMT'")
  except OSError:
    discard

  # Check If-None-Match
  if etag.len > 0:
    let ifNoneMatch = req.getHeader("if-none-match")
    if ifNoneMatch.len > 0 and ifNoneMatch == etag:
      fut.complete(newResponse(304, "", @[
        ("ETag", etag),
        ("Cache-Control", "public, max-age=" & $maxAge)
      ]))
      return fut

  let capturedEtag = etag
  let capturedLastModified = lastModified
  let capturedMaxAge = maxAge
  let capturedContentType = contentType

  # Use asyncReadFile and chain result
  let readFut = asyncReadFile(filePath)
  readFut.addCallback(proc() =
    if readFut.hasError():
      fut.complete(newResponse(500, "Internal Server Error"))
    else:
      let data = readFut.read()
      var headers = @[("Content-Type", capturedContentType)]
      if capturedEtag.len > 0:
        headers.add ("ETag", capturedEtag)
      if capturedLastModified.len > 0:
        headers.add ("Last-Modified", capturedLastModified)
      headers.add ("Cache-Control", "public, max-age=" & $capturedMaxAge)
      fut.complete(newResponse(200, data, headers))
  )
  return fut

# ============================================================
# File response helpers
# ============================================================

proc fileResponse*(filePath: string, contentType: string = ""): CpsFuture[HttpResponseBuilder] =
  ## Read a file and return it as a response. Sets Content-Type from extension.
  let ct = if contentType.len > 0: contentType else: guessContentType(filePath)
  let readFut = asyncReadFile(filePath)
  let resultFut = newCpsFuture[HttpResponseBuilder]()
  let capturedCt = ct
  readFut.addCallback(proc() =
    if readFut.hasError():
      resultFut.complete(newResponse(404, "Not Found"))
    else:
      let data = readFut.read()
      resultFut.complete(newResponse(200, data, @[("Content-Type", capturedCt)]))
  )
  return resultFut

proc downloadResponse*(filePath: string, filename: string = ""): CpsFuture[HttpResponseBuilder] =
  ## Read a file and return it as a download (Content-Disposition: attachment).
  let fname = if filename.len > 0: filename else: extractFilename(filePath)
  let readFut = asyncReadFile(filePath)
  let resultFut = newCpsFuture[HttpResponseBuilder]()
  let capturedFname = fname
  readFut.addCallback(proc() =
    if readFut.hasError():
      resultFut.complete(newResponse(404, "Not Found"))
    else:
      let data = readFut.read()
      let ct = guessContentType(filePath)
      resultFut.complete(newResponse(200, data, @[
        ("Content-Type", ct),
        ("Content-Disposition", "attachment; filename=\"" & capturedFname & "\"")
      ]))
  )
  return resultFut

# ============================================================
# Route listing
# ============================================================

proc listRoutes*(router: Router): string =
  ## Return a human-readable listing of all routes.
  for i in 0 ..< router.routes.len:
    let route {.cursor.} = router.routes[i]
    let meth = if route.meth == "*": "ANY" else: route.meth
    let pattern = segmentsToPattern(route.segments)
    let name = if route.name.len > 0: " [" & route.name & "]" else: ""
    result.add meth & "\t" & pattern & name & "\n"

proc setAppState*(router: var Router, state: RootRef) =
  ## Attach typed application state to this router.
  router.appState = state

# ============================================================
# Named route URL generation
# ============================================================

proc urlFor*(router: Router, name: string,
              params: Table[string, string] = initTable[string, string]()): string =
  ## Generate a URL for a named route by filling in path parameters.
  for i in 0 ..< router.routes.len:
    let route {.cursor.} = router.routes[i]
    if route.name == name:
      result = ""
      for seg in route.segments:
        result.add "/"
        case seg.kind
        of pskLiteral:
          result.add seg.value
        of pskParam:
          if seg.paramName in params:
            result.add encodeUrl(params[seg.paramName], usePlus = false)
          else:
            result.add "{" & seg.paramName & "}"
        of pskWildcard:
          result.add "*"
      if result.len == 0:
        result = "/"
      return result
  return ""

# ============================================================
# Router dispatch
# ============================================================

proc defaultErrorResponse(err: ref CatchableError): HttpResponseBuilder =
  if err of RequestExtractionError:
    let failure = cast[ref RequestExtractionError](err)
    newResponse(failure.statusCode, failure.msg)
  elif err of JsonParsingError:
    newResponse(400, view("Invalid JSON body"))
  else:
    newResponse(500, view("Internal Server Error"))

template inspectResponse(fut: CpsFuture[HttpResponseBuilder], name: untyped) =
  # The owning future outlives the inspection. An older runtime still
  # provides an independent copy through read().
  when declared(readBorrowed):
    let name {.cursor.} = fut.readBorrowed()
  else:
    let name = fut.read()

proc passesRoute(resp: HttpResponseBuilder): bool {.inline.} =
  resp.control == rcPassRoute or resp.statusCode == -1

proc passesRoute(fut: CpsFuture[HttpResponseBuilder]): bool {.inline.} =
  inspectResponse(fut, resp)
  resp.passesRoute()

proc onRouteFailure(fut: CpsFuture[HttpResponseBuilder], cb: sink proc() {.closure.}) =
  # A valid response has no cancellation work to schedule.
  when declared(addFailureCallback):
    if fut.isLocalFast:
      fut.addFailureCallback(move(cb))
      return
  fut.addCallback(move(cb))

proc forwardResponse(dest, src: CpsFuture[HttpResponseBuilder]) =
  when declared(completeFrom):
    dest.completeFrom(src)
  else:
    if src.isCancelled:
      dest.cancel()
    elif src.hasError():
      dest.fail(src.getError())
    else:
      dest.complete(src.read())

template independentReply(req, request, invoke: untyped): untyped =
  # A public handler or a middleware's next callback may publish its future
  # outside this dispatch. Never give it the connection's borrowing window.
  if req.hasReplyInput:
    var request = req
    request.retainReplyInput(ByteView())
    invoke
  else:
    let request {.cursor.} = req
    invoke

proc runMiddleware(middlewares: seq[Middleware], finalHandler: HttpHandler,
                   r: HttpRequest): CpsFuture[HttpResponseBuilder] =
  independentReply(r, request):
    case middlewares.len
    of 0: finalHandler(request)
    of 1: middlewares[0](request, finalHandler)
    else: middlewares[0](request, wrapMiddleware(middlewares, 1, finalHandler))

proc ownedResponse(response: sink HttpResponseBuilder): CpsFuture[HttpResponseBuilder] {.inline.} =
  when declared(completedFutureOwned): completedFutureOwned(response)
  else: completedFuture(response)

proc installRoute*(route: var RouteEntry, action: RouteHandler) =
  ## Install a future-returning route.
  route.handler = action
  when declared(CpsPoll): route.immediate = nil
  else: route.immediate = action
  route.adapter = action

proc futureResponse*(response: sink RouteOutcome): CpsFuture[HttpResponseBuilder] {.inline.} =
  ## Return the existing future or wrap a completed route value for an async caller.
  when declared(CpsPoll): response.asFuture()
  else: response

proc takeResponse(response: sink RouteOutcome, value: var HttpResponseBuilder):
    CpsFuture[HttpResponseBuilder] {.inline.} =
  when declared(CpsPoll):
    result = move(response.future)
    if result == nil: value = move(response.value)
  else:
    result = response

proc bindParams(handler: RouteHandler, pp, qp: RouteParams): HttpHandler =
  # Keep the closure allocation out of calls using the prebuilt chain.
  result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    handler(req, pp, qp)

type ConnectionHandler* = object
  ## Bind a single HTTP/1 connection to its immutable public handler.
  ## Only toHandler can supply a router, and only on a real request.
  entry: HttpHandler
  router: Router

proc connectionHandler*(handler: HttpHandler): ConnectionHandler =
  ## Keep a handler and its resolved routing state for one HTTP connection.
  ConnectionHandler(entry: handler)

var inlineResponse {.threadvar.}: ptr HttpResponseBuilder
var inlineRouter {.threadvar.}: ptr Router

when declared(CpsPoll):
  proc capturedEndpoint(run: InlineRoute, pp, qp: RouteParams): HttpHandler =
    # next may escape. Close over owned arguments, never the caller's slot.
    result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      let output = inlineResponse
      inlineResponse = nil
      independentReply(req, request):
        if output != nil: return takeResponse(run(request, pp, qp), output[])
        return futureResponse(run(request, pp, qp))

  proc capturedLayer(run: InlineMiddleware, wrapper: Middleware,
                     next: HttpHandler): HttpHandler =
    # next owns the remainder of the chain and can be called more than once.
    result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      let output = inlineResponse
      inlineResponse = nil
      if output == nil: return wrapper(req, next)
      independentReply(req, request):
        return takeResponse(run(request, next), output[])

  let layerProc = rawProc(capturedLayer(nil, nil, nil))
  type DirectHandler = proc(req: HttpRequest): RouteOutcome {.closure.}

  proc bindAction(publicCall: HttpHandler, action: DirectHandler): HttpHandler =
    result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      let output = inlineResponse
      if output == nil: return publicCall(req)
      inlineResponse = nil
      independentReply(req, request):
        return takeResponse(action(request), output[])

  let actionProc = rawProc(bindAction(nil, nil))
  let endpointProc = rawProc(capturedEndpoint(nil, RouteParams(), RouteParams()))

  # Sibling procs share one immutable set of owned parameters. A retained
  # next identifies its layer by code address, never by a mutable cursor.
  # Longer or runtime-selected chains use the general binder below.
  const MaxSharedLayers = 4
  proc newNextBinding(): NextBinding =
    var plan: NextPlan
    var pp, qp: RouteParams
    proc endpoint(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
      let output = inlineResponse
      inlineResponse = nil
      independentReply(req, request):
        if output != nil: return takeResponse(plan.run(request, pp, qp), output[])
        return futureResponse(plan.run(request, pp, qp))

    template member(name, previous: untyped, offset: static[int]) =
      proc name(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let output = inlineResponse
        inlineResponse = nil
        let item {.cursor.} = plan.layers[offset]
        if output == nil: return item.wrapper(req, previous)
        independentReply(req, request):
          return takeResponse(item.action(request, previous), output[])

    member(first, endpoint, 0)
    member(second, first, 1)
    member(third, second, 2)
    member(fourth, third, 3)
    result = proc(selected: NextPlan, path, query: RouteParams, depth: int): HttpHandler =
      plan = selected
      pp = path
      qp = query
      case depth
      of -1: discard
      of 1: result = first
      of 2: result = second
      of 3: result = third
      of 4: result = fourth
      else: result = endpoint

  let sharedLayout = block:
    var entries: array[MaxSharedLayers + 1, pointer]
    var common = true
    let make = newNextBinding()
    for i in 0 .. MaxSharedLayers:
      let bound = make(nil, RouteParams(), RouteParams(), i)
      entries[i] = rawProc(bound)
      if rawEnv(bound) != rawEnv(make): common = false
    (entries: entries, common: common)

  when declared(isUniqueRef):
    var
      idleNext {.threadvar.}: NextBinding
      nextCleanup {.threadvar.}: CaptureCleanup

    proc dropNext() {.gcsafe, raises: [].} =
      nextCleanup = ccReleased
      idleNext = nil

  proc acquireNext(): NextBinding {.inline.} =
    when declared(isUniqueRef):
      if idleNext != nil: return move(idleNext)
    newNextBinding()

  proc retireNext(binding: var NextBinding) =
    # All siblings share the binder's environment. Do not clear any
    # captures if an asynchronous or saved next still refers to it.
    when declared(isUniqueRef):
      if not sharedLayout.common or idleNext != nil or nextCleanup == ccReleased: return
      let owner {.cursor.} = cast[RootRef](rawEnv(binding))
      if owner == nil or not isUniqueRef(owner): return
      discard binding(nil, RouteParams(), RouteParams(), -1)
      when declared(onThreadDestruction):
        if nextCleanup == ccUnused:
          if not onCacheExit(dropNext):
            nextCleanup = ccReleased
            return
          nextCleanup = ccRegistered
      idleNext = move(binding)

  proc planNext(route: RouteEntry): NextPlan =
    if route.immediate == nil or route.adapter != route.handler or
        route.actions.high notin 0 .. MaxSharedLayers: return
    for i in 1 .. route.actions.high:
      if route.actions[i] == nil: return
    result = NextPlan(run: route.immediate)
    for i in countdown(route.actions.high, 1):
      result.layers.add (route.compiledMiddlewares[i], route.actions[i])

  proc pollInlineHttpCall*(handler: HttpHandler, req: HttpRequest): CpsPoll[HttpResponseBuilder] =
    ## Only a known endpoint or bound layer can consume a direct await.
    ## Saved calls and arbitrary application closures retain their futures.
    if rawProc(handler) notin [endpointProc, layerProc, actionProc] and
        rawProc(handler) notin sharedLayout.entries:
      result.future = handler(req)
      return
    inlineResponse = addr result.value
    try:
      result.future = handler(req)
    finally:
      inlineResponse = nil
    if result.future == nil and result.value.control == rcNone:
      offerFields(result.value.headers)

proc bindEndpoint(route: RouteEntry, pp, qp: RouteParams,
                  binding: NextBinding = nil): HttpHandler =
  when declared(CpsPoll):
    if binding != nil:
      return binding(route.sharedNextPlan, pp, qp, route.sharedNextPlan.layers.len)
    if route.handler == route.adapter and route.immediate != nil:
      return capturedEndpoint(route.immediate, pp, qp)
  bindParams(route.handler, pp, qp)

# Middleware can retain next or keep its returned future while the
# connection reads more requests. Bind those parameters independently.
proc retainArgument(data: ByteView, storage: RouteParamsOverflow,
                    offset: var int): ByteView {.inline.} =
  if data.len == 0: return
  let first = offset
  copyMem(addr storage.decoded[first], data.data, data.len)
  offset += data.len
  result = view(storage.decoded)[first ..< offset]

proc retainPair(pair: RouteParamEntry, storage: RouteParamsOverflow,
                offset: var int): RouteParamEntry {.inline.} =
  result.name = retainArgument(pair.name, storage, offset)
  result.value = retainArgument(pair.value, storage, offset)

proc retainEndpoint(route: RouteEntry, pp, qp: RouteParams,
                    binding: NextBinding = nil): HttpHandler =
  if pp.count == 0 and qp.query.len == 0:
    return bindEndpoint(route, pp, qp, binding)
  var path, query: RouteParams
  # Decoded query pairs already own all their bytes. Raw query text and
  # path captures (including names from editable routes) can be borrowed.
  var size = qp.query.len
  for i in 0 ..< int(pp.count):
    size += pp.entries[i].name.len + pp.entries[i].value.len
  if pp.extra != nil:
    for pair in pp.extra.entries: size += pair.name.len + pair.value.len
  let bytes = captureBytes(size, if pp.extra == nil: 0 else: pp.extra.entries.len)
  var offset = 0
  if pp.count != 0:
    path.extra = bytes
    path.count = pp.count
    for i in 0 ..< int(pp.count):
      path.entries[i] = retainPair(pp.entries[i], bytes, offset)
    if pp.extra != nil:
      for pair in pp.extra.entries:
        bytes.entries.add retainPair(pair, bytes, offset)
  if qp.query.len != 0:
    query.extra = bytes
    query.query = retainArgument(qp.query, bytes, offset)
  else:
    query = qp

  bindEndpoint(route, path, query, binding)

proc empty(p: RouteParams): bool {.inline.} =
  p.count == 0 and p.query.len == 0 and p.extra == nil

proc reusable(route: RouteEntry): bool {.inline.} =
  # routerObj exposes the handler and the compiled middleware sequence.
  # Replacements take effect on the very next call.
  let saved {.cursor.} = route.prepared
  if saved == nil or not route.hasCompiledMiddlewares or
      route.handler != saved.handler or
      route.compiledMiddlewares.len != saved.suffix.len + 1: return false
  for i, mw in saved.suffix:
    if route.compiledMiddlewares[i + 1] != mw: return false
  true

proc runRoute(router: Router, route: RouteEntry, r: HttpRequest,
              pp, capturedQp: RouteParams): CpsFuture[HttpResponseBuilder] =
  if route.reusable() and pp.empty and capturedQp.empty:
    independentReply(r, request):
      return route.compiledMiddlewares[0](request, route.prepared.invoke)
  let inner = retainEndpoint(route, pp, capturedQp)
  if route.hasCompiledMiddlewares:
    return runMiddleware(route.compiledMiddlewares, inner, r)
  if router.beforeMiddlewares.len == 0 and router.afterMiddlewares.len == 0:
    return runMiddleware(route.middlewares, inner, r)
  let allMw = router.beforeMiddlewares & route.middlewares & router.afterMiddlewares
  runMiddleware(allMw, inner, r)

when declared(CpsPoll):
  proc installRoute*(route: var RouteEntry, action: InlineRoute) =
    ## Pair a generated action with the public handler that returns a future.
    ## Replacing that handler disables the direct call for this entry.
    let run = action
    route.handler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
      independentReply(req, request):
        futureResponse(run(request, pp, qp))
    route.adapter = route.handler
    route.immediate = action

proc installNotFound*(router: Router, action: InlineRoute) =
  ## Keep both forms of the generated not-found handler for fallback dispatch.
  let run = action
  router.notFoundHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    independentReply(req, request):
      futureResponse(run(request, RouteParams(), RouteParams()))
  router.missing = (router.notFoundHandler, action)

proc installErrorHandler*(router: Router, action: ErrorAction) =
  ## Bind a recovery action and its public future-returning handler.
  let run = action
  router.errorHandler = proc(req: HttpRequest, err: ref CatchableError):
      CpsFuture[HttpResponseBuilder] =
    independentReply(req, request):
      futureResponse(run(request, err, RouteParams(), RouteParams()))
  router.recovery = (router.errorHandler, action)

proc addMiddlewareEntry*(hooks: var HookPlan, wrapper: Middleware,
                         action: InlineMiddleware) =
  ## Register a named middleware action for a closed DSL handler.
  hooks.entries.add (wrapper, action)

proc addBefore*(hooks: var HookPlan, wrapper: Middleware, action: InlineRoute) =
  ## Record the public wrapper and its matching generated before hook.
  hooks.before.add (wrapper, action)

proc addAfter*(hooks: var HookPlan, wrapper: Middleware, action: InlineAfter) =
  ## Record a synchronous after hook that may keep the response unchanged.
  hooks.after.add (wrapper, action, AfterAction(nil))

proc addAfter*(hooks: var HookPlan, wrapper: Middleware, action: AfterAction) =
  ## Record an after hook that may suspend before returning the response.
  hooks.after.add (wrapper, InlineAfter(nil), action)

proc directHooksMatch(router: Router, route: RouteEntry): bool {.inline.} =
  if not route.hasCompiledMiddlewares: return false
  let chain {.cursor.} = route.compiledMiddlewares
  if chain.len != router.hooks.before.len + router.hooks.after.len: return false
  var i = 0
  for item in router.hooks.before:
    if item.wrapper != chain[i]: return false
    inc i
  for item in router.hooks.after:
    if item.wrapper != chain[i]: return false
    inc i
  true

proc fallbackHooksMatch(router: Router): bool =
  # Fallback chains are public too. A changed wrapper or a custom
  # middleware must be invoked through its public next handler.
  if router.globalMiddlewares.len != 0 or
      router.beforeMiddlewares.len != router.hooks.before.len or
      router.afterMiddlewares.len != router.hooks.after.len: return false
  for i, hook in router.hooks.before:
    if hook.wrapper != router.beforeMiddlewares[i]: return false
  for i, hook in router.hooks.after:
    if hook.wrapper != router.afterMiddlewares[i]: return false
  true

proc bindNext(route: RouteEntry, endpoint: HttpHandler): HttpHandler =
  # Bind only the suffix. The outer middleware receives next directly.
  result = endpoint
  for i in countdown(route.compiledMiddlewares.high, 1):
    when declared(CpsPoll):
      if route.actions.len != 0 and route.actions[i] != nil:
        result = capturedLayer(route.actions[i], route.compiledMiddlewares[i], result)
        continue
    result = makeWrapped(route.compiledMiddlewares[i], result)

proc installHooks*(router: Router, hooks: sink HookPlan) =
  ## Bind generated hooks and precompose parameter-free middleware chains.
  router.hooks = move(hooks)
  for route in router.routes.mitems:
    let chain {.cursor.} = route.compiledMiddlewares
    if not route.hasCompiledMiddlewares or chain.len == 0 or
        router.directHooksMatch(route): continue
    # Only the closed DSL installs direct actions. Resolve each wrapper
    # once, leaving a nil entry for a factory or runtime-selected operation.
    for i, wrapper in chain:
      for entry in router.hooks.entries:
        if entry.wrapper == wrapper:
          if route.actions.len == 0: route.actions.setLen(chain.len)
          route.actions[i] = entry.action
          break
    when declared(CpsPoll):
      # A public middleware can still call the same owned endpoint. The
      # middleware itself is invoked with its ordinary future contract.
      if chain.len == 1 and route.actions.len == 0: route.actions.setLen(1)
      route.sharedNextPlan = planNext(route)
    var fixed = true
    for part in route.segments:
      if part.kind != pskLiteral: fixed = false
    if fixed:
      let endpoint = bindEndpoint(route, RouteParams(), RouteParams())
      route.prepared = PreparedNext(handler: route.handler,
        suffix: chain[1 ..< chain.len], invoke: bindNext(route, endpoint))
  router.hooks.entries = @[]

proc continuesRoute(fut: CpsFuture[HttpResponseBuilder]): bool {.inline.} =
  inspectResponse(fut, value)
  value.control == rcContinue or value.statusCode == 0

proc callRoute(router: Router, req: HttpRequest, pp, qp: RouteParams,
               immediate: InlineRoute, handler: RouteHandler, first: int,
               step: var RouteStep, value: var HttpResponseBuilder,
               owner: CpsFuture[HttpResponseBuilder] = nil) =
  # A recognized chain has no user-supplied next handler that could escape.
  # Step over completed hooks in place. Save the invocation only on a wait.
  for i in first ..< router.hooks.before.len:
    if owner != nil and owner.finished: return
    var check: HttpResponseBuilder
    let pending = takeResponse(router.hooks.before[i].action(req, RouteParams(), qp), check)
    if pending == nil:
      if check.control != rcContinue and check.statusCode != 0:
        value = move(check)
        return
    elif not pending.finished:
      if step.next < 0 and immediate == nil:
        step.before = BeforeResume(next: i + 1, preset: true, reply: move(value))
      else:
        step.before = BeforeResume(next: i + 1, preset: false, pp: pp, qp: qp,
                                   immediate: immediate, handler: handler)
      step.response = pending
      return
    elif pending.hasError or not pending.continuesRoute:
      step.response = pending
      return
  if owner != nil and owner.finished: return
  step.after = router.hooks.after.len
  if step.next < 0:
    # A fallback has no captured parameters. Its before hooks still see
    # the request query. A built-in reply is already in value.
    if immediate != nil:
      step.response = takeResponse(immediate(req, RouteParams(), RouteParams()), value)
  elif immediate != nil:
    step.response = takeResponse(immediate(req, pp, qp), value)
  else:
    independentReply(req, request):
      step.response = handler(request, pp, qp)

proc applyAfter(router: Router, req: HttpRequest, step: var RouteStep,
                value: var HttpResponseBuilder) =
  dec step.after
  let item {.cursor.} = router.hooks.after[step.after]
  template apply(input: untyped, owned: static bool) =
    if item.immediate != nil:
      var unchanged = false
      let replacement = item.immediate(req, input, input.headers, unchanged)
      if not unchanged:
        value = replacement
        step.response = nil
    else:
      # An inline reply belongs to this invocation. An observable
      # result still belongs to the source future and must be copied.
      when owned and declared(CpsPoll):
        let next = item.action(req, move(input))
        step.response = takeResponse(next, value)
      else:
        step.response = takeResponse(item.action(req, input), value)
        if step.response != nil: value = default(HttpResponseBuilder)
  if step.response != nil:
    # Keep the borrowed source alive until the hook has returned.
    let source = step.response
    inspectResponse(source, original)
    if not req.inReplyInput(original.body):
      apply(original, false)
      return
    value = original
    step.response = nil
  # The hook may keep a copy of the complete response. A reply still
  # pointing into the current request needs an owner before that call.
  if req.inReplyInput(value.body):
    value.copyBody(value.body)
  apply(value, true)

proc applyHead(value: var HttpResponseBuilder) =
  # Apply the representation length once, after a GET handler accepts HEAD.
  var dst = 0
  for i in 0 ..< value.headers.len:
    if eqCaseInsensitive(value.headers[i][0], "content-length"): continue
    if dst != i: value.headers[dst] = move(value.headers[i])
    inc dst
  value.headers.setLen(dst)
  value.headers.add ("Content-Length", $value.body.len)
  value.clearBody()

proc handleRouteError(router: Router, req: HttpRequest, step: var RouteStep,
                      value: var HttpResponseBuilder, err: ref CatchableError) =
  step.response = nil
  step.before = nil
  step.after = 0
  if step.recovering:
    value = newResponse(500, view("Internal Server Error"))
  elif router.errorHandler == nil:
    value = defaultErrorResponse(err)
  else:
    step.recovering = true
    try:
      if router.recovery.adapter == router.errorHandler:
        step.response = takeResponse(router.recovery.action(req, err,
            RouteParams(), RouteParams()), value)
      else:
        independentReply(req, request):
          step.response = router.errorHandler(request, err)
    except CatchableError:
      value = newResponse(500, view("Internal Server Error"))

proc settleRoute(router: Router, req: HttpRequest, step: var RouteStep,
                 value: var HttpResponseBuilder,
                 owner: CpsFuture[HttpResponseBuilder]): RouteStatus =
  # The same action order applies whether the handler returned a value,
  # a ready future, or a future that settled after the caller returned.
  while true:
    if step.response != nil:
      if not step.response.finished: return rsWait
      if step.response.isCancelled: return rsDone
      if step.response.hasError:
        let err = step.response.getError()
        handleRouteError(router, req, step, value, err)
        continue
    if owner != nil and owner.finished: return rsDone
    if step.before != nil:
      let saved = move(step.before)
      if step.response.continuesRoute:
        step.response = nil
        try:
          if saved.preset:
            value = move(saved.reply)
            callRoute(router, req, RouteParams(), queryParamsView(req.path), nil, nil,
                      saved.next, step, value, owner)
          else:
            callRoute(router, req, saved.pp, saved.qp, saved.immediate, saved.handler,
                      saved.next, step, value, owner)
        except CatchableError as err:
          handleRouteError(router, req, step, value, err)
        continue
    if step.after > 0:
      try:
        applyAfter(router, req, step, value)
      except CatchableError as err:
        handleRouteError(router, req, step, value, err)
      continue
    break
  if step.next >= 0:
    let passed =
      if step.response != nil: step.response.passesRoute()
      else: value.passesRoute()
    if passed:
      step.passed = true
      step.response = nil
      value = default(HttpResponseBuilder)
      return rsPass
  if step.implicitHead:
    if step.response != nil:
      value = step.response.read()
      step.response = nil
    applyHead(value)
  rsDone

proc callFirst(route: RouteEntry, req: HttpRequest, pp, qp: RouteParams,
               value: var HttpResponseBuilder): CpsFuture[HttpResponseBuilder] =
  let action {.cursor.} = route.actions[0]
  let layer {.cursor.} = route.compiledMiddlewares[0]
  template callWith(next: HttpHandler) =
    independentReply(req, request):
      if action != nil:
        return takeResponse(action(request, next), value)
      return layer(request, next)

  if route.prepared != nil and pp.empty and qp.empty:
    callWith(route.prepared.invoke)
  when declared(CpsPoll):
    if route.sharedNextPlan != nil:
      var binding = acquireNext()
      var next = retainEndpoint(route, pp, qp, binding)
      try:
        callWith(next)
      finally:
        next = nil
        retireNext(binding)
  let rest = bindNext(route, retainEndpoint(route, pp, qp))
  callWith(rest)

proc startWrappedRoute(router: Router, route: RouteEntry, req: HttpRequest,
                       pp, qp: RouteParams, step: var RouteStep,
                       value: var HttpResponseBuilder) =
  if route.bound == hookAction:
    callRoute(router, req, pp, qp, route.immediate, route.handler, 0, step, value)
    return
  if route.actions.len != 0:
    step.response = callFirst(route, req, pp, qp, value)
    return
  let wrapped =
    if route.hasCompiledMiddlewares: route.compiledMiddlewares.len != 0
    else: route.middlewares.len != 0 or router.beforeMiddlewares.len != 0 or
          router.afterMiddlewares.len != 0
  let original = route.handler == route.adapter
  if wrapped:
    if not original or not router.directHooksMatch(route):
      step.response = runRoute(router, route, req, pp, qp)
      return
    callRoute(router, req, pp, qp, route.immediate, route.handler, 0, step, value)
    return
  if original and route.immediate != nil:
    step.response = takeResponse(route.immediate(req, pp, qp), value)
  else:
    independentReply(req, request):
      step.response = route.handler(request, pp, qp)

proc fixedReply(response: sink HttpResponseBuilder): HttpHandler =
  let saved = move(response)
  result = proc(_: HttpRequest): CpsFuture[HttpResponseBuilder] =
    ownedResponse(saved)

proc startFallback(router: Router, req: HttpRequest, step: var RouteStep,
                   value: var HttpResponseBuilder, handler: HttpHandler = nil) =
  step.next = -1
  step.after = 0
  step.recovering = false
  try:
    if router.beforeMiddlewares.len == 0 and router.globalMiddlewares.len == 0 and
        router.afterMiddlewares.len == 0:
      if handler != nil:
        if router.missing.adapter == handler:
          step.response = takeResponse(router.missing.action(req, RouteParams(),
              RouteParams()), value)
        else:
          independentReply(req, request):
            step.response = handler(request)
    elif (handler == nil or handler == router.missing.adapter) and router.fallbackHooksMatch:
      let action = if handler == nil: InlineRoute(nil) else: router.missing.action
      callRoute(router, req, RouteParams(), queryParamsView(req.path), action, nil, 0,
                step, value)
    else:
      let chain = router.beforeMiddlewares & router.globalMiddlewares & router.afterMiddlewares
      let action = if handler != nil: handler else: fixedReply(move(value))
      step.response = runMiddleware(chain, action, req)
  except CatchableError as err:
    handleRouteError(router, req, step, value, err)

proc addMethod(allowed: var AllowedMethods, meth: string): bool =
  # Preserve declaration order, including for nonstandard verbs.
  let id =
    case meth
    of "GET": amGet
    of "HEAD": amHead
    of "POST": amPost
    of "PUT": amPut
    of "DELETE": amDelete
    of "PATCH": amPatch
    of "OPTIONS": amOptions
    of "*":
      allowed.seen = {amGet .. amOptions}
      allowed.text = "GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS"
      return true
    else:
      if meth in allowed.other: return false
      allowed.other.add meth
      amOther
  if id != amOther and id in allowed.seen: return false
  if allowed.seen == {}: allowed.text = newStringOfCap(48)
  else: allowed.text.add ", "
  allowed.seen.incl id
  allowed.text.add meth

proc fallback(router: Router, req: HttpRequest, parts: RequestParts,
              step: var RouteStep, value: var HttpResponseBuilder) =
  # If an explicit handler passed, there is no unsupported-method error.
  let options = req.meth == "OPTIONS"
  if options or not step.passed:
    var allowed: AllowedMethods
    if router.selectRoute != nil:
      var ignored: RouteParams
      discard router.selectRoute(req.meth, parts, ignored, addr allowed)
    else:
      for i in 0 ..< router.routes.len:
        let route {.cursor.} = router.routes[i]
        var ignored: RouteParams
        if not matchParts(route.segments, parts, ignored, false): continue
        if addMethod(allowed, route.meth): break
    if allowed.seen != {}:
      if amGet in allowed.seen: discard addMethod(allowed, "HEAD")
      if options:
        value = newResponse(204, "", @[("Allow", move(allowed.text)), ("Content-Length", "0")])
      else:
        discard addMethod(allowed, "OPTIONS")
        value = newResponse(405, view("Method Not Allowed"), @[("Allow", move(allowed.text))])
      startFallback(router, req, step, value)
      return
  if router.notFoundHandler == nil: value = newResponse(404, view("Not Found"))
  startFallback(router, req, step, value, router.notFoundHandler)

proc firstRoute(router: Router, verb: ByteView, parts: RequestParts,
                step: RouteStep, pp: var RouteParams): int {.inline.} =
  # A pass, including one after suspension, resumes at the following
  # entry. An implicit HEAD retries only GET routes in declaration order.
  if step.next == 0 and router.selectRoute != nil and
      (not step.implicitHead or not step.passed):
    # A matching catch-all already ran during explicit HEAD dispatch.
    # After a pass, keep the exact GET-only continuation below.
    let actual = if step.implicitHead: view("GET") else: verb
    result = router.selectRoute(actual, parts, pp, nil)
    if result >= 0: retainCaptures(pp, parts)
    return
  for i in step.next ..< router.routes.len:
    let route {.cursor.} = router.routes[i]
    if step.implicitHead:
      if route.meth != "GET": continue
    elif route.meth != verb and route.meth != "*":
      continue
    if matchParts(route.segments, parts, pp, false): return i
    pp = default(RouteParams)
  -1

proc invokeWrapped(router: Router, req: HttpRequest, index: int, pp, qp: RouteParams,
                   step: var RouteStep, output: var HttpResponseBuilder,
                   owner: CpsFuture[HttpResponseBuilder]): RouteStatus =
  try:
    startWrappedRoute(router, router.routes[index], req, pp, qp, step, output)
  except CatchableError as err:
    handleRouteError(router, req, step, output, err)
  settleRoute(router, req, step, output, owner)

proc publishSelected(dest: var HttpResponseBuilder, reply: sink HttpResponseBuilder): bool {.inline.} =
  # The compiler can fold the acceptance check for a constant result.
  # Assign normally so the previous slot's header and body owners retire.
  result = not passesRoute(reply)
  dest = reply

template invokeSelected(router, req, index, pp, qp, step, dest, owner,
                        canFinish, action: untyped, selecting: static[bool] = false): RouteStatus =
  # A closed router can invoke its named action without loading the adapter.
  # The general scan supplies its installed action. Both use the same rules
  # for exceptions, pass, pending responses and middleware.
  block:
    step.next = index + 1
    step.recovering = false
    if router.routes[index].bound != directAction:
      invokeWrapped(router, req, index, pp, qp, step, dest, owner)
    else:
      try:
        when typeof(action(req, pp, qp)) is HttpResponseBuilder:
          if publishSelected(dest, action(req, pp, qp)) and canFinish:
            when selecting: return
            else: return rsDone
        elif declared(CpsPoll):
          var reply = action(req, pp, qp)
          if reply.future == nil:
            if publishSelected(dest, move(reply.value)) and canFinish:
              when selecting: return
              else: return rsDone
          else:
            step.response = move(reply.future)
        else:
          step.response = action(req, pp, qp)
      except CatchableError as err:
        handleRouteError(router, req, step, dest, err)
      settleRoute(router, req, step, dest, owner)

proc advanceRoute(router: Router, req: HttpRequest, step: var RouteStep,
                  value: var HttpResponseBuilder,
                  owner: CpsFuture[HttpResponseBuilder] = nil): RouteStatus =
  if step.response != nil:
    result = settleRoute(router, req, step, value, owner)
    if result != rsPass: return
  # Split once for the scan. A suspended handler that accepts the request
  # returns above, without reparsing anything on resume.
  let q = req.path.find('?')
  let clean = if q >= 0: req.path[0 ..< q] else: req.path
  let parts = splitRequestPath(clean)
  let redirect = router.trailingSlash == tsbRedirect and clean.len > 1 and clean[^1] == '/'
  var qp: RouteParams
  var parsedQuery = false
  while true:
    while step.next < router.routes.len:
      var pp: RouteParams
      let i = firstRoute(router, req.meth, parts, step, pp)
      if i < 0: break
      if redirect and not step.implicitHead:
        var target = clean[0 .. ^2].toString()
        if q >= 0: target.add req.path[q .. ^1].toString()
        value = redirectResponse(target, 301)
        startFallback(router, req, step, value)
        return settleRoute(router, req, step, value, owner)
      if q >= 0 and not parsedQuery:
        qp = queryParamsAt(req.path, q)
        parsedQuery = true
      result = invokeSelected(router, req, i, pp, qp, step, value, owner,
                              owner == nil and not step.implicitHead,
                              router.routes[i].immediate)
      if result != rsPass: return
    if step.implicitHead or req.meth != "HEAD": break
    step.implicitHead = true
    step.next = 0
  fallback(router, req, parts, step, value)
  result = settleRoute(router, req, step, value, owner)

proc awaitRoute(router: Router, req: HttpRequest,
                first: sink RouteStep): CpsFuture[HttpResponseBuilder] =
  # Allocate one subscription only after a real suspension. A delayed pass
  # replaces the active step, without retaining previous handlers.
  let output = newCpsFuture[HttpResponseBuilder]()
  var active = move(first)
  var advancing: Atomic[bool]
  proc stop() =
    if output.isCancelled and not advancing.exchange(true, moAcquireRelease):
      if active.response != nil and not active.response.finished: active.response.cancel()
  proc ready() =
    if advancing.exchange(true, moAcquireRelease) or output.finished: return
    try:
      var value: HttpResponseBuilder
      let state = advanceRoute(router, req, active, value, output)
      if state == rsWait:
        advancing.store(false, moRelease)
        if output.isCancelled: stop()
        else: active.response.addCallback(ready)
      elif not output.finished:
        if active.response != nil: forwardResponse(output, active.response)
        else:
          when declared(completeOwned): output.completeOwned(move(value))
          else: output.complete(value)
    except CatchableError as err:
      if not output.finished: output.fail(err)
  output.onRouteFailure(stop)
  active.response.addCallback(ready)
  output

proc finishRoutes(router: Router, req: HttpRequest, step: var RouteStep,
                  first: RouteStatus, value: var HttpResponseBuilder,
                  pending: var CpsFuture[HttpResponseBuilder]) =
  # A miss, pass, wrapped route, recovered error or pending action uses
  # exactly the continuation produced while invoking the selected route.
  var status = first
  if status == rsPass:
    # No match or explicit pass. Continue from step.next.
    status = advanceRoute(router, req, step, value)
  if status == rsWait:
    pending = awaitRoute(router, req, move(step))
  elif step.response != nil:
    pending = move(step.response)

proc pollStored(router: Router, req: HttpRequest, index: int, pp: RouteParams,
                value: var HttpResponseBuilder, pending: var CpsFuture[HttpResponseBuilder]) {.noinline.} =
  # A negative index starts the ordinary scan. Otherwise use the installed
  # adapter for the already matched route, including any current wrappers.
  var step: RouteStep
  var status = rsPass
  if index >= 0:
    status = invokeSelected(router, req, index, pp, router.emptyParams, step, value,
                            nil, true, router.routes[index].immediate, true)
  finishRoutes(router, req, step, status, value, pending)

proc pollRoutes(router: Router, req: HttpRequest, value: var HttpResponseBuilder,
                pending: var CpsFuture[HttpResponseBuilder]) {.inline.} =
  assert pending == nil
  if router.canonical != nil:
    router.canonical(router, req, value, pending, nil)
  else:
    pollStored(router, req, -1, router.emptyParams, value, pending)

proc dispatchAdjusted(router: Router, req: HttpRequest, value: var HttpResponseBuilder,
                      pending: var CpsFuture[HttpResponseBuilder]) =
  # Keep the mutable request copy off the path for unchanged requests.
  var req = req
  req.appState = router.appState
  req.templateRenderer = router.templateRenderer
  if router.methodOverrideEnabled:
    let overrideHeader = req.getHeader("x-http-method-override")
    if overrideHeader.len > 0:
      req.setMethod(overrideHeader.toString().toUpperAscii)
    elif req.meth == "POST":
      let ct = req.getHeader("content-type")
      if ct.toString().toLowerAscii.startsWith("application/x-www-form-urlencoded"):
        let form = parseFormBody(req.body.toString())
        let methodVal = form.getOrDefault("_method")
        if methodVal.len > 0:
          req.setMethod(methodVal.toUpperAscii)

  pollRoutes(router, req, value, pending)

proc dispatchInto(router: Router, req: HttpRequest, value: var HttpResponseBuilder,
                  pending: var CpsFuture[HttpResponseBuilder]) {.inline.} =
  if not router.methodOverrideEnabled and req.appState == router.appState and
      req.templateRenderer == router.templateRenderer:
    pollRoutes(router, req, value, pending)
  else:
    dispatchAdjusted(router, req, value, pending)

proc dispatchPoll(router: Router, req: HttpRequest,
                  value: var HttpResponseBuilder): CpsFuture[HttpResponseBuilder] {.inline.} =
  dispatchInto(router, req, value, result)

proc dispatch*(router: Router, req: HttpRequest): CpsFuture[HttpResponseBuilder] =
  ## Find a matching route and invoke its handler with middleware chain.
  ## Supports error recovery, pass (next-route), HEAD/OPTIONS auto-generation,
  ## and trailing slash normalization.
  var value: HttpResponseBuilder
  independentReply(req, request):
    result = dispatchPoll(router, request, value)
  if result == nil: result = ownedResponse(value)

# The public HttpHandler is a proc returning a future. Only our adapter may
# exchange an inline result with the HTTP driver. Consume the slot before
# running any application code so nested calls still return normal futures.
proc toHandler*(router: Router): HttpHandler =
  ## Convert a Router into an HttpHandler closure for use with the server.
  let r = router
  result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
    let output = inlineResponse
    if output != nil:
      inlineResponse = nil
      if inlineRouter != nil:
        inlineRouter[] = r
        inlineRouter = nil
      return dispatchPoll(r, req, output[])
    dispatch(r, req)

include ./private/route_match

# Compare only the proc, never interpret or cast a closure environment.
let adapterProc = rawProc(toHandler(nil))

macro compiledHandler*(handler: HttpHandler): untyped =
  ## Bind a named CPS procedure as a standalone HTTP handler. This lets
  ## HTTP/1 consume a ready result directly. Calling the returned handler
  ## still gives you a future. Dynamic callback expressions run once.
  when declared(CpsPoll) and declared(transform.tryPollCpsCall):
    var target = handler
    while target.kind in {nnkHiddenStdConv, nnkHiddenSubConv}:
      target = target[^1]
    let req = genSym(nskParam, "request")
    let call = transform.tryPollCpsCall(newCall(target, req))
    if call != nil:
      let action = genSym(nskProc, "invoke")
      return quote do:
        block:
          proc `action`(`req`: HttpRequest): RouteOutcome {.closure.} =
            `call`
          bindAction(`handler`, `action`)
  result = handler

template acceptsInline(handler: HttpHandler): bool =
  when declared(CpsPoll): rawProc(handler) == adapterProc or rawProc(handler) == actionProc
  else: rawProc(handler) == adapterProc

proc startHttpHandler*(handler: HttpHandler, req: HttpRequest,
                       value: var HttpResponseBuilder,
                       pending: var CpsFuture[HttpResponseBuilder]) =
  ## A directly completed action leaves the caller's slot empty. Handlers
  ## outside our adapters still receive the ordinary asynchronous contract.
  if pending != nil:
    raise newException(ValueError, "Expected an empty handler slot")
  if not acceptsInline(handler):
    independentReply(req, request):
      pending = handler(request)
    return
  inlineResponse = addr value
  try:
    var response = handler(req)
    if response != nil: pending = move(response)
  finally:
    inlineResponse = nil

proc startHttpHandler*(handler: var ConnectionHandler, req: HttpRequest,
                       value: var HttpResponseBuilder,
                       pending: var CpsFuture[HttpResponseBuilder]) =
  ## The adapter publishes its router before entering user code. The
  ## router still applies the current settings and matches each request.
  if handler.router != nil:
    if pending != nil:
      raise newException(ValueError, "Expected an empty handler slot")
    dispatchInto(handler.router, req, value, pending)
  elif rawProc(handler.entry) == adapterProc:
    inlineRouter = addr handler.router
    try:
      startHttpHandler(handler.entry, req, value, pending)
    finally:
      inlineRouter = nil
  else:
    startHttpHandler(handler.entry, req, value, pending)

proc startParsedHttp1(handler: var ConnectionHandler, req: HttpRequest,
                       value: var HttpResponseBuilder,
                       pending: var CpsFuture[HttpResponseBuilder],
                       fixed: ptr Http1ReplyPolicy = nil) =
  ## HTTP/1 driver entry. Only the parser supplies these requests.
  ## Application state and renderers are applied to a dispatch-local
  ## copy. Middleware and nested public requests may supply their own.
  assert req.appState == nil and req.templateRenderer == nil
  let router {.cursor.} = handler.router
  if router == nil or pending != nil:
    startHttpHandler(handler, req, value, pending)
  else:
    if router.methodOverrideEnabled or router.appState != nil or
        router.templateRenderer != nil:
      dispatchAdjusted(router, req, value, pending)
    elif router.canonical == nil:
      pollStored(router, req, -1, router.emptyParams, value, pending)
    else:
      router.canonical(router, req, value, pending, fixed)

proc pollHttpHandler*(handler: HttpHandler, req: HttpRequest,
                      value: var HttpResponseBuilder): CpsFuture[HttpResponseBuilder] =
  ## Return nil with an inline value, otherwise retain the original future.
  startHttpHandler(handler, req, value, result)

# ============================================================
# Sub-router mounting
# ============================================================

proc mountRouter*(parent: var Router, prefix: string, child: Router,
                  middlewares: seq[Middleware] = @[]) =
  ## Mount a child router at the given prefix. Requests to prefix/* are
  ## dispatched to the child router with the prefix stripped.
  let capturedChild = child
  let capturedPrefix = prefix.strip(chars = {'/'})
  let pattern = "/" & capturedPrefix & "/*"
  let handler: RouteHandler = proc(req: HttpRequest, pp: RouteParams,
                                    qp: RouteParams): CpsFuture[HttpResponseBuilder] {.closure.} =
    var modReq = req
    let prefix = "/" & capturedPrefix
    if modReq.path.startsWith(prefix):
      modReq.path = modReq.path[prefix.len ..< modReq.path.len]
      if modReq.path.len == 0:
        modReq.path = view("/")
    dispatch(capturedChild, modReq)

  parent.routes.add RouteEntry(
    meth: "*",
    segments: parsePath(pattern),
    handler: handler,
    middlewares: middlewares
  )

proc mountHandler*(parent: var Router, prefix: string, handler: HttpHandler,
                   middlewares: seq[Middleware] = @[]) =
  ## Mount an HttpHandler at the given prefix.
  let capturedHandler = handler
  let capturedPrefix = prefix.strip(chars = {'/'})
  let pattern = "/" & capturedPrefix & "/*"
  let routeHandler: RouteHandler = proc(req: HttpRequest, pp: RouteParams,
                                         qp: RouteParams): CpsFuture[HttpResponseBuilder] {.closure.} =
    var modReq = req
    let prefix = "/" & capturedPrefix
    if modReq.path.startsWith(prefix):
      modReq.path = modReq.path[prefix.len ..< modReq.path.len]
      if modReq.path.len == 0:
        modReq.path = view("/")
    capturedHandler(modReq)

  parent.routes.add RouteEntry(
    meth: "*",
    segments: parsePath(pattern),
    handler: routeHandler,
    middlewares: middlewares
  )

# ============================================================
# Example / built-in middleware
# ============================================================

type
  ReplyEdit[T] = proc(original: HttpResponseBuilder, context: T,
                      replacement: var HttpResponseBuilder): bool {.nimcall.}

proc editLater[T](source: CpsFuture[HttpResponseBuilder], context: sink T,
                  edit: ReplyEdit[T]): CpsFuture[HttpResponseBuilder] =
  # Capture the operation only on a real wait. Keep the existing contract
  # for user middleware. It may still hold and inspect the source future.
  let output = newCpsFuture[HttpResponseBuilder]()
  let saved = move(context)
  source.addCallback(proc() =
    if output.finished: return
    if source.hasError:
      output.fail(source.getError())
      return
    try:
      when declared(readBorrowed):
        let original {.cursor.} = source.readBorrowed()
      else:
        let original = source.read()
      var replacement: HttpResponseBuilder
      if edit(original, saved, replacement):
        when declared(completeOwned): output.completeOwned(move(replacement))
        else: output.complete(replacement)
      else:
        forwardResponse(output, source)
    except CatchableError as err:
      output.fail(err)
  )
  output

proc editResponse[T](source: CpsFuture[HttpResponseBuilder], context: sink T,
                     edit: ReplyEdit[T]): CpsFuture[HttpResponseBuilder] =
  if not source.finished: return editLater(source, move(context), edit)
  if source.hasError: return failedFuture[HttpResponseBuilder](source.getError())
  try:
    when declared(readBorrowed):
      let original {.cursor.} = source.readBorrowed()
    else:
      let original = source.read()
    var replacement: HttpResponseBuilder
    if edit(original, context, replacement): return ownedResponse(move(replacement))
    source
  except CatchableError as err:
    failedFuture[HttpResponseBuilder](err)

proc appendField(original: HttpResponseBuilder, field: (string, string),
                 replacement: var HttpResponseBuilder): bool =
  replacement = original
  replacement.headers.add field
  true

type StatusObserver[T] = proc(context: T, status: int, failure: ref CatchableError) {.nimcall.}

proc notifyStatus[T](source: CpsFuture[HttpResponseBuilder], context: T,
                     observer: StatusObserver[T]): ref CatchableError =
  try:
    if source.hasError:
      result = source.getError()
      observer(context, 500, result)
    else:
      when declared(readBorrowed):
        let code = source.readBorrowed().statusCode
      else:
        let code = source.read().statusCode
      observer(context, code, nil)
  except CatchableError as err:
    result = err

proc watchStatus[T](source: CpsFuture[HttpResponseBuilder], context: sink T,
                    observer: StatusObserver[T]): CpsFuture[HttpResponseBuilder] =
  let output = newCpsFuture[HttpResponseBuilder]()
  let saved = context
  source.addCallback(proc() =
    # Observation belongs to the underlying operation, even when its caller
    # has stopped waiting. Cancelling the wrapper leaves that operation alone.
    let failure = notifyStatus(source, saved, observer)
    if output.finished: return
    if failure != nil: output.fail(failure)
    else: forwardResponse(output, source)
  )
  output

proc observeStatus*[T](source: CpsFuture[HttpResponseBuilder], context: sink T,
                       observer: StatusObserver[T]): CpsFuture[HttpResponseBuilder] =
  ## Observe a downstream status once and forward the response unchanged.
  ## Ready successes return the original future. Errors are reported as 500
  ## with the original exception. Own any data needed after suspension.
  if not source.finished: return watchStatus(source, context, observer)
  let failure = notifyStatus(source, context, observer)
  if failure != nil: return failedFuture[HttpResponseBuilder](failure)
  source

proc logStatus(unused: bool, code: int, err: ref CatchableError) =
  if err != nil: echo "  -> ERROR: ", err.msg
  else: echo "  -> ", code

proc logMiddleware*(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
  ## Log method and path, then the response status or error.
  echo req.meth, " ", req.path
  observeStatus(next(req), false, logStatus)

proc corsMiddleware*(allowOrigin: string = "*"): Middleware =
  ## Simple CORS middleware that adds Access-Control-Allow-Origin.
  let origin = allowOrigin
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    editResponse(next(req), ("Access-Control-Allow-Origin", origin), appendField)

proc corsMiddleware*(allowOrigins: seq[string],
                      allowMethods: seq[string] = @["GET", "POST", "PUT", "DELETE", "PATCH"],
                      allowHeaders: seq[string] = @[],
                      exposeHeaders: seq[string] = @[],
                      allowCredentials: bool = false,
                      maxAge: int = 0): Middleware =
  ## Full CORS middleware with all options.
  let capturedOrigins = allowOrigins
  let capturedMethods = allowMethods
  let capturedAllowHeaders = allowHeaders
  let capturedExposeHeaders = exposeHeaders
  let capturedCredentials = allowCredentials
  let capturedMaxAge = maxAge
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let reqOrigin = req.getHeader("origin")

    # Check if origin is allowed
    var originAllowed = false
    var matchedOrigin = ""
    var needsVaryOrigin = false
    if capturedOrigins.len == 1 and capturedOrigins[0] == "*":
      if capturedCredentials:
        # Wildcard + credentials must reflect concrete origin.
        if reqOrigin.len > 0:
          originAllowed = true
          matchedOrigin = reqOrigin.toString()
          needsVaryOrigin = true
      else:
        originAllowed = true
        matchedOrigin = "*"
    elif reqOrigin.len > 0:
      for o in capturedOrigins:
        if o == reqOrigin:
          originAllowed = true
          matchedOrigin = reqOrigin.toString()
          break

    if not originAllowed:
      return next(req)

    # Preflight request
    if req.meth == "OPTIONS":
      let resultFut = newCpsFuture[HttpResponseBuilder]()
      var headers: seq[(string, string)]
      headers.add ("Access-Control-Allow-Origin", matchedOrigin)
      headers.add ("Access-Control-Allow-Methods", capturedMethods.join(", "))
      if capturedAllowHeaders.len > 0:
        headers.add ("Access-Control-Allow-Headers", capturedAllowHeaders.join(", "))
      else:
        # Reflect request headers
        let reqHeaders = req.getHeader("access-control-request-headers")
        if reqHeaders.len > 0:
          headers.add ("Access-Control-Allow-Headers", reqHeaders.toString())
      if capturedCredentials:
        headers.add ("Access-Control-Allow-Credentials", "true")
      if needsVaryOrigin:
        headers.add ("Vary", "Origin")
      if capturedMaxAge > 0:
        headers.add ("Access-Control-Max-Age", $capturedMaxAge)
      headers.add ("Content-Length", "0")
      resultFut.complete(newResponse(204, "", headers))
      return resultFut

    # Normal request — add CORS headers to response
    let fut = next(req)
    let resultFut = newCpsFuture[HttpResponseBuilder]()
    let capturedMatchedOrigin = matchedOrigin
    fut.addCallback(proc() =
      if fut.hasError():
        resultFut.fail(fut.getError())
      else:
        var resp = fut.read()
        resp.headers.add ("Access-Control-Allow-Origin", capturedMatchedOrigin)
        if capturedCredentials:
          resp.headers.add ("Access-Control-Allow-Credentials", "true")
        if needsVaryOrigin:
          resp.headers.add ("Vary", "Origin")
        if capturedExposeHeaders.len > 0:
          resp.headers.add ("Access-Control-Expose-Headers", capturedExposeHeaders.join(", "))
        resultFut.complete(resp)
    )
    return resultFut

proc securityHeadersMiddleware*(
    hsts: int = 31536000,
    noSniff: bool = true,
    frameOptions: string = "DENY",
    xssProtection: bool = true,
    referrerPolicy: string = "strict-origin-when-cross-origin"
): Middleware =
  ## Add common security headers to all responses.
  let capturedHsts = hsts
  let capturedNoSniff = noSniff
  let capturedFrameOptions = frameOptions
  let capturedXssProtection = xssProtection
  let capturedReferrerPolicy = referrerPolicy
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let fut = next(req)
    let resultFut = newCpsFuture[HttpResponseBuilder]()
    fut.addCallback(proc() =
      if fut.hasError():
        resultFut.fail(fut.getError())
      else:
        var resp = fut.read()
        if capturedHsts > 0:
          resp.headers.add ("Strict-Transport-Security",
            "max-age=" & $capturedHsts & "; includeSubDomains")
        if capturedNoSniff:
          resp.headers.add ("X-Content-Type-Options", "nosniff")
        if capturedFrameOptions.len > 0:
          resp.headers.add ("X-Frame-Options", capturedFrameOptions)
        if capturedXssProtection:
          resp.headers.add ("X-XSS-Protection", "1; mode=block")
        if capturedReferrerPolicy.len > 0:
          resp.headers.add ("Referrer-Policy", capturedReferrerPolicy)
        resultFut.complete(resp)
    )
    return resultFut

var requestIdCounter* {.global.}: Atomic[uint64]

proc requestIdMiddleware*(headerName: string = "X-Request-ID"): Middleware =
  ## Add a request ID to each request/response. Uses existing header if present.
  let capturedHeader = headerName
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    var modReq = req
    if modReq.context.isNil:
      modReq.context = newTable[string, string]()
    var reqId = modReq.getHeader(capturedHeader).toString()
    if reqId.len == 0:
      let idNum = requestIdCounter.fetchAdd(1'u64, moRelaxed) + 1'u64
      reqId = "req-" & $idNum
    modReq.context[capturedHeader] = reqId
    editResponse(next(modReq), (capturedHeader, reqId), appendField)

proc bodySizeLimitMiddleware*(maxBytes: int): Middleware =
  ## Reject requests with Content-Length exceeding maxBytes (413 Payload Too Large).
  let capturedMax = maxBytes
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let clHeader = req.getHeader("content-length")
    if clHeader.len > 0:
      try:
        let cl = parseInt(clHeader.toString())
        if cl > capturedMax:
          let fut = newCpsFuture[HttpResponseBuilder]()
          fut.complete(newResponse(413, "Payload Too Large"))
          return fut
      except ValueError:
        discard
    if req.body.len > capturedMax:
      let fut = newCpsFuture[HttpResponseBuilder]()
      fut.complete(newResponse(413, "Payload Too Large"))
      return fut
    return next(req)

proc pendingTimeout(source: CpsFuture[HttpResponseBuilder],
                    timeoutMs: int): CpsFuture[HttpResponseBuilder] =
  # The losing callback can outlive the request. Release both references
  # when either the handler, the deadline or cancellation wins the race.
  var active = source
  var output = newCpsFuture[HttpResponseBuilder]()
  result = output
  var claimed: Atomic[bool]

  let timer = getEventLoop().registerTimer(timeoutMs, proc() =
    if claimed.exchange(true, moAcquireRelease): return
    let dest = move(output)
    let handler = move(active)
    if handler.finished:
      # Scheduled delivery can be behind a timer even on the same worker.
      forwardResponse(dest, handler)
    else:
      dest.complete(newResponse(504, "Gateway Timeout"))
  )
  proc stop() =
    if claimed.exchange(true, moAcquireRelease): return
    timer.cancel()
    let dest = move(output)
    let handler = move(active)
    if dest.isCancelled and not handler.finished: handler.cancel()
  result.addCallback(stop)

  source.addCallback(proc() =
    if claimed.exchange(true, moAcquireRelease): return
    timer.cancel()
    let dest = move(output)
    let handler = move(active)
    forwardResponse(dest, handler)
  )

proc timeoutMiddleware*(timeoutMs: int): Middleware =
  ## Return 504 if a pending handler exceeds the response deadline.
  ## The handler can still finish its own work after a timeout.
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    let source = next(req)
    if source.finished: return source
    pendingTimeout(source, timeoutMs)

type AccessEntry = object
  started: float
  target, agent: string
  combined: bool

proc writeAccess(entry: AccessEntry, status: int, err: ref CatchableError) =
  let ms = int((epochTime() - entry.started) * 1000)
  if entry.combined and err == nil:
    echo entry.target, " ", status, " ", ms, "ms \"", entry.agent, "\""
  else:
    echo entry.target, " ", status, " ", ms, "ms"

proc accessLogMiddleware*(format: string = "combined"): Middleware =
  ## Log method, path, status and duration. Combined logs include the user agent.
  let combined = format == "combined"
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    # A pending handler may outlive the caller's borrowed request views.
    var entry = AccessEntry(started: epochTime(), combined: combined)
    entry.target = extractClientIp(req) & " " & req.meth & " " & req.path
    if combined: entry.agent = req.getHeader("user-agent").toString()
    observeStatus(next(req), move(entry), writeAccess)

proc methodOverrideMiddleware*(): Middleware =
  ## Override HTTP method from _method form field or X-HTTP-Method-Override header.
  ## Useful for browsers that only support GET/POST.
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    var modReq = req
    # Check header first
    let overrideHeader = req.getHeader("x-http-method-override")
    if overrideHeader.len > 0:
      modReq.setMethod(overrideHeader.toString().toUpperAscii)
    elif req.meth == "POST":
      # Check _method form field
      let ct = req.getHeader("content-type")
      if ct.toString().toLowerAscii.startsWith("application/x-www-form-urlencoded"):
        let form = parseFormBody(req.body.toString())
        let methodVal = form.getOrDefault("_method")
        if methodVal.len > 0:
          modReq.setMethod(methodVal.toUpperAscii)
    return next(modReq)

type EncodingOptions = object
  request: HttpRequest
  minimum: int
  level: CompressionLevel

proc encodeBody(original: HttpResponseBuilder, options: EncodingOptions,
                replacement: var HttpResponseBuilder): bool =
  if original.control != rcNone or original.statusCode in [0, 204, 304] or
      original.body.len < options.minimum or
      original.getResponseHeader("content-encoding").len > 0:
    return false
  let ct = original.getResponseHeader("content-type")
  if ct.len > 0 and not isCompressible(ct): return false
  let accepted = options.request.getHeader("accept-encoding")
  if accepted.len == 0: return false
  let enc = bestEncoding(parseAcceptEncoding(accepted.toString()))
  if enc == ceIdentity: return false

  try:
    let data = compress(original.body.toString(), enc, options.level)
    if data.len >= original.body.len: return false
    replacement.statusCode = original.statusCode
    replacement.setBody(data)
    for (name, value) in original.headers:
      if cmpIgnoreCase(name, "content-length") != 0:
        replacement.headers.add (name, value)
    replacement.headers.add ("Content-Encoding", encodingName(enc))
    replacement.headers.add ("Vary", "Accept-Encoding")
    true
  except CompressionError:
    false

proc compressionMiddleware*(minBodySize: int = 256,
                            level: CompressionLevel = clDefault): Middleware =
  ## Compress negotiated response bodies only when doing so saves bytes.
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    let source = next(req)
    let options = EncodingOptions(request: req, minimum: minBodySize, level: level)
    editResponse(source, options, encodeBody)
