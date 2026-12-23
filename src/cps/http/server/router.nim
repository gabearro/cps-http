## HTTP Router
##
## Route matching, middleware chaining, response helpers, cookie helpers,
## static file serving, content negotiation, and utility middleware for
## the CPS HTTP server.

import std/[tables, strutils, parseutils, os, uri, json, algorithm, times, base64, atomics]
import cps/runtime
import cps/eventloop
import cps/io/files
import ./types
import ../shared/compression

type
  RouteParamEntry = tuple[name: ByteView, value: ByteView]

  RouteParamsOverflow = ref object
    entries: seq[RouteParamEntry]
    owned: seq[string]

  RouteParams* = object
    ## Small, borrowed parameter collection. Up to two path captures live
    ## inline; query parameters are found directly in the request target.
    entries: array[2, RouteParamEntry]
    count: uint8
    query: ByteView
    extra: RouteParamsOverflow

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

  Middleware* = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.}

  RouteEntry* = object
    meth*: string                  ## "GET", "POST", etc. or "*" for any
    segments*: seq[PathSegment]
    handler*: RouteHandler
    middlewares*: seq[Middleware]
    compiledMiddlewares*: seq[Middleware]  ## Precomputed chain inputs including before/after.
    hasCompiledMiddlewares*: bool
    name*: string                  ## Optional route name for URL generation

  TrailingSlashBehavior* = enum
    tsbIgnore    ## No normalization (default)
    tsbRedirect  ## 301 redirect to canonical form
    tsbStrip     ## Silently strip trailing slash

  Router* = ref object
    ## Compiled routers are shared, immutable dispatch plans. Keeping the plan
    ## behind one reference is important under atomic ARC: passing a value
    ## router through a handler otherwise deep-copies every route/segment
    ## sequence for every request.
    routes*: seq[RouteEntry]
    globalMiddlewares*: seq[Middleware]  ## Applied to fallback responses (404/auto OPTIONS/etc.).
    notFoundHandler*: HttpHandler
    errorHandler*: proc(req: HttpRequest, err: ref CatchableError): CpsFuture[HttpResponseBuilder] {.closure.}
    beforeMiddlewares*: seq[Middleware]
    afterMiddlewares*: seq[Middleware]
    trailingSlash*: TrailingSlashBehavior
    appState*: RootRef  ## Typed application state (cast at retrieval)
    templateRenderer*: TemplateRenderer  ## Router-scoped renderer used by DSL `render`.
    methodOverrideEnabled*: bool  ## Apply method override before routing

  AcceptEntry* = object
    mediaType*: string
    quality*: float

proc addParam(params: var RouteParams, name: string, value: ByteView) {.inline.} =
  let entry = (view(name), value)
  if int(params.count) < params.entries.len:
    params.entries[int(params.count)] = entry
  else:
    if params.extra.isNil: params.extra = RouteParamsOverflow()
    params.extra.entries.add entry
  inc params.count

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

proc queryParamsView*(path: ByteView): RouteParams =
  ## Borrow the query fields in a request target, decoding only escaped input.
  let q = path.find('?')
  if q >= 0 and q + 1 < path.len:
    let query = path[q + 1 ..< path.len]
    if query.find('%') < 0 and query.find('+') < 0:
      # The overwhelmingly common form can be searched in the request buffer.
      result.query = query
      return

    # URL decoding necessarily creates different bytes. Keep those rare owned
    # values in the RouteParams lifetime instead of allocating for every lookup.
    var pos = 0
    while pos < query.len:
      let pairStart = pos
      while pos < query.len and query[pos] != '&': inc pos
      let pairEnd = pos
      if pairEnd > pairStart:
        var equals = pairStart
        while equals < pairEnd and query[equals] != '=': inc equals
        let rawName = query[pairStart ..< equals].toString()
        let rawValue =
          if equals < pairEnd: query[equals + 1 ..< pairEnd].toString()
          else: ""
        result.addOwnedPair(decodeUrl(rawName), decodeUrl(rawValue))
      inc pos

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

proc `[]`*(params: RouteParams, key: string): ByteView =
  ## Return a borrowed route or query parameter, or an empty view if absent.
  if params.query.len > 0:
    return rawQueryValue(params.query, key)
  let inlineCount = min(int(params.count), params.entries.len)
  for i in 0 ..< inlineCount:
    if params.entries[i].name == key: return params.entries[i].value
  if not params.extra.isNil:
    for entry in params.extra.entries:
      if entry.name == key: return entry.value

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
  let inlineCount = min(int(params.count), params.entries.len)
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

proc validateParamType(part: ByteView, paramType: string): bool =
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

proc validateParamType(part, paramType: string): bool {.inline.} =
  validateParamType(view(part), paramType)

proc decodeUrlIfNeeded(value: string): string {.inline.} =
  ## Preserve the caller's string when URL decoding cannot change it. This is
  ## the common route/query case and avoids allocating an identical copy.
  for ch in value:
    if ch == '%' or ch == '+':
      return decodeUrl(value)
  value

proc matchParts[T: string | ByteView](segments: seq[PathSegment], parts: seq[T],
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
    var decoded: string
    when T is string:
      let escaped = part.find({'%', '+'}) >= 0
      if escaped: decoded = decodeUrl(part)
      let value {.cursor.} = if escaped: decoded else: part
    else:
      let escaped = part.find('%') >= 0 or part.find('+') >= 0
      if escaped: decoded = decodeUrl(part.toString())
      let value = if escaped: view(decoded) else: part
    case segment.kind
    of pskLiteral:
      if value != segment.value: return false
    of pskParam:
      if not validateParamType(value, segment.paramType): return false
      when retain:
        # The split path and route pattern can both be temporary.
        params.addOwnedPair(segment.paramName, value)
      else:
        if escaped:
          params.addOwnedParam(segment.paramName, move(decoded))
        else:
          when T is string: params.addParam(segment.paramName, view(part))
          else: params.addParam(segment.paramName, part)
    of pskWildcard:
      return true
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

proc splitRequestPath(path: ByteView): seq[ByteView] =
  # Keep a single list of component boundaries for middleware, passes
  # and method discovery. Each ordinary segment borrows the request bytes.
  var pos = 0
  var stop = path.len
  while pos < stop and path[pos] == '/': inc pos
  while stop > pos and path[stop - 1] == '/': dec stop
  if pos == stop: return
  result = newSeqOfCap[ByteView](4)
  while pos < stop:
    let first = pos
    while pos < stop and path[pos] != '/': inc pos
    result.add path[first ..< pos]
    inc pos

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

proc chainMiddleware*(middlewares: seq[Middleware], finalHandler: HttpHandler): HttpHandler =
  ## Chain middlewares around a final handler, building from inside out.
  ## Uses closure factory to avoid capture-by-reference gotcha in loops.
  if middlewares.len == 0:
    return finalHandler

  var current = finalHandler

  # Build from last middleware to first
  proc makeWrapped(mw: Middleware, inner: HttpHandler): HttpHandler =
    result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
      mw(req, inner)

  for i in countdown(middlewares.len - 1, 0):
    current = makeWrapped(middlewares[i], current)

  return current

# ============================================================
# Response helpers
# ============================================================

proc jsonResponse*(code: int, body: string,
                    extraHeaders: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Build a JSON HTTP response.
  var headers = @[("Content-Type", "application/json")]
  for h in extraHeaders:
    headers.add h
  newResponse(code, body, headers)

proc htmlResponse*(code: int, body: string,
                    extraHeaders: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Build an HTML HTTP response.
  var headers = @[("Content-Type", "text/html; charset=utf-8")]
  for h in extraHeaders:
    headers.add h
  newResponse(code, body, headers)

proc textResponse*(code: int, body: string,
                    extraHeaders: seq[(string, string)] = @[]): HttpResponseBuilder =
  ## Build a plain-text HTTP response.
  var headers = @[("Content-Type", "text/plain; charset=utf-8")]
  for h in extraHeaders:
    headers.add h
  newResponse(code, body, headers)

proc redirectResponse*(location: string, code: int = 302): HttpResponseBuilder =
  ## Build an HTTP redirect response.
  newResponse(code, "", @[("Location", location)])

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

proc matchFastRoute(segments: seq[PathSegment], path: ByteView, pathEnd: int,
                    params: var RouteParams): bool {.inline.} =
  ## Match literal and required-parameter routes against the raw path without
  ## allocating a split-path sequence. Complex routes fall back to the full
  ## matcher. `pathEnd` excludes the query string.
  if segments.len == 0:
    # Root route "/" matches path "/" exactly
    return pathEnd == 1 and path.len > 0 and path[0] == '/'
  if pathEnd <= 1 or path[0] != '/':
    return false

  var pos = 1
  for i in 0 ..< segments.len:
    let segment {.cursor.} = segments[i]
    if segment.kind == pskWildcard or
        (segment.kind == pskParam and segment.optional):
      return false

    let partStart = pos
    var escaped = false
    while pos < pathEnd and path[pos] != '/':
      if path[pos] in {'%', '+'}: escaped = true
      inc pos
    if pos == partStart:
      return false

    case segment.kind
    of pskLiteral:
      let literal {.cursor.} = segment.value
      if escaped:
        if decodeUrl(path[partStart ..< pos].toString()) != literal: return false
      elif path[partStart ..< pos] != literal:
        return false
    of pskParam:
      let raw = path[partStart ..< pos]
      if escaped:
        let decoded = decodeUrl(raw.toString())
        if not validateParamType(decoded, segment.paramType): return false
        params.addOwnedParam(segment.paramName, decoded)
      else:
        if not validateParamType(raw, segment.paramType): return false
        params.addParam(segment.paramName, raw)
    of pskWildcard:
      return false

    if i < segments.len - 1:
      if pos >= pathEnd or path[pos] != '/':
        return false
      inc pos

  pos == pathEnd or (pos == pathEnd - 1 and path[pos] == '/')

proc dispatchGeneral(router: Router, req: HttpRequest,
                     firstRoute: int): CpsFuture[HttpResponseBuilder]

proc defaultErrorResponse(err: ref CatchableError): HttpResponseBuilder =
  if err of RequestExtractionError:
    let failure = cast[ref RequestExtractionError](err)
    newResponse(failure.statusCode, failure.msg)
  elif err of JsonParsingError:
    newResponse(400, "Invalid JSON body")
  else:
    newResponse(500, "Internal Server Error")

template inspectResponse(fut: CpsFuture[HttpResponseBuilder], name: untyped) =
  # The owning future outlives the inspection. An older runtime still
  # provides an independent copy through read().
  when declared(readBorrowed):
    let name {.cursor.} = fut.readBorrowed()
  else:
    let name = fut.read()

proc passesRoute(fut: CpsFuture[HttpResponseBuilder]): bool {.inline.} =
  inspectResponse(fut, resp)
  resp.control == rcPassRoute or resp.statusCode == -1

proc cancelWith(output, pending: CpsFuture[HttpResponseBuilder]) =
  # Cancellation on a wrapper must still reach a pending handler.
  # These wrappers can migrate. Register the check directly on the
  # callback's current runtime, leaving the future unpinned.
  proc stopPending() =
    if output.isCancelled and not pending.finished:
      pending.cancel()
  output.addCallback(stopPending)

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

type
  RouteStep = tuple[response: CpsFuture[HttpResponseBuilder], next: int]
  RouteScan = proc(start: int): RouteStep {.closure.}

proc awaitRoute(first: RouteStep, scan: RouteScan): CpsFuture[HttpResponseBuilder] =
  # A delayed response may still pass, even on the last route. Track only
  # the active operation. Earlier passes no longer own a chain of futures.
  let output = newCpsFuture[HttpResponseBuilder]()
  var active = first
  # Only the completion or the cancellation callback may access the
  # current step. A cancellation during scan is observed when it returns.
  var advancing: Atomic[bool]
  proc stop() =
    if output.isCancelled and not advancing.exchange(true, moAcquireRelease):
      if not active.response.finished: active.response.cancel()
  proc ready() =
    if advancing.exchange(true, moAcquireRelease) or output.finished: return
    try:
      while true:
        if active.next < 0 or active.response.isCancelled:
          forwardResponse(output, active.response)
        elif active.response.hasError():
          output.complete(defaultErrorResponse(active.response.getError()))
        elif not active.response.passesRoute():
          forwardResponse(output, active.response)
        else:
          active = scan(active.next)
          # A shared handler can settle after scan checks it. Observe
          # that step's pass or failure before forwarding a terminal value.
          if active.response.finished: continue
          advancing.store(false, moRelease)
          if output.isCancelled: stop()
          else: active.response.addCallback(ready)
        return
    except CatchableError as err:
      output.fail(err)
  output.addCallback(stop)
  active.response.addCallback(ready)
  output

proc needsFullMatcher(segments: seq[PathSegment]): bool {.inline.} =
  if segments.len == 0: return false
  let last {.cursor.} = segments[segments.high]
  last.kind == pskWildcard or (last.kind == pskParam and last.optional)

proc pendingDirectRoute(router: Router, req: HttpRequest, nextIndex: int,
                        pending: CpsFuture[HttpResponseBuilder]):
                        CpsFuture[HttpResponseBuilder] =
  # Isolate the resume closure from direct synchronous dispatch.
  proc resume(start: int): RouteStep =
    (dispatchGeneral(router, req, start), -1)
  awaitRoute((pending, nextIndex), resume)

proc dispatch*(router: Router, req: HttpRequest): CpsFuture[HttpResponseBuilder] =
  ## Find a matching route and invoke its handler with middleware chain.
  ## Supports error recovery, pass (next-route), HEAD/OPTIONS auto-generation,
  ## and trailing slash normalization.

  # ---- Fast path for simple routes with no middleware ----
  # Skip splitting, request enrichment and wrapper closures when possible.
  if not router.methodOverrideEnabled and
     router.trailingSlash == tsbIgnore and
     router.errorHandler.isNil and
     router.beforeMiddlewares.len == 0 and
     router.afterMiddlewares.len == 0 and
     router.globalMiddlewares.len == 0:
    let qIdx = req.path.find('?')
    let pathEnd = if qIdx >= 0: qIdx else: req.path.len
    for i in 0 ..< router.routes.len:
      let route {.cursor.} = router.routes[i]
      if route.meth != req.meth and route.meth != "*": continue
      # A preceding route with middleware or an optional suffix must
      # have the chance to handle the request before a later literal.
      if route.middlewares.len > 0 or route.compiledMiddlewares.len > 0 or
          needsFullMatcher(route.segments):
        break
      var pathParams: RouteParams
      if matchFastRoute(route.segments, req.path, pathEnd, pathParams):
        # Direct handler call; literal routes need no parameter table allocation.
        let qp = if qIdx >= 0: queryParamsView(req.path) else: RouteParams()
        var resultFut: CpsFuture[HttpResponseBuilder]
        if router.appState.isNil and router.templateRenderer.isNil:
          # Skip HttpRequest copy when no enrichment needed
          resultFut = route.handler(req, pathParams, qp)
        else:
          var enrichedReq = req
          enrichedReq.appState = router.appState
          enrichedReq.templateRenderer = router.templateRenderer
          resultFut = route.handler(enrichedReq, pathParams, qp)
        if not resultFut.finished():
          return pendingDirectRoute(router, req, i + 1, resultFut)
        if resultFut.isCancelled: return resultFut
        if resultFut.hasError():
          return completedFuture(defaultErrorResponse(resultFut.getError()))
        if resultFut.passesRoute():
          return dispatchGeneral(router, req, i + 1)
        return resultFut

  dispatchGeneral(router, req, 0)

proc dispatchGeneral(router: Router, req: HttpRequest,
                     firstRoute: int): CpsFuture[HttpResponseBuilder] =
  # Keep the closures for middleware, fallback and pass handling here.
  # Declaring them inside dispatch allocates their environment on every hit.
  var req = req  # mutable copy for method override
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

  # Pre-compute path info once
  let qIdx = req.path.find('?')
  let cleanPath = if qIdx >= 0: req.path[0 ..< qIdx] else: req.path
  let pathParts = splitRequestPath(cleanPath)

  # Lazy query params — only parsed when a route is actually matched
  var qpParsed = false
  var qp: RouteParams
  proc getQp(): RouteParams =
    if not qpParsed:
      qp = queryParamsView(req.path)
      qpParsed = true
    qp

  # Allocate the recovery closure only for a pending handler or a
  # custom error response. A successful result already has a future.
  proc recoverHandler(handlerFut: CpsFuture[HttpResponseBuilder],
                      r: HttpRequest): CpsFuture[HttpResponseBuilder] =
    let output = newCpsFuture[HttpResponseBuilder]()
    if not handlerFut.finished: cancelWith(output, handlerFut)
    handlerFut.addCallback(proc() =
      if output.finished: return
      if handlerFut.isCancelled:
        output.cancel()
      elif not handlerFut.hasError():
        forwardResponse(output, handlerFut)
      elif router.errorHandler.isNil:
        output.complete(defaultErrorResponse(handlerFut.getError()))
      else:
        let recovered = router.errorHandler(r, handlerFut.getError())
        if not recovered.finished: cancelWith(output, recovered)
        recovered.addCallback(proc() =
          if recovered.hasError():
            output.complete(newResponse(500, "Internal Server Error"))
          else:
            forwardResponse(output, recovered)
        )
    )
    output

  proc invokeWithRecovery(middlewares: seq[Middleware], finalHandler: HttpHandler,
                          r: HttpRequest, route: bool = false): CpsFuture[HttpResponseBuilder] =
    let handlerFut =
      case middlewares.len
      of 0: finalHandler(r)
      of 1: middlewares[0](r, finalHandler)
      else: chainMiddleware(middlewares, finalHandler)(r)
    if handlerFut.finished():
      if handlerFut.isCancelled or not handlerFut.hasError(): return handlerFut
      if router.errorHandler.isNil:
        return completedFuture(defaultErrorResponse(handlerFut.getError()))
    elif route and router.errorHandler.isNil:
      # The pending route already has a callback for pass and error handling.
      return handlerFut
    recoverHandler(handlerFut, r)

  # Helper: invoke a route with full middleware chain + error recovery
  proc invokeRoute(route: RouteEntry, r: HttpRequest,
                    pp: RouteParams,
                    capturedQp: RouteParams): CpsFuture[HttpResponseBuilder] =
    let capturedHandler = route.handler
    let inner: HttpHandler = proc(r2: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
      capturedHandler(r2, pp, capturedQp)
    if route.hasCompiledMiddlewares:
      return invokeWithRecovery(route.compiledMiddlewares, inner, r, true)
    if router.beforeMiddlewares.len == 0 and router.afterMiddlewares.len == 0:
      return invokeWithRecovery(route.middlewares, inner, r, true)
    let allMw = router.beforeMiddlewares & route.middlewares & router.afterMiddlewares
    invokeWithRecovery(allMw, inner, r, true)

  # Helper: invoke fallback handlers (404/OPTIONS/notFound) through global middleware.
  proc invokeFallback(finalHandler: HttpHandler): CpsFuture[HttpResponseBuilder] =
    let fallbackMw = router.beforeMiddlewares & router.globalMiddlewares & router.afterMiddlewares
    invokeWithRecovery(fallbackMw, finalHandler, req)

  proc allowMethodsForPath(parts: seq[ByteView]): seq[string] =
    for i in 0 ..< router.routes.len:
      let route {.cursor.} = router.routes[i]
      var pp: RouteParams
      if not matchParts(route.segments, parts, pp, false):
        continue
      if route.meth == "*":
        return @["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
      if route.meth notin result:
        result.add route.meth
    if "GET" in result and "HEAD" notin result:
      result.add "HEAD"
    if result.len > 0 and "OPTIONS" notin result:
      result.add "OPTIONS"

  # 0. Trailing slash redirect — must happen before route matching
  #    because matchRoute strips trailing slashes.
  #    Run through fallback middleware chain for consistent headers/logging.
  if router.trailingSlash == tsbRedirect and cleanPath.len > 1 and cleanPath[^1] == '/':
    let altPath = cleanPath[0..^2].toString()
    for i in 0 ..< router.routes.len:
      let route {.cursor.} = router.routes[i]
      if route.meth != req.meth and route.meth != "*": continue
      var ignored: RouteParams
      if matchParts(route.segments, pathParts, ignored, false):
        let redir = if qIdx >= 0: altPath & req.path[qIdx .. ^1] else: altPath
        let redirectHandler: HttpHandler =
          proc(_: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
            let fut = newCpsFuture[HttpResponseBuilder]()
            fut.complete(redirectResponse(redir, 301))
            return fut
        return invokeFallback(redirectHandler)

  # Only an unhandled method gets an Allow response. If handlers for
  # this method all passed, continue to the not-found handler instead.
  proc handleFallbacks(passed: bool): CpsFuture[HttpResponseBuilder] =
    # OPTIONS auto-generation: collect allowed methods
    if req.meth == "OPTIONS":
      var methods: seq[string]
      for i in 0 ..< router.routes.len:
        let route {.cursor.} = router.routes[i]
        var pp: RouteParams
        if matchParts(route.segments, pathParts, pp, false):
          if route.meth == "*":
            methods = @["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
            break
          elif route.meth notin methods:
            methods.add route.meth
      if methods.len > 0:
        if "GET" in methods and "HEAD" notin methods:
          methods.add "HEAD"
        let allowValue = methods.join(", ")
        let autoOptionsHandler: HttpHandler =
          proc(_: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
            let fut = newCpsFuture[HttpResponseBuilder]()
            fut.complete(newResponse(204, "", @[
              ("Allow", allowValue),
              ("Content-Length", "0")
            ]))
            return fut
        return invokeFallback(autoOptionsHandler)

    # Path splitting already strips leading and trailing slashes.
    if not passed and req.meth != "OPTIONS":
      let allowMethods = allowMethodsForPath(pathParts)
      if allowMethods.len > 0:
        let allowValue = allowMethods.join(", ")
        let auto405Handler: HttpHandler =
          proc(_: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
            let fut = newCpsFuture[HttpResponseBuilder]()
            fut.complete(newResponse(405, "Method Not Allowed", @[
              ("Allow", allowValue)
            ]))
            return fut
        return invokeFallback(auto405Handler)

    # Not found
    if router.notFoundHandler != nil:
      return invokeFallback(router.notFoundHandler)
    let defaultNotFound: HttpHandler =
      proc(_: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
        let fut = newCpsFuture[HttpResponseBuilder]()
        fut.complete(newResponse(404, "Not Found"))
        return fut
    return invokeFallback(defaultNotFound)

  # An implicit HEAD tries GET handlers in the same order and applies
  # the body-length rule only once a handler has accepted the request.
  var implicitHead = false
  proc headResponse(source: CpsFuture[HttpResponseBuilder]): CpsFuture[HttpResponseBuilder] =
    let output = newCpsFuture[HttpResponseBuilder]()
    if not source.finished: cancelWith(output, source)
    source.addCallback(proc() =
      if output.finished: return
      if source.hasError() or not implicitHead:
        forwardResponse(output, source)
      else:
        var resp = source.read()
        var filtered: seq[(string, string)]
        for (k, v) in resp.headers:
          if not eqCaseInsensitive(k, "content-length"):
            filtered.add (k, v)
        resp.headers = move(filtered)
        resp.headers.add ("Content-Length", $resp.body.len)
        resp.clearBody()
        output.complete(resp)
    )
    output

  # Snapshot the cursor instead of retaining a list of matching routes.
  # A negative index marks a terminal response, including a fallback.
  proc scan(start: int): RouteStep =
    var passed = start > 0
    var first = start
    while true:
      for i in first ..< router.routes.len:
        let route {.cursor.} = router.routes[i]
        if implicitHead:
          if route.meth != "GET": continue
        elif route.meth != req.meth and route.meth != "*":
          continue
        var pp: RouteParams
        if not matchParts(route.segments, pathParts, pp, false): continue
        let pending = invokeRoute(route, req, pp, getQp())
        if not pending.finished(): return (pending, i + 1)
        if pending.isCancelled: return (pending, -1)
        if pending.hasError():
          return (completedFuture(defaultErrorResponse(pending.getError())), -1)
        if not pending.passesRoute(): return (pending, -1)
        passed = true
      if implicitHead or req.meth != "HEAD": break
      implicitHead = true
      first = 0
    (handleFallbacks(passed), -1)

  let first = scan(firstRoute)
  let original = if first.next < 0: first.response else: awaitRoute(first, scan)
  if req.meth == "HEAD" and (implicitHead or first.next >= 0):
    return headResponse(original)
  original

proc toHandler*(router: Router): HttpHandler =
  ## Convert a Router into an HttpHandler closure for use with the server.
  let r = router
  result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
    dispatch(r, req)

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

proc logMiddleware*(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
  ## Simple logging middleware — echoes method+path, calls next, echoes status.
  echo req.meth & " " & req.path
  let fut = next(req)
  let resultFut = newCpsFuture[HttpResponseBuilder]()
  fut.addCallback(proc() =
    if fut.hasError():
      echo "  -> ERROR: " & fut.getError().msg
      resultFut.fail(fut.getError())
    else:
      let resp = fut.read()
      echo "  -> " & $resp.statusCode
      resultFut.complete(resp)
  )
  return resultFut

proc corsMiddleware*(allowOrigin: string = "*"): Middleware =
  ## Simple CORS middleware that adds Access-Control-Allow-Origin.
  let origin = allowOrigin
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let fut = next(req)
    let resultFut = newCpsFuture[HttpResponseBuilder]()
    fut.addCallback(proc() =
      if fut.hasError():
        resultFut.fail(fut.getError())
      else:
        var resp = fut.read()
        resp.headers.add ("Access-Control-Allow-Origin", origin)
        resultFut.complete(resp)
    )
    return resultFut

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
    let fut = next(modReq)
    let resultFut = newCpsFuture[HttpResponseBuilder]()
    let capturedReqId = reqId
    fut.addCallback(proc() =
      if fut.hasError():
        resultFut.fail(fut.getError())
      else:
        var resp = fut.read()
        resp.headers.add (capturedHeader, capturedReqId)
        resultFut.complete(resp)
    )
    return resultFut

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

proc accessLogMiddleware*(format: string = "combined"): Middleware =
  ## Structured access log middleware. Logs method, path, status, and duration.
  let capturedFormat = format
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let startTime = epochTime()
    let capturedMethod = req.meth
    let capturedPath = req.path
    let capturedIp = extractClientIp(req)
    let fut = next(req)
    let resultFut = newCpsFuture[HttpResponseBuilder]()
    fut.addCallback(proc() =
      let duration = (epochTime() - startTime) * 1000.0
      if fut.hasError():
        echo capturedIp & " " & capturedMethod & " " & capturedPath & " 500 " & $duration.int & "ms"
        resultFut.fail(fut.getError())
      else:
        let resp = fut.read()
        if capturedFormat == "combined":
          let ua = req.getHeader("user-agent")
          echo capturedIp & " " & capturedMethod & " " & capturedPath & " " & $resp.statusCode & " " & $duration.int & "ms \"" & ua.toString() & "\""
        else:
          echo capturedIp & " " & capturedMethod & " " & capturedPath & " " & $resp.statusCode & " " & $duration.int & "ms"
        resultFut.complete(resp)
    )
    return resultFut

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

proc compressionMiddleware*(minBodySize: int = 256,
                            level: CompressionLevel = clDefault): Middleware =
  ## Factory returning a compression middleware that gzip/deflate/br/zstd
  ## compresses response bodies based on Accept-Encoding.
  let capturedMinSize = minBodySize
  let capturedLevel = level
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let fut = next(req)
    let resultFut = newCpsFuture[HttpResponseBuilder]()
    let capturedReq = req
    fut.addCallback(proc() =
      if fut.hasError():
        resultFut.fail(fut.getError())
        return

      var resp = fut.read()

      # Skip: control responses (SSE/WebSocket/pass/continue), no-content, not-modified
      if resp.control != rcNone or resp.statusCode == 0 or resp.statusCode == 204 or resp.statusCode == 304:
        resultFut.complete(resp)
        return

      # Skip: body too small
      if resp.body.len < capturedMinSize:
        resultFut.complete(resp)
        return

      # Skip: already has Content-Encoding
      if resp.getResponseHeader("content-encoding").len > 0:
        resultFut.complete(resp)
        return

      # Skip: content-type not compressible
      let ct = resp.getResponseHeader("content-type")
      if ct.len > 0 and not isCompressible(ct):
        resultFut.complete(resp)
        return

      # Parse Accept-Encoding from request
      let aeHeader = capturedReq.getHeader("accept-encoding")
      if aeHeader.len == 0:
        resultFut.complete(resp)
        return

      let accepted = parseAcceptEncoding(aeHeader.toString())
      let enc = bestEncoding(accepted)
      if enc == ceIdentity:
        resultFut.complete(resp)
        return

      # Compress
      try:
        let compressed = compress(resp.body.toString(), enc, capturedLevel)
        # Only use compressed version if it's actually smaller
        if compressed.len < resp.body.len:
          resp.setBody(compressed)
          resp.headers.add ("Content-Encoding", encodingName(enc))
          resp.headers.add ("Vary", "Accept-Encoding")
          # Remove any existing Content-Length (will be recalculated)
          var newHeaders: seq[(string, string)]
          for (k, v) in resp.headers:
            if k.toLowerAscii != "content-length":
              newHeaders.add (k, v)
          resp.headers = newHeaders
      except CompressionError:
        discard  # Fall through with uncompressed response

      resultFut.complete(resp)
    )
    return resultFut
