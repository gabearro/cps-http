## HTTP Router DSL
##
## Provides a Jester/Sinatra-style macro DSL for defining HTTP routes.
##
## Usage:
##   let app = router:
##     get "/":
##       respond 200, "Hello World"
##     post "/users":
##       let data = body()
##       respond 201, "Created: " & data
##     get "/users/{id}":
##       let userId = pathParams["id"]
##       respond 200, "User: " & userId

import std/[macros, tables, strutils, json]
import cps/runtime
import cps/transform
import cps/eventloop
import ./types
import ./private/response_fields
import ./router
import ./sse
import ./ws
import ../shared/compression
import ../shared/multipart
import ../middleware/ratelimit
import ./chunked

export types, router, runtime, transform, eventloop, tables, json, sse, ws, compression, multipart, chunked

# ============================================================
# Helper to avoid ident ambiguity
# ============================================================

proc mkIdent(name: string): NimNode {.compileTime.} =
  ## Create an ident node without triggering Nim's ident/newIdentNode overload ambiguity.
  parseExpr(name)

proc prefixedPathExpr(prefix: string, pathNode: NimNode): NimNode {.compileTime.} =
  ## Build a compile-time path expression. Non-literals must still resolve to const/static strings.
  if pathNode.kind == nnkStrLit:
    return newStrLitNode(prefix & pathNode.strVal)
  if prefix.len == 0:
    return pathNode
  result = newCall(bindSym"&", newStrLitNode(prefix), pathNode)

proc routePattern(path, meth: string): seq[PathSegment] {.compileTime.} =
  try:
    result = parsePath(path)
  except ValueError as e:
    doAssert false, "Invalid route pattern for " & meth & " " & path & ": " & e.msg

proc emitRoutePathConst(stmts: var NimNode, prefix: string, pathNode: NimNode,
                        methodLabel: string): NimNode {.compileTime.} =
  let path = prefixedPathExpr(prefix, pathNode)
  let verb = newStrLitNode(methodLabel)
  if pathNode.kind notin {nnkStrLit..nnkTripleStrLit}:
    # A user expression can observe startup state or produce a different
    # value in the VM. Keep its original evaluation point and validation.
    let actual = genSym(nskLet, "routePath")
    stmts.add quote do:
      let `actual` = `path`
      static: discard routePattern(`path`, `verb`)
    return newCall(bindSym"parsePath", actual)
  # Reuse the segments that passed validation at compile time.
  let segments = genSym(nskConst, "segments")
  stmts.add quote do:
    const `segments` = routePattern(`path`, `verb`)
  segments

# ============================================================
# Rewrite context (macro hygiene)
# ============================================================

type
  RewriteCtx = object
    reqId: NimNode
    ppId: NimNode
    qpId: NimNode
    headersId: NimNode
    formParsedId: NimNode
    formBodyId: NimNode
    jsonParsedId: NimNode
    jsonBodyId: NimNode
    sseWriterId: NimNode
    wsConnId: NimNode
    streamWriterId: NimNode
    errorId: NimNode

var rewriteCtxStack {.compileTime.}: seq[RewriteCtx]
var rewriteCtxIdCounter {.compileTime.}: int

proc defaultRewriteCtx(): RewriteCtx {.compileTime.} =
  result.reqId = mkIdent("req")
  result.ppId = mkIdent("pathParams")
  result.qpId = mkIdent("queryParams")
  result.headersId = mkIdent("dslHeaders")
  result.formParsedId = mkIdent("dslFormParsed")
  result.formBodyId = mkIdent("dslFormBody")
  result.jsonParsedId = mkIdent("dslJsonParsed")
  result.jsonBodyId = mkIdent("dslJsonBody")
  result.sseWriterId = mkIdent("sseWriter")
  result.wsConnId = mkIdent("wsConn")
  result.streamWriterId = mkIdent("streamWriter")
  result.errorId = mkIdent("dslError")

proc newRewriteCtx(reqId, ppId, qpId: NimNode): RewriteCtx {.compileTime.} =
  let ctxId = rewriteCtxIdCounter
  inc rewriteCtxIdCounter
  let prefix = "cpsDslCtx" & $ctxId & "_"
  result.reqId = reqId
  result.ppId = ppId
  result.qpId = qpId
  result.headersId = mkIdent(prefix & "headers")
  result.formParsedId = mkIdent(prefix & "formParsed")
  result.formBodyId = mkIdent(prefix & "formBody")
  result.jsonParsedId = mkIdent(prefix & "jsonParsed")
  result.jsonBodyId = mkIdent(prefix & "jsonBody")
  result.sseWriterId = mkIdent(prefix & "sseWriter")
  result.wsConnId = mkIdent(prefix & "wsConn")
  result.streamWriterId = mkIdent(prefix & "streamWriter")
  result.errorId = mkIdent(prefix & "error")

# ============================================================
# Handler body rewriting
# ============================================================

proc joinRouteHeaders(headers, extra: sink seq[(string, string)]): seq[(string, string)] =
  # A handler that supplies its own fields often has no earlier ones.
  if headers.len == 0: return move(extra)
  result = move(headers)
  for entry in extra.mitems:
    result.add(move(entry))

proc joinRouteHeaders(headers: sink seq[(string, string)],
                      extra: (string, string)): seq[(string, string)] =
  # In particular, do not move a literal tuple out of read-only storage.
  result = if headers.len > 0: move(headers) else: reserveFields(1)
  result.add(extra)

proc joinRouteHeaders[N: static[int]](headers: sink seq[(string, string)],
                      extra: array[N, (string, string)]): seq[(string, string)] =
  result = if headers.len > 0: move(headers) else: reserveFields(N)
  result.add(extra)

proc routeResponse(req: HttpRequest, status: int, body: sink string,
                   headers: sink seq[(string, string)]): HttpResponseBuilder {.inline.} =
  result = newResponse(status, body)
  result.headers = move(headers)

proc routeResponse(req: HttpRequest, status: int, body: ByteView,
                   headers: sink seq[(string, string)]): HttpResponseBuilder {.inline.} =
  result = newResponse(req, status, body)
  result.headers = move(headers)

proc routeLiteral(status: int, body: static string,
                  headers: sink seq[(string, string)]): HttpResponseBuilder {.inline.} =
  # Literal bytes have static lifetime even if a write suspends.
  const text = body
  result = newResponse(status, view(text))
  result.headers = move(headers)

proc replyCall(req, status, body, headers: NimNode): NimNode {.compileTime.} =
  # Restrict static evaluation to literals. Constant-folding arbitrary
  # application expressions can embed large generated data in the binary.
  let call =
    if body.kind in {nnkStrLit..nnkTripleStrLit}:
      newCall(bindSym"routeLiteral", status, body, headers)
    else:
      newCall(bindSym"routeResponse", req, status, body, headers)
  nnkReturnStmt.newTree(call)

proc canRunDirect(body: NimNode): bool {.compileTime.} =
  # Only run a route or hook as a regular proc when it has no suspension points.
  if body.kind in {nnkIdent, nnkSym} and body.eqIdent("await"): return false
  for child in body:
    if not canRunDirect(child): return false
  true

macro routeFieldList(headers, entries: untyped): untyped =
  # Keep the temporary local to this expression, even inside a CPS frame.
  let fields = genSym(nskVar, "replyFields")
  let count = newLit(entries.len)
  var writes = newStmtList()
  for entry in entries:
    writes.add quote do:
      `fields`.add(`entry`)
  result = quote do:
    block:
      var `fields` = `headers`
      if `fields`.len == 0: `fields` = reserveFields(`count`)
      `writes`
      move(`fields`)

proc responseFields(headers, extra: NimNode): NimNode {.compileTime.} =
  # A sequence constructor would allocate a fresh list before the handler
  # could use the empty list returned by the previous completed write.
  # Keep ordinary sequence expressions and suspended producers intact.
  if extra.kind == nnkPrefix and extra.len == 2 and extra[0].eqIdent("@") and
      extra[1].kind == nnkBracket and extra[1].len in 1 .. 16 and canRunDirect(extra):
    for entry in extra[1]:
      if entry.kind notin {nnkPar, nnkTupleConstr} or entry.len != 2:
        return newCall(bindSym"joinRouteHeaders", headers, extra)
    return newCall(bindSym"routeFieldList", headers, extra[1])
  newCall(bindSym"joinRouteHeaders", headers, extra)

proc rewriteHandlerBody(body: NimNode): NimNode =
  ## Recursively rewrite DSL sugar in handler bodies.
  if body.kind == nnkEmpty:
    return body

  let ctx = if rewriteCtxStack.len > 0: rewriteCtxStack[^1] else: defaultRewriteCtx()

  # Handle call/command nodes
  if body.kind in {nnkCall, nnkCommand}:
    let name = if body[0].kind == nnkIdent: $body[0] else: ""
    let hdrsId = ctx.headersId
    let reqId = ctx.reqId
    let ppId = ctx.ppId
    let qpId = ctx.qpId
    let formParsedId = ctx.formParsedId
    let formBodyId = ctx.formBodyId
    let jsonParsedId = ctx.jsonParsedId
    let jsonBodyId = ctx.jsonBodyId
    let sseWriterId = ctx.sseWriterId
    let wsConnId = ctx.wsConnId
    let streamWriterId = ctx.streamWriterId
    let errorId = ctx.errorId

    case name
    of "respond":
      if body.len in 2..4:
        let bytes = if body.len >= 3: rewriteHandlerBody(body[2]) else: newLit("")
        let fields = if body.len == 4:
                       responseFields(hdrsId, rewriteHandlerBody(body[3]))
                     else: hdrsId
        return replyCall(reqId, body[1], bytes, fields)

    of "body":
      if body.len == 1:
        return newDotExpr(reqId, mkIdent("body"))

    of "method":
      if body.len == 1:
        return newDotExpr(reqId, mkIdent("meth"))

    of "path":
      if body.len == 1:
        return newDotExpr(reqId, mkIdent("path"))

    of "header":
      if body.len == 2:
        let headerName = body[1]
        return newCall(mkIdent("getHeader"), reqId, headerName)

    of "queryParam":
      if body.len == 2:
        let key = body[1]
        return newCall(newDotExpr(qpId, mkIdent("getOrDefault")), key)
      elif body.len == 3:
        let key = body[1]
        let default = body[2]
        return newCall(newDotExpr(qpId, mkIdent("getOrDefault")), key,
          newCall(mkIdent("view"), default))

    of "pathInt":
      if body.len == 2:
        return newCall(mkIdent("pathParamInt"), ppId, body[1])

    of "pathFloat":
      if body.len == 2:
        return newCall(mkIdent("pathParamFloat"), ppId, body[1])

    of "pathBool":
      if body.len == 2:
        return newCall(mkIdent("pathParamBool"), ppId, body[1])

    of "queryInt":
      if body.len == 2:
        return newCall(mkIdent("queryParamInt"), qpId, body[1])
      elif body.len == 3:
        return newCall(mkIdent("queryParamInt"), qpId, body[1], rewriteHandlerBody(body[2]))

    of "queryFloat":
      if body.len == 2:
        return newCall(mkIdent("queryParamFloat"), qpId, body[1])
      elif body.len == 3:
        return newCall(mkIdent("queryParamFloat"), qpId, body[1], rewriteHandlerBody(body[2]))

    of "queryBool":
      if body.len == 2:
        return newCall(mkIdent("queryParamBool"), qpId, body[1])
      elif body.len == 3:
        return newCall(mkIdent("queryParamBool"), qpId, body[1], rewriteHandlerBody(body[2]))

    of "getCookie":
      if body.len == 2:
        let cookieName = body[1]
        return newCall(mkIdent("getCookie"), reqId, cookieName)

    of "json":
      if body.len == 3:
        let code = body[1]
        let respBody = rewriteHandlerBody(body[2])
        return quote do:
          return typedReply(`code`, `respBody`, rtJson, `hdrsId`)

    of "html":
      if body.len == 3:
        let code = body[1]
        let respBody = rewriteHandlerBody(body[2])
        return quote do:
          return typedReply(`code`, `respBody`, rtHtml, `hdrsId`)

    of "text":
      if body.len == 3:
        let code = body[1]
        let respBody = rewriteHandlerBody(body[2])
        return quote do:
          return typedReply(`code`, `respBody`, rtText, `hdrsId`)

    of "redirect":
      if body.len == 2:
        let location = body[1]
        return quote do:
          return routeRedirect(`location`)
      elif body.len == 3:
        let code = body[1]
        let location = body[2]
        return quote do:
          return routeRedirect(`location`, `code`)

    of "setCookie":
      if body.len == 3:
        let cookieName = body[1]
        let cookieValue = body[2]
        return newCall(
          newDotExpr(hdrsId, mkIdent("add")),
          newCall(mkIdent("setCookieHeader"), cookieName, cookieValue)
        )
      elif body.len >= 4:
        var args = newCall(mkIdent("setCookieHeader"))
        for i in 1 ..< body.len:
          args.add body[i]
        return newCall(newDotExpr(hdrsId, mkIdent("add")), args)

    # --- Status code shortcut helpers (Phase 2) ---

    of "created":
      if body.len == 2:
        # created "/location"
        let loc = rewriteHandlerBody(body[1])
        return quote do:
          return routeResponse(`reqId`, 201, "", joinRouteHeaders(`hdrsId`, @[("Location", `loc`)]))
      elif body.len == 3:
        # created "/location", body
        let loc = rewriteHandlerBody(body[1])
        let respBody = rewriteHandlerBody(body[2])
        return quote do:
          return routeResponse(`reqId`, 201, `respBody`, joinRouteHeaders(`hdrsId`, @[("Location", `loc`)]))

    of "noContent":
      return quote do:
        return routeResponse(`reqId`, 204, "", `hdrsId`)

    of "notModified":
      return quote do:
        return routeResponse(`reqId`, 304, "", `hdrsId`)

    of "badRequest":
      if body.len == 1:
        return quote do:
          return routeResponse(`reqId`, 400, "", `hdrsId`)
      elif body.len == 2:
        let respBody = rewriteHandlerBody(body[1])
        return quote do:
          return routeResponse(`reqId`, 400, `respBody`, `hdrsId`)

    of "unauthorized":
      if body.len == 1:
        return quote do:
          return routeResponse(`reqId`, 401, "", `hdrsId`)
      elif body.len == 2:
        let respBody = rewriteHandlerBody(body[1])
        return quote do:
          return routeResponse(`reqId`, 401, `respBody`, `hdrsId`)

    of "forbidden":
      if body.len == 1:
        return quote do:
          return routeResponse(`reqId`, 403, "", `hdrsId`)
      elif body.len == 2:
        let respBody = rewriteHandlerBody(body[1])
        return quote do:
          return routeResponse(`reqId`, 403, `respBody`, `hdrsId`)

    of "serverError":
      if body.len == 1:
        return quote do:
          return routeResponse(`reqId`, 500, "", `hdrsId`)
      elif body.len == 2:
        let respBody = rewriteHandlerBody(body[1])
        return quote do:
          return routeResponse(`reqId`, 500, `respBody`, `hdrsId`)

    # --- File response helpers (Phase 2) ---

    of "sendFile":
      if body.len == 2:
        let filePath = rewriteHandlerBody(body[1])
        return quote do:
          return await fileResponse(`filePath`)

    of "download":
      if body.len == 2:
        let filePath = rewriteHandlerBody(body[1])
        return quote do:
          return await downloadResponse(`filePath`)
      elif body.len == 3:
        let filePath = rewriteHandlerBody(body[1])
        let fname = rewriteHandlerBody(body[2])
        return quote do:
          return await downloadResponse(`filePath`, `fname`)

    # --- Request context (Phase 2) ---

    of "ctx":
      if body.len == 2:
        let key = body[1]
        return quote do:
          if req.context.isNil: "" else: req.context.getOrDefault(`key`)

    of "setCtx":
      if body.len == 3:
        let key = body[1]
        let val = rewriteHandlerBody(body[2])
        return quote do:
          ensureContext(req)
          req.context[`key`] = `val`

    # --- Form body parsing (Phase 1) ---

    of "formParam":
      if body.len == 2:
        let key = body[1]
        return quote do:
          block:
            if not `formParsedId`:
              `formBodyId` = parseFormBody(`reqId`.body)
              `formParsedId` = true
            `formBodyId`.getOrDefault(`key`)
      elif body.len == 3:
        let key = body[1]
        let default = body[2]
        return quote do:
          block:
            if not `formParsedId`:
              `formBodyId` = parseFormBody(`reqId`.body)
              `formParsedId` = true
            `formBodyId`.getOrDefault(`key`, `default`)

    of "formParams":
      if body.len == 1:
        return quote do:
          block:
            if not `formParsedId`:
              `formBodyId` = parseFormBody(`reqId`.body)
              `formParsedId` = true
            `formBodyId`

    # --- JSON body parsing (Phase 3) ---

    of "jsonBody":
      if body.len == 1:
        return quote do:
          block:
            if not `jsonParsedId`:
              `jsonBodyId` = parseJsonBody(`reqId`.body)
              `jsonParsedId` = true
            `jsonBodyId`

    # --- Request extraction helpers ---

    of "clientIp":
      if body.len == 1:
        return newCall(mkIdent("extractClientIp"), reqId)

    of "bearerToken":
      if body.len == 1:
        return newCall(mkIdent("extractBearerToken"), reqId)

    of "basicAuth":
      if body.len == 1:
        return newCall(mkIdent("parseBasicAuth"), reqId)

    of "escapeHtml":
      if body.len == 2:
        let s = rewriteHandlerBody(body[1])
        return newCall(mkIdent("escapeHtml"), s)

    # --- Pass (next-route) control flow ---

    of "pass":
      if body.len == 1:
        return quote do:
          return passRouteResponse(`hdrsId`)

    # --- Halt shorthand ---

    of "halt":
      if body.len == 1:
        return quote do:
          return routeResponse(`reqId`, 200, "", `hdrsId`)
      elif body.len == 2:
        let code = body[1]
        return quote do:
          return routeResponse(`reqId`, `code`, "", `hdrsId`)
      elif body.len == 3:
        let code = body[1]
        let respBody = rewriteHandlerBody(body[2])
        return quote do:
          return routeResponse(`reqId`, `code`, `respBody`, `hdrsId`)

    # --- ETag helper for dynamic responses ---

    of "etag":
      if body.len == 2:
        let etagVal = rewriteHandlerBody(body[1])
        return quote do:
          if checkEtag(req, `etagVal`):
            return newResponse(304, "", @[("ETag", `etagVal`)])
          `hdrsId`.add ("ETag", `etagVal`)

    # --- Cache-Control helpers ---

    of "cacheControl":
      if body.len == 2:
        let directive = rewriteHandlerBody(body[1])
        return newCall(
          newDotExpr(hdrsId, mkIdent("add")),
          newNimNode(nnkTupleConstr).add(newStrLitNode("Cache-Control"), directive)
        )

    of "noCache":
      if body.len == 1:
        return newCall(
          newDotExpr(hdrsId, mkIdent("add")),
          newNimNode(nnkTupleConstr).add(newStrLitNode("Cache-Control"), newStrLitNode("no-store, no-cache, must-revalidate"))
        )

    # --- JSON body parsing (typed) ---

    of "jsonAs":
      if body.len == 2:
        let typeNode = body[1]
        return quote do:
          block:
            if not `jsonParsedId`:
              `jsonBodyId` = parseJsonBody(`reqId`.body)
              `jsonParsedId` = true
            to(`jsonBodyId`, `typeNode`)

    # --- Multipart DSL keywords ---

    of "upload":
      if body.len == 2:
        let fieldName = body[1]
        return quote do:
          getUploadedFile(req.body.toString(),
            req.getHeader("content-type").toString(), `fieldName`)

    of "uploads":
      if body.len == 2:
        let fieldName = body[1]
        return quote do:
          getUploadedFiles(req.body.toString(),
            req.getHeader("content-type").toString(), `fieldName`)

    of "formField":
      if body.len == 2:
        let fieldName = body[1]
        return quote do:
          getMultipartField(req.body.toString(),
            req.getHeader("content-type").toString(), `fieldName`)

    # --- Error handler keywords ---

    of "errorMessage":
      if body.len == 1:
        return newDotExpr(errorId, mkIdent("msg"))

    of "errorType":
      if body.len == 1:
        return newCall(mkIdent("name"), newCall(mkIdent("typeof"), errorId))

    # --- SSE keywords ---

    of "sendEvent":
      var call = newCall(newDotExpr(sseWriterId, mkIdent("sendEvent")))
      for i in 1 ..< body.len:
        call.add body[i]
      return call

    of "sendComment":
      var call = newCall(newDotExpr(sseWriterId, mkIdent("sendComment")))
      for i in 1 ..< body.len:
        call.add body[i]
      return call

    of "lastEventId":
      return newCall(mkIdent("getHeader"), reqId, newStrLitNode("Last-Event-ID"))

    of "closeSse":
      return newCall(newDotExpr(sseWriterId, mkIdent("close")))

    of "initSse":
      return newCall(mkIdent("initSse"), newDotExpr(reqId, mkIdent("stream")), hdrsId, reqId)

    # --- WebSocket keywords ---

    of "recvMessage":
      return newCall(newDotExpr(wsConnId, mkIdent("recvMessage")))

    of "sendText":
      var call = newCall(newDotExpr(wsConnId, mkIdent("sendText")))
      for i in 1 ..< body.len:
        call.add rewriteHandlerBody(body[i])
      return call

    of "sendBinary":
      var call = newCall(newDotExpr(wsConnId, mkIdent("sendBinary")))
      for i in 1 ..< body.len:
        call.add rewriteHandlerBody(body[i])
      return call

    of "sendPing":
      var call = newCall(newDotExpr(wsConnId, mkIdent("sendPing")))
      for i in 1 ..< body.len:
        call.add rewriteHandlerBody(body[i])
      return call

    of "sendPong":
      var call = newCall(newDotExpr(wsConnId, mkIdent("sendPong")))
      for i in 1 ..< body.len:
        call.add rewriteHandlerBody(body[i])
      return call

    of "sendClose":
      var call = newCall(newDotExpr(wsConnId, mkIdent("sendClose")))
      for i in 1 ..< body.len:
        call.add rewriteHandlerBody(body[i])
      return call

    of "closeWs":
      return newCall(newDotExpr(wsConnId, mkIdent("close")))

    # --- Content negotiation accept block ---

    of "accept":
      if body.len == 2 and body[1].kind == nnkStmtList:
        let acceptBlock = body[1]
        var branches: seq[(string, NimNode)]
        for child in acceptBlock:
          if child.kind in {nnkCall, nnkCommand} and child[0].kind == nnkStrLit:
            let mimeType = $child[0].strVal
            let branchBody = if child.len == 2 and child[1].kind == nnkStmtList:
              rewriteHandlerBody(child[1])
            elif child.len == 2:
              rewriteHandlerBody(child[1])
            else:
              newStmtList()
            branches.add (mimeType, branchBody)

        if branches.len == 0:
          return quote do:
            return newResponse(406, "Not Acceptable", `hdrsId`)

        var available = newNimNode(nnkPrefix).add(ident("@"), newNimNode(nnkBracket))
        for (mime, _) in branches:
          available[1].add newStrLitNode(mime)

        let negotiatedSym = genSym(nskLet, "negotiatedContentType")
        var caseStmt = newNimNode(nnkCaseStmt).add(negotiatedSym)
        for (mime, branchBody) in branches:
          let branchStmt = if branchBody.kind == nnkStmtList: branchBody else: newStmtList(branchBody)
          caseStmt.add newNimNode(nnkOfBranch).add(newStrLitNode(mime), branchStmt)

        caseStmt.add newNimNode(nnkElse).add(newStmtList(
          newNimNode(nnkReturnStmt).add(
            newCall(mkIdent("newResponse"), newIntLitNode(406), newStrLitNode("Not Acceptable"), hdrsId)
          )
        ))

        return quote do:
          let `negotiatedSym` = negotiateContentType(req.getHeader("accept"), `available`)
          `caseStmt`

    # --- Template engine hook ---

    of "render":
      if body.len == 2:
        let templateName = body[1]
        return quote do:
          return renderTemplate(`reqId`, `templateName`, `hdrsId`)
      elif body.len == 3:
        let templateName = body[1]
        let ctx = rewriteHandlerBody(body[2])
        return quote do:
          return renderTemplate(`reqId`, `templateName`, `ctx`, `hdrsId`)

    # --- Auto JSON serialization: json 200, myObject ---
    # Already handled in "json" case above when body is not a string literal
    # The existing handler passes through non-string args which works with $(%*)

    # --- Chunked streaming keywords ---

    of "sendChunk":
      var call = newCall(newDotExpr(streamWriterId, mkIdent("sendChunk")))
      for i in 1 ..< body.len:
        call.add rewriteHandlerBody(body[i])
      return call

    of "endStream":
      return newCall(newDotExpr(streamWriterId, mkIdent("endChunked")))

    of "initStream":
      if body.len == 1:
        return newCall(mkIdent("initChunked"), newDotExpr(reqId, mkIdent("stream")),
                       newIntLitNode(200), hdrsId)
      elif body.len == 2:
        let code = body[1]
        return newCall(mkIdent("initChunked"), newDotExpr(reqId, mkIdent("stream")),
                       code, hdrsId)

    # --- OpenAPI annotation keywords (stripped from handler body) ---

    of "summary", "tag", "description", "deprecated":
      # These are compile-time annotations for OpenAPI spec generation.
      # Strip them from the handler body (they're extracted by the macro).
      return newStmtList()

    # --- Background tasks (Phase 6) ---

    of "background":
      if body.len == 2 and body[1].kind == nnkStmtList:
        let bgBody = rewriteHandlerBody(body[1])
        let bgProcName = genSym(nskProc, "bgTask")
        let bgReqId = mkIdent("req")
        # Generate a CPS proc and schedule it
        return quote do:
          proc `bgProcName`(): CpsVoidFuture {.cps.} =
            `bgBody`
          scheduleCallback(proc() = discard `bgProcName`())

    else:
      discard

  # Handle bracket expr for typed params: pathParam[int]("id"), queryParam[int]("page")
  if body.kind == nnkCall and body[0].kind == nnkBracketExpr:
    let bracketExpr = body[0]
    if bracketExpr[0].kind == nnkIdent:
      let bracketName = $bracketExpr[0]
      if bracketName == "pathParam" and bracketExpr.len == 2 and body.len == 2:
        let typeNode = bracketExpr[1]
        let paramKey = body[1]
        let ppId = mkIdent("pathParams")
        let typeName = if typeNode.kind == nnkIdent: $typeNode else: "string"
        case typeName
        of "int":
          return quote do:
            pathParamInt(`ppId`, `paramKey`)
        of "float":
          return quote do:
            pathParamFloat(`ppId`, `paramKey`)
        of "bool":
          return quote do:
            pathParamBool(`ppId`, `paramKey`)
        else:
          return quote do:
            pathParamValue(`ppId`, `paramKey`)
      elif bracketName == "queryParam" and bracketExpr.len == 2 and body.len >= 2:
        let typeNode = bracketExpr[1]
        let paramKey = body[1]
        let qpId = mkIdent("queryParams")
        let typeName = if typeNode.kind == nnkIdent: $typeNode else: "string"
        if body.len == 3:
          # queryParam[int]("page", "1") — with default
          let default = body[2]
          case typeName
          of "int":
            return quote do:
              queryParamInt(`qpId`, `paramKey`, `default`)
          of "float":
            return quote do:
              queryParamFloat(`qpId`, `paramKey`, `default`)
          of "bool":
            return quote do:
              queryParamBool(`qpId`, `paramKey`, `default`)
          else:
            return quote do:
              `qpId`.getOrDefault(`paramKey`, view(`default`))
        else:
          case typeName
          of "int":
            return quote do:
              queryParamInt(`qpId`, `paramKey`)
          of "float":
            return quote do:
              queryParamFloat(`qpId`, `paramKey`)
          of "bool":
            return quote do:
              queryParamBool(`qpId`, `paramKey`)
          else:
            return quote do:
              `qpId`.getOrDefault(`paramKey`)
      elif bracketName == "state" and bracketExpr.len == 2 and body.len == 1:
        # state[MyType]() — typed application state
        let typeNode = bracketExpr[1]
        let expectedTypeName = newStrLitNode(repr(typeNode))
        let reqIdState = ctx.reqId
        return quote do:
          block:
            if `reqIdState`.appState.isNil:
              raise newException(ValueError, "router appState is nil; set appState in router")
            if not (`reqIdState`.appState of `typeNode`):
              raise newException(ValueError, "router appState type mismatch; expected " & `expectedTypeName`)
            `typeNode`(`reqIdState`.appState)

  # Handle bare ident annotations (e.g., `deprecated` without args)
  if body.kind == nnkIdent:
    let bareIdent = ($body).toLowerAscii
    if bareIdent == "deprecated":
      return newStmtList()

  # Recurse into children
  result = body.copyNimNode()
  for child in body:
    result.add rewriteHandlerBody(child)

proc rewriteWithContext(body: NimNode, ctx: RewriteCtx): NimNode {.compileTime.} =
  rewriteCtxStack.add(ctx)
  try:
    result = rewriteHandlerBody(body)
  finally:
    discard rewriteCtxStack.pop()

# ============================================================
# OpenAPI compile-time helpers
# ============================================================

type
  RouteOpenApiSpec = object
    path: string
    httpMethod: string
    summary: string
    tag: string
    description: string
    deprecated: bool
    pathParams: seq[(string, string)]  # (name, type)

proc extractAnnotation(body: NimNode, name: string): string {.compileTime.} =
  ## Extract a string annotation value from a handler body.
  if body.kind != nnkStmtList: return ""
  for child in body:
    if child.kind in {nnkCall, nnkCommand} and child[0].kind == nnkIdent:
      if ($child[0]).toLowerAscii == name:
        if child.len >= 2 and child[1].kind == nnkStrLit:
          return child[1].strVal
  return ""

proc hasAnnotation(body: NimNode, name: string): bool {.compileTime.} =
  ## Check if a handler body contains a bare keyword or call annotation.
  if body.kind != nnkStmtList: return false
  for child in body:
    if child.kind == nnkIdent and ($child).toLowerAscii == name:
      return true
    if child.kind in {nnkCall, nnkCommand} and child[0].kind == nnkIdent:
      if ($child[0]).toLowerAscii == name:
        return true
  return false

proc extractPathParamsFromPattern(pattern: string): seq[(string, string)] {.compileTime.} =
  ## Extract path parameters and their types from a route pattern.
  let cleaned = pattern.strip(chars = {'/'})
  if cleaned.len == 0: return @[]
  for part in cleaned.split('/'):
    if part.len > 2 and part[0] == '{' and part[^1] == '}':
      var inner = part[1..^2]
      if inner.endsWith("?"):
        inner = inner[0..^2]
      let colonIdx = inner.find(':')
      if colonIdx >= 0:
        result.add (inner[0 ..< colonIdx], inner[colonIdx + 1 .. ^1])
      else:
        result.add (inner, "string")

proc patternToOpenApi(pattern: string): string {.compileTime.} =
  ## Convert a route pattern to OpenAPI format (strip type constraints).
  result = ""
  let cleaned = pattern.strip(chars = {'/'})
  if cleaned.len == 0: return "/"
  for part in cleaned.split('/'):
    if part.len == 0: continue
    result.add "/"
    if part.len > 2 and part[0] == '{' and part[^1] == '}':
      var inner = part[1..^2]
      if inner.endsWith("?"):
        inner = inner[0..^2]
      let colonIdx = inner.find(':')
      if colonIdx >= 0:
        inner = inner[0 ..< colonIdx]
      result.add "{" & inner & "}"
    elif part == "*":
      discard  # Skip wildcards in OpenAPI
    else:
      result.add part
  if result.len == 0:
    result = "/"

proc escJsonStr(s: string): string {.compileTime.} =
  ## Escape a string for JSON embedding.
  result = "\""
  for c in s:
    case c
    of '"': result.add "\\\""
    of '\\': result.add "\\\\"
    of '\n': result.add "\\n"
    of '\r': result.add "\\r"
    of '\t': result.add "\\t"
    else: result.add c
  result.add "\""

proc generateOpenApiJson(specs: seq[RouteOpenApiSpec],
                          title, version, description: string): string {.compileTime.} =
  ## Generate an OpenAPI 3.0.3 JSON spec string at compile time.
  result = "{"
  result.add "\"openapi\":" & escJsonStr("3.0.3") & ","
  result.add "\"info\":{"
  result.add "\"title\":" & escJsonStr(if title.len > 0: title else: "API") & ","
  result.add "\"version\":" & escJsonStr(version)
  if description.len > 0:
    result.add ",\"description\":" & escJsonStr(description)
  result.add "},"

  # Group specs by OpenAPI path
  type PathGroup = object
    path: string
    specs: seq[RouteOpenApiSpec]
  var groups: seq[PathGroup]
  for spec in specs:
    let oaPath = patternToOpenApi(spec.path)
    var found = false
    for i in 0 ..< groups.len:
      if groups[i].path == oaPath:
        groups[i].specs.add spec
        found = true
        break
    if not found:
      groups.add PathGroup(path: oaPath, specs: @[spec])

  result.add "\"paths\":{"
  var firstPath = true
  for group in groups:
    if not firstPath: result.add ","
    firstPath = false
    result.add escJsonStr(group.path) & ":{"
    var firstOp = true
    for spec in group.specs:
      let meth = if spec.httpMethod == "*": "get" else: spec.httpMethod.toLowerAscii
      if meth in ["get", "post", "put", "delete", "patch", "head", "options"]:
        if not firstOp: result.add ","
        firstOp = false
        result.add escJsonStr(meth) & ":{"
        var parts: seq[string]
        if spec.summary.len > 0:
          parts.add "\"summary\":" & escJsonStr(spec.summary)
        if spec.description.len > 0:
          parts.add "\"description\":" & escJsonStr(spec.description)
        if spec.tag.len > 0:
          parts.add "\"tags\":[" & escJsonStr(spec.tag) & "]"
        if spec.deprecated:
          parts.add "\"deprecated\":true"

        if spec.pathParams.len > 0:
          var paramStr = "\"parameters\":["
          var firstParam = true
          for (pname, ptyp) in spec.pathParams:
            if not firstParam: paramStr.add ","
            firstParam = false
            paramStr.add "{"
            paramStr.add "\"name\":" & escJsonStr(pname) & ","
            paramStr.add "\"in\":\"path\","
            paramStr.add "\"required\":true,"
            case ptyp
            of "int":
              paramStr.add "\"schema\":{\"type\":\"integer\"}"
            of "float":
              paramStr.add "\"schema\":{\"type\":\"number\"}"
            of "uuid":
              paramStr.add "\"schema\":{\"type\":\"string\",\"format\":\"uuid\"}"
            else:
              paramStr.add "\"schema\":{\"type\":\"string\"}"
            paramStr.add "}"
          paramStr.add "]"
          parts.add paramStr

        parts.add "\"responses\":{\"200\":{\"description\":\"Successful response\"}}"
        result.add parts.join(",")
        result.add "}"
    result.add "}"
  result.add "}"  # close paths
  result.add "}"  # close root

# ============================================================
# Helper: build a route handler proc AST
# ============================================================

proc containsSymbol(node: NimNode, sym: NimNode): bool {.compileTime.} =
  if node.kind in {nnkIdent, nnkSym} and $node == $sym:
    return true
  for child in node:
    if containsSymbol(child, sym):
      return true
  false

proc addParserCacheLocals(stmts: var NimNode, rewrittenBody: NimNode,
                          ctx: RewriteCtx) {.compileTime.} =
  ## Rewritten helpers access parser caches directly by identifier name.
  let needsFormCache =
    containsSymbol(rewrittenBody, ctx.formParsedId) or
    containsSymbol(rewrittenBody, ctx.formBodyId)
  if needsFormCache:
    stmts.add newVarStmt(ctx.formParsedId, newLit(false))
    stmts.add newVarStmt(ctx.formBodyId, parseExpr("initTable[string, string]()"))

  let needsJsonCache =
    containsSymbol(rewrittenBody, ctx.jsonParsedId) or
    containsSymbol(rewrittenBody, ctx.jsonBodyId)
  if needsJsonCache:
    stmts.add newVarStmt(ctx.jsonParsedId, newLit(false))
    stmts.add newVarStmt(ctx.jsonBodyId, newCall(mkIdent("newJNull")))

proc handlerResult(): NimNode {.compileTime.} =
  when declared(CpsPoll):
    return nnkBracketExpr.newTree(mkIdent("CpsPoll"), mkIdent("HttpResponseBuilder"))
  nnkBracketExpr.newTree(mkIdent("CpsFuture"), mkIdent("HttpResponseBuilder"))

proc emptyFields(): NimNode {.compileTime.} =
  # A route needs no sequence buffer until it sets its first field.
  result = quote do: default(seq[(string, string)])

proc selectorAction(handler, direct, body: NimNode, ctx: RewriteCtx): NimNode {.compileTime.} =
  if direct == nil: return handler
  result = direct
  # Only an entire, unconditional built-in response is an invariant.
  # Never fold application expressions, explicit fields, pass or hooks.
  let stmt = if body.kind == nnkStmtList and body.len == 1: body[0] else: body
  if stmt.kind != nnkReturnStmt or stmt.len != 1: return
  let call = stmt[0]
  if call.kind == nnkCall and call.len == 4 and call[0] == bindSym"routeLiteral" and
      call[1].kind == nnkIntLit and call[1].intVal >= 0 and
      call[2].kind in {nnkStrLit..nnkTripleStrLit} and call[3] == ctx.headersId:
    # Private selector metadata. The named action remains the fallback.
    result = nnkTupleConstr.newTree(direct, call[1], call[2])

proc needsHeaderList(n, headers: NimNode): bool {.compileTime.} =
  if n.kind in {nnkIdent, nnkSym}: return n.eqIdent(headers)
  # A bound response constructor takes its final argument by value.
  let consumes = n.kind in {nnkCall, nnkCommand} and n.len >= 2 and
    (n[0] == bindSym"routeLiteral" or n[0] == bindSym"routeResponse") and
    n[^1].kind in {nnkIdent, nnkSym} and n[^1].eqIdent(headers)
  for i in 0 ..< n.len - ord(consumes):
    if needsHeaderList(n[i], headers): return true

proc buildHandlerProc(handlerName: NimNode, rewrittenBody: NimNode,
                      ctx: RewriteCtx, direct: NimNode = nil): NimNode {.compileTime.} =
  ## A route can produce a value or a future through one generated body.
  let reqId = ctx.reqId
  let ppId = ctx.ppId
  let qpId = ctx.qpId

  var handlerBodyStmts = newStmtList()
  # A direct action that never modifies the generated list can use an
  # empty value. Any other use keeps the ordinary mutable binding.
  if direct != nil and not needsHeaderList(rewrittenBody, ctx.headersId):
    handlerBodyStmts.add newConstStmt(ctx.headersId, emptyFields())
  else:
    handlerBodyStmts.add newVarStmt(ctx.headersId, emptyFields())
  addParserCacheLocals(handlerBodyStmts, rewrittenBody, ctx)
  if rewrittenBody.kind == nnkStmtList:
    for child in rewrittenBody:
      handlerBodyStmts.add child
  else:
    handlerBodyStmts.add rewrittenBody
  # A final return already consumes the list. Leaving an unreachable
  # second use can force the compiler to retain and destroy an empty
  # temporary, including when a handler never adds a field.
  if direct == nil or handlerBodyStmts[^1].kind != nnkReturnStmt:
    handlerBodyStmts.add newNimNode(nnkReturnStmt).add(
      newCall(mkIdent("newResponse"), newIntLitNode(200), newStrLitNode(""), ctx.headersId)
    )

  if direct != nil:
    # Keep one body. The selector can use its return value immediately
    # while the installed adapter still produces a poll or failed future.
    let ready = newProc(name = direct, params = [
        mkIdent("HttpResponseBuilder"), newIdentDefs(reqId, mkIdent("HttpRequest")),
        newIdentDefs(ppId, mkIdent("RouteParams")), newIdentDefs(qpId, mkIdent("RouteParams"))],
        body = handlerBodyStmts)
    let responseKind = handlerResult()
    let adapter = quote do:
      proc `handlerName`(req: HttpRequest, pp, qp: RouteParams): `responseKind` {.cps.} =
        return `direct`(req, pp, qp)
    return newStmtList(ready, adapter)
  let returnType = handlerResult()
  result = newProc(
    name = handlerName,
    params = [
      returnType,
      newIdentDefs(reqId, mkIdent("HttpRequest")),
      newIdentDefs(ppId, mkIdent("RouteParams")),
      newIdentDefs(qpId, mkIdent("RouteParams"))
    ],
    body = handlerBodyStmts,
    pragmas = nnkPragma.newTree(mkIdent("cps"))
  )

# ============================================================
# Helper: parse named arguments from route definition
# ============================================================

proc builtInRoute(name, body: NimNode, contentType: string): NimNode {.compileTime.} =
  # Literal bodies have static lifetime. Dynamic expressions still run
  # on each request, with the usual response ownership rules.
  let req = genSym(nskParam, "request")
  let media = newLit(contentType)
  let fields = quote do: joinRouteHeaders(@[], ("Content-Type", `media`))
  let reply =
    if body.kind in {nnkStrLit..nnkTripleStrLit}:
      newCall(bindSym"routeLiteral", newLit(200), body, fields)
    else:
      newCall(bindSym"routeResponse", req, newLit(200), body, fields)
  result = quote do:
    proc `name`(`req`: HttpRequest, pp, qp: RouteParams): RouteOutcome {.closure.} =
      when declared(CpsPoll):
        return RouteOutcome(value: `reply`)
      else:
        return completedFuture(`reply`)

proc extractRouteNameArg(stmt: NimNode): string {.compileTime.} =
  ## Check if a route definition has a name = "..." argument.
  ## e.g., get "/users/{id}", name = "user_detail":
  for i in 1 ..< stmt.len:
    if stmt[i].kind == nnkExprEqExpr:
      if stmt[i][0].kind == nnkIdent and $stmt[i][0] == "name":
        return $stmt[i][1].strVal
  return ""

# ============================================================
# The router macro
# ============================================================

type
  DirectAfter = InlineAfter
  HookStep = HttpHandler | AfterAction | DirectAfter

template finishedResponse(response: untyped): untyped =
  when declared(completedFutureOwned): completedFutureOwned(response)
  else: completedFuture(response)

proc runHook[T: HookStep](req: HttpRequest,
    source: CpsFuture[HttpResponseBuilder], step: T): CpsFuture[HttpResponseBuilder] =
  if source.hasError(): return source
  when declared(readBorrowed):
    let response {.cursor.} = source.readBorrowed()
  else:
    let response = source.read()
  when T is HttpHandler:
    # A before hook can respond directly instead of continuing the chain.
    if response.control != rcContinue and response.statusCode != 0:
      return source
    step(req)
  elif T is DirectAfter:
    var unchanged = false
    let replacement = step(req, response, response.headers, unchanged)
    if unchanged: source
    else: finishedResponse(replacement)
  else:
    futureResponse(step(req, response))

proc publishHook(output, source: CpsFuture[HttpResponseBuilder]) =
  if output.finished: return
  when declared(completeFrom):
    output.completeFrom(source)
  else:
    if source.isCancelled: output.cancel()
    elif source.hasError(): output.fail(source.getError())
    else: output.complete(source.read())

proc cancelPending(output, pending: CpsFuture[HttpResponseBuilder]) =
  proc stop() =
    if output.isCancelled and not pending.finished: pending.cancel()
  when declared(addFailureCallback):
    if output.isLocalFast:
      output.addFailureCallback(stop)
      return
  output.addCallback(stop)

proc linkHook(output, pending: CpsFuture[HttpResponseBuilder]) =
  cancelPending(output, pending)
  pending.addCallback(proc() = publishHook(output, pending))

proc pendingHook[T: HookStep](req: HttpRequest,
    source: CpsFuture[HttpResponseBuilder], step: T): CpsFuture[HttpResponseBuilder] =
  # Keep the callback environment off the synchronous path.
  let output = newCpsFuture[HttpResponseBuilder]()
  cancelPending(output, source)
  source.addCallback(proc() =
    if output.finished: return
    try:
      let next = runHook(req, source, step)
      if next.finished: publishHook(output, next)
      else: linkHook(output, next)
    except CatchableError as err:
      if not output.finished: output.fail(err)
  )
  output

proc applyHook[T: HookStep](req: HttpRequest,
    source: CpsFuture[HttpResponseBuilder], step: T): CpsFuture[HttpResponseBuilder] =
  if not source.finished: return pendingHook(req, source, step)
  try:
    runHook(req, source, step)
  except CatchableError as err:
    failedFuture[HttpResponseBuilder](err)

when declared(CpsPoll):

  proc enterHook(check: InlineRoute): InlineMiddleware =
    result = proc(req: HttpRequest, next: HttpHandler): RouteOutcome =
      var reply = check(req, RouteParams(), queryParamsView(req.path))
      if reply.future != nil:
        result.future = applyHook(req, reply.future, next)
      elif reply.value.control != rcContinue and reply.value.statusCode != 0:
        result = move(reply)
      else:
        try: result = pollInlineHttpCall(next, req)
        except CatchableError as err: result.future = failedFuture[HttpResponseBuilder](err)

  proc leaveHook[T: DirectAfter | AfterAction](apply: T): InlineMiddleware =
    result = proc(req: HttpRequest, next: HttpHandler): RouteOutcome =
      var reply = pollInlineHttpCall(next, req)
      if reply.future != nil:
        result.future = applyHook(req, reply.future, apply)
        return
      try:
        when T is DirectAfter:
          var unchanged = false
          result.value = apply(req, reply.value, reply.value.headers, unchanged)
          if unchanged: result.value = move(reply.value)
        else:
          result = apply(req, move(reply.value))
      except CatchableError as err:
        result.future = failedFuture[HttpResponseBuilder](err)

macro addUse(chain, hooks: typed, configured: Middleware): untyped =
  # Let the compiler select the overload. Expressions such as factories,
  # variables and closures with dynamic targets keep their evaluation point.
  when declared(tryPollCpsCall):
    var target = configured
    while target.kind in {nnkHiddenStdConv, nnkHiddenSubConv}:
      target = target[^1]
    let req = genSym(nskParam, "request")
    let next = genSym(nskParam, "next")
    let call = tryPollCpsCall(newCall(target, req, next))
    if call != nil:
      let action = genSym(nskProc, "invoke")
      return quote do:
        block:
          let ready: Middleware = `configured`
          proc `action`(`req`: HttpRequest, `next`: HttpHandler): RouteOutcome {.closure.} =
            `call`
          `chain`.add ready
          addMiddlewareEntry(`hooks`, ready, `action`)
  result = quote do: `chain`.add `configured`

proc buildRouter(body: NimNode, mutable: bool): NimNode {.compileTime.} =
  var fixed = not mutable
  let patterns = newNimNode(nnkBracket)
  let actions = newNimNode(nnkBracket)
  proc remember(verb, segments: NimNode, action: NimNode = nil) =
    if segments.kind == nnkSym:
      patterns.add nnkTupleConstr.newTree(verb, segments)
      actions.add(if action != nil: action else: newNilLit())
    else:
      fixed = false

  let routesSym = genSym(nskVar, "routes")
  let globalMwSym = genSym(nskVar, "globalMiddlewares")
  let beforeMwSym = genSym(nskVar, "beforeMiddlewares")
  let afterMwSym = genSym(nskVar, "afterMiddlewares")
  let hooks = genSym(nskVar, "hooks")
  let trailingSlashSym = genSym(nskVar, "trailingSlash")

  var stmts = newStmtList()

  # Declare route list, middleware lists, and config
  let methodOverrideSym = genSym(nskVar, "methodOverrideEnabled")

  stmts.add quote do:
    var `routesSym`: seq[RouteEntry]
    var `globalMwSym`: seq[Middleware]
    var `beforeMwSym`: seq[Middleware]
    var `afterMwSym`: seq[Middleware]
    var `hooks`: HookPlan
    var `trailingSlashSym`: TrailingSlashBehavior = tsbIgnore
    var `methodOverrideSym`: bool = false

  var notFoundNode: NimNode = nil
  var errorHandlerNode: NimNode = nil
  var routeIdx = 0
  # OpenAPI spec generation state
  var apiSpecs: seq[RouteOpenApiSpec]
  var apiTitle = ""
  var apiVersion = "1.0.0"
  var apiDescription = ""
  var generateOpenApi = false
  var openApiPublic = false
  var appStateExpr: NimNode = nil
  var templateRendererExpr: NimNode = nil

  proc processStatements(stmtList: NimNode, prefix: string,
                          groupMwSym: NimNode, isRootScope: bool) =
    for stmt in stmtList:
      if stmt.kind == nnkDiscardStmt:
        continue

      if stmt.kind in {nnkCall, nnkCommand}:
        let cmdName = if stmt[0].kind == nnkIdent: ($stmt[0]).toLowerAscii else: ""

        case cmdName
        of "get", "post", "put", "delete", "patch", "head", "options", "any":
          let httpMethod = if cmdName == "any": "*" else: cmdName.toUpperAscii
          var pattern: string = ""
          var patternNode: NimNode = nil
          var handlerBody: NimNode
          var routeName: string = ""

          # Check for named route: get "/path", name = "foo":
          if stmt.len >= 3:
            # Find the stmt list (handler body) — it's the last arg
            var bodyIdx = -1
            for i in countdown(stmt.len - 1, 1):
              if stmt[i].kind == nnkStmtList:
                bodyIdx = i
                break
            if bodyIdx < 0:
              error("Route requires a body", stmt)
              continue

            patternNode = stmt[1]
            if stmt[1].kind == nnkStrLit:
              pattern = prefix & $stmt[1].strVal

            handlerBody = stmt[bodyIdx]

            # Check for name= argument
            for i in 1 ..< stmt.len:
              if stmt[i].kind == nnkExprEqExpr and stmt[i][0].kind == nnkIdent and $stmt[i][0] == "name":
                routeName = $stmt[i][1].strVal

          elif stmt.len == 2 and stmt[1].kind == nnkStmtList:
            pattern = prefix & "/"
            patternNode = newStrLitNode("/")
            handlerBody = stmt[1]
          else:
            error("Invalid route syntax", stmt)
            continue

          # Extract OpenAPI annotations before rewriting
          if generateOpenApi and pattern.len > 0:
            apiSpecs.add RouteOpenApiSpec(
              path: pattern,
              httpMethod: httpMethod,
              summary: extractAnnotation(handlerBody, "summary"),
              tag: extractAnnotation(handlerBody, "tag"),
              description: extractAnnotation(handlerBody, "description"),
              deprecated: hasAnnotation(handlerBody, "deprecated"),
              pathParams: extractPathParamsFromPattern(pattern)
            )

          let reqId = mkIdent("req")
          let ppId = mkIdent("pathParams")
          let qpId = mkIdent("queryParams")
          let rwCtx = newRewriteCtx(reqId, ppId, qpId)
          let rewrittenBody = rewriteWithContext(handlerBody, rwCtx)
          let handlerName = genSym(nskProc, "routeHandler_" & $routeIdx)
          inc routeIdx

          let routePathSym = emitRoutePathConst(stmts, prefix, patternNode, httpMethod)
          let methodLit = newStrLitNode(httpMethod)
          let direct = if not mutable and declared(CpsPoll) and canRunDirect(rewrittenBody):
                         genSym(nskProc, "reply")
                       else: nil
          remember(methodLit, routePathSym, selectorAction(handlerName, direct, rewrittenBody, rwCtx))
          let nameLit = newStrLitNode(routeName)

          stmts.add buildHandlerProc(handlerName, rewrittenBody, rwCtx, direct)

          stmts.add quote do:
            `routesSym`.add RouteEntry(
              meth: `methodLit`,
              segments: `routePathSym`,
              middlewares: `globalMwSym` & `groupMwSym`,
              name: `nameLit`
            )
            `routesSym`[^1].installRoute(`handlerName`)

        of "sse":
          # SSE route: registers as GET, generates handler with SseWriter
          var patternNode: NimNode
          var handlerBody: NimNode

          if stmt.len == 3:
            patternNode = stmt[1]
            handlerBody = stmt[2]
          elif stmt.len == 2 and stmt[1].kind == nnkStmtList:
            patternNode = newStrLitNode("/")
            handlerBody = stmt[1]
          else:
            error("Invalid sse route syntax", stmt)
            continue

          let reqId = mkIdent("req")
          let ppId = mkIdent("pathParams")
          let qpId = mkIdent("queryParams")
          let rwCtx = newRewriteCtx(reqId, ppId, qpId)
          let rewrittenBody = rewriteWithContext(handlerBody, rwCtx)
          let handlerName = genSym(nskProc, "sseHandler_" & $routeIdx)
          inc routeIdx

          let routePathSym = emitRoutePathConst(stmts, prefix, patternNode, "GET")
          remember(newLit("GET"), routePathSym)

          var handlerBodyStmts = newStmtList()
          handlerBodyStmts.add newVarStmt(rwCtx.headersId, emptyFields())
          addParserCacheLocals(handlerBodyStmts, rewrittenBody, rwCtx)
          handlerBodyStmts.add newNimNode(nnkLetSection).add(
            newNimNode(nnkIdentDefs).add(
              rwCtx.sseWriterId,
              newEmptyNode(),
              newCall(mkIdent("await"), newCall(mkIdent("initSse"), newDotExpr(reqId, mkIdent("stream")), rwCtx.headersId, reqId))
            )
          )
          if rewrittenBody.kind == nnkStmtList:
            for child in rewrittenBody:
              handlerBodyStmts.add child
          else:
            handlerBodyStmts.add rewrittenBody
          handlerBodyStmts.add newNimNode(nnkReturnStmt).add(
            newCall(mkIdent("sseResponse"))
          )

          let handlerProc = newProc(
            name = handlerName,
            params = [
              newNimNode(nnkBracketExpr).add(mkIdent("CpsFuture"), mkIdent("HttpResponseBuilder")),
              newIdentDefs(reqId, mkIdent("HttpRequest")),
              newIdentDefs(ppId, mkIdent("RouteParams")),
              newIdentDefs(qpId, mkIdent("RouteParams"))
            ],
            body = handlerBodyStmts,
            pragmas = newNimNode(nnkPragma).add(mkIdent("cps"))
          )
          stmts.add handlerProc

          stmts.add quote do:
            `routesSym`.add RouteEntry(
              meth: "GET",
              segments: `routePathSym`,
              handler: `handlerName`,
              middlewares: `globalMwSym` & `groupMwSym`
            )

        of "ws":
          # WebSocket route: registers as GET, generates handler with WebSocket
          var patternNode: NimNode
          var handlerBody: NimNode

          if stmt.len == 3:
            patternNode = stmt[1]
            handlerBody = stmt[2]
          elif stmt.len == 2 and stmt[1].kind == nnkStmtList:
            patternNode = newStrLitNode("/")
            handlerBody = stmt[1]
          else:
            error("Invalid ws route syntax", stmt)
            continue

          let reqId = mkIdent("req")
          let ppId = mkIdent("pathParams")
          let qpId = mkIdent("queryParams")
          let rwCtx = newRewriteCtx(reqId, ppId, qpId)
          let rewrittenBody = rewriteWithContext(handlerBody, rwCtx)
          let handlerName = genSym(nskProc, "wsHandler_" & $routeIdx)
          inc routeIdx

          let routePathSym = emitRoutePathConst(stmts, prefix, patternNode, "GET")
          remember(newLit("GET"), routePathSym)

          var handlerBodyStmts = newStmtList()
          handlerBodyStmts.add newVarStmt(rwCtx.headersId, emptyFields())
          addParserCacheLocals(handlerBodyStmts, rewrittenBody, rwCtx)
          handlerBodyStmts.add newNimNode(nnkLetSection).add(
            newNimNode(nnkIdentDefs).add(
              rwCtx.wsConnId,
              newEmptyNode(),
              newCall(mkIdent("await"), newCall(mkIdent("acceptWebSocket"), reqId, rwCtx.headersId))
            )
          )
          if rewrittenBody.kind == nnkStmtList:
            for child in rewrittenBody:
              handlerBodyStmts.add child
          else:
            handlerBodyStmts.add rewrittenBody
          handlerBodyStmts.add newNimNode(nnkReturnStmt).add(
            newCall(mkIdent("wsResponse"))
          )

          let handlerProc = newProc(
            name = handlerName,
            params = [
              newNimNode(nnkBracketExpr).add(mkIdent("CpsFuture"), mkIdent("HttpResponseBuilder")),
              newIdentDefs(reqId, mkIdent("HttpRequest")),
              newIdentDefs(ppId, mkIdent("RouteParams")),
              newIdentDefs(qpId, mkIdent("RouteParams"))
            ],
            body = handlerBodyStmts,
            pragmas = newNimNode(nnkPragma).add(mkIdent("cps"))
          )
          stmts.add handlerProc

          stmts.add quote do:
            `routesSym`.add RouteEntry(
              meth: "GET",
              segments: `routePathSym`,
              handler: `handlerName`,
              middlewares: `globalMwSym` & `groupMwSym`
            )

        of "use":
          if stmt.len != 2:
            error("use expects exactly one middleware expression", stmt)
            continue
          let mwExpr = stmt[1]
          let chain = if isRootScope: globalMwSym else: groupMwSym
          if mutable:
            stmts.add quote do:
              `chain`.add `mwExpr`
          else:
            stmts.add quote do:
              addUse(`chain`, `hooks`, `mwExpr`)

        of "compress":
          if stmt.len == 1:
            if isRootScope:
              stmts.add quote do:
                `globalMwSym`.add compressionMiddleware()
            else:
              stmts.add quote do:
                `groupMwSym`.add compressionMiddleware()
          elif stmt.len == 2:
            let minSize = stmt[1]
            if isRootScope:
              stmts.add quote do:
                `globalMwSym`.add compressionMiddleware(minBodySize = `minSize`)
            else:
              stmts.add quote do:
                `groupMwSym`.add compressionMiddleware(minBodySize = `minSize`)
          else:
            error("compress expects either no arguments or one min body size argument", stmt)

        of "group":
          if stmt.len != 3:
            error("group requires a prefix string and a body", stmt)
            continue
          if stmt[1].kind != nnkStrLit:
            error("group prefix must be a string literal", stmt[1])
            continue
          let groupPrefix = prefix & $stmt[1].strVal
          let groupBody = stmt[2]
          let newGroupMwSym = genSym(nskVar, "groupMw")
          stmts.add quote do:
            var `newGroupMwSym`: seq[Middleware] = `groupMwSym`
          processStatements(groupBody, groupPrefix, newGroupMwSym, false)

        of "servestatic":
          # serveStatic "/prefix", "dir"
          # or serveStatic "/prefix", "dir": fallback "index.html"
          if stmt.len < 3:
            error("serveStatic requires a URL prefix and filesystem directory", stmt)
            continue
          if stmt[1].kind != nnkStrLit:
            error("serveStatic URL prefix must be a string literal", stmt[1])
            continue
          let urlPrefix = prefix & $stmt[1].strVal
          let fsDirExpr = stmt[2]
          var fallbackFile = newStrLitNode("")

          # Check for block body with fallback option
          if stmt.len == 4 and stmt[3].kind == nnkStmtList:
            for child in stmt[3]:
              if child.kind in {nnkCall, nnkCommand}:
                let childName = if child[0].kind == nnkIdent: ($child[0]).toLowerAscii else: ""
                if childName == "fallback" and child.len == 2:
                  fallbackFile = child[1]

          let handlerName = genSym(nskProc, "staticHandler_" & $routeIdx)
          inc routeIdx
          let urlPrefixLit = newStrLitNode(urlPrefix)
          let patternLit = emitRoutePathConst(stmts, "", newStrLitNode(urlPrefix & "/*"), "GET")
          remember(newLit("GET"), patternLit)

          stmts.add quote do:
            proc `handlerName`(req: HttpRequest, pathParams: RouteParams,
                                queryParams: RouteParams): CpsFuture[HttpResponseBuilder] {.closure.} =
              serveStaticFile(`fsDirExpr`, `urlPrefixLit`,
                pathWithoutQuery(req.path.toString()), req,
                fallbackFile = `fallbackFile`)

          stmts.add quote do:
            `routesSym`.add RouteEntry(
              meth: "GET",
              segments: `patternLit`,
              handler: `handlerName`,
              middlewares: `globalMwSym` & `groupMwSym`
            )

        of "notfound":
          if not isRootScope:
            error("notFound must be declared at router root scope (outside groups)", stmt)
            continue
          if stmt.len != 2 or stmt[1].kind != nnkStmtList:
            error("notFound expects a block body", stmt)
            continue
          let reqId = mkIdent("req")
          let ppId = mkIdent("pathParams")
          let qpId = mkIdent("queryParams")
          let rwCtx = newRewriteCtx(reqId, ppId, qpId)
          let rewrittenBody = rewriteWithContext(stmt[1], rwCtx)
          let handlerName = genSym(nskProc, "notFoundHandler")
          stmts.add buildHandlerProc(handlerName, rewrittenBody, rwCtx)
          notFoundNode = handlerName

        of "onerror":
          if not isRootScope:
            error("onError must be declared at router root scope (outside groups)", stmt)
            continue
          if stmt.len != 2 or stmt[1].kind != nnkStmtList:
            error("onError expects a block body", stmt)
            continue
          # Generate error handler CPS proc with access to `error` variable
          let reqId = mkIdent("req")
          let ppId = mkIdent("pathParams")
          let qpId = mkIdent("queryParams")
          let rwCtx = newRewriteCtx(reqId, ppId, qpId)
          let rewrittenBody = rewriteWithContext(stmt[1], rwCtx)
          let handlerName = genSym(nskProc, "errorHandler")
          let errorId = rwCtx.errorId

          var handlerBodyStmts = newStmtList()
          handlerBodyStmts.add newVarStmt(rwCtx.headersId, emptyFields())
          addParserCacheLocals(handlerBodyStmts, rewrittenBody, rwCtx)
          if rewrittenBody.kind == nnkStmtList:
            for child in rewrittenBody:
              handlerBodyStmts.add child
          else:
            handlerBodyStmts.add rewrittenBody
          handlerBodyStmts.add newNimNode(nnkReturnStmt).add(
            newCall(mkIdent("newResponse"), newIntLitNode(500), newStrLitNode("Internal Server Error"), rwCtx.headersId)
          )

          let handlerProc = newProc(
            name = handlerName,
            params = [
              handlerResult(),
              newIdentDefs(reqId, mkIdent("HttpRequest")),
              newIdentDefs(errorId, newNimNode(nnkRefTy).add(mkIdent("CatchableError"))),
              newIdentDefs(ppId, mkIdent("RouteParams")),
              newIdentDefs(qpId, mkIdent("RouteParams"))
            ],
            body = handlerBodyStmts,
            pragmas = newNimNode(nnkPragma).add(mkIdent("cps"))
          )
          stmts.add handlerProc
          errorHandlerNode = handlerName

        of "before":
          # before: body → generates a before-middleware
          # The body is a CPS proc. If it calls `respond`, it short-circuits.
          # If it falls through, a control response signals "continue".
          let reqId = mkIdent("req")
          let ppId = mkIdent("pathParams")
          let qpId = mkIdent("queryParams")
          let rwCtx = newRewriteCtx(reqId, ppId, qpId)
          let rewrittenBody = rewriteWithContext(stmt[1], rwCtx)
          let beforeProcName = genSym(nskProc, "beforeCheck_" & $routeIdx)
          inc routeIdx

          var bodyStmts = newStmtList()
          bodyStmts.add newVarStmt(rwCtx.headersId, emptyFields())
          addParserCacheLocals(bodyStmts, rewrittenBody, rwCtx)
          if rewrittenBody.kind == nnkStmtList:
            for child in rewrittenBody:
              bodyStmts.add child
          else:
            bodyStmts.add rewrittenBody
          # Sentinel return means "continue"
          bodyStmts.add newNimNode(nnkReturnStmt).add(
            newCall(mkIdent("continueResponse"))
          )

          let resultType = handlerResult()
          let pragmas = nnkPragma.newTree(mkIdent("cps"))
          stmts.add newProc(name = beforeProcName, params = [
            resultType, newIdentDefs(reqId, mkIdent("HttpRequest")),
            newIdentDefs(ppId, mkIdent("RouteParams")),
            newIdentDefs(qpId, mkIdent("RouteParams"))],
            body = bodyStmts, pragmas = pragmas)

          let mwName = genSym(nskLet, "beforeMw")
          stmts.add quote do:
            let `mwName`: Middleware = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
              let emptyPp = RouteParams()
              let emptyQp = queryParamsView(req.path)
              let check = `beforeProcName`(req, emptyPp, emptyQp)
              when declared(CpsPoll):
                if check.future == nil:
                  if check.value.control != rcContinue and check.value.statusCode != 0:
                    return futureResponse(check)
                  try: return next(req)
                  except CatchableError as err: return failedFuture[HttpResponseBuilder](err)
              return applyHook(req, futureResponse(check), next)
            `beforeMwSym`.add `mwName`
            addBefore(`hooks`, `mwName`, `beforeProcName`)
          if not mutable:
            stmts.add quote do:
              when declared(CpsPoll):
                addMiddlewareEntry(`hooks`, `mwName`, enterHook(`beforeProcName`))

        of "after":
          # after: body → generates an after-middleware
          # The body has access to statusCode, responseBody, responseHeaders via the response.
          let reqId = mkIdent("req")
          let rwCtx = newRewriteCtx(reqId, mkIdent("pathParams"), mkIdent("queryParams"))
          let rewrittenBody = rewriteWithContext(stmt[1], rwCtx)
          let afterProcName = genSym(nskProc, "afterProc_" & $routeIdx)
          inc routeIdx
          let respId = mkIdent("resp")

          # The after proc takes req and resp, can modify resp, returns resp
          var bodyStmts = newStmtList()
          bodyStmts.add newVarStmt(rwCtx.headersId, emptyFields())
          addParserCacheLocals(bodyStmts, rewrittenBody, rwCtx)
          # Make statusCode, responseBody, responseHeaders available
          bodyStmts.add newNimNode(nnkLetSection).add(
            newIdentDefs(mkIdent("statusCode"), newEmptyNode(), newDotExpr(respId, mkIdent("statusCode"))))
          bodyStmts.add newNimNode(nnkLetSection).add(
            newIdentDefs(mkIdent("responseBody"), newEmptyNode(), newDotExpr(respId, mkIdent("body"))))
          # Preserve the input future when the after hook falls through.
          # Explicit responses, including an explicit pass, still replace it.
          let direct = canRunDirect(rewrittenBody)
          let untouched = genSym(nskParam, "unchanged")
          var params = @[mkIdent("HttpResponseBuilder"),
            newIdentDefs(reqId, mkIdent("HttpRequest")),
            newIdentDefs(respId, mkIdent("HttpResponseBuilder"))]
          var pragmas = newEmptyNode()
          if direct:
            params.add newIdentDefs(mkIdent("responseHeaders"),
              parseExpr("seq[(string, string)]"))
            params.add newIdentDefs(untouched, nnkVarTy.newTree(mkIdent("bool")))
          else:
            # A header snapshot needs its own sequence only if the hook
            # can observe it. Preserve it across waits and later edits.
            var fields = mkIdent("responseHeaders")
            when declared(cpsIfUsed):
              fields = nnkPragmaExpr.newTree(fields, nnkPragma.newTree(bindSym"cpsIfUsed"))
            bodyStmts.add newNimNode(nnkLetSection).add(
              newIdentDefs(fields, newEmptyNode(), newDotExpr(respId, mkIdent("headers"))))
            when declared(CpsPoll):
              params[2][^2] = nnkCommand.newTree(ident"sink", mkIdent("HttpResponseBuilder"))
            params[0] = handlerResult()
            pragmas = nnkPragma.newTree(mkIdent("cps"))
          if rewrittenBody.kind == nnkStmtList:
            for child in rewrittenBody: bodyStmts.add child
          else:
            bodyStmts.add rewrittenBody
          if direct: bodyStmts.add newAssignment(untouched, newLit(true))
          else: bodyStmts.add nnkReturnStmt.newTree(respId)
          stmts.add newProc(name = afterProcName, params = params,
                            body = bodyStmts, pragmas = pragmas)
          let actionType = if direct: bindSym"DirectAfter" else: bindSym"AfterAction"

          # Generate middleware wrapper
          let mwName = genSym(nskLet, "afterMw")
          stmts.add quote do:
            let `mwName`: Middleware = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
              let fut = next(req)
              let apply: `actionType` = `afterProcName`
              return applyHook(req, fut, apply)
            `afterMwSym`.add `mwName`
            addAfter(`hooks`, `mwName`, `afterProcName`)
          if not mutable:
            stmts.add quote do:
              when declared(CpsPoll):
                addMiddlewareEntry(`hooks`, `mwName`, leaveHook(`actionType`(`afterProcName`)))

        of "cors":
          # cors block: parse settings and generate corsMiddleware call
          if stmt.len == 2 and stmt[1].kind == nnkStmtList:
            var originsNode: NimNode = nil
            var methodsNode: NimNode = nil
            var headersNode: NimNode = nil
            var exposeNode: NimNode = nil
            var credentialsNode: NimNode = nil
            var maxAgeNode: NimNode = nil

            for child in stmt[1]:
              if child.kind notin {nnkCall, nnkCommand}:
                error("Invalid cors option syntax", child)
                continue
              let childName = if child[0].kind == nnkIdent: ($child[0]).toLowerAscii else: ""
              case childName
              of "origins":
                if child.len < 2:
                  error("cors origins expects at least one origin", child)
                  continue
                var items = newNimNode(nnkPrefix).add(ident("@"), newNimNode(nnkBracket))
                for i in 1 ..< child.len:
                  items[1].add child[i]
                originsNode = items
              of "methods":
                if child.len < 2:
                  error("cors methods expects at least one method", child)
                  continue
                var items = newNimNode(nnkPrefix).add(ident("@"), newNimNode(nnkBracket))
                for i in 1 ..< child.len:
                  items[1].add child[i]
                methodsNode = items
              of "headers":
                if child.len < 2:
                  error("cors headers expects at least one header", child)
                  continue
                var items = newNimNode(nnkPrefix).add(ident("@"), newNimNode(nnkBracket))
                for i in 1 ..< child.len:
                  items[1].add child[i]
                headersNode = items
              of "expose":
                if child.len < 2:
                  error("cors expose expects at least one header", child)
                  continue
                var items = newNimNode(nnkPrefix).add(ident("@"), newNimNode(nnkBracket))
                for i in 1 ..< child.len:
                  items[1].add child[i]
                exposeNode = items
              of "credentials":
                if child.len != 2:
                  error("cors credentials expects exactly one boolean argument", child)
                  continue
                credentialsNode = child[1]
              of "maxage":
                if child.len != 2:
                  error("cors maxAge expects exactly one integer argument", child)
                  continue
                maxAgeNode = child[1]
              else:
                error("Unknown cors option: " & childName, child)

            # Build the corsMiddleware call
            var corsCall = newCall(mkIdent("corsMiddleware"))
            if originsNode != nil:
              corsCall.add newNimNode(nnkExprEqExpr).add(mkIdent("allowOrigins"), originsNode)
            else:
              corsCall.add newNimNode(nnkExprEqExpr).add(mkIdent("allowOrigins"), parseExpr("""@["*"]"""))
            if methodsNode != nil:
              corsCall.add newNimNode(nnkExprEqExpr).add(mkIdent("allowMethods"), methodsNode)
            if headersNode != nil:
              corsCall.add newNimNode(nnkExprEqExpr).add(mkIdent("allowHeaders"), headersNode)
            if exposeNode != nil:
              corsCall.add newNimNode(nnkExprEqExpr).add(mkIdent("exposeHeaders"), exposeNode)
            if credentialsNode != nil:
              corsCall.add newNimNode(nnkExprEqExpr).add(mkIdent("allowCredentials"), credentialsNode)
            if maxAgeNode != nil:
              corsCall.add newNimNode(nnkExprEqExpr).add(mkIdent("maxAge"), maxAgeNode)

            stmts.add quote do:
              `globalMwSym`.add `corsCall`
          else:
            # Simple cors with default: cors "*"
            if stmt.len == 2:
              let origin = stmt[1]
              stmts.add quote do:
                `globalMwSym`.add corsMiddleware(`origin`)
            elif stmt.len == 1:
              stmts.add quote do:
                `globalMwSym`.add corsMiddleware()
            else:
              error("cors expects: cors, cors <origin>, or cors: <options>", stmt)

        of "secure":
          # secure or secure block with overrides
          if stmt.len == 1:
            stmts.add quote do:
              `globalMwSym`.add securityHeadersMiddleware()
          elif stmt.len == 2 and stmt[1].kind == nnkStmtList:
            var hstsNode: NimNode = nil
            var noSniffNode: NimNode = nil
            var frameNode: NimNode = nil
            var xssNode: NimNode = nil
            var referrerNode: NimNode = nil

            for child in stmt[1]:
              if child.kind notin {nnkCall, nnkCommand}:
                error("Invalid secure option syntax", child)
                continue
              let childName = if child[0].kind == nnkIdent: ($child[0]).toLowerAscii else: ""
              case childName
              of "hsts":
                if child.len != 2:
                  error("secure hsts expects exactly one integer argument", child)
                  continue
                hstsNode = child[1]
              of "nosniff":
                if child.len != 2:
                  error("secure noSniff expects exactly one boolean argument", child)
                  continue
                noSniffNode = child[1]
              of "frameoptions":
                if child.len != 2:
                  error("secure frameOptions expects exactly one string argument", child)
                  continue
                frameNode = child[1]
              of "xssprotection":
                if child.len != 2:
                  error("secure xssProtection expects exactly one boolean argument", child)
                  continue
                xssNode = child[1]
              of "referrerpolicy":
                if child.len != 2:
                  error("secure referrerPolicy expects exactly one string argument", child)
                  continue
                referrerNode = child[1]
              else:
                error("Unknown secure option: " & childName, child)

            var secCall = newCall(mkIdent("securityHeadersMiddleware"))
            if hstsNode != nil:
              secCall.add newNimNode(nnkExprEqExpr).add(mkIdent("hsts"), hstsNode)
            if noSniffNode != nil:
              secCall.add newNimNode(nnkExprEqExpr).add(mkIdent("noSniff"), noSniffNode)
            if frameNode != nil:
              secCall.add newNimNode(nnkExprEqExpr).add(mkIdent("frameOptions"), frameNode)
            if xssNode != nil:
              secCall.add newNimNode(nnkExprEqExpr).add(mkIdent("xssProtection"), xssNode)
            if referrerNode != nil:
              secCall.add newNimNode(nnkExprEqExpr).add(mkIdent("referrerPolicy"), referrerNode)

            stmts.add quote do:
              `globalMwSym`.add `secCall`
          else:
            error("secure expects no arguments or a configuration block", stmt)

        of "requestid":
          if stmt.len == 1:
            stmts.add quote do:
              `globalMwSym`.add requestIdMiddleware()
          elif stmt.len == 2:
            let headerName = stmt[1]
            stmts.add quote do:
              `globalMwSym`.add requestIdMiddleware(`headerName`)
          else:
            error("requestId expects either no args or one header name", stmt)

        of "ratelimit":
          # rateLimit 100, 60 or rateLimit 100, 60, "X-API-Key"
          if stmt.len == 3 or stmt.len == 4:
            let maxReqs = stmt[1]
            let windowSecs = stmt[2]
            if stmt.len == 4:
              let headerKey = stmt[3]
              stmts.add quote do:
                `globalMwSym`.add rateLimitMiddleware(`maxReqs`, `windowSecs`, extractHeader(`headerKey`))
            else:
              stmts.add quote do:
                `globalMwSym`.add rateLimitMiddleware(`maxReqs`, `windowSecs`)
          else:
            error("rateLimit expects: rateLimit <maxRequests>, <windowSeconds>[, <headerName>]", stmt)

        of "maxbodysize":
          if stmt.len == 2:
            let maxBytes = stmt[1]
            stmts.add quote do:
              `globalMwSym`.add bodySizeLimitMiddleware(`maxBytes`)
          else:
            error("maxBodySize expects exactly one integer argument", stmt)

        of "timeout":
          if stmt.len == 2:
            let timeoutMs = stmt[1]
            stmts.add quote do:
              `globalMwSym`.add timeoutMiddleware(`timeoutMs`)
          else:
            error("timeout expects exactly one integer argument (milliseconds)", stmt)

        of "accesslog":
          if stmt.len == 1:
            stmts.add quote do:
              `globalMwSym`.add accessLogMiddleware()
          elif stmt.len == 2:
            let format = stmt[1]
            stmts.add quote do:
              `globalMwSym`.add accessLogMiddleware(`format`)
          else:
            error("accessLog expects zero args or one format string argument", stmt)

        of "methodoverride":
          if stmt.len == 1:
            stmts.add quote do:
              `methodOverrideSym` = true
          else:
            error("methodOverride takes no arguments", stmt)

        of "healthcheck":
          # healthCheck "/health" or healthCheck "/health", "OK"
          if stmt.len == 2 or stmt.len == 3:
            let healthPathNode = stmt[1]
            let healthPathSym = emitRoutePathConst(stmts, prefix, healthPathNode, "GET")
            remember(newLit("GET"), healthPathSym)
            let healthBody = if stmt.len >= 3: stmt[2] else: newStrLitNode("OK")
            let handlerName = genSym(nskProc, "healthCheck_" & $routeIdx)
            inc routeIdx
            stmts.add builtInRoute(handlerName, healthBody, "text/plain")
            stmts.add quote do:
              `routesSym`.add RouteEntry(
                meth: "GET",
                segments: `healthPathSym`,
                middlewares: `globalMwSym` & `groupMwSym`
              )
              `routesSym`[^1].installRoute(`handlerName`)
          else:
            error("healthCheck expects: healthCheck <path>[, <body>]", stmt)

        of "route":
          # Multi-method: route ["GET", "POST"], "/path":
          if stmt.len >= 3:
            var methodsNode: NimNode
            var patternNode: NimNode
            var bodyNode: NimNode
            if stmt[1].kind == nnkBracket:
              methodsNode = stmt[1]
              patternNode = stmt[2]
              bodyNode = if stmt.len >= 4: stmt[3] else: newStmtList()
            else:
              error("route requires a method list like [\"GET\", \"POST\"]", stmt)
              continue

            let reqId = mkIdent("req")
            let ppId = mkIdent("pathParams")
            let qpId = mkIdent("queryParams")
            let rwCtx = newRewriteCtx(reqId, ppId, qpId)
            let rewrittenBody = rewriteWithContext(bodyNode, rwCtx)
            let handlerName = genSym(nskProc, "routeHandler_" & $routeIdx)
            inc routeIdx
            let patternSym = emitRoutePathConst(stmts, prefix, patternNode, "route")

            let direct = if not mutable and declared(CpsPoll) and canRunDirect(rewrittenBody):
                           genSym(nskProc, "reply")
                         else: nil
            stmts.add buildHandlerProc(handlerName, rewrittenBody, rwCtx, direct)

            for i in 0 ..< methodsNode.len:
              let methodNode = methodsNode[i]
              if methodNode.kind != nnkStrLit:
                error("route method list entries must be string literals", methodNode)
                continue
              var methodName = methodNode.strVal.toUpperAscii
              if methodName == "ANY":
                methodName = "*"
              if methodName notin ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "*"]:
                error("Unsupported HTTP method in route [...]: " & methodNode.strVal, methodNode)
                continue
              let methodLit = newStrLitNode(methodName)
              remember(methodLit, patternSym, selectorAction(handlerName, direct, rewrittenBody, rwCtx))
              stmts.add quote do:
                `routesSym`.add RouteEntry(
                  meth: `methodLit`,
                  segments: `patternSym`,
                  middlewares: `globalMwSym` & `groupMwSym`
                )
                `routesSym`[^1].installRoute(`handlerName`)
          else:
            error("route expects at least a method list and path", stmt)

        of "trailingslash":
          if stmt.len == 2:
            let mode = if stmt[1].kind == nnkIdent: ($stmt[1]).toLowerAscii else: ""
            case mode
            of "redirect":
              stmts.add quote do:
                `trailingSlashSym` = tsbRedirect
            of "strip":
              stmts.add quote do:
                `trailingSlashSym` = tsbStrip
            of "ignore":
              stmts.add quote do:
                `trailingSlashSym` = tsbIgnore
            else:
              error("trailingSlash expects: redirect, strip, or ignore", stmt)

        of "mount":
          # A mounted router or handler can introduce patterns and
          # change route positions at run time.
          fixed = false
          # mount "/prefix", someRouter
          # mount "/prefix", someHandler
          if stmt.len == 3:
            let mountPrefix =
              if stmt[1].kind == nnkStrLit:
                newStrLitNode(prefix & $stmt[1].strVal)
              elif prefix.len == 0:
                stmt[1]
              else:
                newCall(bindSym"&", newStrLitNode(prefix), stmt[1])
            let mountTarget = stmt[2]
            # Generate code that tries mountRouter first (if Router type), else mountHandler
            stmts.add quote do:
              when `mountTarget` is Router:
                var routerCopy = Router(
                  routes: `routesSym`,
                  globalMiddlewares: `globalMwSym`,
                  beforeMiddlewares: `beforeMwSym`,
                  afterMiddlewares: `afterMwSym`,
                  trailingSlash: `trailingSlashSym`,
                  methodOverrideEnabled: `methodOverrideSym`
                )
                mountRouter(routerCopy, `mountPrefix`, `mountTarget`, `globalMwSym` & `groupMwSym`)
                `routesSym` = routerCopy.routes
              elif `mountTarget` is HttpHandler:
                var routerCopy = Router(
                  routes: `routesSym`,
                  globalMiddlewares: `globalMwSym`,
                  beforeMiddlewares: `beforeMwSym`,
                  afterMiddlewares: `afterMwSym`,
                  trailingSlash: `trailingSlashSym`,
                  methodOverrideEnabled: `methodOverrideSym`
                )
                mountHandler(routerCopy, `mountPrefix`, `mountTarget`, `globalMwSym` & `groupMwSym`)
                `routesSym` = routerCopy.routes
              else:
                {.error: "mount target must be Router or HttpHandler".}
          else:
            error("mount expects: mount <prefix>, <Router|HttpHandler>", stmt)

        of "onstart":
          error("onStart is not supported in `router` (it returns HttpHandler). Register lifecycle hooks on HttpServer.", stmt)

        of "onshutdown":
          error("onShutdown is not supported in `router` (it returns HttpHandler). Register lifecycle hooks on HttpServer.", stmt)

        of "accept":
          # Content negotiation block inside a route handler
          # This is handled by rewriteHandlerBody - but at top level
          # it's used inside a handler, so just pass through
          stmts.add stmt

        of "stream":
          # Chunked streaming route: registers as GET by default.
          # generates handler with ChunkedWriter.
          var streamMethod = "GET"
          var patternNode: NimNode
          var handlerBody: NimNode

          if stmt.len == 4 and stmt[1].kind == nnkStrLit:
            streamMethod = stmt[1].strVal.toUpperAscii
            patternNode = stmt[2]
            handlerBody = stmt[3]
          elif stmt.len == 3:
            patternNode = stmt[1]
            handlerBody = stmt[2]
          elif stmt.len == 2 and stmt[1].kind == nnkStmtList:
            patternNode = newStrLitNode("/")
            handlerBody = stmt[1]
          else:
            error("Invalid stream route syntax", stmt)
            continue

          let reqId = mkIdent("req")
          let ppId = mkIdent("pathParams")
          let qpId = mkIdent("queryParams")
          let rwCtx = newRewriteCtx(reqId, ppId, qpId)
          let rewrittenBody = rewriteWithContext(handlerBody, rwCtx)
          let handlerName = genSym(nskProc, "streamHandler_" & $routeIdx)
          inc routeIdx

          let methodLit = newStrLitNode(streamMethod)
          let routePathSym = emitRoutePathConst(stmts, prefix, patternNode, streamMethod)
          remember(methodLit, routePathSym)

          var handlerBodyStmts = newStmtList()
          handlerBodyStmts.add newVarStmt(rwCtx.headersId, emptyFields())
          addParserCacheLocals(handlerBodyStmts, rewrittenBody, rwCtx)
          # Initialize chunked writer: let streamWriter = await initChunked(req.stream, 200, dslHeaders)
          handlerBodyStmts.add newNimNode(nnkLetSection).add(
            newNimNode(nnkIdentDefs).add(
              rwCtx.streamWriterId,
              newEmptyNode(),
              newCall(mkIdent("await"), newCall(mkIdent("initChunked"),
                newDotExpr(reqId, mkIdent("stream")),
                newIntLitNode(200),
                rwCtx.headersId))
            )
          )
          if rewrittenBody.kind == nnkStmtList:
            for child in rewrittenBody:
              handlerBodyStmts.add child
          else:
            handlerBodyStmts.add rewrittenBody
          # Auto-end the chunked response
          handlerBodyStmts.add newCall(mkIdent("await"),
            newCall(newDotExpr(rwCtx.streamWriterId, mkIdent("endChunked"))))
          handlerBodyStmts.add newNimNode(nnkReturnStmt).add(
            newCall(mkIdent("streamResponse"))
          )

          let handlerProc = newProc(
            name = handlerName,
            params = [
              newNimNode(nnkBracketExpr).add(mkIdent("CpsFuture"), mkIdent("HttpResponseBuilder")),
              newIdentDefs(reqId, mkIdent("HttpRequest")),
              newIdentDefs(ppId, mkIdent("RouteParams")),
              newIdentDefs(qpId, mkIdent("RouteParams"))
            ],
            body = handlerBodyStmts,
            pragmas = newNimNode(nnkPragma).add(mkIdent("cps"))
          )
          stmts.add handlerProc

          stmts.add quote do:
            `routesSym`.add RouteEntry(
              meth: `methodLit`,
              segments: `routePathSym`,
              handler: `handlerName`,
              middlewares: `globalMwSym` & `groupMwSym`
            )

        of "renderer":
          # Set the template renderer: renderer myRendererProc
          if stmt.len == 2:
            templateRendererExpr = stmt[1]
          else:
            error("renderer expects exactly one renderer proc expression", stmt)

        of "openapi":
          if not isRootScope:
            error("openapi must be declared at router root scope (outside groups)", stmt)
            continue
          # Enable OpenAPI spec generation with metadata
          generateOpenApi = true
          if stmt.len == 2 and stmt[1].kind == nnkStmtList:
            for child in stmt[1]:
              if child.kind in {nnkCall, nnkCommand} and child[0].kind == nnkIdent:
                let childName = ($child[0]).toLowerAscii
                case childName
                of "title":
                  if child.len >= 2 and child[1].kind == nnkStrLit:
                    apiTitle = child[1].strVal
                  else:
                    error("openapi title expects a string literal", child)
                of "version":
                  if child.len >= 2 and child[1].kind == nnkStrLit:
                    apiVersion = child[1].strVal
                  else:
                    error("openapi version expects a string literal", child)
                of "description":
                  if child.len >= 2 and child[1].kind == nnkStrLit:
                    apiDescription = child[1].strVal
                  else:
                    error("openapi description expects a string literal", child)
                of "public":
                  if child.len >= 2:
                    let boolNode = child[1]
                    if boolNode.kind == nnkIdent and ($boolNode).toLowerAscii in ["true", "false"]:
                      openApiPublic = ($boolNode).toLowerAscii == "true"
                    else:
                      error("openapi public expects true or false", child)
                  else:
                    error("openapi public expects true or false", child)
                else:
                  error("Unknown openapi option: " & childName, child)
              else:
                error("Invalid openapi option syntax", child)
          elif stmt.len != 1:
            error("openapi expects no arguments or a configuration block", stmt)

        of "appstate":
          # appState myStateRef
          if stmt.len == 2:
            appStateExpr = stmt[1]
          else:
            error("appState expects exactly one state reference", stmt)

        else:
          stmts.add stmt

      elif stmt.kind == nnkIdent:
        # Handle bare keywords like `secure`, `requestId`
        let bareName = ($stmt).toLowerAscii
        case bareName
        of "secure":
          stmts.add quote do:
            `globalMwSym`.add securityHeadersMiddleware()
        of "requestid":
          stmts.add quote do:
            `globalMwSym`.add requestIdMiddleware()
        else:
          stmts.add stmt

      elif stmt.kind in {nnkAsgn, nnkLetSection, nnkVarSection}:
        stmts.add stmt
      else:
        stmts.add stmt

  let rootGroupMwSym = genSym(nskVar, "rootGroupMiddlewares")
  stmts.add quote do:
    var `rootGroupMwSym`: seq[Middleware]
  processStatements(body, "", rootGroupMwSym, true)

  # Generate OpenAPI spec and register /openapi.json endpoint
  if generateOpenApi:
    let specPath = emitRoutePathConst(stmts, "", newStrLitNode("/openapi.json"), "GET")
    remember(newLit("GET"), specPath)
    let specJson = generateOpenApiJson(apiSpecs, apiTitle, apiVersion, apiDescription)
    let specLit = newStrLitNode(specJson)
    let specHandlerName = genSym(nskProc, "openapiHandler")
    stmts.add builtInRoute(specHandlerName, specLit, "application/json")
    let skip = newLit(openApiPublic)
    stmts.add quote do:
      `routesSym`.add RouteEntry(
        meth: "GET",
        segments: `specPath`,
        middlewares: (if `skip`: @[] else: `globalMwSym`),
        hasCompiledMiddlewares: `skip`
      )
      `routesSym`[^1].installRoute(`specHandlerName`)

  # Precompute per-route middleware composition once at router build time.
  stmts.add quote do:
    for i in 0 ..< `routesSym`.len:
      if not `routesSym`[i].hasCompiledMiddlewares:
        `routesSym`[i].compiledMiddlewares =
          `beforeMwSym` & `routesSym`[i].middlewares & `afterMwSym`
        `routesSym`[i].hasCompiledMiddlewares = true

  let routerSym = genSym(nskLet, "router")
  let appStateNode = if appStateExpr != nil: appStateExpr else: newNilLit()
  let templateRendererNode = if templateRendererExpr != nil: templateRendererExpr else: newNilLit()

  # Build Router construction
  stmts.add quote do:
    let `routerSym` = Router(
      routes: `routesSym`,
      globalMiddlewares: `globalMwSym`,
      beforeMiddlewares: `beforeMwSym`,
      afterMiddlewares: `afterMwSym`,
      trailingSlash: `trailingSlashSym`,
      methodOverrideEnabled: `methodOverrideSym`,
      appState: `appStateNode`,
      templateRenderer: `templateRendererNode`
    )

  if notFoundNode != nil:
    stmts.add quote do:
      installNotFound(`routerSym`, `notFoundNode`)
  if errorHandlerNode != nil:
    stmts.add quote do:
      installErrorHandler(`routerSym`, `errorHandlerNode`)

  stmts.add quote do:
    installHooks(`routerSym`, `hooks`)
  if mutable:
    stmts.add routerSym
  elif fixed and patterns.len > 0:
    stmts.add newCall(bindSym"fixedHandler", routerSym,
                      nnkPrefix.newTree(ident"@", patterns), actions)
  else:
    stmts.add newCall(bindSym"toHandler", routerSym)
  result = newBlockStmt(stmts)

macro router*(body: untyped): untyped =
  ## Define routes using the DSL and return an HttpHandler.
  buildRouter(body, false)

macro routerObj*(body: untyped): untyped =
  ## Return a mutable Router for introspection, mounting or manual composition.
  buildRouter(body, true)
