## Tests for HTTP Router DSL
##
## Tests route matching, path parameters, query strings, middleware,
## groups, static files, cookies, redirects, content-type helpers,
## 404 handling, async handlers, and all new features (Phases 1-6).

import std/[strutils, nativesockets, os, tables, json, uri, base64]
from std/posix import Sockaddr_in, SockLen
import cps/runtime
import cps/transform
import cps/eventloop
import cps/io/streams
import cps/io/buffered
import cps/io/tcp
import cps/http/server/types
import cps/http/middleware/metrics
import cps/http/server/http1 as http1_server
import cps/http/server/router
import cps/http/server/dsl
import cps/http/shared/multipart
import cps/http/server/testclient

when defined(nimAllocStats) and compileOption("threads") and
     declared(CpsPoll) and declared(recycleBody) and declared(onThreadDestruction):
  block testLateWorkerCleanup:
    # Thread shutdown hooks run in reverse order. A hook installed before
    # the first call can still use the API after the caches are released.
    var checked {.threadvar.}: ptr bool
    proc response(): CpsPoll[HttpResponseBuilder] {.cps.} =
      await cachedCompletedVoidFuture()
      return newResponse(200, repeat('r', 1024))

    proc handle() =
      let params = queryParamsView(view("/late?x=3&y=abc&p=hold%26go"))
      doAssert params["p"] == "hold&go"
      var reply = response()
      doAssert reply.future == nil and reply.value.body.len == 1024
      reply.value.recycleBody()

    proc finish() {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        let start = getAllocStats()
        try:
          handle()
        except Exception:
          return
        let stats = getAllocStats() - start
        var live = 0
        for key, n in fieldPairs(stats):
          when key == "allocCount": live += n
          elif key == "deallocCount": live -= n
        checked[] = live == 0

    proc worker(done: ptr bool) {.thread.} =
      {.cast(gcsafe).}:
        checked = done
        onThreadDestruction(finish)
        handle()

    var done: bool
    var task: Thread[ptr bool]
    createThread(task, worker, addr done)
    joinThread(task)
    doAssert done
    echo "PASS: late worker cleanup releases frames, signals, captures and responses"

# ============================================================
# Helpers
# ============================================================

proc getListenerPort(listener: TcpListener): int =
  var localAddr: Sockaddr_in
  var addrLen: SockLen = sizeof(localAddr).SockLen
  let rc = posix.getsockname(listener.fd, cast[ptr SockAddr](addr localAddr), addr addrLen)
  assert rc == 0, "getsockname failed"
  result = ntohs(localAddr.sin_port).int

proc sendRawRequest(p: int, reqStr: string): CpsFuture[string] {.cps.} =
  ## Send a raw HTTP/1.1 request and read the full response.
  let conn = await tcpConnect("127.0.0.1", p)
  await conn.AsyncStream.write(reqStr)
  var response = ""
  while true:
    let chunk = await conn.AsyncStream.read(4096)
    if chunk.len == 0:
      break
    response &= chunk
  conn.AsyncStream.close()
  return response

proc runServerClient(listener: TcpListener, handler: HttpHandler,
                      reqStr: string): string =
  ## Spin up a server accepting one connection, send a request, return response.
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig,
                  h: HttpHandler): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg, h)

  let sf = serverTask(listener, config, handler)
  let cf = sendRawRequest(port, reqStr)
  let loop = getEventLoop()
  while not cf.finished:
    loop.tick()
    if not loop.hasWork:
      break
  result = cf.read()

proc extractBody(response: string): string =
  ## Extract HTTP response body (after \r\n\r\n).
  let idx = response.find("\r\n\r\n")
  if idx >= 0:
    return response[idx + 4 .. ^1]
  return ""

proc extractHeader(response: string, name: string): string =
  ## Extract a header value from an HTTP response.
  let headerEnd = response.find("\r\n\r\n")
  let headerSection = if headerEnd >= 0: response[0 ..< headerEnd] else: response
  for line in headerSection.split("\r\n"):
    let colonIdx = line.find(':')
    if colonIdx > 0:
      let key = line[0 ..< colonIdx].strip()
      if key.toLowerAscii == name.toLowerAscii:
        return line[colonIdx + 1 .. ^1].strip()
  return ""

proc extractStatusCode(response: string): int =
  ## Extract HTTP status code from response.
  let firstLine = response.split("\r\n")[0]
  let parts = firstLine.split(' ')
  if parts.len >= 2:
    return parseInt(parts[1])
  return 0

block testMiddlewareDeadlineLifetime:
  let loop = getEventLoop()
  let req = newOwnedRequest("GET", "/timer")
  let deadline = timeoutMiddleware(60_000)
  var source = completedFuture(newResponse(202, "ready"))
  let serve: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] = source
  for _ in 1 .. 2048:
    let done = deadline(req, serve)
    doAssert done.read().body == "ready"
  doAssert loop.pendingTimerCount() == 0
  for mode in ["success", "failure", "cancel"]:
    source = newCpsFuture[HttpResponseBuilder]()
    let pending = deadline(req, serve)
    doAssert loop.pendingTimerCount() == 1 and not pending.finished
    case mode
    of "success":
      source.complete(newResponse(201, "done"))
      doAssert pending.read().body == "done"
    of "failure":
      let problem = newException(ValueError, "test deadline")
      source.fail(problem)
      doAssert pending.hasError and pending.getError() == problem
    else:
      pending.cancel()
      doAssert pending.isCancelled and source.isCancelled
    discard loop.poll()
    doAssert loop.pendingTimerCount() == 0
  source = newCpsFuture[HttpResponseBuilder]()
  let timedOut = timeoutMiddleware(0)(req, serve)
  discard loop.poll()
  doAssert timedOut.read().statusCode == 504
  source.complete(newResponse(200, "late"))
  doAssert timedOut.read().statusCode == 504
  doAssert loop.pendingTimerCount() == 0
  echo "PASS: timeout middleware releases deadlines and ignores late replies"

# ============================================================
# Test 1: Basic GET route
# ============================================================
block testBasicGet:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/":
      respond 200, "Hello World"

  let response = runServerClient(listener, handler,
    "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200, "Expected 200, got: " & $extractStatusCode(response)
  assert extractBody(response) == "Hello World", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: Basic GET route"

when defined(nimAllocStats):
  block testDirectDispatchAllocations:
    # A prebuilt reply isolates the cost of matching the path and dispatching
    # from the allocations the handler itself would normally make.
    when declared(readBorrowed):
      let reply = completedFuture(newResponse(200, "ok",
        @[("Content-Type", "text/plain"), ("X-Request", "item-" & $42)]))
    else:
      let reply = completedFuture(newResponse(204))
    let serve: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams):
        CpsFuture[HttpResponseBuilder] =
      doAssert pp["item"] == "42"
      reply
    let routes = Router(routes: @[
      RouteEntry(meth: "GET", segments: parsePath("/items/{item}"), handler: serve)])
    let req = newOwnedRequest("GET", "/items/42")
    doAssert routes.dispatch(req) == reply
    let before = getAllocStats()
    for i in 0 ..< 100:
      doAssert routes.dispatch(req) == reply
    let cost = getAllocStats() - before
    doAssert cost == default(AllocStats), "direct route matching allocated " & $cost
    echo "PASS: Direct route dispatch borrows literals and skips fallback allocation"

# ============================================================
# Test 2: POST route with body
# ============================================================
block testPostWithBody:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    post "/submit":
      let data = body()
      respond 201, "Got: " & data

  let postBody = "hello=world"
  let response = runServerClient(listener, handler,
    "POST /submit HTTP/1.1\r\nHost: localhost\r\nContent-Length: " &
    $postBody.len & "\r\nConnection: close\r\n\r\n" & postBody)

  assert extractStatusCode(response) == 201, "Expected 201"
  assert "Got: hello=world" in extractBody(response), "Body: " & extractBody(response)
  listener.close()
  echo "PASS: POST route with body"

# ============================================================
# Test 3: Path parameters
# ============================================================
block testPathParams:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/users/{id}":
      let userId = pathParams["id"]
      respond 200, "User: " & userId

  let response = runServerClient(listener, handler,
    "GET /users/42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "User: 42", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: Path parameters"

# ============================================================
# Test 4: Multiple path parameters
# ============================================================
block testMultiplePathParams:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/a/{x}/b/{y}":
      let x = pathParams["x"]
      let y = pathParams["y"]
      respond 200, x & "+" & y

  let response = runServerClient(listener, handler,
    "GET /a/hello/b/world HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "hello+world", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: Multiple path parameters"

# ============================================================
# Test 5: Query string parsing
# ============================================================
block testQueryString:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/search":
      let q = queryParam("q", "none")
      let page = queryParam("page", "1")
      respond 200, "q=" & q & "&page=" & page

  let response = runServerClient(listener, handler,
    "GET /search?q=hello&page=3 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "q=hello&page=3", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: Query string parsing"

# ============================================================
# Test 6: Route groups with prefix
# ============================================================
block testRouteGroups:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/":
      respond 200, "root"

    group "/api/v1":
      get "/items":
        respond 200, "items list"

      get "/items/{id}":
        let id = pathParams["id"]
        respond 200, "item:" & id

  # Test root
  let resp1 = runServerClient(listener, handler,
    "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractBody(resp1) == "root", "Root body: " & extractBody(resp1)
  listener.close()

  # Test group route
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "GET /api/v1/items HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractBody(resp2) == "items list", "Group body: " & extractBody(resp2)
  listener2.close()

  # Test group route with params
  let listener3 = tcpListen("127.0.0.1", 0)
  let resp3 = runServerClient(listener3, handler,
    "GET /api/v1/items/99 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractBody(resp3) == "item:99", "Group param body: " & extractBody(resp3)
  listener3.close()
  echo "PASS: Route groups with prefix"

# ============================================================
# Test 7: Middleware execution (adds header)
# ============================================================
block testMiddleware:
  let listener = tcpListen("127.0.0.1", 0)

  proc addHeaderMiddleware(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let fut = next(req)
    let resultFut = newCpsFuture[HttpResponseBuilder]()
    fut.addCallback(proc() =
      if fut.hasError():
        resultFut.fail(fut.getError())
      else:
        var resp = fut.read()
        resp.headers.add ("X-Custom", "middleware-was-here")
        resultFut.complete(resp)
    )
    return resultFut

  let handler = router:
    use addHeaderMiddleware

    get "/test":
      respond 200, "ok"

  let response = runServerClient(listener, handler,
    "GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert extractHeader(response, "X-Custom") == "middleware-was-here",
    "Missing X-Custom header"
  listener.close()
  echo "PASS: Middleware execution"

# ============================================================
# Test 8: Group-scoped middleware
# ============================================================
block testGroupMiddleware:
  let listener = tcpListen("127.0.0.1", 0)

  proc apiMiddleware(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let fut = next(req)
    let resultFut = newCpsFuture[HttpResponseBuilder]()
    fut.addCallback(proc() =
      if fut.hasError():
        resultFut.fail(fut.getError())
      else:
        var resp = fut.read()
        resp.headers.add ("X-Api", "true")
        resultFut.complete(resp)
    )
    return resultFut

  let handler = router:
    get "/public":
      respond 200, "public"

    group "/api":
      use apiMiddleware

      get "/data":
        respond 200, "api data"

  # Public route should NOT have X-Api header
  let resp1 = runServerClient(listener, handler,
    "GET /public HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractHeader(resp1, "X-Api") == "", "Public should not have X-Api"
  listener.close()

  # API route should have X-Api header
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "GET /api/data HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractHeader(resp2, "X-Api") == "true", "API should have X-Api"
  listener2.close()
  echo "PASS: Group-scoped middleware"

# ============================================================
# Test 9: Middleware short-circuit (401)
# ============================================================
block testMiddlewareShortCircuit:
  let listener = tcpListen("127.0.0.1", 0)

  proc authMiddleware(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    let authHeader = req.getHeader("authorization")
    if authHeader == "":
      let fut = newCpsFuture[HttpResponseBuilder]()
      fut.complete(newResponse(401, "Unauthorized"))
      return fut
    return next(req)

  let handler = router:
    use authMiddleware

    get "/protected":
      respond 200, "secret data"

  # Without auth header
  let resp1 = runServerClient(listener, handler,
    "GET /protected HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp1) == 401, "Expected 401"
  listener.close()

  # With auth header
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "GET /protected HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp2) == 200, "Expected 200 with auth"
  assert extractBody(resp2) == "secret data"
  listener2.close()
  echo "PASS: Middleware short-circuit (401)"

# ============================================================
# Test 10: Static file serving
# ============================================================
block testStaticFile:
  # Create a temp directory with a test file
  let tmpDir = getTempDir() / "cps_static_test"
  createDir(tmpDir)
  writeFile(tmpDir / "hello.txt", "static content here")

  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    serveStatic "/public", tmpDir

  let response = runServerClient(listener, handler,
    "GET /public/hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200, "Expected 200, got " & $extractStatusCode(response)
  assert extractBody(response) == "static content here", "Body: " & extractBody(response)
  assert "text/plain" in extractHeader(response, "Content-Type"),
    "Expected text/plain content-type"
  listener.close()

  # Cleanup
  removeFile(tmpDir / "hello.txt")
  removeDir(tmpDir)
  echo "PASS: Static file serving"

# ============================================================
# Test 11: Cookie helpers (setCookie -> Set-Cookie header)
# ============================================================
block testCookieHelpers:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/setcookie":
      setCookie "session", "abc123"
      respond 200, "cookie set"

  let response = runServerClient(listener, handler,
    "GET /setcookie HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  let setCookieHeader = extractHeader(response, "Set-Cookie")
  assert "session=abc123" in setCookieHeader, "Set-Cookie: " & setCookieHeader
  listener.close()
  echo "PASS: Cookie helpers"

# ============================================================
# Test 12: Redirect (302 + Location)
# ============================================================
block testRedirect:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/old":
      redirect "/new"

  let response = runServerClient(listener, handler,
    "GET /old HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 302, "Expected 302"
  assert extractHeader(response, "Location") == "/new",
    "Location: " & extractHeader(response, "Location")
  listener.close()
  echo "PASS: Redirect (302 + Location)"

# ============================================================
# Test 13: JSON content-type
# ============================================================
block testJsonContentType:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/api/data":
      json 200, """{"key": "value"}"""

  let response = runServerClient(listener, handler,
    "GET /api/data HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert "application/json" in extractHeader(response, "Content-Type"),
    "CT: " & extractHeader(response, "Content-Type")
  assert """{"key": "value"}""" in extractBody(response)
  listener.close()
  echo "PASS: JSON content-type"

# ============================================================
# Test 14: HTML content-type
# ============================================================
block testHtmlContentType:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/page":
      html 200, "<h1>Hello</h1>"

  let response = runServerClient(listener, handler,
    "GET /page HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert "text/html" in extractHeader(response, "Content-Type")
  assert "<h1>Hello</h1>" in extractBody(response)
  listener.close()
  echo "PASS: HTML content-type"

# ============================================================
# Test 15: 404 default
# ============================================================
block test404Default:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/exists":
      respond 200, "here"

  let response = runServerClient(listener, handler,
    "GET /nonexistent HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 404, "Expected 404, got " & $extractStatusCode(response)
  listener.close()
  echo "PASS: 404 default"

# ============================================================
# Test 16: Custom notFound handler
# ============================================================
block testCustomNotFound:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/exists":
      respond 200, "here"

    notFound:
      respond 404, "Custom: page not found"

  let response = runServerClient(listener, handler,
    "GET /missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 404
  assert extractBody(response) == "Custom: page not found",
    "Body: " & extractBody(response)
  listener.close()
  echo "PASS: Custom notFound handler"

# ============================================================
# Test 17: Async handler (awaits cpsSleep)
# ============================================================
block testAsyncHandler:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/slow":
      await cpsSleep(50)
      respond 200, "delayed"

  let response = runServerClient(listener, handler,
    "GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "delayed", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: Async handler (cpsSleep)"

block testOverlappingAsyncResponses:
  # Retain all replies, then read them after subsequent handlers have returned.
  # A copied response must still own the memory addressed by its body view.
  let handler = router:
    get "/lookup/{code}":
      await cpsYield()
      respond 200, "entry-" & pathParams["code"]

  var pending: seq[CpsFuture[HttpResponseBuilder]]
  for i in 100 ..< 132:
    pending.add(handler(newOwnedRequest("GET", "/lookup/" & $i)))
  var replies: seq[HttpResponseBuilder]
  for fut in pending:
    replies.add(runCps(fut))
  pending.setLen(0)
  for i, reply in replies:
    doAssert reply.statusCode == 200
    doAssert reply.body == "entry-" & $(100 + i)
  echo "PASS: Overlapping async replies retain their own computed bodies"

# ============================================================
# Test 18: Multiple routes (method+path dispatch)
# ============================================================
block testMultipleRoutes:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/resource":
      respond 200, "GET resource"

    post "/resource":
      respond 201, "POST resource"

    delete "/resource":
      respond 204

  # Test GET
  let resp1 = runServerClient(listener, handler,
    "GET /resource HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp1) == 200
  assert extractBody(resp1) == "GET resource"
  listener.close()

  # Test POST
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "POST /resource HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp2) == 201
  assert extractBody(resp2) == "POST resource"
  listener2.close()

  # Test DELETE
  let listener3 = tcpListen("127.0.0.1", 0)
  let resp3 = runServerClient(listener3, handler,
    "DELETE /resource HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp3) == 204
  listener3.close()
  echo "PASS: Multiple routes (method+path dispatch)"

# ============================================================
# Phase 1 Tests
# ============================================================

# ============================================================
# Test 19: URL-encoded query params
# ============================================================
block testUrlEncodedQuery:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/search":
      let q = queryParam("q", "none")
      respond 200, q

  let response = runServerClient(listener, handler,
    "GET /search?q=hello%20world HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "hello world", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: URL-encoded query params"

# ============================================================
# Test 20: URL-encoded path params
# ============================================================
block testUrlEncodedPathParams:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/users/{name}":
      let name = pathParams["name"]
      respond 200, name

  let response = runServerClient(listener, handler,
    "GET /users/John%20Doe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "John Doe", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: URL-encoded path params"

# ============================================================
# Test 21: any route
# ============================================================
block testAnyRoute:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    any "/anything":
      respond 200, "method=" & req.meth

  let response = runServerClient(listener, handler,
    "POST /anything HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "method=POST", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: any route"

# ============================================================
# Test 22: HEAD auto-generation
# ============================================================
block testHeadAutoGen:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/resource":
      respond 200, "full body here"

  let response = runServerClient(listener, handler,
    "HEAD /resource HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200, "Expected 200, got " & $extractStatusCode(response)
  # HEAD response should have Content-Length but empty body
  let cl = extractHeader(response, "Content-Length")
  assert cl == "14", "Expected Content-Length: 14, got: " & cl
  assert extractBody(response) == "", "HEAD should have empty body"
  listener.close()
  echo "PASS: HEAD auto-generation"

# ============================================================
# Test 23: OPTIONS auto-generation
# ============================================================
block testOptionsAutoGen:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/resource":
      respond 200, "get"
    post "/resource":
      respond 201, "post"
    delete "/resource":
      respond 204

  let response = runServerClient(listener, handler,
    "OPTIONS /resource HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 204, "Expected 204, got " & $extractStatusCode(response)
  let allow = extractHeader(response, "Allow")
  assert "GET" in allow, "Allow should include GET: " & allow
  assert "POST" in allow, "Allow should include POST: " & allow
  assert "DELETE" in allow, "Allow should include DELETE: " & allow
  assert "HEAD" in allow, "Allow should include HEAD: " & allow
  listener.close()
  echo "PASS: OPTIONS auto-generation"

# ============================================================
# Test 24: onError handler
# ============================================================
block testOnError:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/crash":
      raise newException(CatchableError, "test crash")

    onError:
      let msg = errorMessage()
      json 500, """{"error": """ & "\"" & msg & "\"" & """}"""

  let response = runServerClient(listener, handler,
    "GET /crash HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 500, "Expected 500, got " & $extractStatusCode(response)
  assert "test crash" in extractBody(response), "Body: " & extractBody(response)
  listener.close()
  echo "PASS: onError handler"

# ============================================================
# Test 25: Exception recovery without onError (default 500)
# ============================================================
block testExceptionRecoveryDefault:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/crash":
      raise newException(CatchableError, "boom")

  let response = runServerClient(listener, handler,
    "GET /crash HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 500, "Expected 500, got " & $extractStatusCode(response)
  listener.close()
  echo "PASS: Exception recovery (default 500)"

# ============================================================
# Test 26: Form body parsing
# ============================================================
block testFormBodyParsing:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    post "/form":
      let name = formParam("name", "unknown")
      let age = formParam("age", "0")
      respond 200, "name=" & name & "&age=" & age

  let postBody = "name=John%20Doe&age=30"
  let response = runServerClient(listener, handler,
    "POST /form HTTP/1.1\r\nHost: localhost\r\nContent-Length: " &
    $postBody.len & "\r\nConnection: close\r\n\r\n" & postBody)

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "name=John Doe&age=30", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: Form body parsing"

# ============================================================
# Test 27: before hook (short-circuit)
# ============================================================
block testBeforeHook:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    before:
      if header("X-Api-Key") == "":
        respond 401, "API key required"

    get "/data":
      respond 200, "secret data"

  # Without API key
  let resp1 = runServerClient(listener, handler,
    "GET /data HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp1) == 401, "Expected 401, got " & $extractStatusCode(resp1)
  assert extractBody(resp1) == "API key required", "Body: " & extractBody(resp1)
  listener.close()

  # With API key
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "GET /data HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: secret\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp2) == 200, "Expected 200, got " & $extractStatusCode(resp2)
  assert extractBody(resp2) == "secret data", "Body: " & extractBody(resp2)
  listener2.close()
  echo "PASS: before hook (short-circuit)"

# ============================================================
# Phase 2 Tests
# ============================================================

# ============================================================
# Test 28: Status code shortcuts
# ============================================================
block testStatusCodeShortcuts:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    post "/items":
      created "/items/1"

    delete "/items/1":
      noContent()

    get "/bad":
      badRequest "invalid input"

    get "/denied":
      forbidden "access denied"

  # Test created
  let resp1 = runServerClient(listener, handler,
    "POST /items HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp1) == 201, "Expected 201, got " & $extractStatusCode(resp1)
  assert extractHeader(resp1, "Location") == "/items/1", "Location: " & extractHeader(resp1, "Location")
  listener.close()

  # Test noContent
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "DELETE /items/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp2) == 204, "Expected 204, got " & $extractStatusCode(resp2)
  listener2.close()

  # Test badRequest
  let listener3 = tcpListen("127.0.0.1", 0)
  let resp3 = runServerClient(listener3, handler,
    "GET /bad HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp3) == 400, "Expected 400"
  assert extractBody(resp3) == "invalid input"
  listener3.close()

  # Test forbidden
  let listener4 = tcpListen("127.0.0.1", 0)
  let resp4 = runServerClient(listener4, handler,
    "GET /denied HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp4) == 403, "Expected 403"
  assert extractBody(resp4) == "access denied"
  listener4.close()
  echo "PASS: Status code shortcuts"

# ============================================================
# Phase 3 Tests
# ============================================================

# ============================================================
# Test 29: Typed path params (int)
# ============================================================
block testTypedPathParamsInt:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    get "/items/{id:int}":
      let id = pathParams["id"]
      respond 200, "item:" & id

  # Valid int
  let resp1 = runServerClient(listener, handler,
    "GET /items/42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp1) == 200
  assert extractBody(resp1) == "item:42"
  listener.close()

  # Invalid int -> 404
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "GET /items/abc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp2) == 404, "Expected 404 for non-int param, got " & $extractStatusCode(resp2)
  listener2.close()
  echo "PASS: Typed path params (int)"

# ============================================================
# Test 30: JSON body parsing
# ============================================================
block testJsonBodyParsing:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    post "/api/data":
      let data = jsonBody()
      let name = data["name"].getStr()
      respond 200, "Hello, " & name

  let postBody = """{"name": "Alice"}"""
  let response = runServerClient(listener, handler,
    "POST /api/data HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: " &
    $postBody.len & "\r\nConnection: close\r\n\r\n" & postBody)

  assert extractStatusCode(response) == 200
  assert extractBody(response) == "Hello, Alice", "Body: " & extractBody(response)
  listener.close()
  echo "PASS: JSON body parsing"

# ============================================================
# Test 31: ETag / Cache headers for static files
# ============================================================
block testStaticEtag:
  let tmpDir = getTempDir() / "cps_etag_test"
  createDir(tmpDir)
  writeFile(tmpDir / "test.txt", "cached content")

  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    serveStatic "/static", tmpDir

  # First request - get ETag
  let resp1 = runServerClient(listener, handler,
    "GET /static/test.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp1) == 200
  let etag = extractHeader(resp1, "ETag")
  assert etag.len > 0, "Expected ETag header"
  assert extractHeader(resp1, "Cache-Control").len > 0, "Expected Cache-Control header"
  listener.close()

  # Second request with If-None-Match - should get 304
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "GET /static/test.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: " & etag & "\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp2) == 304, "Expected 304, got " & $extractStatusCode(resp2)
  listener2.close()

  removeFile(tmpDir / "test.txt")
  removeDir(tmpDir)
  echo "PASS: ETag / Cache headers for static files"

# ============================================================
# Phase 4 Tests
# ============================================================

# ============================================================
# Test 32: Route listing
# ============================================================
block testRouteListing:
  # Test the router type directly, not through DSL (since DSL returns HttpHandler)
  var r = Router()
  r.routes.add RouteEntry(
    meth: "GET",
    segments: parsePath("/users/{id}"),
    name: "user_detail"
  )
  r.routes.add RouteEntry(
    meth: "POST",
    segments: parsePath("/users")
  )

  let listing = r.listRoutes()
  assert "GET\t/users/{id} [user_detail]" in listing, "Listing: " & listing
  assert "POST\t/users" in listing, "Listing: " & listing
  echo "PASS: Route listing"

# ============================================================
# Test 33: Named routes / URL generation
# ============================================================
block testNamedRoutes:
  var r = Router()
  r.routes.add RouteEntry(
    meth: "GET",
    segments: parsePath("/users/{id}"),
    name: "user_detail"
  )
  r.routes.add RouteEntry(
    meth: "GET",
    segments: parsePath("/posts/{year}/{slug}"),
    name: "post_detail"
  )

  let url1 = r.urlFor("user_detail", {"id": "42"}.toTable)
  assert url1 == "/users/42", "urlFor: " & url1

  let url2 = r.urlFor("post_detail", {"year": "2024", "slug": "hello-world"}.toTable)
  assert url2 == "/posts/2024/hello-world", "urlFor: " & url2

  let url3 = r.urlFor("nonexistent")
  assert url3 == "", "urlFor nonexistent: " & url3
  echo "PASS: Named routes / URL generation"

# ============================================================
# Test 34: Content negotiation helpers
# ============================================================
block testContentNegotiation:
  # Test parseAcceptHeader
  let entries = parseAcceptHeader("text/html, application/json;q=0.9, */*;q=0.1")
  assert entries.len == 3
  assert entries[0].mediaType == "text/html"
  assert entries[0].quality == 1.0
  assert entries[1].mediaType == "application/json"
  assert entries[1].quality == 0.9

  # Test negotiateContentType
  let ct1 = negotiateContentType("text/html, application/json;q=0.9",
    @["application/json", "text/html"])
  assert ct1 == "text/html", "Negotiated: " & ct1

  let ct2 = negotiateContentType("application/json",
    @["application/json", "text/html"])
  assert ct2 == "application/json", "Negotiated: " & ct2

  let ct3 = negotiateContentType("application/xml",
    @["application/json", "text/html"])
  assert ct3 == "", "Expected empty for no match: " & ct3

  # Test wildcard
  let ct4 = negotiateContentType("*/*",
    @["application/json"])
  assert ct4 == "application/json", "Wildcard: " & ct4
  echo "PASS: Content negotiation helpers"

# ============================================================
# Test 35: Security headers middleware
# ============================================================
block testSecurityHeaders:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    secure

    get "/secure":
      respond 200, "ok"

  let response = runServerClient(listener, handler,
    "GET /secure HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

  assert extractStatusCode(response) == 200
  assert "nosniff" in extractHeader(response, "X-Content-Type-Options"),
    "Missing X-Content-Type-Options"
  assert "DENY" in extractHeader(response, "X-Frame-Options"),
    "Missing X-Frame-Options"
  assert "max-age=" in extractHeader(response, "Strict-Transport-Security"),
    "Missing HSTS"
  listener.close()
  echo "PASS: Security headers middleware"

# ============================================================
# Phase 5 Tests
# ============================================================

# ============================================================
# Test 36: Multipart form data parsing
# ============================================================
block testMultipartParsing:
  let boundary = "----WebKitFormBoundary7MA4YWxk"
  let body = "------WebKitFormBoundary7MA4YWxk\r\n" &
    "Content-Disposition: form-data; name=\"name\"\r\n\r\n" &
    "John Doe\r\n" &
    "------WebKitFormBoundary7MA4YWxk\r\n" &
    "Content-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n" &
    "Content-Type: text/plain\r\n\r\n" &
    "file content here\r\n" &
    "------WebKitFormBoundary7MA4YWxk--\r\n"

  let mp = parseMultipart(body, "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxk")

  assert mp.fields["name"] == "John Doe", "Field name: " & mp.fields["name"]
  assert "file" in mp.files, "Missing file"
  assert mp.files["file"].len == 1
  assert mp.files["file"][0].filename == "test.txt"
  assert mp.files["file"][0].data == "file content here"
  assert mp.files["file"][0].size == 17
  echo "PASS: Multipart form data parsing"

# ============================================================
# Phase 6 Tests
# ============================================================

# ============================================================
# Test 37: Test client
# ============================================================
block testTestClient:
  let handler = router:
    get "/hello":
      respond 200, "Hello from handler"

    post "/echo":
      let data = body()
      respond 200, "Echo: " & data

  let client = newTestClient(handler)

  # Test GET
  let resp1 = client.runRequest("GET", "/hello")
  assert resp1.statusCode == 200
  assert resp1.body == "Hello from handler"

  # Test POST
  let resp2 = client.runRequest("POST", "/echo", body = "test data")
  assert resp2.statusCode == 200
  assert resp2.body == "Echo: test data", "Body: " & resp2.body

  # Test 404
  let resp3 = client.runRequest("GET", "/nonexistent")
  assert resp3.statusCode == 404
  echo "PASS: Test client"

# ============================================================
# Test 38: SPA fallback for static files
# ============================================================
block testSpaFallback:
  let tmpDir = getTempDir() / "cps_spa_test"
  createDir(tmpDir)
  writeFile(tmpDir / "index.html", "<html>SPA</html>")
  writeFile(tmpDir / "style.css", "body{}")

  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    serveStatic "/", tmpDir:
      fallback "index.html"

  # Request for existing file works
  let resp1 = runServerClient(listener, handler,
    "GET /style.css HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp1) == 200
  assert extractBody(resp1) == "body{}"
  listener.close()

  # Request for non-existing path without extension -> fallback to index.html
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "GET /about HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp2) == 200, "Expected 200, got " & $extractStatusCode(resp2)
  assert "<html>SPA</html>" in extractBody(resp2), "Body: " & extractBody(resp2)
  listener2.close()

  # Request for non-existing file WITH extension -> 404
  let listener3 = tcpListen("127.0.0.1", 0)
  let resp3 = runServerClient(listener3, handler,
    "GET /missing.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp3) == 404, "Expected 404 for missing.js, got " & $extractStatusCode(resp3)
  listener3.close()

  removeFile(tmpDir / "index.html")
  removeFile(tmpDir / "style.css")
  removeDir(tmpDir)
  echo "PASS: SPA fallback for static files"

# ============================================================
# Test 39: Trailing slash normalization (redirect)
# ============================================================
block testTrailingSlashRedirect:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    trailingSlash redirect

    get "/about":
      respond 200, "about page"

  # Request with trailing slash -> 301 redirect
  let resp1 = runServerClient(listener, handler,
    "GET /about/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp1) == 301, "Expected 301, got " & $extractStatusCode(resp1)
  assert extractHeader(resp1, "Location") == "/about", "Location: " & extractHeader(resp1, "Location")
  listener.close()

  # Request without trailing slash -> 200
  let listener2 = tcpListen("127.0.0.1", 0)
  let resp2 = runServerClient(listener2, handler,
    "GET /about HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(resp2) == 200
  listener2.close()
  echo "PASS: Trailing slash normalization (redirect)"

# ============================================================
# Test 40: Trailing slash normalization (strip)
# ============================================================
block testTrailingSlashStrip:
  let listener = tcpListen("127.0.0.1", 0)

  let handler = router:
    trailingSlash strip

    get "/about":
      respond 200, "about page"

  # Request with trailing slash -> served silently (200)
  let response = runServerClient(listener, handler,
    "GET /about/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(response) == 200, "Expected 200, got " & $extractStatusCode(response)
  assert extractBody(response) == "about page"
  listener.close()
  echo "PASS: Trailing slash normalization (strip)"

# ============================================================
# Test 41: clientIp() DSL sugar
# ============================================================
block testClientIp:
  let handler = router:
    get "/ip":
      respond 200, clientIp()
  let client = newTestClient(handler)

  # Without trusted_proxy context, forwarded headers are not trusted.
  # Test client has no remoteAddr, so all cases return "unknown".
  var resp = client.runRequest("GET", "/ip", "", @[("X-Forwarded-For", "1.2.3.4, 5.6.7.8")])
  assert resp.statusCode == 200
  assert resp.body == "unknown", "Got: " & resp.body

  resp = client.runRequest("GET", "/ip", "", @[("X-Real-IP", "10.0.0.1")])
  assert resp.statusCode == 200
  assert resp.body == "unknown"

  resp = client.runRequest("GET", "/ip")
  assert resp.statusCode == 200
  assert resp.body == "unknown"
  echo "PASS: clientIp() DSL sugar"

# ============================================================
# Test 42: bearerToken() DSL sugar
# ============================================================
block testBearerToken:
  let handler = router:
    get "/auth":
      let token = bearerToken()
      if token.len > 0:
        respond 200, "token:" & token
      else:
        respond 401, "no token"
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/auth", "", @[("Authorization", "Bearer abc123")])
  assert resp.statusCode == 200
  assert resp.body == "token:abc123"

  resp = client.runRequest("GET", "/auth")
  assert resp.statusCode == 401
  assert resp.body == "no token"
  echo "PASS: bearerToken() DSL sugar"

# ============================================================
# Test 43: basicAuth() DSL sugar
# ============================================================
block testBasicAuth:
  let handler = router:
    get "/login":
      let creds = basicAuth()
      if creds[0].len > 0:
        respond 200, creds[0] & ":" & creds[1]
      else:
        respond 401, "unauthorized"
  let client = newTestClient(handler)

  let encoded = base64.encode("admin:secret")
  var resp = client.runRequest("GET", "/login", "", @[("Authorization", "Basic " & encoded)])
  assert resp.statusCode == 200
  assert resp.body == "admin:secret", "Got: " & resp.body

  resp = client.runRequest("GET", "/login")
  assert resp.statusCode == 401
  echo "PASS: basicAuth() DSL sugar"

# ============================================================
# Test 44: escapeHtml() utility
# ============================================================
block testEscapeHtml:
  let handler = router:
    post "/escape":
      respond 200, escapeHtml(body())
  let client = newTestClient(handler)
  let resp = client.runRequest("POST", "/escape", "<script>alert('xss')</script>")
  assert resp.statusCode == 200
  assert resp.body == "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", "Got: " & resp.body
  echo "PASS: escapeHtml() utility"

# ============================================================
# Test 45: pass (next-route) control flow
# ============================================================
block testPass:
  let handler = router:
    get "/data":
      let fmt = queryParam("format")
      if fmt != "json":
        pass()
      json 200, """{"result":"ok"}"""
    get "/data":
      respond 200, "plain data"
  let client = newTestClient(handler)

  # format=json -> first route handles
  var resp = client.runRequest("GET", "/data?format=json")
  assert resp.statusCode == 200
  assert resp.body == """{"result":"ok"}""", "Got: " & resp.body

  # no format -> pass to second route
  resp = client.runRequest("GET", "/data")
  assert resp.statusCode == 200
  assert resp.body == "plain data", "Got: " & resp.body
  echo "PASS: pass (next-route) control flow"

block testResponseViewLifetime:
  proc through(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    next(req)
  let direct = router:
    get "/teams/{name}":
      respond 200, pathParams["name"]
    get "/search":
      respond 200, queryParams["q"], @[("X-Scope", "search")]
  let wrapped = router:
    use through
    get "/teams/{name}":
      respond 200, pathParams["name"]
    get "/search":
      respond 200, queryParams["q"], @[("X-Scope", "search")]
  # The parser and the route matcher own different byte ranges. Retain the
  # replies after their requests, decoded parameters and split paths expire.
  for handler in [direct, wrapped]:
    var replies: seq[CpsFuture[HttpResponseBuilder]]
    for i in 100 ..< 132:
      for path in ["/teams/item-", "/teams/item%20", "/search?q=item+"]:
        replies.add(handler(newOwnedRequest("GET", path & $i)))
    for i, reply in replies:
      let value = reply.read()
      let prefix = if i mod 3 == 0: "item-" else: "item "
      doAssert value.statusCode == 200 and value.body == prefix & $(100 + i div 3)
      if i mod 3 == 2: doAssert value.headers == @[("X-Scope", "search")]
  echo "PASS: DSL replies retain split, decoded and temporary request values"

block testBorrowedTransportResponse:
  # Only the connection driver retains the input until the write completes.
  # A public result or a nested handler's future can live longer.
  let handler = router:
    post "/echo/{name}":
      respond 201, body()
    get "/echo/{name}":
      respond 200, pathParams["name"]

  proc reply(h: HttpHandler, req: HttpRequest): HttpResponseBuilder =
    let pending = pollHttpHandler(h, req, result)
    when declared(CpsPoll):
      doAssert pending == nil
    else:
      if pending != nil: result = pending.read()

  var payload = "body-"
  payload.add "123"
  var post = HttpRequest(meth: view("POST"), path: view("/echo/plain"),
                         body: view(payload))
  post.retainReplyInput(post.body)
  let answer = reply(handler, post)
  doAssert answer.statusCode == 201 and answer.body.data == post.body.data
  let published = handler(post)
  doAssert published.read().body.data != post.body.data
  payload[0] = 'B'
  doAssert published.read().body == "body-123"

  var plain = HttpRequest(meth: view("GET"), path: view("/echo/plain"))
  plain.retainReplyInput(plain.path)
  let suffix = reply(handler, plain)
  doAssert suffix.body == "plain" and suffix.body.data == plain.path[6 .. ^1].data
  var saved: seq[HttpResponseBuilder]
  for i in 100 ..< 132:
    let path = "/echo/item%20" & $i
    var encoded = HttpRequest(meth: view("GET"), path: view(path))
    encoded.retainReplyInput(encoded.path)
    saved.add reply(handler, encoded)
  for i, resp in saved: doAssert resp.body == "item " & $(i+100)
  echo "PASS: only raw transport replies can borrow the request buffer"

block testMatchedParameterLifetime:
  proc matchLocal(id: int): RouteParams =
    let pattern = parsePath("/users/{id:int}/profile/{name}/{section?}")
    let (ok, params) = matchRoute(pattern, "/users/" & $id & "/profile/a%2Bb/bio")
    doAssert ok
    params
  var results: seq[RouteParams]
  for i in 0 ..< 64: results.add matchLocal(100 + i)
  for i, params in results:
    doAssert params["id"] == $(100 + i)
    doAssert params["name"] == "a+b" and params["section"] == "bio"
  let optional = parsePath("/users/{id:int}/profile/{name}/{section?}")
  let (ok, params) = matchRoute(optional, "/users/42/profile/a+b")
  doAssert ok and params["name"] == "a b" and "section" notin params
  let wildcard = parsePath("/space/{team}/*")
  doAssert matchRoute(wildcard, "/space/green")[0]
  doAssert matchRoute(wildcard, "/space/a+b/one/two")[1]["team"] == "a b"
  doAssert not matchRoute(wildcard, "/space")[0]
  doAssert not matchRoute(optional, "/users/foo/profile/a")[0]
  echo "PASS: standalone matching retains captures and observes optional and wildcard suffixes"

block testRouteContinuation:
  # Synchronous and delayed passes must advance past the current route
  # exactly once. A middleware on an earlier route keeps its priority.
  for delayed in [false, true]:
    for useMiddleware in [false, true]:
      var events: seq[string]
      let first = newCpsFuture[HttpResponseBuilder]()
      let second = newCpsFuture[HttpResponseBuilder]()
      let nextRoute = HttpResponseBuilder(control: rcPassRoute)
      if not delayed: first.complete(nextRoute)
      let through: Middleware = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
        events.add "middleware"
        next(req)
      let a: RouteHandler = proc(req: HttpRequest, path, query: RouteParams): CpsFuture[HttpResponseBuilder] =
        events.add "first-" & path["id"].toString()
        first
      let b: RouteHandler = proc(req: HttpRequest, path, query: RouteParams): CpsFuture[HttpResponseBuilder] =
        events.add "second-" & path["key"].toString() & query["q"].toString()
        second
      let plan = Router(routes: @[
        RouteEntry(meth: "GET", segments: parsePath("/items/{id}"), handler: a,
                   middlewares: (if useMiddleware: @[through] else: @[])),
        RouteEntry(meth: "GET", segments: parsePath("/items/{key}"), handler: b)])
      let output = plan.dispatch(newOwnedRequest("GET", "/items/42?q=z"))
      if delayed:
        doAssert not output.finished
        first.complete(nextRoute)
      doAssert not output.finished
      let expected = if useMiddleware: @["middleware", "first-42", "second-42z"]
                     else: @["first-42", "second-42z"]
      doAssert events == expected, $events
      second.complete(newResponse(206, "item-" & $42, @[("X-Item", "node-" & $75)]))
      doAssert output.finished
      var value = output.read()
      doAssert value.statusCode == 206 and value.body == "item-42"
      doAssert value.headers == @[("X-Item", "node-75")]
      value.headers[0][1].add " changed"
      doAssert second.read().headers == @[("X-Item", "node-75")]
      doAssert events == expected
  echo "PASS: immediate and delayed routes advance once through middleware"

block testCancelledDirectHandler:
  let running = newCpsFuture[HttpResponseBuilder]()
  let serve: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
    running
  let plan = Router(routes: @[
    RouteEntry(meth: "GET", segments: parsePath("/delayed"), handler: serve),
    RouteEntry(meth: "POST", segments: parsePath("/delayed"), handler: serve),
    RouteEntry(meth: "GET", segments: parsePath("/other"), handler: serve)])
  let response = plan.dispatch(newOwnedRequest("GET", "/delayed"))
  doAssert not response.finished
  response.cancel()
  doAssert response.isCancelled and running.isCancelled
  echo "PASS: cancellation still reaches a pending direct handler"

block testCancelledMultiRoute:
  let running = newCpsFuture[HttpResponseBuilder]()
  var invoked = 0
  let serve: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
    inc invoked
    running
  let plan = Router(routes: @[
    RouteEntry(meth: "GET", segments: parsePath("/delayed"), handler: serve),
    RouteEntry(meth: "GET", segments: parsePath("/{name}"), handler: serve)])
  let response = plan.dispatch(newOwnedRequest("GET", "/delayed"))
  response.cancel()
  doAssert response.isCancelled and running.isCancelled and invoked == 1
  echo "PASS: cancellation stops the active route before fallthrough"

block testCancelledAfterPass:
  let passLater = newCpsFuture[HttpResponseBuilder]()
  let active = newCpsFuture[HttpResponseBuilder]()
  var invoked = 0
  let serve: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
    inc invoked
    if invoked == 1: passLater else: active
  let entry = RouteEntry(meth: "GET", segments: parsePath("/delayed"), handler: serve)
  let response = Router(routes: @[entry, entry, entry]).dispatch(newOwnedRequest("GET", "/delayed"))
  passLater.complete(passRouteResponse())
  doAssert invoked == 2 and not response.finished
  response.cancel()
  doAssert response.isCancelled and active.isCancelled and invoked == 2
  echo "PASS: cancellation after a delayed pass reaches the current handler"

block testFinalPass:
  for delayed in [false, true]:
    for use404 in [false, true]:
      for useMiddleware in [false, true]:
        for strip in [tsbIgnore, tsbStrip]:
          let pending = newCpsFuture[HttpResponseBuilder]()
          var calls = 0
          let decline: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
            inc calls
            pending
          let wrap: Middleware = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
            next(req)
          let plan = Router(trailingSlash: strip, routes: @[
            RouteEntry(meth: "GET", segments: parsePath("/once"), handler: decline,
              middlewares: (if useMiddleware: @[wrap] else: @[]))])
          if use404:
            plan.notFoundHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
              completedFuture(newResponse(404, "custom"))
          if not delayed: pending.complete(passRouteResponse())
          let response = plan.dispatch(newOwnedRequest("GET", "/once/"))
          if delayed: pending.complete(passRouteResponse())
          let reply = response.read()
          doAssert calls == 1 and reply.statusCode == 404 and reply.control == rcNone
          doAssert reply.body == (if use404: "custom" else: "Not Found")
          let wrongMethod = plan.dispatch(newOwnedRequest("PUT", "/once/")).read()
          doAssert wrongMethod.statusCode == 405 and calls == 1
  echo "PASS: the last pass reaches not found once, including delayed and stripped paths"

block testLongDelayedRouteScan:
  const count = 2048
  var pending: CpsFuture[HttpResponseBuilder]
  var calls = 0
  let delayed: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
    inc calls
    pending = newCpsFuture[HttpResponseBuilder]()
    pending
  for meth in ["GET", "HEAD"]:
    let plan = Router()
    for _ in 1 .. count:
      plan.routes.add RouteEntry(meth: "GET", handler: delayed)
    calls = 0
    let response = plan.dispatch(newOwnedRequest(meth, "/"))
    for i in 1 ..< count:
      doAssert calls == i and not response.finished
      let previous = pending
      previous.complete(passRouteResponse())
    doAssert calls == count and not response.finished
    pending.complete(newResponse(202, "final"))
    doAssert response.finished
    let value = response.read()
    doAssert value.statusCode == 202
    if meth == "HEAD":
      doAssert value.body.len == 0 and value.getResponseHeader("Content-Length") == "5"
    else:
      doAssert value.body == "final"
  echo "PASS: delayed passes resume in order without recursive completion"

block testEquivalentRouteOrder:
  for useMiddleware in [false, true]:
    let first: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
      completedFuture(newResponse(201, pp["user"].toString() & "|" & qp["ref"].toString()))
    let second: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
      completedFuture(newResponse(200, "other"))
    let wrap: Middleware = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
      next(req)
    let plan = Router(routes: @[
      RouteEntry(meth: "GET", segments: parsePath("/my team/{user}"), handler: first),
      RouteEntry(meth: "GET", segments: parsePath("/{name}/{user}"), handler: second)])
    if useMiddleware: plan.beforeMiddlewares = @[wrap]
    for path in ["/my+team/one%2Ftwo?ref=a%2Bb", "/my%20team/one%2Ftwo/?ref=a%2Bb"]:
      let response = plan.dispatch(newOwnedRequest("GET", path)).read()
      doAssert response.statusCode == 201 and response.body == "one/two|a+b"
  echo "PASS: escaped route literals retain their order and split before decoding"

block testPendingExplicitHead:
  let pending = newCpsFuture[HttpResponseBuilder]()
  let serve: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
    pending
  let plan = Router(routes: @[RouteEntry(meth: "HEAD", handler: serve)])
  plan.beforeMiddlewares = @[Middleware(proc(req: HttpRequest, next: HttpHandler):
      CpsFuture[HttpResponseBuilder] = next(req))]
  let response = plan.dispatch(newOwnedRequest("HEAD", "/"))
  pending.complete(newResponse(200, "", @[("Content-Length", "637")]))
  doAssert response.read().getResponseHeader("Content-Length") == "637"
  echo "PASS: delayed explicit HEAD retains its own response length"

block testReentrantRouteCancellation:
  let first = newCpsFuture[HttpResponseBuilder]()
  let second = newCpsFuture[HttpResponseBuilder]()
  var outer: CpsFuture[HttpResponseBuilder]
  var calls = 0
  let serve: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
    inc calls
    if calls == 1: return first
    outer.cancel()
    second
  let route = RouteEntry(meth: "GET", handler: serve)
  let plan = Router(routes: @[route, route])
  outer = plan.dispatch(newOwnedRequest("GET", "/"))
  first.complete(passRouteResponse())
  doAssert calls == 2 and outer.isCancelled and second.isCancelled
  echo "PASS: cancellation during a pass reaches the handler being entered"

block testRouteRecoveryOnPass:
  let around: Middleware = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    next(req)
  for custom in [false, true]:
    for cancelled in [false, true]:
      for delayed in [false, true]:
        var calls = 0
        let first = newCpsFuture[HttpResponseBuilder]()
        let second = newCpsFuture[HttpResponseBuilder]()
        let handler: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
          inc calls
          if calls == 1: first else: second
        let route = RouteEntry(meth: "GET", handler: handler)
        let plan = Router(routes: @[route, route], beforeMiddlewares: @[around])
        let error = newException(ValueError, "test route recovery")
        var recoveries = 0
        if custom:
          plan.errorHandler = proc(req: HttpRequest, err: ref CatchableError): CpsFuture[HttpResponseBuilder] =
            doAssert err == error
            inc recoveries
            completedFuture(newResponse(422, "recovered"))
        let response = plan.dispatch(newOwnedRequest("GET", "/"))
        if delayed: first.complete(passRouteResponse())
        if cancelled: second.cancel()
        else: second.fail(error)
        if not delayed: first.complete(passRouteResponse())
        doAssert response.finished and calls == 2
        if cancelled:
          doAssert response.isCancelled and recoveries == 0
        elif custom:
          doAssert response.read().statusCode == 422 and recoveries == 1
        else:
          doAssert response.read().statusCode == 500 and recoveries == 0
  echo "PASS: middleware preserves errors and cancellation after a delayed pass"

block testTypedRoutesAgreeWithExtraction:
  let accept: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams): CpsFuture[HttpResponseBuilder] =
    completedFuture(newResponse(202, pp["v"].toString()))
  let wrap: Middleware = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    next(req)
  for kind in ["int", "float", "bool"]:
    let segments = parsePath("/find/{v:" & kind & "}")
    let route = RouteEntry(meth: "GET", segments: segments, handler: accept)
    let direct = Router(routes: @[route])
    let wrapped = Router(routes: @[route], beforeMiddlewares: @[wrap])
    for raw in ["0", "1", "4_2", "%34_2", "23a", "%2B7", "1.2e-3", "3e", "-", "FAlse",
                "%54RUE", "t_r_ue", "Y", "n", "No", "yes", "off", "on", "none",
                $high(int), $low(int), $high(int) & "0", $low(int) & "0"]:
      let target = "/find/" & raw
      let value = decodeUrl(raw)
      var accepted = true
      try:
        case kind
        of "int": discard parseInt(value)
        of "float": discard parseFloat(value)
        else: discard parseBool(value)
      except ValueError:
        accepted = false
      let (matched, fields) = matchRoute(segments, target)
      doAssert matched == accepted, kind & " " & raw
      if matched: doAssert fields["v"] == value
      let req = newOwnedRequest("GET", target & "?extra=1")
      for plan in [direct, wrapped]:
        let reply = plan.dispatch(req).read()
        if accepted:
          doAssert reply.statusCode == 202 and reply.body == value, kind & " " & raw
        else:
          doAssert reply.statusCode == 404, kind & " " & raw
  echo "PASS: typed route matching agrees with extraction with or without middleware"

block testLongImmediateRouteScan:
  # No synchronous callback stack grows with the number of skipped routes.
  let skip = completedFuture(HttpResponseBuilder(statusCode: -1))
  let decline: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams):
      CpsFuture[HttpResponseBuilder] = skip
  let done = completedFuture(newResponse(204))
  let accept: RouteHandler = proc(req: HttpRequest, pp, qp: RouteParams):
      CpsFuture[HttpResponseBuilder] = done
  let plan = Router()
  for _ in 1 .. 2048:
    plan.routes.add RouteEntry(meth: "GET", handler: decline)
  plan.routes.add RouteEntry(meth: "GET", handler: accept)
  let output = plan.dispatch(newOwnedRequest("GET", "/"))
  doAssert output.read().statusCode == 204
  echo "PASS: long runs of synchronous passes use a loop"

# ============================================================
# Test 46: halt shorthand
# ============================================================
block testHalt:
  let handler = router:
    get "/halt0":
      halt()
    get "/halt1":
      halt 403
    get "/halt2":
      halt 418, "I'm a teapot"
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/halt0")
  assert resp.statusCode == 200

  resp = client.runRequest("GET", "/halt1")
  assert resp.statusCode == 403
  assert resp.body == ""

  resp = client.runRequest("GET", "/halt2")
  assert resp.statusCode == 418
  assert resp.body == "I'm a teapot"
  echo "PASS: halt shorthand"

# ============================================================
# Test 47: ETag helper
# ============================================================
block testEtag:
  let handler = router:
    get "/resource":
      etag "\"v1\""
      respond 200, "resource content"
  let client = newTestClient(handler)

  # Without If-None-Match -> 200 with ETag header
  var resp = client.runRequest("GET", "/resource")
  assert resp.statusCode == 200
  assert resp.body == "resource content"
  # Check ETag header is set
  var foundEtag = false
  for (k, v) in resp.headers:
    if k.toLowerAscii == "etag" and v == "\"v1\"":
      foundEtag = true
  assert foundEtag, "ETag header not found"

  # With matching If-None-Match -> 304
  resp = client.runRequest("GET", "/resource", "", @[("If-None-Match", "\"v1\"")])
  assert resp.statusCode == 304, "Expected 304, got " & $resp.statusCode
  assert resp.body == ""
  echo "PASS: ETag helper"

# ============================================================
# Test 48: cacheControl and noCache helpers
# ============================================================
block testCacheControl:
  let handler = router:
    get "/cached":
      cacheControl "public, max-age=3600"
      respond 200, "cached"
    get "/nocache":
      noCache()
      respond 200, "fresh"
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/cached")
  assert resp.statusCode == 200
  var foundCC = false
  for (k, v) in resp.headers:
    if k == "Cache-Control" and v == "public, max-age=3600":
      foundCC = true
  assert foundCC, "Cache-Control header not found"

  resp = client.runRequest("GET", "/nocache")
  assert resp.statusCode == 200
  var foundNoCache = false
  for (k, v) in resp.headers:
    if k == "Cache-Control" and "no-store" in v:
      foundNoCache = true
  assert foundNoCache, "noCache header not found"
  echo "PASS: cacheControl and noCache helpers"

# ============================================================
# Test 49: Typed query params
# ============================================================
block testTypedQueryParams:
  let handler = router:
    get "/page":
      let page = queryParam[int]("page", "1")
      let lat = queryParam[float]("lat", "0.0")
      let active = queryParam[bool]("active", "false")
      respond 200, $page & "|" & $lat & "|" & $active
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/page?page=5&lat=37.7&active=true")
  assert resp.statusCode == 200
  assert resp.body == "5|37.7|true", "Got: " & resp.body

  # Defaults
  resp = client.runRequest("GET", "/page")
  assert resp.statusCode == 200
  assert resp.body == "1|0.0|false", "Got: " & resp.body
  echo "PASS: Typed query params"

# ============================================================
# Test 49b: Typed query params reject invalid/missing inputs with 400
# ============================================================
block testTypedQueryParamErrors:
  let handler = router:
    get "/strict":
      let page = queryParam[int]("page")
      let enabled = queryParam[bool]("enabled", false)
      respond 200, $page & "|" & $enabled
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/strict")
  assert resp.statusCode == 400, "Expected missing param to be 400, got " & $resp.statusCode
  assert "Missing query parameter" in resp.body, "Body: " & resp.body

  resp = client.runRequest("GET", "/strict?page=nope")
  assert resp.statusCode == 400, "Expected invalid int to be 400, got " & $resp.statusCode
  assert "Invalid query parameter" in resp.body, "Body: " & resp.body

  resp = client.runRequest("GET", "/strict?page=2&enabled=notabool")
  assert resp.statusCode == 400, "Expected invalid bool to be 400, got " & $resp.statusCode
  assert "Invalid query parameter" in resp.body, "Body: " & resp.body
  echo "PASS: Typed query param 400 rejections"

# ============================================================
# Test 50: jsonAs(MyType) typed JSON body parsing
# ============================================================
block testJsonAs:
  type UserReq = object
    name: string
    age: int

  let handler = router:
    post "/user":
      let user = jsonAs(UserReq)
      respond 200, user.name & " is " & $user.age
  let client = newTestClient(handler)

  let resp = client.runRequest("POST", "/user", """{"name":"Alice","age":30}""",
    @[("Content-Type", "application/json")])
  assert resp.statusCode == 200
  assert resp.body == "Alice is 30", "Got: " & resp.body
  echo "PASS: jsonAs(MyType) typed JSON body"

# ============================================================
# Test 51: Content negotiation accept: block
# ============================================================
block testAcceptBlock:
  let handler = router:
    get "/data":
      accept:
        "application/json":
          json 200, """{"v":"json"}"""
        "text/html":
          html 200, "<p>html</p>"
        "text/plain":
          text 200, "plain"
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/data", "", @[("Accept", "application/json")])
  assert resp.statusCode == 200
  assert resp.body == """{"v":"json"}""", "Got: " & resp.body

  resp = client.runRequest("GET", "/data", "", @[("Accept", "text/html")])
  assert resp.statusCode == 200
  assert resp.body == "<p>html</p>"

  resp = client.runRequest("GET", "/data", "", @[("Accept", "text/plain")])
  assert resp.statusCode == 200
  assert resp.body == "plain"

  # Missing Accept header -> use first declared branch
  resp = client.runRequest("GET", "/data")
  assert resp.statusCode == 200
  assert resp.body == """{"v":"json"}"""

  # q-value preference should win over declaration order
  resp = client.runRequest("GET", "/data", "", @[("Accept", "text/html;q=0.9, application/json;q=0.1")])
  assert resp.statusCode == 200
  assert resp.body == "<p>html</p>"

  # Wildcard media type should match
  resp = client.runRequest("GET", "/data", "", @[("Accept", "text/*")])
  assert resp.statusCode == 200
  assert resp.body == "<p>html</p>"

  # Unknown accept -> 406
  resp = client.runRequest("GET", "/data", "", @[("Accept", "image/png")])
  assert resp.statusCode == 406
  echo "PASS: Content negotiation accept: block"

# ============================================================
# Test 52: Multi-method route registration
# ============================================================
block testMultiMethodRoute:
  let handler = router:
    route ["GET", "POST"], "/resource":
      respond 200, req.meth & " resource"
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/resource")
  assert resp.statusCode == 200
  assert resp.body == "GET resource", "Got: " & resp.body

  resp = client.runRequest("POST", "/resource")
  assert resp.statusCode == 200
  assert resp.body == "POST resource"

  # PUT should 405 (method not allowed for an existing path)
  resp = client.runRequest("PUT", "/resource")
  assert resp.statusCode == 405
  let allow = resp.getResponseHeader("Allow")
  assert "GET" in allow
  assert "POST" in allow
  echo "PASS: Multi-method route registration"

# ============================================================
# Test 53: healthCheck DSL keyword
# ============================================================
block testHealthCheck:
  let handler = router:
    healthCheck "/health"
    healthCheck "/ready", "READY"
    get "/":
      respond 200, "home"
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/health")
  assert resp.statusCode == 200
  assert resp.body == "OK"

  resp = client.runRequest("GET", "/ready")
  assert resp.statusCode == 200
  assert resp.body == "READY"
  echo "PASS: healthCheck DSL keyword"

# ============================================================
# Test 54: maxBodySize middleware
# ============================================================
block testMaxBodySize:
  let handler = router:
    maxBodySize 100
    post "/upload":
      respond 200, "ok"
  let client = newTestClient(handler)

  # Small body -> ok
  var resp = client.runRequest("POST", "/upload", "small")
  assert resp.statusCode == 200

  # Large body -> 413
  resp = client.runRequest("POST", "/upload", "x".repeat(200))
  assert resp.statusCode == 413, "Expected 413, got " & $resp.statusCode
  echo "PASS: maxBodySize middleware"

# ============================================================
# Test 55: Method override
# ============================================================
block testMethodOverride:
  let handler = router:
    methodOverride()
    put "/resource":
      respond 200, "updated"
    delete "/resource":
      respond 200, "deleted"
  let client = newTestClient(handler)

  # Via header
  var resp = client.runRequest("POST", "/resource", "",
    @[("X-HTTP-Method-Override", "PUT")])
  assert resp.statusCode == 200
  assert resp.body == "updated", "Got: " & resp.body

  # Via form body
  resp = client.runRequest("POST", "/resource", "_method=DELETE",
    @[("Content-Type", "application/x-www-form-urlencoded")])
  assert resp.statusCode == 200
  assert resp.body == "deleted"
  echo "PASS: Method override"

# ============================================================
# Test 56: Multipart upload() and uploads()
# ============================================================
block testMultipartUpload:
  let handler = router:
    post "/upload":
      let file = upload("file")
      if file.filename.len > 0:
        respond 200, file.filename & ":" & $file.size
      else:
        respond 400, "no file"
  let client = newTestClient(handler)

  let boundary = "----TestBoundary123"
  let multipartBody = "--" & boundary & "\r\n" &
    "Content-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n" &
    "Content-Type: text/plain\r\n\r\n" &
    "hello world\r\n" &
    "--" & boundary & "--\r\n"

  let resp = client.runRequest("POST", "/upload", multipartBody,
    @[("Content-Type", "multipart/form-data; boundary=" & boundary)])
  assert resp.statusCode == 200
  assert resp.body == "test.txt:11", "Got: " & resp.body
  echo "PASS: Multipart upload()"

# ============================================================
# Test 57: Multipart formField()
# ============================================================
block testMultipartFormField:
  let handler = router:
    post "/form":
      let name = formField("username")
      respond 200, "hello " & name
  let client = newTestClient(handler)

  let boundary = "----TestBoundary456"
  let multipartBody = "--" & boundary & "\r\n" &
    "Content-Disposition: form-data; name=\"username\"\r\n\r\n" &
    "alice\r\n" &
    "--" & boundary & "--\r\n"

  let resp = client.runRequest("POST", "/form", multipartBody,
    @[("Content-Type", "multipart/form-data; boundary=" & boundary)])
  assert resp.statusCode == 200
  assert resp.body == "hello alice", "Got: " & resp.body
  echo "PASS: Multipart formField()"

# ============================================================
# Test 58: Typed path params (int constraint)
# ============================================================
block testTypedPathInt:
  let handler = router:
    get "/users/{id:int}":
      respond 200, "user:" & pathParams["id"]
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/users/42")
  assert resp.statusCode == 200
  assert resp.body == "user:42"

  # Non-integer should 404
  resp = client.runRequest("GET", "/users/abc")
  assert resp.statusCode == 404, "Expected 404 for non-int, got " & $resp.statusCode
  echo "PASS: Typed path params (int)"

# ============================================================
# Test 59: Typed path params (uuid constraint)
# ============================================================
block testTypedPathUuid:
  let handler = router:
    get "/items/{id:uuid}":
      respond 200, "item:" & pathParams["id"]
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/items/550e8400-e29b-41d4-a716-446655440000")
  assert resp.statusCode == 200

  # Invalid UUID should 404
  resp = client.runRequest("GET", "/items/not-a-uuid")
  assert resp.statusCode == 404
  echo "PASS: Typed path params (uuid)"

# ============================================================
# Test 60: Optional path segments
# ============================================================
block testOptionalPathSegment:
  let handler = router:
    get "/posts/{format?}":
      let fmt = pathParams.getOrDefault("format", view("html"))
      respond 200, "format:" & fmt
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/posts/json")
  assert resp.statusCode == 200
  assert resp.body == "format:json"

  # Without optional segment
  resp = client.runRequest("GET", "/posts")
  assert resp.statusCode == 200
  assert resp.body == "format:html", "Got: " & resp.body
  echo "PASS: Optional path segments"

# ============================================================
# Test 61: HEAD auto-generation
# ============================================================
block testHeadAutoGen:
  let handler = router:
    get "/resource":
      respond 200, "hello world"
  let client = newTestClient(handler)

  let resp = client.runRequest("HEAD", "/resource")
  assert resp.statusCode == 200
  assert resp.body == "", "HEAD should have empty body, got: " & resp.body
  var foundCL = false
  for (k, v) in resp.headers:
    if k == "Content-Length" and v == "11":
      foundCL = true
  assert foundCL, "Content-Length should be 11 for HEAD"
  echo "PASS: HEAD auto-generation"

# ============================================================
# Test 62: OPTIONS auto-generation
# ============================================================
block testOptionsAutoGen:
  let handler = router:
    get "/res":
      respond 200, "get"
    post "/res":
      respond 200, "post"
    put "/res":
      respond 200, "put"
  let client = newTestClient(handler)

  let resp = client.runRequest("OPTIONS", "/res")
  assert resp.statusCode == 204
  var foundAllow = false
  for (k, v) in resp.headers:
    if k == "Allow":
      foundAllow = true
      assert "GET" in v, "Allow should include GET"
      assert "POST" in v, "Allow should include POST"
      assert "PUT" in v, "Allow should include PUT"
  assert foundAllow, "Allow header not found"
  echo "PASS: OPTIONS auto-generation"

# ============================================================
# Test 63: URL decoding in path params
# ============================================================
block testUrlDecoding:
  let handler = router:
    get "/search/{query}":
      respond 200, pathParams["query"]
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/search/hello%20world")
  assert resp.statusCode == 200
  assert resp.body == "hello world", "Got: " & resp.body
  echo "PASS: URL decoding in path params"

# ============================================================
# Test 64: URL decoding in query params
# ============================================================
block testUrlDecodingQuery:
  let handler = router:
    get "/search":
      respond 200, queryParam("q")
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/search?q=hello%20world%26more")
  assert resp.statusCode == 200
  assert resp.body == "hello world&more", "Got: " & resp.body
  echo "PASS: URL decoding in query params"

# ============================================================
# Test 65: onError handler
# ============================================================
block testOnError:
  let handler = router:
    onError:
      respond 500, "Error: " & errorMessage()

    get "/crash":
      raise newException(ValueError, "boom")
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/crash")
  assert resp.statusCode == 500
  assert resp.body == "Error: boom", "Got: " & resp.body
  echo "PASS: onError handler"

# ============================================================
# Test 66: Named routes and urlFor
# ============================================================
block testNamedRoutes:
  # We need to access the router directly for urlFor
  var routes: seq[RouteEntry]
  var globalMiddlewares: seq[Middleware]
  var beforeMiddlewares: seq[Middleware]
  var afterMiddlewares: seq[Middleware]

  let handler = router:
    get "/users/{id}", name = "user_detail":
      respond 200, "user"

  # Test through raw route matching — urlFor needs a Router object.
  # Build a Router directly to test urlFor.
  let r = Router(
    routes: @[RouteEntry(
      meth: "GET",
      segments: parsePath("/users/{id}"),
      handler: proc(req: HttpRequest, pp: RouteParams,
                    qp: RouteParams): CpsFuture[HttpResponseBuilder] {.closure.} =
        let fut = newCpsFuture[HttpResponseBuilder]()
        fut.complete(newResponse(200, "user"))
        return fut,
      name: "user_detail"
    )]
  )
  let url = r.urlFor("user_detail", {"id": "42"}.toTable)
  assert url == "/users/42", "Got: " & url
  echo "PASS: Named routes and urlFor"

# ============================================================
# Test 67: Route listing
# ============================================================
block testRouteList:
  let r = Router(
    routes: @[
      RouteEntry(meth: "GET", segments: parsePath("/"), handler: nil),
      RouteEntry(meth: "POST", segments: parsePath("/users"), handler: nil),
      RouteEntry(meth: "*", segments: parsePath("/api/*"), handler: nil, name: "api")
    ]
  )
  let listing = r.listRoutes()
  assert "GET\t/" in listing
  assert "POST\t/users" in listing
  assert "ANY\t/api/*" in listing
  assert "[api]" in listing
  echo "PASS: Route listing"

# ============================================================
# Test 68: pathParam[int]("id") typed extraction
# ============================================================
block testPathParamTyped:
  let handler = router:
    get "/items/{id:int}":
      let id = pathParam[int]("id")
      respond 200, "id=" & $(id * 2)
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/items/21")
  assert resp.statusCode == 200
  assert resp.body == "id=42", "Got: " & resp.body
  echo "PASS: pathParam[int] typed extraction"

# ============================================================
# Test 68a: pathParam[int] invalid input returns 400
# ============================================================
block testPathParamTypedError:
  let handler = router:
    get "/items/{id}":
      let id = pathParam[int]("id")
      respond 200, "id=" & $id
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/items/notanint")
  assert resp.statusCode == 400, "Expected 400 for invalid path int, got " & $resp.statusCode
  assert "Invalid path parameter" in resp.body, "Body: " & resp.body
  echo "PASS: pathParam[int] invalid input -> 400"

# ============================================================
# Test 68aa: ergonomic pathInt/queryInt/queryBool helpers
# ============================================================
block testErgonomicTypedHelpers:
  let handler = router:
    get "/calc/{id}":
      let id = pathInt("id")
      let mult = queryInt("m", 2)
      let boost = queryBool("boost", false)
      let resultVal = if boost: (id * mult) + 1 else: id * mult
      respond 200, $resultVal
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/calc/10")
  assert resp.statusCode == 200
  assert resp.body == "20", "Got: " & resp.body

  resp = client.runRequest("GET", "/calc/10?m=3&boost=true")
  assert resp.statusCode == 200
  assert resp.body == "31", "Got: " & resp.body
  echo "PASS: ergonomic typed helper keywords"

# ============================================================
# Test 68b: appState directive + state[T]() helper
# ============================================================
block testAppStateTyped:
  # state[T]() requires `ref object of RootObj` so it can be stored as RootRef.
  type AppState = ref object of RootObj
    prefix: string

  let stateRef = AppState(prefix: "ok")
  let handler = router:
    appState stateRef
    get "/state":
      let st = state[AppState]()
      respond 200, st.prefix
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/state")
  assert resp.statusCode == 200
  assert resp.body == "ok"
  echo "PASS: appState + state[T]()"

# ============================================================
# Test 69: any route
# ============================================================
block testAnyRoute:
  let handler = router:
    any "/catch-all":
      respond 200, req.meth & " caught"
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/catch-all")
  assert resp.statusCode == 200
  assert resp.body == "GET caught"

  resp = client.runRequest("DELETE", "/catch-all")
  assert resp.statusCode == 200
  assert resp.body == "DELETE caught"
  echo "PASS: any route"

# ============================================================
# Test 70: Alpha and alnum path constraints
# ============================================================
block testAlphaAlnumConstraints:
  let handler = router:
    get "/tags/{slug:alpha}":
      respond 200, "tag:" & pathParams["slug"]
    get "/codes/{code:alnum}":
      respond 200, "code:" & pathParams["code"]
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/tags/hello")
  assert resp.statusCode == 200
  assert resp.body == "tag:hello"

  # alpha should reject digits
  resp = client.runRequest("GET", "/tags/abc123")
  assert resp.statusCode == 404

  # alnum accepts letters+digits
  resp = client.runRequest("GET", "/codes/abc123")
  assert resp.statusCode == 200
  assert resp.body == "code:abc123"

  # alnum rejects special chars
  resp = client.runRequest("GET", "/codes/abc-123")
  assert resp.statusCode == 404
  echo "PASS: Alpha and alnum path constraints"

# ============================================================
# Test 71: bodySizeLimitMiddleware via raw HTTP
# ============================================================
block testBodySizeLimitRaw:
  let listener = tcpListen("127.0.0.1", 0)
  let handler = router:
    maxBodySize 50
    post "/data":
      respond 200, "ok"

  # Send request with Content-Length > 50
  let response = runServerClient(listener, handler,
    "POST /data HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\n" & "x".repeat(100))
  assert extractStatusCode(response) == 413, "Expected 413, got " & $extractStatusCode(response)
  listener.close()
  echo "PASS: bodySizeLimitMiddleware via raw HTTP"

# ============================================================
# Test 72: Security headers middleware
# ============================================================
block testSecurityHeaders:
  let handler = router:
    secure
    get "/":
      respond 200, "hi"
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/")
  assert resp.statusCode == 200
  var foundHSTS = false
  var foundXCTO = false
  var foundXFO = false
  for (k, v) in resp.headers:
    if k == "Strict-Transport-Security":
      foundHSTS = true
    if k == "X-Content-Type-Options" and v == "nosniff":
      foundXCTO = true
    if k == "X-Frame-Options" and v == "DENY":
      foundXFO = true
  assert foundHSTS, "HSTS header missing"
  assert foundXCTO, "X-Content-Type-Options missing"
  assert foundXFO, "X-Frame-Options missing"
  echo "PASS: Security headers middleware"

# ============================================================
# Test 73: Request ID middleware
# ============================================================
block testRequestId:
  let handler = router:
    requestId
    get "/":
      respond 200, "hi"
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/")
  assert resp.statusCode == 200
  var foundReqId = false
  for (k, v) in resp.headers:
    if k == "X-Request-ID" and v.len > 0:
      foundReqId = true
  assert foundReqId, "X-Request-ID header missing"
  echo "PASS: Request ID middleware"

# ============================================================
# Test 74: CORS middleware (full config)
# ============================================================
block testCorsFullConfig:
  let handler = router:
    cors:
      origins "https://example.com"
      methods "GET", "POST"
      credentials true
      maxAge 3600

    get "/api":
      respond 200, "data"

    # Explicit OPTIONS route so CORS middleware can handle preflight
    options "/api":
      respond 204, ""
  let client = newTestClient(handler)

  # Preflight
  var resp = client.runRequest("OPTIONS", "/api", "",
    @[("Origin", "https://example.com"),
      ("Access-Control-Request-Method", "POST")])
  assert resp.statusCode == 204
  var foundAllowOrigin = false
  for (k, v) in resp.headers:
    if k == "Access-Control-Allow-Origin" and v == "https://example.com":
      foundAllowOrigin = true
  assert foundAllowOrigin, "Allow-Origin not found"

  # Normal request with matching origin
  resp = client.runRequest("GET", "/api", "",
    @[("Origin", "https://example.com")])
  assert resp.statusCode == 200
  foundAllowOrigin = false
  for (k, v) in resp.headers:
    if k == "Access-Control-Allow-Origin":
      foundAllowOrigin = true
  assert foundAllowOrigin, "CORS origin not added to response"

  # Request from non-allowed origin -> no CORS headers, passes through
  resp = client.runRequest("GET", "/api", "",
    @[("Origin", "https://evil.com")])
  assert resp.statusCode == 200
  echo "PASS: CORS middleware (full config)"

# ============================================================
# Test 75: before hook
# ============================================================
block testBeforeHook:
  let handler = router:
    before:
      if header("x-api-key") != "secret":
        respond 401, "Unauthorized"

    get "/protected":
      respond 200, "secret data"
  let client = newTestClient(handler)

  # Without API key -> 401
  var resp = client.runRequest("GET", "/protected")
  assert resp.statusCode == 401
  assert resp.body == "Unauthorized"

  # With API key -> 200
  resp = client.runRequest("GET", "/protected", "", @[("X-API-Key", "secret")])
  assert resp.statusCode == 200
  assert resp.body == "secret data"
  echo "PASS: before hook"

# ============================================================
# Test 76: after hook
# ============================================================
block testAfterHook:
  let listener = tcpListen("127.0.0.1", 0)
  let handler = router:
    after:
      discard  # just ensure after doesn't break anything

    get "/":
      respond 200, "hello"

  let response = runServerClient(listener, handler,
    "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
  assert extractStatusCode(response) == 200
  assert extractBody(response) == "hello"
  listener.close()
  echo "PASS: after hook"

# ============================================================
# Test 77: Sub-router mounting
# ============================================================
block testSubRouterMount:
  let apiRouter = Router(routes: @[
    RouteEntry(
      meth: "GET",
      segments: parsePath("/users"),
      handler: proc(req: HttpRequest, pp: RouteParams,
                    qp: RouteParams): CpsFuture[HttpResponseBuilder] {.closure.} =
        let fut = newCpsFuture[HttpResponseBuilder]()
        fut.complete(newResponse(200, "api users"))
        return fut
    )
  ])

  var parentRouter = Router()
  mountRouter(parentRouter, "/api", apiRouter)
  let handler = toHandler(parentRouter)
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/api/users")
  assert resp.statusCode == 200
  assert resp.body == "api users", "Got: " & resp.body
  echo "PASS: Sub-router mounting"

# ============================================================
# Test 77b: DSL mount inherits parent middleware
# ============================================================
block testDslMountInheritsMiddleware:
  let child = router:
    get "/users":
      respond 200, "api users"

  let handler = router:
    use proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
      let fut = next(req)
      let outFut = newCpsFuture[HttpResponseBuilder]()
      fut.addCallback(proc() =
        if fut.hasError():
          outFut.fail(fut.getError())
        else:
          var resp = fut.read()
          resp.headers.add ("X-MW", "on")
          outFut.complete(resp)
      )
      outFut
    mount "/api", child

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/api/users")
  assert resp.statusCode == 200
  assert resp.body == "api users"
  assert resp.getResponseHeader("x-mw") == "on"
  echo "PASS: DSL mount inherits middleware"

# ============================================================
# Test 78: Form body parsing (URL-encoded)
# ============================================================
block testFormBodyParsing:
  let handler = router:
    post "/form":
      let name = formParam("name")
      let email = formParam("email", "none")
      respond 200, name & "|" & email
  let client = newTestClient(handler)

  var resp = client.runRequest("POST", "/form", "name=alice&email=a%40b.com",
    @[("Content-Type", "application/x-www-form-urlencoded")])
  assert resp.statusCode == 200
  assert resp.body == "alice|a@b.com", "Got: " & resp.body

  # Missing email -> default
  resp = client.runRequest("POST", "/form", "name=bob")
  assert resp.statusCode == 200
  assert resp.body == "bob|none"
  echo "PASS: Form body parsing (URL-encoded)"

# ============================================================
# Test 79: TestClient assertion helpers
# ============================================================
block testClientAssertions:
  let handler = router:
    get "/":
      json 200, """{"ok":true}"""
  let client = newTestClient(handler)

  let resp = client.runRequest("GET", "/")
  resp.assertStatus(200)
  resp.assertBodyContains("ok")
  resp.assertHeader("Content-Type", "application/json")
  resp.assertJsonBody(%*{"ok": true})
  echo "PASS: TestClient assertion helpers"

# ============================================================
# Test 80: Multiple uploads
# ============================================================
block testMultipleUploads:
  let handler = router:
    post "/multi":
      let files = uploads("file")
      respond 200, $files.len & " files"
  let client = newTestClient(handler)

  let boundary = "----Multi789"
  let multipartBody = "--" & boundary & "\r\n" &
    "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n" &
    "Content-Type: text/plain\r\n\r\n" &
    "file1\r\n" &
    "--" & boundary & "\r\n" &
    "Content-Disposition: form-data; name=\"file\"; filename=\"b.txt\"\r\n" &
    "Content-Type: text/plain\r\n\r\n" &
    "file2\r\n" &
    "--" & boundary & "--\r\n"

  let resp = client.runRequest("POST", "/multi", multipartBody,
    @[("Content-Type", "multipart/form-data; boundary=" & boundary)])
  assert resp.statusCode == 200
  assert resp.body == "2 files", "Got: " & resp.body
  echo "PASS: Multiple uploads"

# ========================================================
# Tests 81-86: Template Engine, Streaming, OpenAPI
# ========================================================

echo ""
echo "--- Tests 81-86: Template Engine, Streaming, OpenAPI ---"

# Test 81: Template engine hook with render keyword
block testTemplateRenderer:
  # Define a simple template renderer
  let myRenderer: TemplateRenderer = proc(name: string, vars: JsonNode): string =
    if name == "hello.html":
      let userName = if vars.hasKey("user"): vars["user"].getStr() else: "World"
      return "<h1>Hello, " & userName & "!</h1>"
    elif name == "page.html":
      return "<html><body>Page content</body></html>"
    else:
      return "<p>Unknown template: " & name & "</p>"

  setTemplateRenderer(myRenderer)

  let handler = router:
    renderer myRenderer
    get "/hello":
      render "hello.html"
    get "/greet/{name}":
      let userName = pathParams["name"]
      render "hello.html", %*{"user": userName}
    get "/page":
      render "page.html"

  let client = newTestClient(handler)

  let resp1 = client.runRequest("GET", "/hello")
  assert resp1.statusCode == 200
  assert resp1.body == "<h1>Hello, World!</h1>", "Got: " & resp1.body
  assert resp1.getResponseHeader("content-type").contains("text/html")

  let resp2 = client.runRequest("GET", "/greet/Alice")
  assert resp2.statusCode == 200
  assert resp2.body == "<h1>Hello, Alice!</h1>", "Got: " & resp2.body

  let resp3 = client.runRequest("GET", "/page")
  assert resp3.statusCode == 200
  assert resp3.body == "<html><body>Page content</body></html>"

  # Reset renderer
  setTemplateRenderer(nil)
  echo "PASS: Template engine render keyword"

# Test 82: Template engine with headers
block testTemplateWithHeaders:
  let myRenderer: TemplateRenderer = proc(name: string, vars: JsonNode): string =
    return "<p>Rendered</p>"

  let handler = router:
    renderer myRenderer
    get "/with-cookie":
      setCookie "session", "abc123"
      render "test.html"

  setTemplateRenderer(myRenderer)
  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/with-cookie")
  assert resp.statusCode == 200
  assert resp.body == "<p>Rendered</p>"
  assert resp.getResponseHeader("set-cookie").contains("session=abc123"), "Got: " & resp.getResponseHeader("set-cookie")
  setTemplateRenderer(nil)
  echo "PASS: Template engine with headers"

# Test 83: Chunked streaming response (via raw TCP)
block testChunkedStreaming:
  let handler = router:
    stream "/stream":
      await sendChunk("Hello ")
      await sendChunk("World")

  let listener = tcpListen("127.0.0.1", 0)
  let port = getListenerPort(listener)
  let config = HttpServerConfig()

  proc serverTask(l: TcpListener, cfg: HttpServerConfig,
                  h: HttpHandler): CpsVoidFuture {.cps.} =
    let client = await l.accept()
    await handleHttp1Connection(client.AsyncStream, cfg, h)

  discard serverTask(listener, config, handler)

  proc clientTask(p: int): CpsFuture[string] {.cps.} =
    let conn = await tcpConnect("127.0.0.1", p)
    let stream = conn.AsyncStream
    await stream.write("GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    # Read the full chunked response by reading until connection closes
    var data = ""
    while true:
      let chunk: string = await stream.read(4096)
      if chunk.len == 0:
        break
      data &= chunk
    stream.close()
    return data

  let cf = clientTask(port)
  let loop = getEventLoop()
  for i in 0..200:
    loop.tick()
    if cf.finished:
      break

  assert cf.finished, "Client task did not complete"
  let rawResp = cf.read()
  # Verify response has chunked encoding
  assert rawResp.contains("Transfer-Encoding: chunked"), "Expected chunked encoding in: " & rawResp
  assert rawResp.contains("200 OK"), "Expected 200 OK in: " & rawResp
  # Verify we got the chunk data (the raw response will have hex sizes + data)
  assert rawResp.contains("Hello "), "Expected 'Hello ' in response"
  assert rawResp.contains("World"), "Expected 'World' in response"
  # Verify terminal chunk
  assert rawResp.contains("\r\n0\r\n"), "Expected terminal chunk"

  listener.close()
  echo "PASS: Chunked streaming response"

# Test 84: OpenAPI spec generation
block testOpenApiSpec:
  let handler = router:
    openapi:
      title "Test API"
      version "2.0.0"
      description "A test API"
    get "/users":
      summary "List all users"
      tag "users"
      respond 200, "[]"
    get "/users/{id:int}":
      summary "Get user by ID"
      tag "users"
      respond 200, "user"
    post "/users":
      summary "Create a user"
      tag "users"
      respond 201, "created"
    delete "/users/{id:int}":
      summary "Delete user"
      tag "users"
      deprecated
      respond 200, "deleted"

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/openapi.json")
  assert resp.statusCode == 200
  assert resp.getResponseHeader("content-type") == "application/json"

  # Parse the JSON spec
  let spec = parseJson(resp.body.toString())
  assert spec["openapi"].getStr() == "3.0.3"
  assert spec["info"]["title"].getStr() == "Test API"
  assert spec["info"]["version"].getStr() == "2.0.0"
  assert spec["info"]["description"].getStr() == "A test API"

  # Check paths exist
  assert spec["paths"].hasKey("/users")
  assert spec["paths"].hasKey("/users/{id}")

  # Check GET /users operation
  let getUsersOp = spec["paths"]["/users"]["get"]
  assert getUsersOp["summary"].getStr() == "List all users"
  assert getUsersOp["tags"][0].getStr() == "users"

  # Check GET /users/{id} with path param
  let getUserOp = spec["paths"]["/users/{id}"]["get"]
  assert getUserOp["summary"].getStr() == "Get user by ID"
  let params = getUserOp["parameters"]
  assert params.len == 1
  assert params[0]["name"].getStr() == "id"
  assert params[0]["in"].getStr() == "path"
  assert params[0]["schema"]["type"].getStr() == "integer"

  # Check DELETE /users/{id} is deprecated
  let deleteOp = spec["paths"]["/users/{id}"]["delete"]
  assert deleteOp["summary"].getStr() == "Delete user"
  assert deleteOp["deprecated"].getBool() == true

  echo "PASS: OpenAPI spec generation"

# Test 85: OpenAPI annotations are stripped from handler body
block testOpenApiAnnotationsStripped:
  # Ensure summary/tag/deprecated don't interfere with handler execution
  let handler = router:
    openapi:
      title "Annotation Test"
      version "1.0.0"
    get "/test":
      summary "Test endpoint"
      tag "testing"
      description "This is a test"
      respond 200, "it works"

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/test")
  assert resp.statusCode == 200
  assert resp.body == "it works", "Got: " & resp.body
  echo "PASS: OpenAPI annotations stripped from handler body"

# Test 86: OpenAPI with route without annotations
block testOpenApiNoAnnotations:
  let handler = router:
    openapi:
      title "Minimal"
      version "0.1.0"
    get "/plain":
      respond 200, "hello"
    post "/submit":
      respond 201, "ok"

  let client = newTestClient(handler)
  let spec = parseJson(client.runRequest("GET", "/openapi.json").body.toString())
  assert spec["paths"].hasKey("/plain")
  assert spec["paths"]["/plain"].hasKey("get")
  assert spec["paths"].hasKey("/submit")
  assert spec["paths"]["/submit"].hasKey("post")
  # Verify routes still work
  assert client.runRequest("GET", "/plain").body == "hello"
  assert client.runRequest("POST", "/submit").body == "ok"
  echo "PASS: OpenAPI with unannotated routes"

# ============================================================
# Test 87: rateLimit DSL keyword compiles and limits requests
# ============================================================
block testRateLimitDsl:
  let handler = router:
    rateLimit 1, 60
    get "/":
      respond 200, "ok"
  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/")
  assert resp.statusCode == 200
  resp = client.runRequest("GET", "/")
  assert resp.statusCode == 429
  echo "PASS: rateLimit DSL keyword"

# ============================================================
# Test 88: top-level middleware should not be duplicated
# ============================================================
block testRootMiddlewareNotDuplicated:
  var hits = 0
  let countMw: Middleware = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.closure.} =
    inc hits
    return next(req)

  let handler = router:
    use countMw
    get "/":
      respond 200, "ok"

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/")
  assert resp.statusCode == 200
  assert hits == 1
  echo "PASS: top-level middleware not duplicated"

# ============================================================
# Test 89: healthCheck respects group prefix and middleware
# ============================================================
block testHealthCheckPrefixAndMiddleware:
  let handler = router:
    requestId
    group "/api":
      healthCheck "/health"

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/api/health")
  assert resp.statusCode == 200
  assert resp.body == "OK"
  assert resp.getResponseHeader("X-Request-ID").len > 0
  echo "PASS: healthCheck prefix + middleware inheritance"

# ============================================================
# Test 90: CORS wildcard + credentials reflects origin
# ============================================================
block testCorsWildcardCredentials:
  let handler = router:
    cors:
      origins "*"
      methods "GET", "POST"
      credentials true
      maxAge 60
    get "/api":
      respond 200, "ok"
    options "/api":
      respond 204, ""

  let client = newTestClient(handler)

  var resp = client.runRequest("OPTIONS", "/api", "",
    @[("Origin", "https://client.example"),
      ("Access-Control-Request-Method", "GET")])
  assert resp.statusCode == 204
  assert resp.getResponseHeader("Access-Control-Allow-Origin") == "https://client.example"
  assert resp.getResponseHeader("Access-Control-Allow-Credentials") == "true"
  assert resp.getResponseHeader("Vary") == "Origin"

  resp = client.runRequest("GET", "/api", "", @[("Origin", "https://client.example")])
  assert resp.statusCode == 200
  assert resp.getResponseHeader("Access-Control-Allow-Origin") == "https://client.example"
  assert resp.getResponseHeader("Access-Control-Allow-Credentials") == "true"
  assert resp.getResponseHeader("Vary") == "Origin"
  echo "PASS: CORS wildcard + credentials origin reflection"

# ============================================================
# Test 91: DSL internal names do not collide with user variables
# ============================================================
block testDslNameHygiene:
  let handler = router:
    get "/":
      let dslHeaders = "h"
      let dslFormParsed = "f"
      let dslJsonParsed = "j"
      let sseWriter = "s"
      let wsConn = "w"
      let streamWriter = "t"
      respond 200, dslHeaders & dslFormParsed & dslJsonParsed & sseWriter & wsConn & streamWriter

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/")
  assert resp.statusCode == 200
  assert resp.body == "hfjswt"
  echo "PASS: DSL internal name hygiene"

# ============================================================
# Test 92: mount respects enclosing group prefix
# ============================================================
block testMountRespectsGroupPrefix:
  let child = router:
    get "/ping":
      respond 200, "pong"

  let handler = router:
    group "/api":
      mount "/v1", child

  let client = newTestClient(handler)
  var resp = client.runRequest("GET", "/api/v1/ping")
  assert resp.statusCode == 200
  assert resp.body == "pong"
  resp = client.runRequest("GET", "/v1/ping")
  assert resp.statusCode == 404
  echo "PASS: mount respects group prefix"

# ============================================================
# Test 93: route method list normalizes method names
# ============================================================
block testRouteMethodNormalization:
  let handler = router:
    route ["get", "post"], "/multi":
      respond 200, "ok"

  let client = newTestClient(handler)
  var resp = client.runRequest("GET", "/multi")
  assert resp.statusCode == 200
  resp = client.runRequest("POST", "/multi")
  assert resp.statusCode == 200
  echo "PASS: route method list normalization"

# ============================================================
# Test 94: renderer is isolated per router
# ============================================================
block testRendererIsolation:
  proc renderA(name: string, vars: JsonNode): string = "A:" & name
  proc renderB(name: string, vars: JsonNode): string = "B:" & name

  let handlerA = router:
    renderer renderA
    get "/":
      render "home"

  let handlerB = router:
    renderer renderB
    get "/":
      render "home"

  let clientA = newTestClient(handlerA)
  let clientB = newTestClient(handlerB)
  let a1 = clientA.runRequest("GET", "/")
  let b1 = clientB.runRequest("GET", "/")
  let a2 = clientA.runRequest("GET", "/")
  assert a1.body == "A:home"
  assert b1.body == "B:home"
  assert a2.body == "A:home"
  echo "PASS: renderer is router-scoped"

# ============================================================
# Test 95: OpenAPI route inherits global middleware by default
# ============================================================
block testOpenApiDefaultMiddleware:
  let handler = router:
    requestId
    openapi:
      title "Spec"
      version "1.0.0"
    get "/ok":
      respond 200, "ok"

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/openapi.json")
  assert resp.statusCode == 200
  assert resp.getResponseHeader("X-Request-ID").len > 0
  echo "PASS: OpenAPI route inherits global middleware"

# ============================================================
# Test 96: OpenAPI can be explicitly public
# ============================================================
block testOpenApiPublic:
  let handler = router:
    requestId
    openapi:
      title "Public"
      version "1.0.0"
      public true
    get "/ok":
      respond 200, "ok"

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/openapi.json")
  assert resp.statusCode == 200
  assert resp.getResponseHeader("X-Request-ID").len == 0
  echo "PASS: OpenAPI public option"

# ============================================================
# Test 97: OpenAPI public bypasses before/after hooks
# ============================================================
block testOpenApiPublicBypassesHooks:
  var beforeHits = 0
  var afterHits = 0

  let handler = router:
    before:
      inc beforeHits
      respond 401, "blocked"
    after:
      inc afterHits
    openapi:
      title "Public"
      version "1.0.0"
      public true
    get "/ok":
      respond 200, "ok"

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/openapi.json")
  assert resp.statusCode == 200
  assert beforeHits == 0
  assert afterHits == 0
  echo "PASS: OpenAPI public bypasses before/after hooks"

# ============================================================
# Test 98: trailing slash redirect uses middleware chain
# ============================================================
block testTrailingSlashRedirectUsesMiddleware:
  let handler = router:
    requestId
    secure
    trailingSlash redirect
    get "/about":
      respond 200, "about"

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/about/")
  assert resp.statusCode == 301
  assert resp.getResponseHeader("X-Request-ID").len > 0
  assert resp.getResponseHeader("X-Content-Type-Options") == "nosniff"
  echo "PASS: trailing slash redirect uses middleware chain"

# ============================================================
# Test 99: fallback responses run global middleware
# ============================================================
block testFallbackGlobalMiddleware:
  let handler = router:
    requestId
    secure
    get "/ok":
      respond 200, "ok"

  let client = newTestClient(handler)

  var resp = client.runRequest("GET", "/missing")
  assert resp.statusCode == 404
  assert resp.getResponseHeader("X-Request-ID").len > 0
  assert resp.getResponseHeader("X-Content-Type-Options") == "nosniff"

  resp = client.runRequest("OPTIONS", "/ok")
  assert resp.statusCode == 204
  assert resp.getResponseHeader("X-Request-ID").len > 0
  assert resp.getResponseHeader("X-Content-Type-Options") == "nosniff"
  echo "PASS: fallback responses run global middleware"

# ============================================================
# Test 100: notFound exceptions are handled by onError
# ============================================================
block testNotFoundErrorHandledByOnError:
  let handler = router:
    notFound:
      raise newException(ValueError, "boom from notFound")
    onError:
      respond 500, "handled: " & errorMessage()

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/missing")
  assert resp.statusCode == 500
  assert resp.body == "handled: boom from notFound"
  echo "PASS: notFound exceptions go through onError"

# ============================================================
# Test 101: state[T]() type mismatch returns catchable error
# ============================================================
block testStateTypeMismatchIsCatchable:
  type
    GoodState = ref object of RootObj
      count: int
    OtherState = ref object of RootObj
      name: string

  let handler = router:
    appState GoodState(count: 1)
    get "/":
      let s = state[OtherState]()
      respond 200, s.name
    onError:
      respond 500, errorMessage()

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/")
  assert resp.statusCode == 500
  assert "type mismatch" in resp.body
  echo "PASS: state[T]() mismatch is catchable"

# ============================================================
# Test 102: routerObj macro returns Router for composition/introspection
# ============================================================
block testRouterObj:
  let r = routerObj:
    get "/":
      respond 200, "ok"

  let listing = r.listRoutes()
  assert "GET\t/" in listing

  let client = newTestClient(toHandler(r))
  let resp = client.runRequest("GET", "/")
  assert resp.statusCode == 200
  assert resp.body == "ok"
  echo "PASS: routerObj returns Router"

# ============================================================
# Test 103: const/static route paths are accepted
# ============================================================
block testConstRoutePaths:
  const userPath = "/const/users/{id:int}"

  let handler = router:
    get userPath:
      respond 200, "id=" & pathParams["id"]

  let client = newTestClient(handler)
  let resp = client.runRequest("GET", "/const/users/42")
  assert resp.statusCode == 200
  assert resp.body == "id=42"
  echo "PASS: const route path support"

# ============================================================
# Test 104: trusted proxy forwarding is opt-in
# ============================================================
block testTrustedProxyForwarding:
  var req = newOwnedRequest("", "", @[
      ("x-forwarded-for", "203.0.113.7, 10.1.2.3"),
      ("x-real-ip", "198.51.100.9")
    ])
  req.remoteAddr = "10.1.2.3"
  req.context = newTable[string, string]()
  req.context["remote_addr"] = "10.1.2.3"

  # Untrusted by default: use socket peer address.
  assert extractClientIp(req) == "10.1.2.3"

  # Trusted proxy context allows forwarded source extraction.
  req.context["trusted_proxy"] = "1"
  assert extractClientIp(req) == "203.0.113.7"

  # CIDR trust helper enforces allowed proxy network.
  assert isTrustedProxyAddress("10.1.2.3", @["10.0.0.0/8"])
  assert not isTrustedProxyAddress("198.51.100.9", @["10.0.0.0/8"])
  echo "PASS: trusted proxy forwarding is opt-in"

# ============================================================
# Test 105: router DSL rejects unsupported lifecycle hooks
# ============================================================
static:
  doAssert not compiles(
    block:
      let hLocal = router:
        onStart:
          discard
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        onShutdown:
          discard
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        rateLimit 1
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        get 123:
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        route ["FETCH"], "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let p = "/api"
      let hLocal = router:
        group p:
          get "/":
            respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let p = "/events"
      let hLocal = router:
        sse p:
          discard
  )
  doAssert not compiles(
    block:
      let p = "/ws"
      let hLocal = router:
        ws p:
          discard
  )
  doAssert not compiles(
    block:
      let p = "/assets"
      let hLocal = router:
        serveStatic p, "."
  )
  doAssert not compiles(
    block:
      let p = "/stream"
      let hLocal = router:
        stream p:
          discard
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        group "/api":
          notFound:
            respond 404, "nope"
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        group "/api":
          onError:
            respond 500, "err"
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        cors:
          originz "*"
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        cors:
          credentials
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        secure:
          frameOption "DENY"
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        secure:
          noSniff
        get "/":
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        group "/api":
          openapi:
            title "Bad"
        get "/":
          respond 200, "ok"
  )
echo "PASS: router lifecycle hook rejection"

# ============================================================
# Test 106: compile-time route pattern validation
# ============================================================
static:
  doAssert compiles(
    block:
      const constPath = "/compile/users/{id:int}"
      let hLocal = router:
        get constPath:
          respond 200, "ok"
  )
  doAssert compiles(
    block:
      template mkPath(path: static[string]): string =
        path
      let hLocal = router:
        get mkPath("/compile/static"):
          respond 200, "ok"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        get "/bad/{id:date}":
          respond 200, "nope"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        get "/bad/{id?}/tail":
          respond 200, "nope"
  )
  doAssert not compiles(
    block:
      let hLocal = router:
        get "/bad/*/tail":
          respond 200, "nope"
  )
echo "PASS: compile-time route pattern validation"

block testHookResults:
  var order: string
  var captured: proc(): string {.closure.}
  var gate: CpsVoidFuture
  let handler = router:
    before:
      order.add 'b'
      if header("X-Mode") == "stop": respond 409, "stopped"
    after:
      order.add 'a'
      if statusCode == 201: pass()
      let value = responseBody.toString()
      captured = proc(): string = responseHeaders[0][1] & value
      if header("X-Mode") == "replace":
        respond 202, responseBody, responseHeaders
    get "/teams/{team}/notes/{v}":
      order.add 'f'
      if gate != nil: await gate
      respond 201, "first"
    get "/teams/{team}/notes/{v}":
      order.add 's'
      respond 200, pathParams["team"] & "/" & pathParams["v"],
        ("X-Note", queryParams["note"].toString())

  let previous = localFutureDefaultEnabled()
  for local in [true, false]:
    setLocalFutureDefault(local)
    for suspended in [false, true]:
      for mode in ["stop", "replace", "keep"]:
        order.setLen(0)
        captured = nil
        gate = if suspended: newCpsVoidFuture() else: nil
        block:
          let response = handler(newOwnedRequest("GET",
            "/teams/lab/notes/a%20b?note=blue+sky", @[("X-Mode", mode)]))
          if suspended:
            doAssert response.finished == (mode == "stop")
            gate.complete()
          let answer = response.read()
          if mode == "stop":
            doAssert order == "b" and answer.statusCode == 409
            doAssert captured == nil
          else:
            doAssert order == "bfabsa"
            doAssert answer.statusCode == (if mode == "replace": 202 else: 200)
            doAssert answer.body == "lab/a b"
            doAssert answer.headers == @[("X-Note", "blue sky")]
        if mode != "stop": doAssert captured() == "blue skylab/a b"
  gate = nil
  captured = nil
  setLocalFutureDefault(previous)
  echo "PASS: middleware preserves delayed passes, overrides and captured fields"

block testSingleHeaderLiteral:
  let handler = router:
    get "/literal":
      respond 200, "ok", ("X-Mode", "literal")
    get "/sequence":
      setCookie "theme", "dark"
      respond 201, "added", @[("X-Mode", "sequence")]
  let literal = handler(newOwnedRequest("GET", "/literal")).read()
  doAssert literal.headers == @[("X-Mode", "literal")]
  let response = handler(newOwnedRequest("GET", "/sequence")).read()
  doAssert response.headers.len == 2 and response.headers[0][0] == "Set-Cookie"
  doAssert response.headers[1] == ("X-Mode", "sequence")
  echo "PASS: a header pair and an additional header sequence retain their values"

block testInlineHeaderValues:
  var order = ""
  var current = "a"
  proc field(key: string): string =
    order.add(key)
    if current == "raise" and key == "B":
      raise newException(ValueError, "field failed")
    current & key
  let app = router:
    get "/fields":
      respond 201, "body", @[("X-Same", field("A")), ("X-Same", field("B")),
                              ("X-Last", field("C"))]
  let req = newOwnedRequest("GET", "/fields")
  let saved = app(req)
  doAssert order == "ABC"
  current = "raise"
  let failure = app(req)
  doAssert failure.finished and order == "ABCAB"
  doAssert not failure.hasError and failure.read().statusCode == 500
  current = "b"
  let next = app(req)
  doAssert order == "ABCABABC"
  doAssert next.read().headers == @[("X-Same", "bA"), ("X-Same", "bB"), ("X-Last", "bC")]
  doAssert saved.read().headers == @[("X-Same", "aA"), ("X-Same", "aB"), ("X-Last", "aC")]
  echo "PASS: reply fields evaluate in order and survive a failed later reply"

block testRouterInitialization:
  var constructions = 0
  proc configuredPath(): string =
    when nimvm: "/during-compilation"
    else:
      inc constructions
      "/configured-" & $constructions

  proc configured(): HttpHandler =
    router:
      group "/v2":
        get configuredPath(): respond 200, "ok"
      route ["GET", "POST"], configuredPath(): respond 201, "created"

  let first = configured()
  let second = configured()
  doAssert constructions == 4
  doAssert first(newOwnedRequest("GET", "/v2/configured-1")).read().statusCode == 200
  doAssert first(newOwnedRequest("POST", "/configured-2")).read().statusCode == 201
  doAssert first(newOwnedRequest("GET", "/configured-2")).read().statusCode == 201
  doAssert second(newOwnedRequest("GET", "/v2/configured-1")).read().statusCode == 404
  doAssert second(newOwnedRequest("GET", "/v2/configured-3")).read().statusCode == 200
  doAssert constructions == 4

  proc editable(): Router =
    routerObj:
      get "/cat/{id:int}": respond 200, pathParams["id"]
  let left = editable()
  let right = editable()
  let handler = left.toHandler()
  left.routes[0].segments[0].value[0] = 'b'
  left.routes[0].segments[1].paramType = "alpha"
  doAssert handler(newOwnedRequest("GET", "/bat/name")).read().body == "name"
  doAssert handler(newOwnedRequest("GET", "/cat/17")).read().statusCode == 404
  doAssert right.toHandler()(newOwnedRequest("GET", "/cat/17")).read().body == "17"
  echo "PASS: path setup expressions and independent editable route tables"

block testOrderedRouteSelection:
  var gate = newCpsVoidFuture()
  let routes = router:
    get "/docs/{page:int}":
      await gate
      pass()
    get "/docs/{chapter:alpha}": respond 200, pathParams["chapter"]
    get "/docs/{name?}": respond 201, pathParams.getOrDefault("name", view("index"))
    get "/docs/*": respond 202, "wildcard"
    get "/docs/late/part": respond 203, "late"
    get "/search/one": respond 200, "one"
    get "/search/two": respond 200, "two"
    get "/search/three": respond 200, "three"
    get "/search/four": respond 200, "four"
    get "/search/five": respond 200, "five"
    get "/search/six": respond 200, "six"
    get "/search/seven": respond 200, "seven"
  let pending = routes(newOwnedRequest("GET", "/docs/%31%32?q=test"))
  doAssert not pending.finished
  doAssert routes(newOwnedRequest("GET", "/docs")).read().body == "index"
  doAssert routes(newOwnedRequest("GET", "/docs/%61")).read().statusCode == 200
  doAssert routes(newOwnedRequest("GET", "/docs/late/part")).read().statusCode == 202
  doAssert routes(newOwnedRequest("GET", "/search/%73even")).read().body == "seven"
  doAssert routes(newOwnedRequest("GET", "/search/s")).read().statusCode == 404
  gate.complete()
  doAssert pending.read().statusCode == 201 and pending.read().body == "12"
  echo "PASS: typed captures, optional tails, wildcard order and delayed pass"

block testCompiledHandler:
  var calls: int
  var gate = completedVoidFuture()
  proc action(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.cps.} =
    inc calls
    await gate
    return newResponse(200, req.getHeader("X-Ref"))

  let handler = compiledHandler(action)
  let request = newOwnedRequest("GET", "/", @[("X-Ref", "one")])
  var response: HttpResponseBuilder
  let ready = pollHttpHandler(handler, request, response)
  when declared(tryPollCpsCall):
    doAssert ready == nil
  else:
    if ready != nil: response = ready.read()
  doAssert response.body == "one"
  let first = handler(request)
  let second = handler(request)
  doAssert first != nil and second != nil and first != second
  gate = newCpsVoidFuture()
  let waiting = pollHttpHandler(handler, request, response)
  doAssert waiting != nil and not waiting.finished
  gate.complete()
  doAssert waiting.read().body == "one" and calls == 4
  echo "PASS: standalone CPS handlers expose futures to ordinary callers"

block testNestedNamedMiddleware:
  var order: string
  var saved: HttpHandler
  var delayed: CpsVoidFuture
  var deferred = false

  proc outer(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.cps.} =
    order.add 'O'
    saved = next
    var reply = await next(req)
    order.add 'o'
    reply.headers.add ("Outer", "yes")
    return reply

  proc inner(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.cps.} =
    order.add 'I'
    if deferred: await delayed
    var reply = await next(req)
    order.add 'i'
    reply.headers.add ("Inner", "yes")
    return reply

  let h = router:
    before:
      order.add 'B'
    after:
      order.add 'A'
    use outer
    use inner
    get "/find/{term}":
      order.add 'R'
      respond 200, pathParams["term"]

  let first = newOwnedRequest("GET", "/find/original")
  let second = newOwnedRequest("GET", "/find/second")
  var value: HttpResponseBuilder
  let immediate = pollHttpHandler(h, first, value)
  when declared(cpsAwaitVia) and declared(tryPollCpsCall):
    doAssert immediate == nil
  else:
    if immediate != nil: value = immediate.read()
  doAssert value.body == "original" and order == "BOIRAio"
  doAssert value.headers == @[("Inner", "yes"), ("Outer", "yes")]
  let held = saved
  delayed = newCpsVoidFuture()
  deferred = true
  let later = h(second)
  doAssert not later.finished and order == "BOIRAioBOI"
  deferred = false
  let a = held(second)
  let b = held(second)
  doAssert a != nil and b != nil and a != b
  doAssert a.read().body == "original" and b.read().headers == @[("Inner", "yes")]
  delayed.complete()
  doAssert later.read().body == "second" and later.read().headers == value.headers
  doAssert order == "BOIRAioBOIIRAiIRAiRAio"
  saved = nil
  echo "PASS: named middleware preserves hook order, saved callbacks and pending results"

block testNextCapturesAcrossBufferReuse:
  var saved: seq[HttpHandler]
  var pending: CpsFuture[HttpResponseBuilder]
  var gate: CpsVoidFuture
  var mode = 0
  let fresh = newOwnedRequest("GET", "/other")
  proc retain(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.cps.} =
    if mode == 1:
      saved.add next
    elif mode == 2:
      pending = next(fresh)
      return newResponse(202, "later")
    elif mode == 3:
      let first = await next(req)
      var second = await next(req)
      second.headers.add ("Previous", first.body.toString())
      return second
    return await next(req)
  let app = router:
    use retain
    get "/find/{group}/{key}/{id}":
      if mode == 2: await gate
      respond 200, pathParams["group"].toString() & ":" &
        pathParams["id"].toString() & ":" & queryParams.getOrDefault("q").toString()

  proc run(h: HttpHandler, target: string): HttpResponseBuilder =
    var raw = target
    raw[0] = '/'
    var req = HttpRequest(meth: view("GET"), path: view(raw))
    req.retainReplyInput(req.path)
    let reply = pollHttpHandler(h, req, result)
    when declared(cpsAwaitVia) and declared(tryPollCpsCall):
      doAssert reply == nil
    else:
      if reply != nil: result = reply.read()
    # The next read may overwrite the previous target immediately.
    for i in 0 ..< raw.len: raw[i] = 'x'

  mode = 1
  doAssert run(app, "/find/a/k/one?q=initial").body == "a:one:initial"
  doAssert run(app, "/find/b+two/k/2?q=x%20y").body == "b two:2:x y"
  mode = 2
  gate = newCpsVoidFuture()
  doAssert run(app, "/find/c/k/3?q=hold").statusCode == 202
  doAssert not pending.finished
  mode = 0
  for i in 0 ..< 20:
    doAssert run(app, "/find/d/key/4?q=another").body == "d:4:another"
  gate.complete()
  doAssert pending.read().body == "c:3:hold"
  doAssert saved[0](fresh).read().body == "a:one:initial"
  doAssert saved[1](fresh).read().body == "b two:2:x y"
  mode = 3
  doAssert ("Previous", "d:4:new") in run(app, "/find/d/key/4?q=new").headers
  saved.setLen(0)
  echo "PASS: next retains its captures across reuse, repeated calls and suspension"

block testClosedMethodFallback:
  var events: string
  var gate: CpsVoidFuture
  let app = router:
    head "/data/{id:int}":
      events.add 'h'
      await gate
      pass()
    route ["POST", "GET", "POST", "PUT"], "/data/{id:int}":
      events.add 'r'
      respond 200, pathParams["id"]
    any "/next/{id}":
      events.add 'm'
      pass()
    get "/next/{id}":
      events.add 'g'
      respond 200, "ok"
    get "/read/{id:int}":
      events.add 'i'
      respond 200, header("X-Ref")
  proc getReply(h: HttpHandler, verb, target: string): HttpResponseBuilder =
    h(newOwnedRequest(verb, target, @[("X-Ref","sample")])).read()

  let listed = getReply(app, "OPTIONS", "/data/%34%32")
  doAssert listed.statusCode == 204 and ("Allow","HEAD, POST, GET, PUT") in listed.headers
  let bad = getReply(app, "PATCH", "/data/42")
  doAssert bad.statusCode == 405 and ("Allow","HEAD, POST, GET, PUT, OPTIONS") in bad.headers
  doAssert getReply(app, "DELETE", "/data/bad").statusCode == 404
  let missing = getReply(app, "HEAD", "/missing")
  doAssert missing.statusCode == 404 and missing.body.len == 0
  doAssert events.len == 0
  gate = newCpsVoidFuture()
  let delayed = app(newOwnedRequest("HEAD", "/data/012"))
  doAssert events == "h" and not delayed.finished
  gate.complete()
  let passed = delayed.read()
  doAssert events == "hr" and passed.body.len == 0
  doAssert ("Content-Length", "3") in passed.headers
  let reused = getReply(app, "HEAD", "/next/1")
  doAssert events == "hrmg" and ("Content-Length","2") in reused.headers
  let implicit = getReply(app, "HEAD", "/read/1")
  doAssert events == "hrmgi" and ("Content-Length","6") in implicit.headers

  let mutable = routerObj:
    get "/custom": respond 200, "ok"
  for verb in ["MOVE", "GET", "MOVE", "X-Label"]:
    var other = mutable.routes[0]
    other.meth = verb
    mutable.routes.add other
  let custom = getReply(mutable.toHandler(), "OPTIONS", "/custom")
  doAssert ("Allow", "GET, MOVE, X-Label, HEAD") in custom.headers
  echo "PASS: method fallback preserves order, implicit HEAD and delayed pass"

block testResponseConstructors:
  type
    Fields = seq[(string, string)]
    TextBuilder = proc(code: int, data: sink string,
                       fields: Fields): HttpResponseBuilder {.nimcall.}
    ViewBuilder = proc(code: int, data: ByteView,
                       fields: Fields): HttpResponseBuilder {.nimcall.}
  let textBuilder: TextBuilder = newResponse
  let viewBuilder: ViewBuilder = newResponse
  var fields = @[("X-Key", "initial" & $42)]
  let input = "hello"
  let a = textBuilder(201, input, fields)
  let b = viewBuilder(202, view(input), fields)
  var c = newResponse(203, input, fields)
  var d = newResponse(204, view(input), fields)
  fields[0][1].add " mutation"
  c.headers[0][1].add " text"
  d.headers[0][1].add " view"
  doAssert a.headers[0][1] == "initial42" and b.headers == a.headers
  doAssert c.headers[0][1] == "initial42 text" and d.headers[0][1] == "initial42 view"
  doAssert a.body == input and b.body == input and fields[0][1] == "initial42 mutation"
  const fixed = @[("Vary", "Accept")]
  var literal = newResponse(200, headers = fixed)
  literal.headers[0][1].add "-Encoding"
  doAssert fixed[0][1] == "Accept"
  echo "PASS: constructor procedure types, caller-owned headers and static values"

block testPublishedMiddlewareResult:
  var released: CpsVoidFuture
  var saved: CpsFuture[HttpResponseBuilder]
  proc remember(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    saved = next(req)
    saved
  let nested = router:
    get "/data/{id}":
      await released
      respond 200, pathParams["id"]
  let outer = router:
    get "/data/{id}":
      saved = nested(req)
      await released
      respond 200, pathParams["id"]
  let wrapped = router:
    use remember
    get "/data/{id}":
      await released
      respond 200, pathParams["id"]
  var held: HttpResponseBuilder
  let observed = router:
    after:
      await released
      held = resp
    get "/data/{id}":
      respond 200, pathParams["id"]

  for app in [outer, wrapped, observed]:
    for ready in [true, false]:
      released = newCpsVoidFuture()
      if ready: released.complete()
      var text = newStringOfCap(32)
      text.add "/data/1234"
      var req = HttpRequest(meth: view("GET"), path: view(text))
      req.retainReplyInput(req.path)
      var response: HttpResponseBuilder
      let pending = pollHttpHandler(app, req, response)
      if app != observed: doAssert saved != nil and saved.finished == ready
      if not ready:
        doAssert pending != nil and not pending.finished
        released.complete()
      if pending != nil: response = pending.read()
      doAssert response.body == "1234"
      # Simulate the transport receiving the next request.
      text[6] = '9'
      doAssert req.path == "/data/9234"
      if app == observed: doAssert held.body == "1234"
      else: doAssert saved.read().body == "1234"
      saved = nil
  released = nil
  echo "PASS: nested handlers, middleware and after hooks keep their own responses"

block testHookSuspensions:
  var beforeGate, bodyGate, afterGate: CpsVoidFuture
  var steps: string
  let app = router:
    before:
      await beforeGate
      steps.add 'b'
      doAssert queryParams["q"] == "a&b"
    after:
      await afterGate
      steps.add 'a'
      respond 202, responseBody, responseHeaders
    get "/items/{id}":
      await bodyGate
      steps.add 'h'
      respond 200, pathParams["id"], @[("X-Name", queryParams["q"].toString())]
    onError:
      steps.add 'e'
      respond 409, errorMessage()

  let req = newOwnedRequest("GET", "/items/x+y?q=a%26b")
  for i in 0 ..< 8:
    steps = ""
    beforeGate = newCpsVoidFuture()
    bodyGate = newCpsVoidFuture()
    afterGate = newCpsVoidFuture()
    let gates = [beforeGate, bodyGate, afterGate]
    for j, gate in gates:
      if (i and (1 shl j)) == 0: gate.complete()
    var answer: HttpResponseBuilder
    let response = pollHttpHandler(app, req, answer)
    when declared(CpsPoll):
      doAssert (response == nil) == (i == 0)
    for gate in gates:
      if not gate.finished:
        doAssert response != nil and not response.finished
        gate.complete()
    if response != nil: answer = response.read()
    doAssert steps == "bha" and answer.statusCode == 202
    doAssert answer.body == "x y" and answer.headers == @[("X-Name", "a&b")]
  for cancel in [true, false]:
    steps = ""
    afterGate = newCpsVoidFuture()
    let response = app(req)
    doAssert not response.finished and steps == "bh"
    if cancel:
      response.cancel()
      afterGate.complete()
      doAssert steps == "bh" and response.isCancelled
    else:
      afterGate.fail(newException(ValueError, "late failure"))
      doAssert steps == "bhe" and response.read().body == "late failure"
  echo "PASS: inline and suspended hooks run once and honor errors and cancellation"

block testConcurrentResponseStorage:
  # Hold pointers just as a transport does while the peer is slow. Let a
  # second connection on the same thread finish several writes first.
  type Wire = ref object of AsyncStream
    queue: seq[string]
    index: int
    sending: CpsVoidFuture
    head, body: pointer
    headLen, bodyLen: int

  proc receive(stream: AsyncStream, dst: pointer, size: int): int =
    let wire = Wire(stream)
    if wire.index == wire.queue.len: return 0
    let data = "GET /notes/" & wire.queue[wire.index] & " HTTP/1.1\r\nHost: test\r\n\r\n"
    inc wire.index
    doAssert data.len <= size
    copyMem(dst, unsafeAddr data[0], data.len)
    data.len

  proc waitForWrite(stream: AsyncStream, first: pointer, n: int, second: pointer,
                    m: int): CpsVoidFuture =
    let wire = Wire(stream)
    doAssert wire.sending == nil
    wire.head = first
    wire.headLen = n
    wire.body = second
    wire.bodyLen = m
    wire.sending = newCpsVoidFuture()
    wire.sending

  proc finish(wire: Wire, body: string) =
    let head = "HTTP/1.1 200 OK\r\nContent-Length: " & $body.len & "\r\n\r\n"
    doAssert wire.headLen == head.len and wire.bodyLen == body.len
    doAssert equalMem(wire.head, unsafeAddr head[0], head.len)
    doAssert equalMem(wire.body, unsafeAddr body[0], body.len)
    let pending = move(wire.sending)
    pending.complete()

  var retained, retainedPath: HttpResponseBuilder
  let app = router:
    after:
      if responseBody == "note-saved": retained = resp
      if responseBody == "raw": retainedPath = resp
    get "/notes/{id}":
      if pathParams["id"] == "raw": respond 200, pathParams["id"]
      respond 200, "note-" & pathParams["id"]
  let cfg = HttpServerConfig(initialReadBufferBytes: 1024)
  let a = Wire(readIntoProc: receive, writevBorrowedProc: waitForWrite, queue: @["first"])
  let b = Wire(readIntoProc: receive, writevBorrowedProc: waitForWrite,
               queue: @["saved", "raw", "last"])
  let left = handleHttp1Connection(a, cfg, app)
  let right = handleHttp1Connection(b, cfg, app)
  doAssert not left.finished and not right.finished
  b.finish("note-saved")
  b.finish("raw")
  b.finish("note-last")
  doAssert right.finished and not right.hasError and not left.finished
  a.finish("note-first")
  doAssert left.finished and not left.hasError and retained.body == "note-saved"
  doAssert retainedPath.body == "raw"
  # A custom next() can publish its future, a copy of the value, or both.
  # Subsequent requests reuse the connection and release their own results.
  var future: CpsFuture[HttpResponseBuilder]
  var copy: HttpResponseBuilder
  proc save(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    result = next(req)
    if req.path == "/notes/future": future = result
    if req.path == "/notes/value": copy = result.read()
  let custom = router:
    use save
    get "/notes/{id}": respond 200, pathParams["id"]
  let previous = localFutureDefaultEnabled()
  for local in [true, false]:
    setLocalFutureDefault(local)
    # Cancelling the driver does not end an outstanding transport borrow.
    # Keep both the direct result and an ordinary future alive through it.
    for selected in [app, custom]:
      let stalled = Wire(readIntoProc: receive, writevBorrowedProc: waitForWrite,
                         queue: @["pending", "unused"])
      var cancelled = handleHttp1Connection(stalled, cfg, selected)
      doAssert stalled.sending != nil
      cancelled.cancel()
      doAssert cancelled.isCancelled and not stalled.sending.finished
      cancelled = nil
      let other = Wire(readIntoProc: receive, writevBorrowedProc: waitForWrite,
                       queue: @["another", "changed"])
      let running = handleHttp1Connection(other, cfg, selected)
      let prefix = if selected == app: "note-" else: ""
      for label in other.queue: other.finish(prefix & label)
      doAssert running.finished and not running.hasError
      stalled.finish(prefix & "pending")
      doAssert stalled.index == 1 and stalled.sending == nil
    let c = Wire(readIntoProc: receive, writevBorrowedProc: waitForWrite,
                 queue: @["first", "future", "other", "value", "middle", "last"])
    let done = handleHttp1Connection(c, cfg, custom)
    for label in c.queue: c.finish(label)
    doAssert done.finished and not done.hasError
    doAssert future.read().body == "future" and copy.body == "value"
  setLocalFutureDefault(previous)
  echo "PASS: simultaneous pending writes preserve headers, payloads and shared copies"

block testRetainedNextAndReplacements:
  var order: string
  var saved: HttpHandler
  let outer: Middleware = proc(req: HttpRequest, next: HttpHandler):
      CpsFuture[HttpResponseBuilder] =
    if saved == nil: saved = next
    next(req)
  let original: Middleware = proc(req: HttpRequest, next: HttpHandler):
      CpsFuture[HttpResponseBuilder] =
    order.add 'a'
    next(req)
  let changed: Middleware = proc(req: HttpRequest, next: HttpHandler):
      CpsFuture[HttpResponseBuilder] =
    order.add 'b'
    next(req)
  let routes = routerObj:
    use outer
    use original
    get "/find":
      respond 200, header("X-Ref") & queryParams["q"].toString()

  let app = routes.toHandler()
  let plain = newOwnedRequest("GET", "/find", @[("X-Ref", "one")])
  let query = newOwnedRequest("GET", "/find?q=x%20y", @[("X-Ref", "two")])
  doAssert app(plain).read().body == "one"
  doAssert app(query).read().body == "twox y"
  routes.routes[0].compiledMiddlewares[1] = changed
  doAssert app(plain).read().body == "one"
  routes.routes[0].handler = proc(req: HttpRequest, pp, qp: RouteParams):
      CpsFuture[HttpResponseBuilder] =
    completedFuture(newResponse(203, "replacement"))
  doAssert app(plain).read().body == "replacement"
  # The saved invocation uses the original (empty) parameter bindings.
  doAssert saved(query).read().body == "two" and order == "aabba"
  saved = nil
  echo "PASS: saved next handlers and replacement middleware keep their bindings"

when declared(releaseWritten):
  block testRetainedReply:
    # The HTTP writer can return before the callback that published the
    # response. An escaped future and any copies must keep their bytes.
    for size in [1, 257, 2049, 7055, 8000, 9000]:
      let expected = repeat("q", size)
      var source = newLocalCpsFuture[HttpResponseBuilder]()
      var body = newResponse(200)
      body.copyBody(view(expected))
      source.complete(move(body))
      var driver = source
      driver.releaseWritten()
      for n in [size, size div 2 + 1, size * 2]:
        var other = newResponse(200)
        let replacement = repeat("r", n)
        other.copyBody(view(replacement))
        doAssert other.body == replacement
        doAssert source.read().body == expected
        other.recycleBody()
      let returned = source.read()
      source.releaseWritten()
      let replacement = repeat("s", size)
      var next = newResponse(201)
      next.copyBody(view(replacement))
      doAssert returned.body == expected
      doAssert next.body == replacement
    # A pooled owner may still refer to a literal. Its next use must
    # not write to the constant, even at exactly the same length.
    const original = "retained literal"
    var owned = newResponse(200, original)
    owned.recycleBody()
    let fresh = repeat("t", original.len)
    var later = newResponse(200)
    later.copyBody(view(fresh))
    doAssert later.body == fresh and original == "retained literal"
    echo "PASS: A completed HTTP write leaves retained response bytes unchanged"


block testOwnedSlices:
  var saved: seq[HttpResponseBuilder]
  var expected: seq[string]
  for size in [0, 1, 2, 31, 255, 2047, 2048, 2049, 17, 8191, 8192, 8193, 79, 16384]:
    let data = repeat("a\0", size div 2 + 1)[0 ..< size]
    var reply = newResponse(200)
    reply.copyBody(view(data))
    doAssert reply.body == data
    saved.add reply
    expected.add data
    reply.copyBody(reply.body[size div 2 .. ^1])
    doAssert reply.body == data[size div 2 .. ^1]
    when declared(recycleBody):
      reply.recycleBody()
  for i, reply in saved: doAssert reply.body == expected[i]
  echo "PASS: borrowed slices become independent before reuse"

block testReadyWriteOutcome:
  # The response may already be available when an ordinary stream supplies
  # a completed write. No second fallback is valid once a write was tried.
  type
    ReplyEnd = enum success, failure, cancelled
    SendEnd = enum sent, delayed, raised, failed
  when declared(grantPermit) and declared(abandonResumePermit):
    type Credit = ref object of PermitSource
      returned: int
    proc restore(permit: PermitSource) {.nimcall.} =
      inc Credit(permit).returned

    let control = Credit(returnPermit: restore)
    let available = newCpsVoidFuture()
    available.grantPermit(control)
    available.complete()
    let witness = Continuation()
    witness.preparePermitResume(available)
    witness.abandonResumePermit()
    doAssert control.returned == 1

  proc exchange(replyEnd: ReplyEnd, sendEnd: SendEnd, share: bool) =
    let source = newCpsFuture[HttpResponseBuilder]()
    let writing = newCpsVoidFuture()
    if share:
      source.ensureShared()
      writing.ensureShared()
    case replyEnd
    of failure: source.fail(newException(ValueError, "endpoint"))
    of cancelled: source.cancel()
    of success: source.complete(newResponse(203, "done", @[("X-State", "ready")]))
    when declared(grantPermit) and declared(abandonResumePermit):
      let credit = Credit(returnPermit: restore)
      if sendEnd in {sent, delayed}: writing.grantPermit(credit)
    case sendEnd
    of sent: writing.complete()
    of failed: writing.fail(newException(system.IOError, "send"))
    else: discard

    const wire = "GET /status HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
    var reads, sends, calls: int
    let stream = AsyncStream()
    stream.readIntoProc = proc(s: AsyncStream, dest: pointer, cap: int): int =
      inc reads
      doAssert reads == 1 and cap >= wire.len
      copyMem(dest, wire.cstring, wire.len)
      wire.len
    stream.writevBorrowedProc = proc(s: AsyncStream, first: pointer, size: int,
                                    last: pointer, count: int): CpsVoidFuture =
      inc sends
      doAssert sends == 1
      var head = newString(size)
      copyMem(addr head[0], first, size)
      if replyEnd == success:
        doAssert head.startsWith("HTTP/1.1 203") and count == 4
      else:
        doAssert head.startsWith("HTTP/1.1 500") and count == "Internal Server Error".len
      if sendEnd == raised: raise newException(system.IOError, "send raised")
      writing
    let endpoint: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      inc calls
      source
    let connection = http1_server.handleHttp1Connection(stream, HttpServerConfig(), endpoint)
    if sendEnd == delayed:
      doAssert not connection.finished and sends == 1
      writing.complete()
    runCps(connection)
    connection.read()
    doAssert sends == 1 and calls == 1 and reads == 1 and stream.closed
    if replyEnd == success: doAssert source.read().body == "done"
    if replyEnd == cancelled: doAssert source.isCancelled
    when declared(grantPermit) and declared(abandonResumePermit):
      if sendEnd in {sent, delayed}:
        # Probe only after the actual waiter has returned. A second waiter
        # can claim and restore this grant only if the writer skipped it.
        let probe = Continuation()
        probe.preparePermitResume(writing)
        probe.abandonResumePermit()
        doAssert credit.returned == 0
    stream.readIntoProc = nil
    stream.writevBorrowedProc = nil

  for share in [false, true]:
    for outcome in ReplyEnd:
      for write in SendEnd: exchange(outcome, write, share)
  when declared(grantPermit) and declared(abandonResumePermit):
    proc parked(immediate, shared: bool) =
      let listener = tcpListen("127.0.0.1", 0)
      let accepted = listener.accept()
      let client = runCps(tcpConnect("127.0.0.1", listener.localPort))
      let peer = runCps(accepted)
      listener.close()
      let credit = Credit(returnPermit: restore)
      let write = newCpsVoidFuture()
      if shared: write.ensureShared()
      write.grantPermit(credit)
      if immediate: write.complete()
      let entered = newCpsVoidFuture()
      var sends = 0
      peer.writevBorrowedProc = proc(s: AsyncStream, first: pointer, size: int,
                                     last: pointer, count: int): CpsVoidFuture =
        inc sends
        doAssert count == 3
        entered.complete()
        write
      let handler = router:
        post "/entry":
          respond 200, body()
      let connection = http1_server.handleHttp1Connection(peer,
        HttpServerConfig(readTimeoutMs: 2000), handler)
      doAssert not connection.finished
      runCps(client.AsyncStream.write("POST /entry HTTP/1.1\r\nHost: test\r\n" &
        "Content-Length: 3\r\nConnection: close\r\n\r\nabc"))
      runCps(entered)
      if not immediate:
        doAssert not connection.finished
        write.complete()
      runCps(connection)
      connection.read()
      let probe = Continuation()
      probe.preparePermitResume(write)
      probe.abandonResumePermit()
      doAssert sends == 1 and credit.returned == 0
      if not client.closed: client.closeImmediately()
      if not peer.closed: peer.closeImmediately()
      discard getEventLoop().poll()
      doAssert getEventLoop().userIoHandleCount == 0
      doAssert getEventLoop().pendingTimerCount() == 0
    for immediate in [true, false]:
      for shared in [true, false]: parked(immediate, shared)
  echo "PASS: ready outcomes write once and claim ordinary write permits"

block testStatusMiddleware:
  let collector = newMetricsCollector(@[1.0, 5.0])
  let observe = metricsMiddleware(collector)
  var req = newOwnedRequest("GET", "/notes/3?body=text")
  req.context = newTable[string, string]()
  let err = newException(ValueError, "failed")
  var source: CpsFuture[HttpResponseBuilder]
  proc handle(r: HttpRequest): CpsFuture[HttpResponseBuilder] = source

  for immediate in [true, false]:
    for outcome in ["success", "failure", "cancel"]:
      req.context["route_pattern"] = "/notes/" & "{id}"
      source = newCpsFuture[HttpResponseBuilder]()
      proc finish() =
        case outcome
        of "failure": source.fail(err)
        of "cancel": source.cancel()
        else: source.complete(newResponse(203, "done", @[("X-State", "ready")]))
      if immediate: finish()
      let observed = observe(req, handle)
      doAssert observed.finished == immediate
      req.context["route_pattern"] = "changed"
      if not immediate: finish()
      if outcome == "success":
        var copy = observed.read()
        copy.headers[0][1].add "!"
        doAssert copy.body == "done" and source.read().headers[0][1] == "ready"
      else:
        doAssert observed.hasError and observed.getError() == source.getError()

  req.context.clear()
  source = newCpsFuture[HttpResponseBuilder]()
  let stopped = observe(req, handle)
  stopped.cancel()
  doAssert stopped.isCancelled and not source.finished
  source.complete(newResponse(204))
  let text = collector.renderPrometheus()
  for (pattern, status, count) in [("/notes/{id}", 203, 2), ("/notes/{id}", 500, 4),
                                   ("/notes/3", 204, 1)]:
    let sample = "http_requests_total{method=\"GET\",path=\"" & pattern &
      "\",status=\"" & $status & "\"} " & $count & "\n"
    doAssert sample in text
  doAssert "changed" notin text and "?body=text" notin text
  doAssert collector.metricsHandler()(req).read().body == text
  echo "PASS: middleware observes a downstream result once with the original route"

block testHooksOnFallback:
  # A built-in reply can already own headers when a before hook suspends.
  var first, second: CpsVoidFuture
  var order: string
  let plan = routerObj:
    before:
      order.add 'a'
      await first
      doAssert queryParam("key") == "value"
    before:
      order.add 'b'
      await second
      if header("Action") == "stop": respond 409, "stopped"
    after:
      order.add 'c'
    notFound:
      order.add 'n'
      respond 410, header("X-Ref")
    get "/known":
      respond 200, "ok"
  let handler = plan.toHandler()
  for ready in [true, false]:
    for meth in ["OPTIONS", "POST", "GET"]:
      order.setLen(0)
      first = newCpsVoidFuture()
      second = newCpsVoidFuture()
      if ready:
        first.complete()
        second.complete()
      let path = if meth == "GET": "/other?key=value" else: "/known?key=value"
      let req = newOwnedRequest(meth, path, @[("X-Ref", "saved")])
      var value: HttpResponseBuilder
      let f = pollHttpHandler(handler, req, value)
      if not ready:
        doAssert f != nil and not f.finished and order == "a"
        first.complete()
        doAssert not f.finished and order == "ab"
        second.complete()
      else:
        when declared(CpsPoll): doAssert f == nil
      if f != nil: value = f.read()
      case meth
      of "GET":
        doAssert value.statusCode == 410 and value.body == "saved" and order == "abnc"
      of "OPTIONS":
        doAssert value.statusCode == 204 and ("Allow", "GET, HEAD") in value.headers
        doAssert order == "abc"
      else:
        doAssert value.statusCode == 405 and ("Allow", "GET, HEAD, OPTIONS") in value.headers
        doAssert order == "abc"

  let req = newOwnedRequest("GET", "/other?key=value", @[("Action", "stop")])
  order.setLen(0)
  doAssert handler(req).read().statusCode == 409 and order == "ab"
  plan.beforeMiddlewares[1] = proc(r: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    order.add 'x'
    next(r)
  order.setLen(0)
  doAssert handler(req).read().statusCode == 410 and order == "axnc"
  echo "PASS: automatic replies survive pending hooks and middleware replacement"

block testAfterHeaderLifetime:
  var readAgain: proc(): string {.closure.}
  var gate: CpsVoidFuture
  let handler = router:
    after:
      await gate
      let code = statusCode
      doAssert code == 202
      readAgain = proc(): string = responseHeaders[0][1] & resp.headers[1][1]
    get "/notes/{id}":
      respond 202, pathParams["id"], @[("X-Key", header("X-Key").toString()),
        ("X-Path", req.path.toString())]

  for immediate in [true, false]:
    gate = newCpsVoidFuture()
    if immediate: gate.complete()
    let req = newOwnedRequest("GET", "/notes/test", @[("X-Key", "abc")])
    let reply = handler(req)
    if not immediate:
      doAssert not reply.finished
      gate.complete()
    var changed = reply.read()
    changed.headers[0][1] = "next"
    let first = readAgain
    let later = handler(newOwnedRequest("GET", "/notes/2", @[("X-Key", "two")]))
    doAssert later.read().body == "2"
    doAssert first() == "abc/notes/test" and readAgain() == "two/notes/2"
    doAssert reply.read().headers[0][1] == "abc" and reply.read().body == "test"
    readAgain = nil
  echo "PASS: a retained after hook keeps its own headers and original response"

echo ""
block testCapturedInnerMiddleware:
  var app: HttpHandler
  var saved: array[3, HttpHandler]
  var capture = -1
  var entered: bool
  var gate: CpsVoidFuture
  let nested = newOwnedRequest("GET", "/find/nested?q=again")
  proc outer(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.cps.} =
    if capture == 0: saved[0] = next
    return await next(req)
  proc middle(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.cps.} =
    if capture == 1: saved[1] = next
    if not entered:
      entered = true
      let level = capture
      capture = -1
      let child = await app(nested)
      capture = level
      doAssert child.body == "nested/again"
    return await next(req)
  proc inner(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] {.cps.} =
    if capture == 2: saved[2] = next
    if gate != nil: await gate
    return await next(req)
  app = router:
    use outer
    use middle
    use inner
    get "/find/{term}":
      respond 200, pathParams["term"].toString() & "/" & queryParams["q"].toString()

  for i in 0 .. 2:
    entered = false
    capture = i
    let original = newOwnedRequest("GET", "/find/part%20" & $i & "?q=from%20" & $i)
    let reply = app(original)
    doAssert entered and reply.read().body == "part " & $i & "/from " & $i
    capture = -1
  gate = newCpsVoidFuture()
  let pending = app(newOwnedRequest("GET", "/find/pending?q=held"))
  doAssert not pending.finished
  let complete = gate
  gate = nil
  for i in 0 .. 7:
    let ready = app(newOwnedRequest("GET", "/find/item?q=" & $i))
    doAssert ready.read().body == "item/" & $i
  complete.complete()
  doAssert pending.read().body == "pending/held"
  for i in 0 .. 2:
    let a = saved[i](nested)
    let b = saved[i](nested)
    doAssert a != nil and b != nil and a != b
    doAssert a.read().body == "part " & $i & "/from " & $i
    doAssert b.read().body == a.read().body
    saved[i] = nil
  app = nil
  echo "PASS: saved outer, inner and endpoint handlers keep distinct parameters"

block testCompleteResponseOwnership:
  var reply = newResponse(202, "saved", @[("X-Key", "initial")])
  let pending = newCpsFuture[HttpResponseBuilder]()
  var seen = 0
  pending.addCallback(proc() = inc seen)
  pending.complete(reply)
  reply.headers[0][1] = "changed"
  doAssert seen == 1 and pending.read().headers == @[("X-Key", "initial")]
  let other = newCpsFuture[HttpResponseBuilder]()
  other.cancel()
  other.complete(reply)
  doAssert other.isCancelled and reply.headers == @[("X-Key", "changed")]
  echo "PASS: application response publication preserves aliases and terminal states"

block testParkedResponses:
  # Resume one suspended handler at a time on the same connection. Use a
  # mix of parked reads and requests that already arrived in a pipeline.
  proc replies(local: bool, mode: int) =
    let listener = tcpListen("127.0.0.1", 0)
    let accepted = listener.accept()
    let client = runCps(tcpConnect("127.0.0.1", listener.localPort))
    let peer = runCps(accepted)
    listener.close()
    let input = newBufferedReader(client.AsyncStream)
    let cfg = HttpServerConfig(readTimeoutMs: 2000)
    var connection: CpsVoidFuture
    var started = newCpsVoidFuture()
    var source: CpsFuture[HttpResponseBuilder]
    var count, observed: int
    var path: ByteView
    let handler: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      inc count
      doAssert req.remoteAddr == "parked-peer"
      path = req.path
      source = newCpsFuture[HttpResponseBuilder]()
      if count mod 3 == 0:
        source.addCallback(proc() = inc observed)
      if mode == 1 and count == 8: connection.cancel()
      started.complete()
      if count == 8:
        if mode == 5: raise newException(system.IOError, "handler raised")
        if mode == 6: source.fail(newException(system.IOError, "ready failure"))
        if mode == 7: source.cancel()
      return source
    connection = http1_server.handleHttp1Connection(peer, cfg, handler, "parked-peer")
    proc wire(i: int): string =
      "GET /n-" & $i & " HTTP/1.1\r\nHost: test\r\n\r\n"
    for i in 1..8:
      if i == 8 and mode == 8:
        # A read fault before dispatch must never replay the prior request.
        peer.readIntoProc = proc(s: AsyncStream, dest: pointer, size: int): int =
          raise newException(system.IOError, "read raised")
        runCps(client.AsyncStream.write(wire(i)))
        try:
          runCps(connection)
          connection.read()
          doAssert false
        except system.IOError as err:
          doAssert err.msg == "read raised"
        break
      if i mod 4 == 1:
        runCps(client.AsyncStream.write(wire(i) & wire(i+1) & wire(i+2)))
      elif i mod 4 == 0:
        runCps(client.AsyncStream.write(wire(i)))
      runCps(started)
      started = newCpsVoidFuture()
      if i == 8 and mode in 5..7:
        # A completed failure may already have released its input.
        doAssert runCps(input.readLine()).startsWith("HTTP/1.1 500")
        runCps(connection)
        break
      doAssert count == i and path == "/n-" & $i
      let pending = source
      if local and i mod 2 == 0: pending.ensureShared()
      if i == 8 and mode in [1, 2]:
        if mode == 2: connection.cancel()
        doAssert connection.isCancelled
        connection = nil
        discard getEventLoop().poll()
        doAssert path == "/n-8"
        pending.complete(newResponse(200, "unused"))
        break
      if i == 8 and mode in [3, 4]:
        if mode == 3: pending.fail(newException(system.IOError, "handler failure"))
        else: pending.cancel()
        let status = runCps(input.readLine())
        doAssert status.startsWith("HTTP/1.1 500"), status
        runCps(connection)
        break
      let text = path.toString()
      pending.complete(newResponse(200, text))
      doAssert runCps(input.readLine()).startsWith("HTTP/1.1 200")
      while runCps(input.readLine()).len > 0: discard
      doAssert runCps(input.readExact(text.len)) == text
      doAssert pending.read().body == text
    if not client.closed: client.closeImmediately()
    if connection != nil and not connection.finished: runCps(connection)
    if not peer.closed: peer.closeImmediately()
    discard getEventLoop().poll()
    doAssert count == (if mode == 8: 7 else: 8) and observed == 2
    doAssert getEventLoop().userIoHandleCount == 0
    doAssert getEventLoop().pendingTimerCount() == 0
  let previous = localFutureDefaultEnabled()
  for local in [true, false]:
    setLocalFutureDefault(local)
    for mode in 0..8: replies(local, mode)
  setLocalFutureDefault(previous)
  echo "PASS: pending responses keep their input across pipelining, promotion and cancellation"

block testSocketExchange:
  # Enter through a real read watch. The first messages finish inline.
  # The last one hands both spans to a simulated blocked transport.
  type ExchangeEnd = enum insideWrite, pendingWrite, insideHandler, pendingHandler,
      raisedWrite, failedWrite, failedDrain, finishNormally, promoteBefore,
      promoteAfter, cancelWrite, keepListeners
  proc proceed(req: HttpRequest, next: HttpHandler, gate: CpsVoidFuture):
      CpsFuture[HttpResponseBuilder] {.cps.} =
    await gate
    return await next(req)

  type ReplyKind = enum routeReply, delayedReply, readyFuture
  proc exercise(site: ExchangeEnd, kind: ReplyKind) =
    let suspendHandler = kind == delayedReply
    let listener = tcpListen("127.0.0.1", 0)
    let accepted = listener.accept()
    let client = runCps(tcpConnect("127.0.0.1", listener.localPort))
    let peer = runCps(accepted)
    let input = newBufferedReader(client.AsyncStream)
    listener.close()
    let entered = newCpsVoidFuture()
    let resume = newCpsVoidFuture()
    let sending = newCpsVoidFuture()
    let drained = newCpsVoidFuture()
    var connection: CpsVoidFuture
    var hooks, calls, sends, beforeWrite, afterWrite: int
    var head, bodyBytes: pointer
    var nhead, nbody: int
    let app = router:
      before:
        inc hooks
        doAssert header("X-Request").len > 0
      get "/item/{id}":
        inc calls
        if calls == 4:
          if site == insideHandler: connection.cancel()
          entered.complete()
        respond 201, pathParams["id"], @[("X-Seq", $calls)]
    let postpone: Middleware = proc(req: HttpRequest, next: HttpHandler):
        CpsFuture[HttpResponseBuilder] =
      inc hooks
      doAssert req.getHeader("X-Request").len > 0
      inc calls
      if calls == 4:
        entered.complete()
        return proceed(req, next, resume)
      next(req)
    let delayed = router:
      use postpone
      get "/item/{id}":
        respond 201, "copy-" & pathParams["id"].toString(), @[("X-Seq", $calls)]
    var observedReply: CpsFuture[HttpResponseBuilder]
    let ordinary: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      inc hooks
      inc calls
      doAssert req.getHeader("X-Request").len == 11 * calls
      if calls == 4:
        if site == insideHandler: connection.cancel()
        entered.complete()
      let arg = req.path.toString()["/item/".len .. ^1]
      observedReply = completedFuture(newResponse(201, "copy-" & arg, @[("X-Seq", $calls)]))
      return observedReply
    let prefix = if kind == routeReply: "" else: "copy-"
    let handler =
      case kind
      of delayedReply: delayed
      of readyFuture: ordinary
      of routeReply: app
    let cfg = HttpServerConfig(readTimeoutMs: 2000)
    connection = http1_server.handleHttp1Connection(peer, cfg, handler)
    doAssert not connection.finished
    for i in 1 .. 4:
      let arg = "value-" & $i
      let wire = "GET /item/" & arg & " HTTP/1.1\r\nHost: test\r\nX-Request: " &
                 repeat('x', 11 * i) & "\r\n\r\n"
      if i == 4:
        peer.writevBorrowedProc = proc(s: AsyncStream, first: pointer, size: int,
            second: pointer, size2: int): CpsVoidFuture =
          inc sends
          head = first
          bodyBytes = second
          nhead = size
          nbody = size2
          if site == insideWrite: connection.cancel()
          if site == promoteBefore: drained.ensureShared()
          if site == keepListeners:
            drained.addCallback(proc() = inc beforeWrite)
          sending.complete()
          if site == raisedWrite: raise newException(system.IOError, "write raised")
          if site == failedWrite:
            return failedVoidFuture(newException(system.IOError, "write failed"))
          drained
      runCps(client.AsyncStream.write(wire))
      if i < 4:
        let status = runCps(input.readLine())
        doAssert status.startsWith("HTTP/1.1 201")
        var observed = false
        while true:
          let line = runCps(input.readLine())
          if line.len == 0: break
          if line == "X-Seq: " & $i: observed = true
        doAssert observed
        doAssert runCps(input.readExact(prefix.len + arg.len)) == prefix & arg
        doAssert not connection.finished
    runCps(entered)
    doAssert hooks == 4 and calls == 4
    if suspendHandler:
      doAssert not sending.finished
      if site == pendingHandler: connection.cancel()
      resume.complete()
    if site in {insideHandler, pendingHandler}:
      doAssert connection.isCancelled
      discard getEventLoop().poll()
      doAssert sends == 0
    elif site in {raisedWrite, failedWrite}:
      runCps(sending)
      runCps(connection)
      connection.read()
      doAssert peer.closed and sends == 1 and calls == 4
    else:
      runCps(sending)
      doAssert sends == 1 and not drained.finished
      if site == pendingWrite: connection.cancel()
      if site == promoteAfter: drained.ensureShared()
      if site == keepListeners:
        drained.addCallback(proc() = inc afterWrite)
      if site in {insideWrite, pendingWrite}:
        doAssert connection.isCancelled
        connection = nil
      let expected = prefix & "value-4"
      let expectedHead = "HTTP/1.1 201 Created\r\nX-Seq: 4\r\nContent-Length: " &
                         $expected.len & "\r\n\r\n"
      discard getEventLoop().poll()
      doAssert nhead == expectedHead.len and nbody == expected.len
      doAssert equalMem(head, unsafeAddr expectedHead[0], nhead)
      doAssert equalMem(bodyBytes, unsafeAddr expected[0], nbody)
      if site in {failedDrain, cancelWrite}:
        if site == cancelWrite: drained.cancel()
        else: drained.fail(newException(system.IOError, "drain failed"))
        runCps(connection)
        connection.read()
        doAssert peer.closed and sends == 1 and calls == 4
      else:
        drained.complete()
      if site == keepListeners: doAssert beforeWrite == 1 and afterWrite == 1
      if site in {finishNormally, promoteBefore, promoteAfter, keepListeners}:
        doAssert not connection.finished
        client.closeImmediately()
        runCps(connection)
    if kind == readyFuture:
      # A caller retaining the completed result must still see its bytes.
      doAssert observedReply.read().body == "copy-value-4"
    peer.writevBorrowedProc = nil
    connection = nil
    if not client.closed: client.closeImmediately()
    if not peer.closed: peer.closeImmediately()
    discard getEventLoop().poll()
    doAssert getEventLoop().userIoHandleCount == 0
    doAssert getEventLoop().pendingTimerCount() == 0
  let previous = localFutureDefaultEnabled()
  for local in [true, false]:
    setLocalFutureDefault(local)
    for kind in ReplyKind:
      for site in ExchangeEnd:
        if kind == delayedReply and site == insideHandler: continue
        if kind != delayedReply and site == pendingHandler: continue
        exercise(site, kind)
  setLocalFutureDefault(previous)
  echo "PASS: TCP exchanges hand off pending reads, replies and writes across cancellation"

block testCancelDuringExchange:
  # Resume a pipelined connection through the first pending write. Cancellation
  # must stop a second write even when called inside a synchronous handler.
  proc check(whenCancelled: int) =
    let stream = AsyncStream()
    var connection: CpsVoidFuture
    let write = newCpsVoidFuture()
    let reply = newCpsFuture[HttpResponseBuilder]()
    var hits, writes, reads: int
    const requests = "GET /a HTTP/1.1\r\nHost: test\r\n\r\nGET /b HTTP/1.1\r\nHost: test\r\n\r\n"
    stream.readIntoProc = proc(s: AsyncStream, dest: pointer, cap: int): int =
      inc reads
      if reads == 1:
        doAssert requests.len <= cap
        copyMem(dest, requests.cstring, requests.len)
        return requests.len
    stream.writevBorrowedProc = proc(s: AsyncStream, head: pointer, size: int,
        body: pointer, bytes: int): CpsVoidFuture =
      inc writes
      if writes == 1: return write
      return completedVoidFuture()
    let handler = router:
      get "/{name}":
        inc hits
        if hits == 2:
          connection.cancel()
        respond 200, pathParams["name"]
    let delayed: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
      inc hits
      if hits == 2: return reply
      completedFuture(newResponse(200, "first"))
    let chosen = if whenCancelled == 2: delayed else: handler
    connection = http1_server.handleHttp1Connection(stream, HttpServerConfig(), chosen)
    doAssert not connection.finished and hits == 1 and writes == 1
    if whenCancelled == 0: connection.cancel()
    write.complete()
    if whenCancelled == 2:
      doAssert not connection.finished and hits == 2
      connection.cancel()
      reply.complete(newResponse(200, "second"))
    doAssert connection.isCancelled and writes == 1 and reads == 1
    doAssert hits == (if whenCancelled == 0: 1 else: 2)
    stream.readIntoProc = nil
    stream.writevBorrowedProc = nil
    connection = nil
  for stage in 0 .. 2: check(stage)
  echo "PASS: a cancelled pipelined connection stops at its current operation"

when declared(isUniqueRef):
  block testOwnerBeforeAwait:
    # First stall the pipeline so the connection handle exists. During the
    # next request, cancel it inside the call that creates a pending result.
    # Inspect the stream's ownership only. Never read unowned byte pointers.
    type
      OwnerCase = ref object
        task, first, send: CpsVoidFuture
        response: CpsFuture[HttpResponseBuilder]
        receives, calls, sends: int
        inHandler: bool

    proc beginCase(stream: AsyncStream, state: OwnerCase) =
      const wire = "GET /a HTTP/1.1\r\nHost: test\r\n\r\n" &
                   "GET /b HTTP/1.1\r\nHost: test\r\n\r\n"
      stream.readIntoProc = proc(s: AsyncStream, dest: pointer, cap: int): int =
        inc state.receives
        doAssert state.receives == 1 and cap >= wire.len
        copyMem(dest, wire.cstring, wire.len)
        wire.len
      stream.writevBorrowedProc = proc(s: AsyncStream, header: pointer, count: int,
          body: pointer, size: int): CpsVoidFuture =
        inc state.sends
        if state.sends == 1: return state.first
        doAssert state.sends == 2 and not state.inHandler
        state.task.cancel()
        state.send
      let action: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
        inc state.calls
        if state.inHandler and state.calls == 2:
          state.task.cancel()
          return state.response
        completedFuture(newResponse(200, req.path))
      state.task = http1_server.handleHttp1Connection(stream, HttpServerConfig(), action)
      doAssert state.calls == 1 and not state.task.finished
      state.first.complete()
      state.first = nil
      doAssert state.task.isCancelled
      state.task = nil

    proc exercise(inHandler, shared: bool, outcome: int) =
      let state = OwnerCase(first: newCpsVoidFuture(), send: newCpsVoidFuture(),
                            response: newCpsFuture[HttpResponseBuilder](), inHandler: inHandler)
      if shared:
        state.send.ensureShared()
        state.response.ensureShared()
      let stream = AsyncStream()
      doAssert isUniqueRef(stream)
      beginCase(stream, state)
      doAssert state.calls == 2 and state.sends == (if inHandler: 1 else: 2)
      doAssert not isUniqueRef(stream), "pending child needs the exchange until delivery"
      template settle(future, success: untyped) =
        case outcome
        of 0: success
        of 1: future.fail(newException(system.IOError, "late failure"))
        else: future.cancel()
      if inHandler:
        settle(state.response, state.response.complete(newResponse(204)))
      else:
        settle(state.send, state.send.complete())
      discard getEventLoop().poll()
      doAssert state.receives == 1 and state.calls == 2
      doAssert state.sends == (if inHandler: 1 else: 2)
      doAssert isUniqueRef(stream), "settled child must release its exchange"
    let previous = localFutureDefaultEnabled()
    for local in [true, false]:
      setLocalFutureDefault(local)
      for inHandler in [false, true]:
        for shared in [false, true]:
          for outcome in 0 .. 2:
            exercise(inHandler, shared, outcome)
    setLocalFutureDefault(previous)
    echo "PASS: pending handlers and writes retain the exchange across cancellation before await"

block testRepeatedRequestLayouts:
  # Drive the public connection API. Chunks can contain multiple requests,
  # a partial message, or a changing mix of both on the same connection.
  type Session = ref object of AsyncStream
    chunks: seq[string]
    next: int
    wire: string
    calls: int
    entered, wake: CpsVoidFuture

  proc receive(s: AsyncStream, dest: pointer, size: int): int =
    let session = Session(s)
    if session.next == session.chunks.len: return 0
    let chunk {.cursor.} = session.chunks[session.next]
    doAssert chunk.len > 0 and chunk.len <= size
    copyMem(dest, unsafeAddr chunk[0], chunk.len)
    inc session.next
    chunk.len

  proc transmit(s: AsyncStream, bytes: string): CpsVoidFuture =
    Session(s).wire.add(bytes)
    completedVoidFuture()

  proc exchange(chunks: seq[string], app: HttpHandler): string =
    let s = Session(chunks: chunks, readIntoProc: receive, writeProc: transmit)
    let cfg = HttpServerConfig(initialReadBufferBytes: 4096,
      maxHeaderCount: 6, maxRequestBodySize: 64)
    runCps(http1_server.handleHttp1Connection(s, cfg, app, "peer"))
    doAssert s.closed
    s.wire

  const base = "POST /save/a HTTP/1.1\r\nHost: abc\r\nX-Key: key\r\n" &
    "Content-Length: 2\r\nConnection: keep-alive\r\n\r\n12"
  const head = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"
  const reply = head & "aabckey12"
  let echoFields = router:
    post "/save/{id}":
      doAssert req.remoteAddr == "peer"
      respond 200, pathParams["id"].toString() & header("host").toString() &
        header("X-Key").toString() & body().toString()

  let fresh = base.replace("/a ", "/b ").replace("abc", "def").replace("key", "ghi").replace("12", "34")
  let expected = reply & reply & head & "bdefghi34"
  doAssert exchange(@[base & base & fresh], echoFields) == expected
  doAssert exchange(@[base, base, fresh], echoFields) == expected
  doAssert exchange(@[base, base, fresh[0 .. ^4], fresh[^3 .. ^1]], echoFields) == expected
  doAssert exchange(@[base, base, fresh[0 .. ^2], fresh[^1 .. ^1]], echoFields) == expected
  # Repeat names without a fixed wire layout, including changes in
  # order and length around the boundary for a remembered token.
  for width in [1, 2, 7, 8, 15, 16, 17, 30, 31, 32, 33, 63]:
    let name = repeat('a', width)
    let name1 = base.replace("X-Key:", name & ": x\r\nX-Key:")
    let name2 = base.replace("X-Key:", name & ": longer\r\nX-Key:")
    let name3 = fresh.replace("X-Key:", name & "b: extra\r\nX-Key:")
    doAssert exchange(@[name1, name2, name3], echoFields) == expected
    doAssert exchange(@[name1 & name2 & name3], echoFields) == expected
    let badName = name2.replace(name & ":", name & " :")
    let extraHost = name2.replace(name & ": longer", "Host: x")
    let badValue = name2.replace("longer", "bad\x01value")
    for bad in [badName, extraHost, badValue]:
      let wire = exchange(@[name1, bad, fresh], echoFields)
      doAssert wire.startsWith(reply & "HTTP/1.1 400 ") and not wire.contains("bdefghi34")

  let longer = base.replace("Length: 2", "Length: 3") & "3"
  doAssert exchange(@[base & base & longer & fresh], echoFields) ==
    reply & reply & head.replace(": 9", ": 10") & "aabckey123" & head & "bdefghi34"
  # Separate reads map the third request at offset zero. Change the
  # bytes again at that same offset, grow and shrink the body with one
  # digit, then leave a shifted request and return to the original start.
  let short = fresh.replace("Length: 2", "Length: 0")[0 .. ^3]
  let text3 = head.replace(": 9", ": 10") & "aabckey123"
  let text0 = head.replace(": 9", ": 7") & "bdefghi"
  doAssert exchange(@[base, base, fresh, base, longer, short, longer & fresh, base, fresh],
      echoFields) == expected & reply & text3 & text0 & text3 & head & "bdefghi34" &
      reply & head & "bdefghi34"

  # A changed layout may have the same total byte count and reader. A
  # complete parse must prevent any stale offsets on the next fast path.
  let moved = fresh.replace("Host: def" & "\r\nX-Key: ghi", "X-Key: ghi" & "\r\nHost: def")
  doAssert moved.len == base.len and moved != fresh
  doAssert exchange(@[base, base, fresh, base, moved, moved, moved, base, base, base],
      echoFields) == expected & reply & repeat(head & "bdefghi34", 3) & repeat(reply, 3)

  # An empty chunk forces a real read wait. Exercise a first wait before
  # any bytes, then waits between, inside and immediately after messages
  # of an already learned layout. echoFields checks the peer on every call.
  proc receiveOrPause(s: AsyncStream, dest: pointer, size: int): int =
    let session = Session(s)
    if session.next < session.chunks.len and session.chunks[session.next].len == 0:
      inc session.next
      return -1
    receive(s, dest, size)

  proc pauseRead(s: AsyncStream): CpsVoidFuture =
    let session = Session(s)
    inc session.calls
    session.entered.complete()
    session.wake

  proc pendingPeer(chunks: seq[string], before, after: string, app: HttpHandler) =
    let session = Session(chunks: chunks, readIntoProc: receiveOrPause,
      waitReadableProc: pauseRead, writeProc: transmit, wake: newCpsVoidFuture(),
      entered: newCpsVoidFuture())
    let connection = http1_server.handleHttp1Connection(session,
      HttpServerConfig(initialReadBufferBytes: 4096), app, "peer")
    # A pipelined pair can legitimately yield before the planned wait.
    runCps(session.entered)
    doAssert not connection.finished and session.calls == 1
    doAssert session.wire == before
    session.wake.complete()
    runCps(connection)
    connection.read()
    doAssert session.closed and session.calls == 1
    doAssert session.wire == before & after

  let warmed = repeat(reply, 4)
  let changed = head & "bdefghi34"
  pendingPeer(@["", base, base, base, base, fresh], "", warmed & changed, echoFields)
  pendingPeer(@[base, base, base, base, "", fresh, base, fresh],
              warmed, changed & reply & changed, echoFields)
  pendingPeer(@[base, base, base, base, fresh[0 .. ^2], "", fresh[^1 .. ^1], base, fresh],
              warmed, changed & reply & changed, echoFields)
  pendingPeer(@[base, base, base, base & fresh, "", fresh, base],
              warmed & changed, changed & reply, echoFields)

  # A variable body still obeys this connection's limit. Zero and negative
  # settings mean unlimited. A same-width length change must be rechecked.
  for limit in [-1, 0, 2, 3]:
    let session = Session(chunks: @[base, base, base, base, longer, fresh],
      readIntoProc: receive, writeProc: transmit)
    let connection = http1_server.handleHttp1Connection(session,
      HttpServerConfig(maxRequestBodySize: limit), echoFields, "peer")
    runCps(connection)
    connection.read()
    doAssert session.closed
    if limit == 2:
      doAssert session.wire.startsWith(warmed & "HTTP/1.1 413 ")
      doAssert session.next == 5
    else:
      doAssert session.wire == warmed & text3 & changed
  echo "PASS: peer identity and current body bounds survive mapped and suspended reads"

  proc holdMappedInputs() =
    # The fourth handler keeps the input alive through a suspension.
    # Only once its pending write settles may the next read reuse it.
    let stream = Session(chunks: @[base, base, base, fresh, longer, fresh],
                         readIntoProc: receive, wake: newCpsVoidFuture(),
                         entered: newCpsVoidFuture())
    let drain = newCpsVoidFuture()
    let sending = newCpsVoidFuture()
    var writes: int
    var capturedHead, capturedBody: pointer
    var headLen, bodyLen: int
    let app = router:
      post "/save/{id}":
        let session = Session(req.stream)
        inc session.calls
        if session.calls == 4:
          session.entered.complete()
          await session.wake
          doAssert pathParams["id"] == "b" and header("X-Key") == "ghi"
          doAssert req.remoteAddr == "peer" and body() == "34"
        respond 200, body(), @[("X-Key", header("X-Key").toString())]
    stream.writevBorrowedProc = proc(s: AsyncStream, first: pointer, size: int,
                                    second: pointer, n: int): CpsVoidFuture =
      let expected = ["12", "12", "12", "34", "123", "34"][writes]
      inc writes
      doAssert n == expected.len and equalMem(second, unsafeAddr expected[0], n)
      if writes == 4:
        capturedHead = first
        headLen = size
        capturedBody = second
        bodyLen = n
        sending.complete()
        return drain
      completedVoidFuture()
    let cfg = HttpServerConfig(initialReadBufferBytes: 4096)
    let connection = http1_server.handleHttp1Connection(stream, cfg, app, "peer")
    runCps(stream.entered)
    doAssert not connection.finished and stream.next == 4 and stream.calls == 4 and writes == 3
    stream.wake.complete()
    runCps(sending)
    doAssert not connection.finished and stream.next == 4 and stream.calls == 4 and writes == 4
    let expectedHead = "HTTP/1.1 200 OK\r\nX-Key: ghi\r\nContent-Length: 2\r\n\r\n"
    doAssert headLen == expectedHead.len and bodyLen == 2
    doAssert equalMem(capturedHead, unsafeAddr expectedHead[0], headLen)
    doAssert equalMem(capturedBody, "34".cstring, bodyLen)
    drain.complete()
    runCps(connection)
    connection.read()
    doAssert stream.closed and stream.next == 6 and stream.calls == 6 and writes == 6
    stream.writevBorrowedProc = nil

  let initialPolicy = localFutureDefaultEnabled()
  for local in [true, false]:
    setLocalFutureDefault(local)
    holdMappedInputs()
  setLocalFutureDefault(initialPolicy)

  let legal = base.replace("key", "k\ty")
  doAssert exchange(@[base, base, legal], echoFields) == reply & reply & head & "aabck\ty12"
  for bad in [base.replace("/a ", "/\x01 "), base.replace("abc", "   "),
      base.replace("key", "k\ry"), base.replace("key", "k\x7fy"),
      base.replace("X-Key:", "X-Key "), base.replace("Length: 2", "Length: X"),
      base.replace("keep-alive", "keep\x00alive"), base.replace("Host:", "H0st:")]:
    doAssert bad.len == base.len
    let wire = exchange(@[base & base & bad & fresh], echoFields)
    doAssert wire.startsWith(reply & reply & "HTTP/1.1 400 ")
    doAssert not wire.contains("bdefghi34")
  let closing = base.replace("keep-alive", "close     ")
  doAssert exchange(@[base & base & closing & fresh], echoFields) ==
    reply & reply & reply.replace("Content-Length", "Connection: close\r\nContent-Length")

  let varying: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    case req.path.toString()
    of "/save/c": return completedFuture(newResponse(204, "abc"))
    of "/save/d": return completedFuture(newResponse(201, "def"))
    of "/save/h": return completedFuture(newResponse(200, "xyz", @[("X-Tag", "1")]))
    else: return completedFuture(newResponse(200, req.getHeader("X-Key")))
  let fields = base.replace("/a ", "/h ")
  let created = base.replace("/a ", "/d ")
  let empty = base.replace("/a ", "/c ")
  let old = base.replace("1.1", "1.0")
  let metadata = base.replace("POST", "HEAD")
  const three = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"
  doAssert exchange(@[base & metadata & fresh & fields & base & empty & empty &
      created & old & base], varying) ==
    three & "key" & three & three & "ghi" &
    "HTTP/1.1 200 OK\r\nX-Tag: 1\r\nContent-Length: 3\r\n\r\nxyz" & three & "key" &
    "HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n" &
    "HTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\ndef" &
    "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 3\r\n\r\nkey" &
    three & "key"
  echo "PASS: repeated frames revalidate fields, body boundaries and response metadata"

block testCanonicalDispatchOrder:
  var calls: string
  let gate = newCpsVoidFuture()
  let app = router:
    get "/x/{id:int}":
      calls.add "i"
      await gate
      pass()
    get "/x/42":
      calls.add "l"
      respond 200, "literal"
    get "/x/{other}":
      calls.add "o"
      respond 200, pathParams["other"]
    get "/x/late": respond 201, "late"
    get "/y/{name?}": respond 202, "optional"
    get "/y": respond 203, "shadowed"

  let pending = app(newOwnedRequest("GET", "/x/42"))
  doAssert not pending.finished and calls == "i"
  gate.complete()
  doAssert pending.read().body == "literal" and calls == "il"
  doAssert app(newOwnedRequest("GET", "/x/late")).read().statusCode == 200
  doAssert app(newOwnedRequest("GET", "/x/a%2Fb")).read().body == "a/b"
  doAssert app(newOwnedRequest("GET", "/x/a+b?q=2")).read().body == "a b"
  doAssert app(newOwnedRequest("GET", "/y")).read().statusCode == 202
  doAssert app(newOwnedRequest("GET", "/x/42?ignored")).read().body == "literal"
  doAssert app(newOwnedRequest("GET", "/x/42/")).read().body == "literal"
  doAssert app(newOwnedRequest("POST", "/x/42")).read().statusCode == 405
  echo "PASS: direct paths preserve declaration order, delayed pass and decoding"

block testConnectionHandler:
  var order: string
  var gate = newCpsVoidFuture()
  let nested = router:
    get "/side": respond 200, "side"
  let routes = routerObj:
    post "/edit/{id}":
      order.add 'p'
      let side = nested(newOwnedRequest("GET", "/side"))
      doAssert side != nil and side.read().body == "side"
      respond 201, pathParams["id"]
    put "/edit/{id}":
      order.add 'u'
      await gate
      respond 202, pathParams["id"]
  let original = routes.toHandler()
  var connection = connectionHandler(original)
  var payload: HttpResponseBuilder
  var pending: CpsFuture[HttpResponseBuilder]
  proc request(id: string): HttpRequest =
    newOwnedRequest("POST", "/edit/" & id, @[("X-HTTP-Method-Override", "PUT")])
  let a = request("first")
  startHttpHandler(connection, a, payload, pending)
  if pending != nil:
    payload = pending.read()
    pending = nil
  doAssert payload.statusCode == 201 and payload.body == "first" and order == "p"
  routes.methodOverrideEnabled = true
  let b = request("second")
  startHttpHandler(connection, b, payload, pending)
  doAssert pending != nil and not pending.finished and order == "pu"
  routes.methodOverrideEnabled = false
  let independent = original(a)
  doAssert independent != nil and independent.read().body == "first" and order == "pup"
  gate.complete()
  doAssert pending.read().statusCode == 202 and pending.read().body == "second"
  pending = nil
  routes.routes[0].segments[0].value[0] = 'a'
  startHttpHandler(connection, a, payload, pending)
  if pending != nil: payload = pending.read()
  doAssert payload.statusCode == 405 and order == "pup"
  var foreignCalls = 0
  let custom: HttpHandler = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] =
    inc foreignCalls
    return completedFuture(newResponse(204, ""))
  var plain = connectionHandler(custom)
  doAssert foreignCalls == 0
  for i in 1 .. 2:
    pending = nil
    startHttpHandler(plain, a, payload, pending)
    doAssert pending != nil and pending.read().statusCode == 204 and foreignCalls == i
  echo "PASS: connection handlers retain routing settings, nested calls and public futures"

block testCapturedDispatch:
  # Two instances of one router have distinct captured state. Suspend
  # before passing to the captured handler. Calls through the general
  # scan and the generated selector must refer to the same instance.
  let gate = newCpsVoidFuture()
  proc make(prefix: string): HttpHandler =
    var count = 0
    result = router:
      get "/read/hold":
        await gate
        pass()
      get "/read/{key}":
        inc count
        let key = pathParams["key"].toString()
        if key == "err": raise newException(ValueError, prefix & $count)
        respond 200, prefix & $count & key, @[("X-Key", header("X-Key").toString())]
      onError:
        respond 409, errorMessage()

  let a = make("A")
  let b = make("B")
  let req = newOwnedRequest("GET", "/read/hold", @[("X-Key", "old")])
  var response: HttpResponseBuilder
  var pending: CpsFuture[HttpResponseBuilder]
  startHttpHandler(a, req, response, pending)
  doAssert pending != nil and not pending.finished
  let next = newOwnedRequest("GET", "/read/y", @[("X-Key", "new")])
  var ready: CpsFuture[HttpResponseBuilder]
  startHttpHandler(b, next, response, ready)
  when declared(CpsPoll):
    doAssert ready == nil
  else:
    if ready != nil: response = ready.read()
  doAssert response.body == "B1y" and response.headers == @[("X-Key", "new")]
  let err = a(newOwnedRequest("GET", "/read/err")).read()
  doAssert err.statusCode == 409 and err.body == "A1"
  doAssert a(newOwnedRequest("GET", "/read/z?q")).read().body == "A2z"
  gate.complete()
  doAssert pending.read().body == "A3hold"
  doAssert pending.read().headers == @[("X-Key", "old")]
  doAssert b(req).read().body == "B2hold"
  echo "PASS: generated dispatch preserves distinct closures across suspension and failure"

echo "All HTTP DSL tests passed!"
