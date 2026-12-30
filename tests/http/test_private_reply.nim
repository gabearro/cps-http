## A public consumer. The generated handler should need only this import.
import cps/http/server/dsl

static:
  doAssert not declared(resetBorrowed)

# A same-named callable at the expansion site must not be used by the selector.
proc resetBorrowed(value: var HttpResponseBuilder): bool {.error:
  "literal selector resolved the application's resetBorrowed".}

block byteViewInitialization:
  let bytes = @[0'u8, 97'u8, 98'u8]
  let empty: seq[byte] = @[]
  let full = view(bytes)
  doAssert full.len == 3 and full == "\0ab"
  doAssert view(full.data, full.len).data == full.data
  let part = view(full.data, 1, 2)
  doAssert part == "ab" and part.data == cast[ptr UncheckedArray[char]](unsafeAddr bytes[1])
  for item in [view(""), view(empty), view(full.data, 0), view(full.data, -1),
               view(full.data, 1, -1), view(full.data, full.len, 0)]:
    doAssert item.len == 0 and item.data == nil

let app = router:
  get "/literal":
    respond 201, "first"
  get "/other/{id}":
    respond 200, "second"
  get "/capture/{id:int}":
    respond 206, pathParams["id"]
  get "/capture/{name}":
    respond 207, pathParams["name"]
  get "/missing/{name}":
    respond 202, pathParams["absent"]

var conn = connectionHandler(app)
var outbox: HttpResponseBuilder
var waiting: CpsFuture[HttpResponseBuilder]

proc dispatch(path, expected: string, code: int) =
  let req = newOwnedRequest("GET", path)
  startHttpHandler(conn, req, outbox, waiting)
  if waiting != nil:
    doAssert waiting.finished and not waiting.hasError
    outbox = waiting.read()
    waiting = nil
  doAssert outbox.statusCode == code
  doAssert outbox.headers.len == 0
  doAssert outbox.body == expected

dispatch("/literal", "first", 201)
dispatch("/other/42", "second", 200)
outbox = newResponse(202, "retained", @[("X-Saved", "old")])
let saved = outbox
dispatch("/literal", "first", 201)
doAssert saved.body == "retained" and saved.headers == @[("X-Saved", "old")]
dispatch("/capture/123", "123", 206)
dispatch("/capture/abc", "abc", 207)
dispatch("/capture/word%20pair", "word pair", 207)
dispatch("/capture/456?q=test", "456", 206)
dispatch("/missing/abc", "", 202)
doAssert outbox.body.data == nil
