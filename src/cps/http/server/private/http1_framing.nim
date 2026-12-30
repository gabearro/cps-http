## Framing shared by the general HTTP/1 writer and constant route replies.
## Use exactly one set of status and payload rules for both encoders.
import ../types

type
  FixedHttp1Reply* = object
    ## A view into an immutable literal and its logical field/body boundary.
    bytes*: ByteView
    headLen*: int

  Http1ReplyPolicy* = object
    ## The parser determines the wire policy before a route runs. A direct
    ## action may supply a process-lifetime reply only for this message.
    close*, http10*, head*: bool
    prepared*: ptr FixedHttp1Reply

proc statusProhibitsBody*(statusCode: int): bool {.inline.} =
  ## Return true for a status that excludes a payload and its length field.
  (statusCode >= 100 and statusCode < 200) or statusCode == 204 or statusCode == 304

proc addInt(s: var string, n: int) {.inline.} =
  if n in 0 .. 9: s.add(char(ord('0') + n))
  elif n > 9: system.addInt(s, n)

proc addStatusLine*(s: var string, code: int) {.inline.} =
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

proc addPayloadLength*(output: var string, noBody, resetContentNoPayload: bool,
                       representationLen: int) {.inline.} =
  ## Finish the header block using the representation length and status rules.
  if noBody:
    output.add "\r\n"
  elif resetContentNoPayload or representationLen == 0:
    output.add "Content-Length: 0\r\n\r\n"
  else:
    output.add "Content-Length: "
    output.addInt(representationLen)
    output.add "\r\n\r\n"

proc fixedResponse*(code: int, body: string): tuple[wire: string, headLen: int] {.compileTime.} =
  ## Encode a constant HTTP/1.1 reply and record its body offset at compile time.
  let noBody = statusProhibitsBody(code)
  result.wire.addStatusLine(code)
  result.wire.addPayloadLength(noBody, code == 205, body.len)
  result.headLen = result.wire.len
  if not noBody and code != 205: result.wire.add(body)
