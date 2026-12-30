## Replacing or retiring the current message leaves the reusable layout intact.
import std/importutils
import cps/http/server/http1 {.all.}

privateAccess(Exchange)
privateAccess(RequestLayout)
privateAccess(ParseRequestResult)
proc inspect() =
  var x: Exchange
  template offset(field: untyped): int =
    int(cast[uint](addr field) - cast[uint](addr x))
  template message: untyped = x.layout.parsed
  let keyEnd = offset(x.layout.size) + sizeof(x.layout.size)
  let start = offset(message)
  doAssert start >= keyEnd and start - keyEnd < alignof(ParseRequestResult)
  doAssert offset(x.layout.pattern) >= start + sizeof(message)
  echo "Exchange size ", sizeof(x), ", key ", offset(x.layout.bodyLen),
    ", parsed ", start, ", pattern ", offset(x.layout.pattern)
  x.layout.ticket = 987654321'u64
  x.layout.size = uint16(sizeof(x.layout.pattern))
  x.layout.pattern[0] = 17
  x.layout.pattern[^1] = 19
  message.req.remoteAddr = "peer"
  message.errBody = "waiting"
  let previous = message
  message = ParseRequestResult(statusCode: 408, errBody: "timeout")
  doAssert previous.req.remoteAddr == "peer" and previous.errBody == "waiting"
  doAssert message.req.remoteAddr == "" and message.errBody == "timeout"
  reset(message)
  doAssert x.layout.ticket == 987654321'u64
  doAssert x.layout.size == uint16(sizeof(x.layout.pattern))
  doAssert x.layout.pattern[0] == 17 and x.layout.pattern[^1] == 19

inspect()
echo "PASS exchange offsets and independent request replacement"
