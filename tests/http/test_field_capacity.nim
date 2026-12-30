## Exercise both branches without using seq.capacity in the unavailable branch.
import cps/http/server/types
from cps/http/server/types {.all.} as replyBits import canReuseResponseFields, resetBorrowed
import cps/http/server/private/response_fields

var borrowed = newResponse(202, view("retained"))
var fields = reserveFields(9)
fields.add ("X-Old", "value")
let saved = fields
retireFields(fields)
doAssert saved == @[("X-Old", "value")]
var next = reserveFields(1)
doAssert next.len == 0
when canReuseResponseFields:
  doAssert resetBorrowed(borrowed)
  doAssert borrowed.statusCode == 0 and borrowed.body.len == 0
  doAssert fields.len == 0 and next.capacity >= 9
  var managed = newResponse(201, "owned", move(next))
  doAssert not resetBorrowed(managed)
  doAssert managed.statusCode == 201 and managed.body == "owned"
  echo "PASS: capacity and private reuse enabled"
else:
  doAssert not resetBorrowed(borrowed)
  doAssert borrowed.statusCode == 202 and borrowed.body == "retained"
  doAssert fields == saved
  next.add ("X-New", "fresh")
  doAssert saved == @[("X-Old", "value")]
  echo "PASS: conservative field fallback"
