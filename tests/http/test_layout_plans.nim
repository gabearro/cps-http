## Every byte must respect the same range in a new plan, an evicted one
## and the connection-local fallback. The end of a second span overlaps
## the first when the header size is not a multiple of the pair width.
from std/importutils import privateAccess
from cps/http/server/http1 {.all.} as httpPlans import
  RequestLayout, planFor, validLayout, LayoutBlock, MaxLayoutBytes, PlanCount
privateAccess(RequestLayout)

proc verify() =
  var layout: RequestLayout
  var input: array[MaxLayoutBytes, char]
  let start = cast[ptr UncheckedArray[char]](addr input[0])
  for i in 0 ..< MaxLayoutBytes:
    input[i] = 'a'
    layout.pattern[i] = uint8('a')
  let width = LayoutBlock + 1
  for code in 0 .. 255:
    layout.pattern[0] = uint8(code)
    let ticket = layout.planFor(width)
    for x in 0 .. 255:
      input[0] = char(x)
      let expected = x >= (code and 127) and x <= min(code, ord('~'))
      layout.ticket = ticket
      doAssert validLayout(addr layout, start, width) == expected
      layout.ticket = 0
      doAssert validLayout(addr layout, start, width) == expected

  layout.pattern[0] = uint8('a')
  input[0] = 'a'
  for n in LayoutBlock .. MaxLayoutBytes:
    layout.ticket = layout.planFor(n)
    doAssert layout.ticket != 0
    doAssert validLayout(addr layout, start, n)
    for i in 0 ..< n:
      input[i] = 'b'
      doAssert not validLayout(addr layout, start, n)
      input[i] = 'a'
    if n < MaxLayoutBytes:
      input[n] = 'b'
      doAssert validLayout(addr layout, start, n)
      input[n] = 'a'

  var other: RequestLayout
  other.pattern = layout.pattern
  for i in 1 .. PlanCount + 1:
    other.pattern[0] = uint8(i)
    discard other.planFor(MaxLayoutBytes)
  doAssert validLayout(addr layout, start, MaxLayoutBytes)
  input[0] = 'c'
  doAssert not validLayout(addr layout, start, MaxLayoutBytes)
  echo "PASS: every byte and code, all layout lengths, overlap and eviction"

verify()
