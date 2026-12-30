## Helpers shared by generated routes and the ordinary response constructors.
## Generated code can transfer a temporary body. Public procedures keep
## their original string parameters, including when stored as callbacks.
import ../types
from ../types {.all.} as replySlots import canReuseResponseFields
when declared(onThreadDestruction):
  from ../types {.all.} as fieldLifetime import onCacheExit

## A small, empty response header list for the next call on this thread.
## Only the HTTP/1 driver returns an inline response, after writing both
## byte spans. A published future may have other readers and stays intact.
type ResponseFields = seq[(string, string)]

when defined(gcArc) or defined(gcOrc) or defined(gcAtomicArc):
  const MaxFields = 16
  var
    spare {.threadvar.}: ResponseFields
    cleanup {.threadvar.}: bool
    closed {.threadvar.}: bool

  proc dropFields() {.gcsafe, raises: [].} =
    closed = true
    reset(spare)

proc reserveFields*(size: int): ResponseFields {.inline.} =
  ## Take ownership of an empty list with at least the requested capacity.
  when declared(spare) and canReuseResponseFields:
    if size > 0 and spare.capacity >= size:
      return move(spare)
  newSeqOfCap[(string, string)](size)

proc offerFields*(fields: var ResponseFields) {.inline.} =
  ## A directly awaited endpoint can take a cleared list before middleware
  ## adds fields. Never displace a list already supplied by the application.
  when declared(spare) and canReuseResponseFields:
    if fields.capacity == 0 and spare.capacity > 0:
      fields = move(spare)

proc retireFields*(fields: var ResponseFields) {.inline.} =
  ## ARC and ORC sequences have value semantics. Keep the allocation
  ## only, releasing all header names and values at the end of the write.
  when declared(spare) and canReuseResponseFields:
    let size = fields.capacity
    if size > 0 and size <= MaxFields and size > spare.capacity and not closed:
      when declared(onThreadDestruction):
        if not cleanup:
          if not onCacheExit(dropFields):
            closed = true
            return
          cleanup = true
      fields.setLen(0)
      spare = move(fields)

type ReplyType* = enum
  rtJson, rtHtml, rtText

const Media: array[ReplyType, string] = [
  "application/json", "text/html; charset=utf-8", "text/plain; charset=utf-8"]

proc typedReply*(code: int, body: sink string, kind: static ReplyType,
                 fields: seq[(string, string)]): HttpResponseBuilder =
  ## Build a response whose media type is known by the route at compile time.
  result = newResponse(code, body)
  result.headers = reserveFields(fields.len + 1)
  result.headers.add ("Content-Type", Media[kind])
  for field in fields: result.headers.add field

proc routeRedirect*(location: sink string, code: int = 302): HttpResponseBuilder =
  ## Build a redirect with one Location field.
  result = newResponse(code)
  result.headers = reserveFields(1)
  result.headers.add ("Location", location)
