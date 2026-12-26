## The public HTTP/3 session fields are writable sequences. Keep index zero
## as the next entry and remove each discarded prefix in a single pass.
import std/sequtils

proc payloadSize[T](item: T): int {.inline.} =
  when T is seq[byte]: item.len
  else: item.payload.len

proc removePrefix[T](items: var seq[T], count: int) =
  if count == 0: return
  if count == items.len:
    # Preserve the common single-item slot but release a burst's storage.
    when compiles(items.capacity):
      if items.capacity > 1:
        reset(items)
        return
    items.setLen(0)
  else:
    when defined(gcDestructors):
      # Move surviving descriptors, never rebuild each nested payload.
      items.delete(0 ..< count)
    else:
      # Preserve the snapshot semantics of older sequence implementations.
      items = items[count .. ^1]

proc takeIncoming*[T](items: var seq[T], total: var int): T =
  ## Transfer the first entry and account for its bytes exactly once.
  when defined(gcDestructors):
    result = move(items[0])
  else:
    result = items[0]
  let n = payloadSize(result)
  if n > 0: total = max(0, total - n)
  removePrefix(items, 1)

proc trimIncoming*[T](items: var seq[T], total: var int,
                      maxCount, maxBytes: int) =
  ## Find the shortest prefix that must be dropped to meet both limits.
  var count = 0
  while count < items.len and
      ((maxCount > 0 and items.len - count > maxCount) or
       (maxBytes > 0 and total > maxBytes)):
    let n = payloadSize(items[count])
    if n > 0: total = max(0, total - n)
    inc count
  if count > 0: removePrefix(items, count)
