## ASCII-only literal comparisons shared by parsing and field lookup.
import std/strutils

proc matchesLiteral*(value: auto, name: static[string]): bool {.inline.} =
  ## Compare a byte range to a fixed name with ASCII case folding.
  # The compiler can fold the case masks and check several bytes at
  # once. Only letters in the fixed string may differ by the case bit.
  if value.len != name.len: return false
  var mismatch = 0'u8
  for i in 0 ..< name.len:
    let mask = if name[i] in Letters: 32'u8 else: 0'u8
    let byte = uint8(value[i]) xor uint8(name[i])
    mismatch = mismatch or (byte and not mask)
  mismatch == 0
