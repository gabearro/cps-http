## QPACK ownership, ordering, count and HTTP/3 SETTINGS controls.
import std/strutils
import cps/quic/varint
import cps/http/shared/[qpack, http3, http3_connection]

static:
  doAssert not declared(trimDynamicTable)
  doAssert not declared(http3_connection.trimDynamicTable)
  doAssert not declared(qpack.trimDynamicTable)

proc used(entries: seq[QpackHeaderField]): int =
  for f in entries: result += f.name.len + f.value.len + 32

proc reference(entries: var seq[QpackHeaderField], capacity: int) =
  while entries.len > 0 and used(entries) > capacity:
    entries.setLen(entries.len - 1)

proc sized(n: int): seq[QpackHeaderField] =
  for i in 0 ..< n:
    result.add ("x-field-" & $i, repeat("v", i mod 11) & $i)

proc budgetControls() =
  for budget in [low(int), -1, 0, 31, 32, 33, 34, 35, 67, 68, 69, 100, 1000, high(int)]:
    let enc = newQpackEncoder(maxTableCapacity = budget)
    let dec = newQpackDecoder(maxTableCapacity = budget)
    let headers: seq[QpackHeaderField] = @[("a", "1"), ("b", "22"), ("c", "333")]
    var expected: seq[QpackHeaderField]
    var added = 0'u64
    for entry in headers:
      expected.insert(entry, 0)
      reference(expected, budget)
      if expected.len > 0: inc added
    let encoded = enc.encodeHeaders(headers)
    doAssert dec.decodeHeaders(encoded) == headers
    doAssert enc.dynamicTable == expected and dec.dynamicTable == expected
    doAssert enc.insertCount == added and dec.knownInsertCount == added
  block duplicate:
    let dec = newQpackDecoder(maxTableCapacity = 69)
    dec.dynamicTable = @[("a", "1"), ("b", "22")]
    dec.knownInsertCount = 2
    dec.applyEncoderInstruction(QpackEncoderInstruction(kind: qeikDuplicate, duplicateIndex: 1))
    doAssert dec.dynamicTable == @[("b", "22"), ("a", "1")]
    doAssert dec.knownInsertCount == 3
    dec.applyEncoderInstruction(QpackEncoderInstruction(kind: qeikDuplicate, duplicateIndex: 0))
    doAssert dec.dynamicTable == @[("b", "22")]
    doAssert dec.knownInsertCount == 4
    var rejected = false
    try:
      dec.applyEncoderInstruction(QpackEncoderInstruction(kind: qeikDuplicate, duplicateIndex: 12))
    except ValueError: rejected = true
    doAssert rejected and dec.knownInsertCount == 4 and dec.dynamicTable == @[("b", "22")]
  block nameRef:
    let dec = newQpackDecoder(maxTableCapacity = 70)
    dec.dynamicTable = @[("a", "1"), ("b", "22")]
    dec.applyEncoderInstruction(QpackEncoderInstruction(kind: qeikInsertNameRef,
      nameRefIndex: 1, nameRefIsStatic: false, value: repeat("Z", 35)))
    doAssert dec.dynamicTable == @[("b", repeat("Z", 35))]
    dec.applyEncoderInstruction(QpackEncoderInstruction(kind: qeikInsertLiteral,
      name: "big", value: repeat("Z", 100)))
    doAssert dec.dynamicTable.len == 0 and dec.knownInsertCount == 1

proc changing() =
  let dec = newQpackDecoder(maxTableCapacity = 300)
  var expected: seq[QpackHeaderField]
  var count = 0'u64
  for i in 0 ..< 270:
    if i mod 7 == 1:
      let budget = (i * 43) mod 511
      dec.applyEncoderInstruction(QpackEncoderInstruction(kind: qeikSetCapacity,
        capacity: uint64(budget)))
      reference(expected, budget)
    elif i mod 17 == 0:
      # External mutation of the public storage invalidates a cached byte sum.
      dec.dynamicTable = sized(i mod 8 + 1)
      expected = dec.dynamicTable
    else:
      var field: QpackHeaderField
      if i mod 4 == 2 and expected.len > 0:
        let idx = (i * 11) mod expected.len
        field = expected[idx]
        dec.applyEncoderInstruction(QpackEncoderInstruction(
          kind: qeikDuplicate, duplicateIndex: uint64(idx)))
      else:
        field = ("k-" & $i, repeat("w", i mod 31))
        dec.applyEncoderInstruction(QpackEncoderInstruction(kind: qeikInsertLiteral,
          name: field.name, value: field.value))
      expected.insert(field, 0)
      reference(expected, dec.maxTableCapacity)
      if expected.len > 0: inc count
    doAssert dec.dynamicTable == expected, "table step " & $i
    doAssert dec.knownInsertCount == count, "count step " & $i

proc settings() =
  for budget in [0, 32, 42, 87, 128, 4096]:
    let c = newHttp3Connection(isClient = true, useRfcQpackWire = true)
    var expected = sized(40)
    c.qpackDecoder.dynamicTable = expected
    c.qpackEncoder.dynamicTable = expected
    c.qpackDecoder.knownInsertCount = 40
    c.qpackEncoder.insertCount = 40
    reference(expected, budget)
    c.setLocalSettingValue(H3SettingQpackMaxTableCapacity, uint64(budget))
    doAssert c.qpackDecoder.dynamicTable == expected
    doAssert c.qpackDecoder.knownInsertCount == 40
    var payload: seq[byte]
    payload.appendQuicVarInt(H3UniControlStream)
    payload.add encodeHttp3Frame(H3FrameSettings,
      encodeSettingsPayload(@[(H3SettingQpackMaxTableCapacity, uint64(budget))]))
    let events = c.ingestUniStreamData(3'u64, payload)
    doAssert events.len == 1 and events[0].kind == h3evSettings
    doAssert c.qpackEncoder.dynamicTable == expected and c.qpackEncoder.insertCount == 40

budgetControls()
changing()
settings()
echo "PASS QPACK prefix, replacement, insertion counts and SETTINGS"
