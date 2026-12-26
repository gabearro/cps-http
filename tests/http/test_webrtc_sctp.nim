## Deterministic SCTP checks. No sockets, event loop or real-time waits.
## Include the implementation to set TSNs near wrap and inspect wire state.
import std/strutils
include cps/http/shared/private/webrtc_sctp

proc only(a: SctpAssociation, now: int64, kind: int): string =
  let packets = a.step(now)
  doAssert packets.len == 1, "Expected one chunk of type " & $kind & ", got " & $packets.len
  result = packets[0]
  doAssert result.len <= SctpMtu and result.len mod 4 == 0 and result.checksumValid
  doAssert ord(result[Common]) == kind

proc pair(crossed = false, firstTsn = 100'u32): tuple[a, b: SctpAssociation] =
  let a = newSctpAssociation(true, 5000, 5588)
  let b = newSctpAssociation(crossed, 5588, 5000)
  a.initialTsn = firstTsn
  a.txNext = firstTsn
  a.txAck = firstTsn - 1
  let request = a.only(0, CInit)
  if crossed:
    let other = b.only(0, CInit)
    a.receive(other, 1)
    b.receive(request, 1)
    let replyA = a.only(1, CInitAck)
    let replyB = b.only(1, CInitAck)
    a.receive(replyB, 2)
    b.receive(replyA, 2)
    let cookieA = a.only(2, CCookieEcho)
    let cookieB = b.only(2, CCookieEcho)
    b.receive(cookieA, 3)
    a.receive(cookieB, 3)
    a.receive(b.only(3, CCookieAck), 4)
    b.receive(a.only(3, CCookieAck), 4)
  else:
    b.receive(request, 1)
    a.receive(b.only(1, CInitAck), 2)
    b.receive(a.only(2, CCookieEcho), 3)
    a.receive(b.only(3, CCookieAck), 4)
  doAssert a.established and b.established
  doAssert a.nextTimeoutMs(4) == -1 and b.nextTimeoutMs(4) == -1
  (a, b)

proc expect(a: SctpAssociation, id: uint16, ppid: uint32, value: string) =
  var m: SctpMessage
  doAssert a.popMessage(m) and m.streamId == id and m.ppid == ppid and m.data == value

proc transfer(a, b: SctpAssociation, now: var int64) =
  let start = now
  while a.bufferedAmount > 0:
    doAssert now - start < 10000 and not a.closed and not b.closed
    let packets = a.step(now)
    doAssert packets.len in 1..MaxBurst
    inc now
    for p in packets:
      doAssert p.len <= SctpMtu and p.checksumValid
      b.receive(p, now)
    let ack = b.only(now, CSack)
    inc now
    a.receive(ack, now)

block checksumLengths:
  # Bit-by-bit reference, independent of both table slicing and intrinsics.
  proc reference(record: string): uint32 =
    var crc = high(uint32)
    for i, octet in record:
      if i notin 8..11: crc = crc xor uint32(octet)
      for bit in 0..7:
        let odd = (crc and 1) != 0
        crc = crc shr 1
        if odd: crc = crc xor 0x82f63b78'u32
    not crc

  var sample = newString(MaxRecord)
  for i in 0..<sample.len: sample[i] = char((i * 73 + 19) mod 256)
  proc verify(record: string) =
    let expected = reference(record)
    doAssert crc32cPortable(record) == expected
    doAssert crc32c(record) == expected
    if record.len >= Common:
      var changed = record
      for i in 8..11: changed[i] = char(ord(record[i]) xor 255)
      doAssert crc32c(changed) == expected and crc32cPortable(changed) == expected
  for size in 0..128: verify(sample[0..<size])
  for size in SctpMtu-8..SctpMtu+8: verify(sample[0..<size])
  for size in MaxRecord-8..MaxRecord: verify(sample[0..<size])
  echo "PASS: portable and selected SCTP checksums match bit reference for headers, tails and MTU"

block packetAck:
  # Transfer a new flow across TSN wrap. Observe each ACK and its timer
  # independently of the sender's pacing.
  let (a,b) = pair(firstTsn=high(uint32) - WarmupPackets.uint32)
  a.cwnd = BufferLimit
  let data = repeat('d', MaxPayload * (WarmupPackets + 16))
  doAssert a.send(0, 53, data)
  var wire: seq[string]
  while a.canTransmit: wire.add(a.step(10))
  doAssert wire.len == WarmupPackets + 16
  for i in 0..<WarmupPackets:
    b.receive(wire[i], 11)
    discard b.only(11, CSack)
  var i = WarmupPackets
  b.receive(wire[i], 11)
  doAssert b.step(11).len == 0 and b.nextTimeoutMs(11) == SackDelayMs
  doAssert b.step(12).len == 0 and b.nextTimeoutMs(12) == SackDelayMs-1
  b.receive(wire[i+1], 12)
  let ack = b.only(12, CSack)
  doAssert ack.u32(16) == wire[i+1].u32(16) and b.nextTimeoutMs(12) == -1
  b.receive(wire[i+2], 13)
  doAssert b.step(13).len == 0
  discard b.only(13 + SackDelayMs, CSack)
  doAssert b.nextTimeoutMs(13 + SackDelayMs) == -1
  var urgent = wire[i+3]
  urgent[13] = char(ord(urgent[13]) or ImmediateAck)
  urgent.finishPacket()
  b.receive(urgent, 18)
  discard b.only(18, CSack)
  b.receive(wire[i+4], 19)
  doAssert b.step(19).len == 0
  b.receive(wire[i+6], 19)
  let gap = b.only(19, CSack)
  doAssert gap.u16(24) == 1
  b.receive(wire[i+5], 19)
  doAssert b.only(19, CSack).u16(24) == 0
  b.burstPackets = WarmupPackets
  b.receive(wire[i+7], 20)
  doAssert b.step(20).len == 0
  b.receive(wire[i+7], 20)
  doAssert b.only(20, CSack).u16(26) == 1
  b.burstPackets = WarmupPackets
  b.receive(wire[i+8], 20 + BurstIdleMs)
  discard b.only(20 + BurstIdleMs, CSack)
  for j in i+9 .. wire.high:
    b.receive(wire[j], 21 + BurstIdleMs)
  discard b.only(21 + BurstIdleMs, CSack)
  b.expect(0, 53, data)
  discard b.only(21 + BurstIdleMs, CSack) # Reopened window update.
  echo "PASS: burst ACK cadence, wrap, timer, urgent ACK, gaps, duplicate and idle"

block dataChannelBudget:
  let (a,b) = pair()
  doAssert a.sendQueueTarget < 256 * 1024
  a.cwnd = 256 * 1024
  doAssert a.sendQueueTarget > a.cwnd
  a.cwnd = BufferLimit
  doAssert a.sendQueueTarget == BufferLimit
  doAssert a.send(0, 53, repeat('x', 16_384))
  doAssert a.outgoing.len == 15
  echo "PASS: adaptive write queue and 15 fragments for a 16 KiB message"

block wire:
  # Independent CRC32c reference from google-crc32c, with SCTP wire byte order.
  let vector = parseHexStr("1388138800000000884eff35010000140102030400080000ffffffffffabbccd")
  doAssert vector.checksumValid and crc32c(newString(32)) == 0x8a9136aa'u32
  let a = newSctpAssociation(false)
  a.receive(vector, 0)
  let ack = a.only(0, CInitAck)
  doAssert ack.u32(4) == 0x01020304'u32 and ack.u32(16) != 0
  for i in [0, 4, 8, 20, vector.high]:
    var bad = vector
    bad[i] = char(ord(bad[i]) xor 1)
    a.receive(bad, 1)
  var wrongPort = vector
  wrongPort[0] = 'x'
  wrongPort.finishPacket()
  a.receive(wrongPort, 1)
  var badLength = vector
  badLength[15] = 'x'
  badLength.finishPacket()
  a.receive(badLength, 1)
  doAssert a.step(1).len == 0
  echo "PASS: independent CRC32c vector, ports and record framing"

block cookies:
  let a = newSctpAssociation(true)
  let b = newSctpAssociation(false)
  let init = a.only(0, CInit)
  doAssert a.nextTimeoutMs(0) == 1000 and a.step(999).len == 0
  doAssert a.only(1000, CInit) == init and a.nextTimeoutMs(1000) == 2000
  b.receive(init, 1000)
  a.receive(b.only(1000, CInitAck), 1001)
  let cookie = a.only(1001, CCookieEcho)
  var invalid = cookie
  invalid[^1] = char(ord(invalid[^1]) xor 1)
  invalid.finishPacket()
  b.receive(invalid, 1002)
  doAssert not b.established and b.step(1002).len == 0
  b.receive(cookie, 1002)
  discard b.only(1002, CCookieAck)
  doAssert a.only(2001, CCookieEcho) == cookie
  b.receive(cookie, 2002)
  a.receive(b.only(2002, CCookieAck), 2003)
  doAssert a.established and b.established
  let other = newSctpAssociation(false)
  other.receive(init, 0)
  a.receive(other.only(0, CInitAck), 0)
  other.receive(other.packet(other.tag, CCookieEcho, other.cookie), CookieLife + 1)
  doAssert not other.established
  echo "PASS: INIT and COOKIE ECHO retries, cookie isolation and expiry"

block ordered:
  let (a,b) = pair(crossed = true, firstTsn = high(uint32) - 1)
  let payload = repeat("abc\0", (3 * MaxPayload) div 4 + 1) # Fourth fragment arrives later.
  doAssert a.send(0, 50, "open") and a.send(0, 53, payload)
  doAssert a.send(1, 53, "other")
  let packets = a.step(10)
  doAssert packets.len == MaxBurst and a.nextTimeoutMs(10) == 0
  var bad = packets[0]
  bad[5] = char(ord(bad[5]) xor 1)
  bad.finishPacket()
  b.receive(bad, 10)
  doAssert b.receivedAmount == 0 and b.step(10).len == 0
  for i in [3, 1, 1, 2]: b.receive(packets[i], 11)
  let ack = b.only(11, CSack)
  doAssert ack.u32(16) == high(uint32) - 2
  doAssert ack.u16(24) == 1 and ack.u16(26) == 1
  doAssert ack.u16(28) == 2 and ack.u16(30) == 4
  var m: SctpMessage
  doAssert not b.popMessage(m)
  b.receive(packets[0], 12)
  b.expect(0, 50, "open")
  doAssert not b.popMessage(m)
  a.receive(b.only(12, CSack), 13)
  var now = 14'i64
  transfer(a, b, now)
  b.expect(0, 53, payload)
  b.expect(1, 53, "other")
  doAssert not b.popMessage(m) and a.bufferedAmount == 0
  echo "PASS: crossed opening, wrong tags, duplicate/reordered fragments, TSN wrap and stream order"

block loss:
  let (a,b) = pair()
  let message = repeat("x", MaxPayload * 4)
  doAssert a.send(0, 53, message)
  let packets = a.step(10)
  let cwnd = a.cwnd
  for i in 1..3:
    b.receive(packets[i], 10+i)
    let ack = b.only(10+i, CSack)
    for copy in 0..3: a.receive(ack, 20+i)
    if i < 3: doAssert a.step(20+i).len == 0
  let retransmission = a.only(24, CData)
  doAssert retransmission == packets[0] and a.flight == SctpMtu - Common
  doAssert a.cwnd <= cwnd + MaxPayload
  b.receive(retransmission, 26)
  b.expect(0, 53, message)
  a.receive(b.only(26, CSack), 30)
  doAssert a.bufferedAmount == 0 and not a.recovering and a.nextTimeoutMs(30) == -1
  echo "PASS: SACK fast retransmit repairs just one hole, duplicate SACKs cannot trigger a retry"

block burstLoss:
  # Fill a grown congestion window and lose a whole burst on a path with
  # small socket buffers. A single SACK reports three noncontiguous islands.
  # A fourth packet arrives after we have already scheduled retransmission.
  let (a,b) = pair(firstTsn = high(uint32) - 5)
  let payload = repeat("t", 32 * MaxPayload)
  a.cwnd = 32 * (SctpMtu - Common)
  doAssert a.send(0, 53, payload)
  var packets: seq[string]
  for i in 0..<8: packets.add(a.step(10))
  doAssert packets.len == 32
  for i in [2, 11, 24]: b.receive(packets[i], 11)
  a.receive(b.only(11, CSack), 12)
  doAssert a.step(1009).len == 0
  let retry = a.only(1010, CData)
  doAssert retry == packets[0]
  doAssert a.flight == SctpMtu - Common and a.inFlightBytes == MaxPayload
  doAssert a.send(0, 53, "new data")
  doAssert a.step(1010).len == 0 and a.nextTimeoutMs(1010) == 2000
  b.receive(packets[7], 1011)
  b.receive(retry, 1011)
  a.receive(b.only(1011, CSack), 1012)
  var now = 1013'i64
  var expected = 1
  while a.bufferedAmount > 0:
    let batch = a.step(now)
    doAssert batch.len in 1..MaxBurst
    for p in batch:
      if expected in [2, 7, 11, 24]: inc expected
      if expected < packets.len: doAssert p == packets[expected]
      inc expected
      b.receive(p, now + 1)
    a.receive(b.only(now + 1, CSack), now + 2)
    now += 3
    doAssert now < 1150
  doAssert expected == 33 and a.flight == 0 and a.inFlightBytes == 0
  doAssert a.nextTimeoutMs(now) == -1
  b.expect(0, 53, payload)
  b.expect(0, 53, "new data")
  echo "PASS: one T3 timeout recovers a burst, skips late and gap ACKs and sends new DATA last"

block repeatedBurstLoss:
  let (a,b) = pair()
  let payload = repeat("u", 4 * MaxPayload)
  doAssert a.send(0, 53, payload)
  let batch = a.step(10)
  doAssert batch.len == 4 and a.only(1010, CData) == batch[0]
  doAssert a.step(3009).len == 0 and a.only(3010, CData) == batch[0]
  doAssert a.nextTimeoutMs(3010) == 4000
  # A delayed cumulative ACK can cover DATA still waiting for its retry.
  for i in 0..2: b.receive(batch[i], 3011)
  a.receive(b.only(3011, CSack), 3012)
  doAssert a.flight == 0 and a.inFlightBytes == 0
  doAssert a.nextTimeoutMs(3012) == 0 and a.only(3012, CData) == batch[3]
  doAssert a.flight == SctpMtu - Common and a.inFlightBytes == MaxPayload
  b.receive(batch[3], 3013)
  a.receive(b.only(3013, CSack), 3014)
  b.expect(0, 53, payload)
  doAssert a.flight == 0 and a.inFlightBytes == 0 and a.nextTimeoutMs(3014) == -1
  echo "PASS: repeated timeout backs off and late cumulative ACKs cancel queued retries"

block multiFastLoss:
  let (a,b) = pair()
  let payload = repeat("m", 16 * MaxPayload)
  let mtu = SctpMtu - Common
  a.cwnd = 16 * mtu
  doAssert a.send(0, 53, payload)
  var packets: seq[string]
  for i in 0..<4: packets.add(a.step(10))
  for i in 13..15:
    b.receive(packets[i], i)
    a.receive(b.only(i, CSack), i + 1)
  doAssert a.recovering and a.retryPending == 13 and a.flight == 0
  var index = 0
  while a.nextTimeoutMs(17) == 0:
    let batch = a.step(17)
    doAssert batch.len in 1..MaxBurst
    for p in batch:
      doAssert p == packets[index]
      inc index
    doAssert a.flight < a.cwnd + mtu
  doAssert a.flight >= a.cwnd and a.retryPending > 0
  doAssert a.step(18).len == 0 and a.nextTimeoutMs(18) > 0
  for i in 0..<index: b.receive(packets[i], 19)
  a.receive(b.only(19, CSack), 20)
  var now = 21'i64
  transfer(a, b, now)
  b.expect(0, 53, payload)
  doAssert a.retryPending == 0 and not a.recovering
  echo "PASS: multiple fast retries fit the reduced congestion window without timer spin"

block retryWindow:
  let (a,b) = pair()
  let payload = repeat("w", 4 * MaxPayload)
  doAssert a.send(0, 53, payload)
  discard a.step(10)
  b.receive(a.only(1010, CData), 1011)
  var closedWindow = b.only(1011, CSack)
  for i in 20..23: closedWindow[i] = '\0'
  closedWindow.finishPacket()
  a.receive(closedWindow, 1012)
  doAssert a.peerWindow == 0 and a.retryPending == 3 and a.flight == 0
  doAssert a.step(1012).len == 0 and a.nextTimeoutMs(1012) > 0
  a.receive(b.sack(), 1013)
  doAssert a.nextTimeoutMs(1013) == 0
  var now = 1014'i64
  transfer(a, b, now)
  b.expect(0, 53, payload)
  doAssert a.flight == 0 and a.inFlightBytes == 0
  echo "PASS: queued timeout retries wait for the advertised window to reopen"

block retries:
  let (a,b) = pair()
  doAssert a.send(0, 53, "reliable")
  let original = a.only(10, CData)
  doAssert a.only(1010, CData) == original and a.nextTimeoutMs(1010) == 2000
  doAssert a.only(3010, CData) == original and a.nextTimeoutMs(3010) == 4000
  b.receive(original, 3020)
  a.receive(b.only(3020, CSack), 3030)
  doAssert a.srtt == 0 and a.bufferedAmount == 0
  doAssert a.send(0, 53, "lost")
  var now = 3040'i64
  for i in 0..DataRetries:
    discard a.only(now, CData)
    let delay = a.nextTimeoutMs(now)
    doAssert delay in 1000..60000
    now += delay
  discard a.only(now, CAbort)
  doAssert a.closed and a.error.len > 0 and a.nextTimeoutMs(now) == -1
  echo "PASS: Karn RTT sampling, bounded exponential timeout and terminal error"

block windows:
  let (a,b) = pair()
  let large = repeat("01234567", 32768)
  doAssert not a.send(0, 53, "") and not a.send(0, 53, large & "x")
  doAssert a.send(0, 53, large) and a.send(0, 53, large)
  doAssert not a.send(0, 53, "full")
  var now = 5'i64
  transfer(a, b, now)
  doAssert b.receivedAmount == BufferLimit and a.peerWindow == 0
  doAssert a.send(0, 53, "after")
  doAssert a.step(now).len == 0 and a.nextTimeoutMs(now) > 0
  for attempt in 0..DataRetries:
    now += a.nextTimeoutMs(now)
    let probe = a.only(now, CData)
    b.receive(probe, now)
    a.receive(b.only(now, CSack), now)
    doAssert a.established and a.bufferedAmount == 5 and a.nextTimeoutMs(now) > 0
  b.expect(0, 53, large)
  discard b.only(now, CSack) # Lose the window update.
  now += a.nextTimeoutMs(now)
  b.receive(a.only(now, CData), now)
  a.receive(b.only(now, CSack), now)
  doAssert a.bufferedAmount == 0
  b.expect(0, 53, large)
  b.expect(0, 53, "after")
  doAssert b.receivedAmount == 0
  echo "PASS: bounded queues, zero-window probes, paused reader and lost reopening update"

proc fillMessageQueue(reorder: bool): tuple[a,b: SctpAssociation, now: int64] =
  let (a,b) = pair()
  var now = 5'i64
  for i in 0..<MaxChunks-1:
    doAssert a.send(0, 53, "a")
    b.receive(a.only(now, CData), now)
    a.receive(b.only(now, CSack), now)
    inc now
  # The last two messages were sent before the sender could learn that
  # only one receiver slot remained. Exercise both arrival orders.
  doAssert a.send(0, 53, "b") and a.send(0, 53, "c")
  let packets = a.step(now)
  doAssert packets.len == 2
  for n in 0..1:
    let i = if reorder: 1 - n else: n
    b.receive(packets[i], now)
    a.receive(b.only(now, CSack), now)
  doAssert a.peerWindow == 0 and a.sent == 1 and b.received.len == MaxChunks
  (a,b,now)

block closedDuringFlight:
  var (a,b,now) = fillMessageQueue(false)
  let before = a.cwnd
  for i in 0..2*DataRetries+2:
    let delay = a.nextTimeoutMs(now)
    doAssert delay in InitialRto..MaxRto
    now += delay
    b.receive(a.only(now, CData), now)
    let ack = b.only(now, CSack)
    if i mod 2 == 0: a.receive(ack, now) # Intermittent return-path loss.
    doAssert a.established and a.cwnd == before
  b.expect(0, 53, "a")
  a.receive(b.only(now, CSack), now)
  doAssert a.nextTimeoutMs(now) == 0 and a.rto == InitialRto
  b.receive(a.only(now, CData), now)
  a.receive(b.only(now, CSack), now)
  for i in 0..<MaxChunks-2: b.expect(0, 53, "a")
  b.expect(0, 53, "b")
  b.expect(0, 53, "c")
  doAssert b.receivedAmount == 0 and a.bufferedAmount == 0
  echo "PASS: a responsive reader can pause mid-burst and resume without a loss penalty"

block reorderedAtLimit:
  var (a,b,now) = fillMessageQueue(true)
  b.expect(0, 53, "a")
  discard b.only(now, CSack) # Lose the update promoting the reordered DATA.
  now += a.nextTimeoutMs(now)
  b.receive(a.only(now, CData), now)
  a.receive(b.only(now, CSack), now)
  for i in 0..<MaxChunks-2: b.expect(0, 53, "a")
  b.expect(0, 53, "b")
  b.expect(0, 53, "c")
  doAssert a.bufferedAmount == 0 and b.receivedAmount == 0
  echo "PASS: a lost ACK at the message limit cannot strand the last reordered DATA"

block silentWindow:
  var (a,b,now) = fillMessageQueue(false)
  for i in 0..DataRetries:
    now += a.nextTimeoutMs(now)
    discard a.step(now)
  doAssert a.closed and a.error.len > 0 and b.established
  echo "PASS: a vanished zero-window peer still has a finite retry budget"

block shutdown:
  let (a,b) = pair()
  doAssert a.send(1, 53, "last")
  a.close()
  doAssert not a.send(1, 53, "too late")
  b.receive(a.only(10, CData), 11)
  a.receive(b.only(11, CSack), 12)
  let request = a.only(12, CShutdown)
  b.receive(request, 13)
  a.receive(b.only(13, CShutdownAck), 14)
  b.receive(a.only(14, CShutdownComplete), 15)
  doAssert a.closed and b.closed and a.error == "" and b.error == ""
  b.expect(1, 53, "last")
  echo "PASS: graceful shutdown drains queued DATA before closing"

block lostShutdownComplete:
  let (a,b) = pair(crossed = true)
  doAssert a.send(1, 53, "final bytes")
  b.receive(a.only(10, CData), 11)
  a.receive(b.only(11, CSack), 12)
  a.close()
  b.receive(a.only(12, CShutdown), 13)
  a.receive(b.only(13, CShutdownAck), 14)
  discard a.only(14, CShutdownComplete) # Lost just as the peer retired DTLS.
  var now = 15'i64
  for i in 1..<InitAttempts:
    now += b.nextTimeoutMs(now)
    discard b.only(now, CShutdownAck)
  now += b.nextTimeoutMs(now)
  doAssert b.step(now).len == 0 and b.closed and b.error.len == 0
  b.expect(1, 53, "final bytes")
  # Local shutdown without the peer's ACK still fails explicitly.
  let (silent, _) = pair()
  silent.close()
  for i in 0..<InitAttempts:
    discard silent.only(now, CShutdown)
    now += silent.nextTimeoutMs(now)
  doAssert silent.step(now).len == 0 and silent.closed and silent.error.len > 0
  echo "PASS: losing only SHUTDOWN COMPLETE preserves unread data at graceful EOF"

block crossedShutdown:
  let (a,b) = pair(crossed = true)
  a.close()
  b.close()
  let fromA = a.only(10, CShutdown)
  let fromB = b.only(10, CShutdown)
  a.receive(fromB, 11)
  b.receive(fromA, 11)
  let ackA = a.only(11, CShutdownAck)
  discard b.only(11, CShutdownAck) # A duplicate request must repeat the ACK.
  b.receive(fromA, 12)
  a.receive(b.only(12, CShutdownAck), 13)
  b.receive(ackA, 13)
  discard a.only(13, CShutdownComplete)
  discard b.only(13, CShutdownComplete)
  doAssert a.closed and b.closed and a.error.len == 0 and b.error.len == 0
  echo "PASS: crossed shutdown requests tolerate delayed and duplicate control packets"

block delayedChannelOpen:
  # Replay an ordinary DCEP OPEN, its SACK, the DATA_CHANNEL_ACK and a
  # first write. Neither transport retries nor old cookies reopen a stream.
  let a = newSctpAssociation(true)
  let b = newSctpAssociation(false)
  let init = a.only(0, CInit)
  b.receive(init, 1)
  let reply = b.only(1, CInitAck)
  a.receive(reply, 2)
  let cookie = a.only(2, CCookieEcho)
  b.receive(cookie, 3)
  discard b.only(3, CCookieAck)
  b.receive(a.only(1002, CCookieEcho), 1003)
  a.receive(b.only(1003, CCookieAck), 1004)
  let open = "\x03\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  doAssert a.send(1, 50, open)
  let first = a.only(1005, CData)
  b.receive(first, 1006)
  b.expect(1, 50, open)
  discard b.only(1006, CSack)
  doAssert b.send(1, 50, "\x02") and b.send(1, 53, "payload")
  let response = b.step(1007)
  doAssert response.len == 2
  a.receive(response[1], 1008)
  a.receive(response[1], 1009)
  var m: SctpMessage
  doAssert not a.popMessage(m)
  b.receive(a.only(1009, CSack), 1010)
  a.receive(reply, 1011)
  b.receive(cookie, 1011)
  a.receive(b.only(1011, CCookieAck), 1012)
  b.receive(a.only(2005, CData), 2006)
  doAssert not b.popMessage(m)
  a.receive(b.only(2006, CSack), 2006)
  a.receive(b.only(2007, CData), 2008)
  a.expect(1, 50, "\x02")
  a.expect(1, 53, "payload")
  a.receive(response[0], 2009)
  doAssert not a.popMessage(m)
  b.receive(a.only(2009, CSack), 2010)
  doAssert a.established and b.established and a.bufferedAmount + b.bufferedAmount == 0
  echo "PASS: delayed cookie, DCEP retries and early DATA are delivered once in stream order"

block repeatedShutdownAck:
  let (a,b) = pair()
  a.close()
  b.receive(a.only(10, CShutdown), 11)
  let ack = b.only(11, CShutdownAck)
  a.receive(ack, 12)
  discard a.only(12, CShutdownComplete)
  let retry = b.only(1011, CShutdownAck)
  a.receive(retry, 1012)
  a.receive(retry, 1012)
  doAssert a.closed and a.nextTimeoutMs(1012) == 0
  let confirmation = a.only(1012, CShutdownComplete)
  doAssert confirmation[13] == '\x01' and confirmation.u32(4) == ack.u32(4)
  b.receive(confirmation, 1013)
  doAssert b.closed and b.error.len == 0 and a.nextTimeoutMs(1013) == -1
  echo "PASS: a retained association answers duplicate SHUTDOWN ACKs without reopening"

block sequenceRollover:
  let (a,b) = pair(crossed = true)
  doAssert a.roundTripMs == 0
  var now = 10'i64
  for i in 0..65536:
    let data = $i
    doAssert a.send(1, 53, data)
    let wire = a.only(now, CData)
    doAssert wire.u16(22) == uint16(i and 65535)
    b.receive(wire, now + 1)
    b.expect(1, 53, data)
    a.receive(b.only(now + 1, CSack), now + 2)
    now += 3
  doAssert a.roundTripMs == 2 and a.bufferedAmount == 0 and b.receivedAmount == 0
  echo "PASS: ordered delivery survives 65,537 messages and SSN rollover"

block bundled:
  let (a,b) = pair()
  var m: SctpMessage
  doAssert a.send(1, 50, "open") and a.send(1, 53, "payload")
  let packets = a.step(15)
  var wire = packets[0] & packets[1][Common..^1]
  wire.finishPacket()
  var bad = wire & "\x00\x00\x00\x03"
  bad.finishPacket()
  b.receive(bad, 16)
  doAssert not b.popMessage(m) and not b.closed
  b.receive(wire, 17)
  b.expect(1, 50, "open")
  b.expect(1, 53, "payload")
  a.receive(b.only(17, CSack), 18)
  doAssert a.send(1, 53, "unordered")
  wire = a.only(19, CData)
  wire[13] = char(ord(wire[13]) or Unordered)
  wire.finishPacket()
  b.receive(wire, 20)
  doAssert b.popMessage(m) and m.unordered and m.data == "unordered"
  echo "PASS: bundled records, malformed length rejection and unordered flag propagation"

block staleSacks:
  let (a,b) = pair()
  doAssert a.send(0, 53, repeat("x", 4 * MaxPayload))
  let packets = a.step(10)
  b.receive(packets[1], 11)
  let earlier = b.only(11, CSack)
  b.receive(packets[2], 12)
  let later = b.only(12, CSack)
  for n in 0..4:
    a.receive(earlier, 15)
    a.receive(later, 16)
  doAssert a.step(16).len == 0 and a.flight == 2 * (SctpMtu - Common)
  doAssert a.inFlightBytes == 2 * MaxPayload
  b.receive(packets[3], 17)
  a.receive(b.only(17, CSack), 18)
  doAssert a.only(18, CData) == packets[0]
  b.receive(packets[0], 19)
  a.receive(b.only(19, CSack), 20)
  doAssert a.flight == 0 and a.inFlightBytes == 0 and a.retryPending == 0
  echo "PASS: stale SACKs cannot multiply loss reports or charge payload twice"

block reopened:
  let (a,b) = pair()
  doAssert a.send(0, 53, "probe")
  a.peerWindow = 0
  doAssert a.step(100).len == 0
  discard a.only(1100, CData)
  let before = a.cwnd
  a.receive(b.sack(), 1110)
  doAssert a.nextTimeoutMs(1110) == 0
  b.receive(a.only(1110, CData), 1120)
  b.expect(0, 53, "probe")
  a.receive(b.only(1120, CSack), 1130)
  doAssert a.cwnd == before and a.bufferedAmount == 0 and a.retries == 0
  echo "PASS: window reopening promptly resends a probe without congestion penalty"

block heartbeatsAndReset:
  let (a,b) = pair()
  let info = "\x00\x01\x00\x08ping"
  b.receive(a.packet(b.tag, CHeartbeat, info), 10)
  doAssert b.only(10,CHeartbeatAck)[16..^1] == info
  doAssert a.send(1, 53, "prior data")
  let wire = a.only(11, CData)
  var request: string
  request.put16(PResetOutgoing)
  request.put16(18)
  request.put32(a.initialTsn)
  request.put32(b.initialTsn - 1)
  request.put32(a.initialTsn)
  request.put16(1)
  b.receive(a.packet(b.tag, CReconfig, request), 12)
  doAssert b.only(12, CReconfig).u32(24) == 6 and b.established
  b.receive(wire, 13)
  b.expect(1, 53, "prior data")
  let responses = b.step(14)
  doAssert responses.len >= 2 and ord(responses[0][12]) == CReconfig
  doAssert responses[0].u32(24) == 1 and not b.established
  echo "PASS: heartbeat response and deferred data-channel close honor pending DATA"

block unrelatedReset:
  let (a,b) = pair()
  let open = "\x03\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  doAssert a.send(1, 50, open)
  b.receive(a.only(10, CData), 11)
  b.expect(1, 50, open)
  a.receive(b.only(11, CSack), 12)
  proc resetFor(seq: uint32, ids: openArray[uint16]): string =
    var request: string
    request.put16(PResetOutgoing)
    request.put16(16 + ids.len * 2)
    request.put32(seq)
    request.put32(b.initialTsn - 1)
    request.put32(a.initialTsn)
    for id in ids: request.put16(id)
    a.packet(b.tag, CReconfig, request)
  let other = resetFor(a.initialTsn, [3'u16])
  for now in 13..14:
    b.receive(other, now)
    doAssert b.only(now, CReconfig).u32(24) == 1 and b.established
  doAssert b.send(1, 50, "\x02")
  a.receive(b.only(15, CData), 16)
  a.expect(1, 50, "\x02")
  b.receive(a.only(16, CSack), 17)
  b.receive(resetFor(a.initialTsn + 1, [3'u16, 1'u16]), 18)
  let closed = b.step(18)
  doAssert closed.len == 2 and closed[0].u32(24) == 1 and not b.established
  echo "PASS: duplicate resets of unrelated streams preserve the negotiated DCEP channel"

block invalidFragments:
  let (a,b) = pair()
  doAssert a.send(0, 53, repeat("x", MaxPayload * 2))
  let packets = a.step(11)
  b.receive(packets[0], 12)
  var wrong = packets[1]
  wrong[21] = char(1)
  wrong.finishPacket()
  b.receive(wrong, 13)
  doAssert b.closed and b.error.len > 0 and b.receivedAmount == 0
  a.receive(b.only(13, CAbort), 14)
  doAssert a.closed and a.error.len > 0
  echo "PASS: inconsistent fragments cannot cross streams or expose partial data"

block impairedNetwork:
  # Wake only for an arrival or a transport timer. Polling on every tick
  # would hide a missing wakeup after a lost DATA packet or SACK.
  type Arrival = tuple[at: int64, dest: SctpAssociation, wire: string]
  var pending: seq[Arrival]
  var seed = 92348236'u32
  proc draw(n: int): int =
    seed = seed * 1664525'u32 + 1013904223'u32
    int(seed shr 8) mod n
  proc payload(i: int): string = $i & repeat(char(i mod 256), 8192 + i mod 900)
  let a = newSctpAssociation(true)
  let b = newSctpAssociation(true)
  var now = 0'i64
  var sent, received, lost, duplicated: int
  const count = 256
  for round in 0 ..< 50000:
    var i = 0
    while i < pending.len:
      if pending[i].at > now:
        inc i
        continue
      let event = pending[i]
      pending.del(i)
      event.dest.receive(event.wire, now)
    doAssert not a.closed and not b.closed, a.error & " " & b.error
    while a.established and sent < count and a.send(0, 53, payload(sent)):
      inc sent
    var m: SctpMessage
    while b.popMessage(m):
      doAssert m.streamId == 0 and m.ppid == 53 and m.data == payload(received)
      inc received
    for source in [a, b]:
      let dest = if source == a: b else: a
      for wire in source.step(now):
        if draw(100) < 5:
          inc lost
          continue
        pending.add((now + 3 + draw(22), dest, wire))
        if draw(100) < 3:
          inc duplicated
          pending.add((now + 2 + draw(32), dest, wire))
    if received == count and a.bufferedAmount == 0: break
    var next = high(int64)
    for event in pending: next = min(next, event.at)
    for source in [a, b]:
      let delay = source.nextTimeoutMs(now)
      if delay >= 0: next = min(next, now + max(1, delay))
    doAssert next < high(int64), "no scheduled wakeup with outstanding transfers"
    now = next
  doAssert received == count and a.bufferedAmount == 0
  doAssert lost > 0 and duplicated > 0
  echo "PASS: sustained ordered transfer with delay, loss and duplication in both directions"
