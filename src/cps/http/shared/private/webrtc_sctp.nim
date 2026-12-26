## Reliable ordered WebRTC data for one authenticated DTLS transport.
## This module owns no sockets or tasks. Call receive for each DTLS record,
## drain messages, then call step and arm nextTimeoutMs on the same reactor.
## All times are monotonic milliseconds. No peer wall clock is involved.
##
## Wire format and timers: RFC 9260 §§3, 5–7, 9. Single path, no address
## parameters: RFC 8261 §6.1. DCEP and PPID interpretation belong to the
## caller. This profile uses DATA, not I-DATA or partial reliability.

import std/[algorithm, deques, sysrand, tables]

const
  # Fit each 16 KiB data-channel message into 15 fragments while
  # reserving 76 bytes for DTLS in the 1200-byte datagram budget.
  SctpMtu* = 1124
  Common = 12
  DataHeader = 16
  MaxPayload = SctpMtu - Common - DataHeader
  MaxRecord = 16384
  MaxBurst = 4
  MaxControls = 32
  MaxChunks = 2048
  MaxGaps = 512
  MaxDuplicates = 32
  BufferLimit = 512 * 1024
  InitialRto = 1000'i64
  MaxRto = 60000'i64
  CookieLife = 60000'i64
  InitAttempts = 8
  DataRetries = 10
  CData = 0
  CInit = 1
  CInitAck = 2
  CSack = 3
  CHeartbeat = 4
  CHeartbeatAck = 5
  CAbort = 6
  CShutdown = 7
  CShutdownAck = 8
  CError = 9
  CCookieEcho = 10
  CCookieAck = 11
  CShutdownComplete = 14
  CReconfig = 130
  CPad = 132
  PStateCookie = 7
  PSupported = 0x8008
  PResetOutgoing = 13
  PResetResponse = 16
  BeginFragment = 2
  EndFragment = 1
  Unordered = 4
  ImmediateAck = 8
  SackDelayMs = 4'i64
  WarmupPackets = 64
  BurstIdleMs = 20'i64

type
  SctpMessage* = object
    streamId*: uint16
    ppid*: uint32
    unordered*: bool
    data*: string

  Phase = enum
    listening, initiating, echoing, opened, draining, shuttingDown,
    peerShuttingDown, shutdownAckSent, terminated

  Parameters = object
    tag, initialTsn: uint32
    window: int
    inbound, outbound: uint16
    cookie: string
    reconfig: bool

  Fragment = object
    id, ssn: uint16
    ppid: uint32
    flags: int
    data: string

  # A chunk retained for a cumulative ACK is not necessarily in flight.
  # Queued retries and selective ACKs both release congestion and rwnd credit.
  TxState = enum txIdle, txFlying, txSacked, txRetry

  Outgoing = object
    packet: string
    size: int
    sentAt: int64
    misses: int
    state: TxState
    acknowledgedOnce, retransmitted: bool

  SctpAssociation* = ref object
    phase: Phase
    failure: string
    localPort, remotePort: uint16
    tag, initialTsn: uint32
    peer: Parameters
    pendingPeer: Parameters
    cookie: string
    cookieUntil: int64
    control: Deque[string]
    handshake: string
    controlTime, controlRto: int64
    controlCount: int
    sentShutdownComplete: bool
    maxMessageSize: int
    rxNext: uint32
    rxSequences: Table[uint16, uint16]
    received: Deque[SctpMessage]
    partial: Fragment
    gaps: Table[uint32, Fragment]
    duplicates: seq[uint32]
    rxBytes, advertised: int
    sackPending: bool
    sackDue, lastData: int64
    burstPackets: int
    txNext, txAck: uint32
    txSequences: Table[uint16, uint16]
    outgoing: Deque[Outgoing] # Sent prefix retained until cumulative acknowledgement.
    sent, buffered, flight, inFlightBytes: int
    selective: bool
    retryPending, retryHead: int
    fastAllowance: bool
    peerWindow, cwnd, threshold, credit: int
    timer, probeAt, rto, srtt, variance: int64
    retries: int
    probing, probeAnswered, recovering: bool
    recoveryEnd: uint32
    resetPending: string
    peerResetSeq: uint32

func u16(s: string, i: int): uint16 {.inline.} =
  uint16(ord(s[i]) shl 8 or ord(s[i+1]))

func u32(s: string, i: int): uint32 {.inline.} =
  uint32(u16(s, i)) shl 16 or uint32(u16(s, i+2))

proc put16(s: var string, n: SomeInteger) {.inline.} =
  s.add(char((n shr 8) and 255))
  s.add(char(n and 255))

proc put32(s: var string, n: uint32) {.inline.} =
  s.put16(n shr 16)
  s.put16(n)

func aligned(n: int): int {.inline.} = (n + 3) and not 3

func distance(tsn, base: uint32): int {.inline.} =
  ## The bounded transmit and receive queues are much smaller than 2^31.
  int(cast[int32](tsn - base))

const Crc32cTables = block:
  # Slicing by eight. Each further table advances a byte's contribution
  # by another eight bits of the reflected Castagnoli polynomial.
  var table: array[8, array[256, uint32]]
  for i in 0..255:
    var v = uint32(i)
    for bit in 0..7:
      v = (v shr 1) xor (if (v and 1) != 0: 0x82f63b78'u32 else: 0'u32)
    table[0][i] = v
  for n in 1..7:
    for i in 0..255:
      let v = table[n-1][i]
      table[n][i] = (v shr 8) xor table[0][v and 255]
  table

func crc32cPortable(s: string): uint32 =
  # RFC 9260 Appendix A. Treat bytes 8..11 as zero without modifying
  # the input. The first four octets of each group are little-endian.
  var crc = high(uint32)
  var i = 0
  while i <= s.len - 8:
    if i != 8:
      when cpuEndian == littleEndian:
        var word: uint32
        copyMem(addr word, unsafeAddr s[i], sizeof(word))
        crc = crc xor word
      else:
        crc = crc xor uint32(s[i]) xor (uint32(s[i+1]) shl 8) xor
              (uint32(s[i+2]) shl 16) xor (uint32(s[i+3]) shl 24)
    crc = Crc32cTables[7][crc and 255] xor Crc32cTables[6][(crc shr 8) and 255] xor
          Crc32cTables[5][(crc shr 16) and 255] xor Crc32cTables[4][crc shr 24] xor
          Crc32cTables[3][ord(s[i+4])] xor Crc32cTables[2][ord(s[i+5])] xor
          Crc32cTables[1][ord(s[i+6])] xor Crc32cTables[0][ord(s[i+7])]
    i += 8
  while i < s.len:
    let octet = if i in 8..11: 0 else: ord(s[i])
    crc = (crc shr 8) xor Crc32cTables[0][int(crc and 255) xor octet]
    inc i
  not crc

when defined(macosx) and defined(arm64) and defined(clang) and
    cpuEndian == littleEndian and not defined(cpsSctpPortableCrc):
  # Apple silicon's default macOS target includes the CRC extension.
  # These compiler builtins lower to CRC32CX/W/B with no runtime library.
  func crcByte(c: uint32, x: uint8): uint32 {.importc: "__builtin_arm_crc32cb", nodecl.}
  func crcWord(c, x: uint32): uint32 {.importc: "__builtin_arm_crc32cw", nodecl.}
  func crcLong(c: uint32, x: uint64): uint32 {.importc: "__builtin_arm_crc32cd", nodecl.}

  func crc32c(s: string): uint32 =
    if s.len < Common: return crc32cPortable(s)
    var word: uint64
    copyMem(addr word, unsafeAddr s[0], sizeof(word))
    var crc = crcWord(crcLong(high(uint32), word), 0)
    var i = Common
    while i <= s.len - 8:
      copyMem(addr word, unsafeAddr s[i], sizeof(word))
      crc = crcLong(crc, word)
      i += 8
    if i <= s.len - 4:
      var half: uint32
      copyMem(addr half, unsafeAddr s[i], sizeof(half))
      crc = crcWord(crc, half)
      i += 4
    while i < s.len:
      crc = crcByte(crc, uint8(s[i]))
      inc i
    not crc
else:
  func crc32c(s: string): uint32 {.inline.} = crc32cPortable(s)

func checksumValid(s: string): bool =
  let value = crc32c(s)
  for i in 0..3:
    if s[8+i] != char(value shr (8*i) and 255): return false
  true

proc finishPacket(s: var string) =
  while (s.len and 3) != 0: s.add('\0')
  let value = crc32c(s)
  for i in 0..3: s[8+i] = char(value shr (8*i) and 255)

proc header(a: SctpAssociation, tag: uint32, kind, flags, length: int): string =
  result = newStringOfCap(Common + aligned(length))
  result.put16(a.localPort)
  result.put16(a.remotePort)
  result.put32(tag)
  result.put32(0)
  result.add(char(kind))
  result.add(char(flags))
  result.put16(length)

proc packet(a: SctpAssociation, tag: uint32, kind: int, body = "", flags = 0): string =
  result = a.header(tag, kind, flags, body.len + 4)
  result.add(body)
  result.finishPacket()

proc queue(a: SctpAssociation, packet: sink string) =
  if a.control.len < MaxControls and packet.len <= SctpMtu:
    a.control.addLast(move packet)

proc randomBytes(size: int): string =
  let data = urandom(size)
  if data.len != size: raise newException(IOError, "SCTP random generator unavailable")
  result = newString(size)
  copyMem(addr result[0], unsafeAddr data[0], size)

proc newSctpAssociation*(active: bool, localPort = 5000'u16, remotePort = 5000'u16,
                         maxMessageSize = 262144): SctpAssociation =
  ## Construct after DTLS connects. Both SDP endpoints should set active
  ## (RFC 8841 §9.3). Passive operation waits for the remote INIT.
  if localPort == 0 or remotePort == 0 or maxMessageSize notin 1..BufferLimit:
    raise newException(ValueError, "Invalid SCTP ports or message limit")
  let seed = randomBytes(8)
  let initial = seed.u32(4)
  result = SctpAssociation(phase: (if active: initiating else: listening),
    localPort: localPort, remotePort: remotePort, maxMessageSize: maxMessageSize,
    tag: max(1'u32, seed.u32(0)), initialTsn: initial, txNext: initial,
    txAck: initial - 1, advertised: BufferLimit, rto: InitialRto,
    cwnd: min(4 * (SctpMtu - Common), max(2 * (SctpMtu - Common), 4404)),
    threshold: BufferLimit)

proc established*(a: SctpAssociation): bool {.inline.} =
  ## True after the cookie handshake and before either side starts closing.
  a.phase == opened

proc closed*(a: SctpAssociation): bool {.inline.} =
  ## True after shutdown or failure. Flush any final response with step.
  a.phase == terminated

proc error*(a: SctpAssociation): string {.inline.} =
  ## Local failure description. Empty during operation and graceful shutdown.
  a.failure

proc bufferedAmount*(a: SctpAssociation): int {.inline.} =
  ## Payload bytes awaiting transmission or cumulative acknowledgement.
  a.buffered

proc sendQueueTarget*(a: SctpAssociation): int {.inline.} =
  ## Leave enough queued for the next burst as cwnd grows. Credit for
  ## actual transmission still comes from congestion and receiver windows.
  min(BufferLimit, a.cwnd + MaxBurst * SctpMtu)

proc receivedAmount*(a: SctpAssociation): int {.inline.} =
  ## Unread payload bytes, including incomplete and out-of-order messages.
  a.rxBytes

proc roundTripMs*(a: SctpAssociation): float {.inline.} =
  ## Smoothed DATA acknowledgement delay. Zero until a clean sample arrives.
  a.srtt.float

proc terminate(a: SctpAssociation, reason = "") =
  a.phase = terminated
  a.failure = reason
  a.handshake = ""
  a.cookie = ""
  a.control.clear()
  a.outgoing.clear()
  a.gaps.clear()
  reset(a.partial)
  a.rxBytes = 0
  for m in a.received: a.rxBytes += m.data.len
  a.buffered = 0
  a.sent = 0
  a.flight = 0
  a.inFlightBytes = 0
  a.retryPending = 0
  a.fastAllowance = false
  a.sackPending = false
  a.sackDue = 0

proc abortAssociation(a: SctpAssociation, reason: string) =
  a.terminate(reason)
  if a.peer.tag != 0: a.queue(a.packet(a.peer.tag, CAbort))

proc close*(a: SctpAssociation) =
  ## Stop accepting writes. Keep stepping until closed to drain pending data
  ## and complete the SHUTDOWN transaction.
  case a.phase
  of opened: a.phase = draining
  of initiating, listening, echoing: a.terminate()
  else: discard

proc arm(a: SctpAssociation, phase: Phase, message: sink string) =
  a.phase = phase
  a.handshake = move message
  a.controlCount = 0
  a.controlRto = InitialRto
  a.controlTime = 0

proc initPacket(a: SctpAssociation, response: bool): string =
  var body: string
  body.put32(a.tag)
  body.put32(BufferLimit.uint32)
  body.put16(if response: a.pendingPeer.inbound else: high(uint16))
  body.put16(high(uint16))
  body.put32(a.initialTsn)
  if response:
    body.put16(PStateCookie)
    body.put16(a.cookie.len + 4)
    body.add(a.cookie)
  body.put16(PSupported)
  body.put16(5)
  body.add(char(CReconfig))
  if response: a.packet(a.pendingPeer.tag, CInitAck, body)
  else: a.packet(0, CInit, body)

proc readParameters(s: string, p: var Parameters): bool =
  if s.len < 16: return false
  p.tag = s.u32(0)
  p.window = min(BufferLimit, int(s.u32(4)))
  p.outbound = s.u16(8)
  p.inbound = s.u16(10)
  p.initialTsn = s.u32(12)
  if p.tag == 0 or p.window < 1500 or p.outbound == 0 or p.inbound == 0: return false
  var i = 16
  while i < s.len:
    if i + 4 > s.len: return false
    let size = int(s.u16(i+2))
    if size < 4 or size > s.len - i: return false
    case int(s.u16(i))
    of PStateCookie:
      if p.cookie.len > 0 or size == 4 or size > SctpMtu - Common: return false
      p.cookie = s[i+4 ..< i+size]
    of PSupported:
      for j in i+4 ..< i+size:
        if ord(s[j]) == CReconfig: p.reconfig = true
    of 5, 6, 12: return false # No IPv4/IPv6 addresses on the DTLS transport.
    of 9: discard # Cookie preservative
    else:
      if s.u16(i) < 0x8000: break
    i += aligned(size)
  true

proc samePeer(x, y: Parameters): bool {.inline.} =
  x.tag == y.tag and x.initialTsn == y.initialTsn

proc openedWith(a: SctpAssociation, remote: Parameters) =
  a.peer = remote
  a.peer.cookie = ""
  a.rxNext = remote.initialTsn
  a.peerResetSeq = remote.initialTsn
  a.peerWindow = remote.window
  a.threshold = remote.window
  a.phase = opened
  a.handshake = ""

proc handleInit(a: SctpAssociation, body: string, now: int64) =
  var remote: Parameters
  if not readParameters(body, remote) or remote.cookie.len > 0: return
  if a.phase >= echoing and not samePeer(a.peer, remote): return
  # A single opaque cookie references only this DTLS association's pending
  # state. No peer-supplied state is serialized or trusted in COOKIE ECHO.
  # Crossed INITs retain our tag, TSN, current handshake and its timer.
  if not samePeer(a.pendingPeer, remote) or now >= a.cookieUntil:
    a.cookie = randomBytes(32)
    a.cookieUntil = now + CookieLife
    a.pendingPeer = remote
  a.queue(a.initPacket(true))

proc handleInitAck(a: SctpAssociation, body: string) =
  if a.phase != initiating: return
  var remote: Parameters
  if not readParameters(body, remote) or remote.cookie.len == 0: return
  a.peer = remote
  a.arm(echoing, a.packet(remote.tag, CCookieEcho, remote.cookie))

proc handleCookie(a: SctpAssociation, body: string, now: int64): bool =
  if a.cookie.len == 0 or a.cookie != body: return false
  if now >= a.cookieUntil and a.phase < opened:
    var cause: string
    cause.put16(3) # RFC 9260 §3.3.10.3: Stale Cookie Error
    cause.put16(8)
    cause.put32(uint32(min(now - a.cookieUntil, int64(high(uint32)) div 1000) * 1000))
    a.queue(a.packet(a.pendingPeer.tag, CError, cause))
    return false
  if a.phase >= echoing and not samePeer(a.peer, a.pendingPeer): return false
  if a.phase in {listening, initiating, echoing}: a.openedWith(a.pendingPeer)
  a.queue(a.packet(a.peer.tag, CCookieAck))
  true

proc receiveWindow(a: SctpAssociation): int =
  if a.received.len >= MaxChunks: return 0
  BufferLimit - a.rxBytes

proc popMessage*(a: SctpAssociation, m: var SctpMessage): bool =
  ## The advertised window counts unconsumed messages, including their
  ## fragments. Announce a reopened window even without new inbound DATA.
  if a.received.len == 0: return false
  m = a.received.popFirst()
  a.rxBytes -= m.data.len
  if not a.closed and (a.advertised == 0 or a.receiveWindow - a.advertised >= MaxPayload):
    a.sackPending = true
    a.sackDue = 0
  true

proc deliver(a: SctpAssociation, f: sink Fragment) =
  # DATA fragments of a single user message must have consecutive TSNs.
  # Only the next cumulative TSN reaches this assembler, even after reorder.
  let beginning = (f.flags and BeginFragment) != 0
  let unordered = (f.flags and Unordered) != 0
  if beginning:
    if a.partial.data.len != 0 or (not unordered and a.rxSequences.getOrDefault(f.id) != f.ssn):
      a.abortAssociation("Unexpected SCTP message sequence")
      return
    a.partial = move f
  else:
    if a.partial.data.len == 0 or f.id != a.partial.id or f.ppid != a.partial.ppid or
        ((a.partial.flags xor f.flags) and Unordered) != 0 or
        (not unordered and f.ssn != a.partial.ssn):
      a.abortAssociation("Inconsistent SCTP message fragments")
      return
    if f.data.len > a.maxMessageSize - a.partial.data.len:
      a.abortAssociation("SCTP message exceeds the receive limit")
      return
    a.partial.data.add(f.data)
    a.partial.flags = f.flags
  if (a.partial.flags and EndFragment) != 0:
    if not unordered: a.rxSequences[a.partial.id] = a.partial.ssn + 1
    a.received.addLast(SctpMessage(streamId: a.partial.id, ppid: a.partial.ppid, unordered: unordered,
                                   data: move a.partial.data))

proc advanceReceiver(a: SctpAssociation) =
  var f: Fragment
  while not a.closed and a.received.len < MaxChunks and a.gaps.pop(a.rxNext, f):
    inc a.rxNext
    a.sackPending = true
    a.sackDue = 0
    a.deliver(move f)

proc acceptData(a: SctpAssociation, flags: int, body: string) =
  if body.len <= 12:
    a.abortAssociation("Empty SCTP DATA chunk")
    return
  let tsn = body.u32(0)
  let delta = distance(tsn, a.rxNext)
  a.sackPending = true
  if delta < 0 or tsn in a.gaps:
    if a.duplicates.len < MaxDuplicates: a.duplicates.add(tsn)
    return
  let size = body.len - 12
  if size > a.maxMessageSize or body.u16(4) >= a.peer.outbound or
      (delta == 0 and size > a.maxMessageSize - a.partial.data.len):
    a.abortAssociation("Invalid SCTP DATA size or stream")
    return
  if delta > high(uint16).int - 1 or a.received.len >= MaxChunks: return
  if delta > 0 and (a.gaps.len >= MaxGaps or size > a.receiveWindow - MaxRecord): return
  # The hole may be part of a large message. If necessary renege on later
  # gap ACKs to let its final contiguous chunks complete (RFC 9260 §6.2).
  while size > a.receiveWindow and a.gaps.len > 0:
    var far = a.rxNext
    for later in a.gaps.keys:
      if distance(later, far) > 0: far = later
    a.rxBytes -= a.gaps[far].data.len
    a.gaps.del(far)
  if size > a.receiveWindow: return
  var f = Fragment(id: body.u16(4), ssn: body.u16(6), ppid: body.u32(8),
                   flags: flags, data: body.substr(12))
  a.rxBytes += size
  if delta > 0:
    a.gaps[tsn] = move f
  else:
    inc a.rxNext
    a.deliver(move f)
    a.advanceReceiver()

proc sack(a: SctpAssociation): string =
  # Report lowest gaps first. Duplicate reports use remaining packet space.
  var offsets = newSeqOfCap[int](a.gaps.len)
  for tsn in a.gaps.keys:
    # If the completed-message queue filled while a gap was closing,
    # rxNext is still pending. It cannot be both the first missing TSN
    # and a selectively acknowledged packet. Keep the sender's probe live.
    if tsn != a.rxNext: offsets.add(distance(tsn, a.rxNext) + 1)
  offsets.sort()
  const capacity = (SctpMtu - Common - 16) div 4
  var blocks = ""
  var i = 0
  while i < offsets.len and blocks.len div 4 < capacity:
    let first = offsets[i]
    while i + 1 < offsets.len and offsets[i+1] == offsets[i] + 1: inc i
    blocks.put16(first)
    blocks.put16(offsets[i])
    inc i
  let count = min(a.duplicates.len, capacity - blocks.len div 4)
  a.advertised = a.receiveWindow
  var body: string
  body.put32(a.rxNext - 1)
  body.put32(a.advertised.uint32)
  body.put16(blocks.len div 4)
  body.put16(count)
  body.add(blocks)
  for j in 0..<count: body.put32(a.duplicates[j])
  a.duplicates.setLen(0)
  a.sackPending = false
  a.sackDue = 0
  a.packet(a.peer.tag, CSack, body)

proc send*(a: SctpAssociation, streamId: uint16, ppid: uint32, data: string): bool =
  ## Accept all fragments or none. Retain each wire packet for retransmission
  ## until cumulatively acknowledged. DATA cannot contain an empty payload.
  if not a.established or streamId >= a.peer.inbound or data.len == 0 or
      data.len > a.maxMessageSize or data.len > BufferLimit - a.buffered or
      (data.len + MaxPayload - 1) div MaxPayload > MaxChunks - a.outgoing.len:
    return false
  let ssn = a.txSequences.getOrDefault(streamId)
  a.txSequences[streamId] = ssn + 1
  var offset = 0
  while offset < data.len:
    let size = min(MaxPayload, data.len - offset)
    let flags = (if offset == 0: BeginFragment else: 0) or
                (if offset + size == data.len: EndFragment else: 0)
    var wire = a.header(a.peer.tag, CData, flags, DataHeader + size)
    wire.put32(a.txNext)
    wire.put16(streamId)
    wire.put16(ssn)
    wire.put32(ppid)
    let start = wire.len
    wire.setLen(start + size)
    copyMem(addr wire[start], unsafeAddr data[offset], size)
    wire.finishPacket()
    a.outgoing.addLast(Outgoing(packet: move wire, size: size))
    a.buffered += size
    inc a.txNext
    offset += size
  true

proc baseRto(a: SctpAssociation): int64 {.inline.} =
  clamp(a.srtt + max(1'i64, 4 * a.variance), InitialRto, MaxRto)

proc measure(a: SctpAssociation, ms: int64) =
  # RFC 9260 §6.3.1. Never take samples from a retransmitted chunk.
  let sample = clamp(ms, 1'i64, MaxRto)
  if a.srtt == 0:
    a.srtt = sample
    a.variance = sample div 2
  else:
    a.variance = (3 * a.variance + abs(a.srtt - sample)) div 4
    a.srtt = (7 * a.srtt + sample) div 8
  a.rto = a.baseRto

proc packetBytes(item: Outgoing): int {.inline.} =
  item.packet.len - Common

proc transition(a: SctpAssociation, item: var Outgoing, state: TxState) {.inline.} =
  if item.state == state: return
  case item.state
  of txFlying:
    a.flight -= item.packetBytes
    a.inFlightBytes -= item.size
  of txRetry: dec a.retryPending
  else: discard
  item.state = state
  case state
  of txFlying:
    a.flight += item.packetBytes
    a.inFlightBytes += item.size
  of txRetry: inc a.retryPending
  else: discard

proc queueRetry(a: SctpAssociation, index: int) =
  if a.outgoing[index].state != txFlying: return
  if a.retryPending == 0 or index < a.retryHead: a.retryHead = index
  a.transition(a.outgoing[index], txRetry)

proc advanceRetryHead(a: SctpAssociation) =
  if a.retryPending == 0:
    a.fastAllowance = false
    return
  while a.outgoing[a.retryHead].state != txRetry: inc a.retryHead

proc canRetry(a: SctpAssociation): bool {.inline.} =
  a.retryPending > 0 and (a.fastAllowance or
    (a.flight < a.cwnd and a.outgoing[a.retryHead].size <= a.peerWindow - a.inFlightBytes))

proc markLost(a: SctpAssociation) =
  a.threshold = max(a.cwnd div 2, 4 * (SctpMtu - Common))
  a.cwnd = a.threshold
  a.credit = 0
  a.recovering = true
  a.recoveryEnd = a.txAck + uint32(a.sent)

proc canTransmit(a: SctpAssociation): bool {.inline.} =
  a.retryPending == 0 and a.sent < a.outgoing.len and a.flight < a.cwnd and
    a.outgoing[a.sent].size <= a.peerWindow - a.inFlightBytes

proc acknowledged(a: SctpAssociation, body: string, now: int64) =
  if body.len < 12: return
  let cum = body.u32(0)
  let advance = distance(cum, a.txAck)
  let count = int(body.u16(8))
  if advance < 0 or advance > a.sent or body.len != 12 + 4 * (count + int(body.u16(10))):
    return
  var last = 0
  for i in 0..<count:
    let first = int(body.u16(12 + i*4))
    let final = int(body.u16(14 + i*4))
    if first <= last or final < first or final > a.sent - advance: return
    last = final

  let before = a.flight
  var newlyAcked = 0
  var sampled = false
  template noteAck(item: untyped) =
    newlyAcked += item.packetBytes
    if not sampled and not item.retransmitted and item.state != txRetry:
      a.measure(now - item.sentAt)
      sampled = true
  for i in 0..<advance:
    var item = a.outgoing.popFirst()
    a.buffered -= item.size
    if not item.acknowledgedOnce: noteAck(item)
    a.transition(item, txIdle)
  a.txAck = cum
  a.sent -= advance
  a.retryHead = max(0, a.retryHead - advance)
  if a.recovering and distance(cum, a.recoveryEnd) >= 0: a.recovering = false

  # Gap ACKs free flight capacity, but not the retransmission queue. The
  # receiver can withdraw them before the cumulative TSN catches up.
  var highestNew = -1
  if count > 0 or a.selective:
    # In-order SACKs only retire the prefix above. Revisit outstanding
    # packets when the receiver has reported at least one gap.
    var index = 0
    for i in 0..<a.sent:
      let item = addr a.outgoing[i]
      while index < count and i+1 > int(body.u16(14 + index*4)): inc index
      let gap = index < count and i+1 >= int(body.u16(12 + index*4))
      if gap == (item.state == txSacked): continue
      if gap:
        if not item.acknowledgedOnce:
          noteAck(item[])
          item.acknowledgedOnce = true
          highestNew = i
        a.transition(item[], txSacked)
      else:
        a.transition(item[], txFlying)
    a.selective = count > 0
  # A duplicate SACK cannot manufacture three independent loss reports.
  for i in 0..<highestNew:
    let item = addr a.outgoing[i]
    if item.state != txFlying or item.misses >= 3: continue
    inc item.misses
    if item.misses == 3:
      a.queueRetry(i)
      if not a.recovering:
        a.markLost()
        a.fastAllowance = true # One fast retransmission may exceed cwnd.

  if not a.probing and not a.recovering and newlyAcked > 0 and before >= a.cwnd:
    if a.cwnd <= a.threshold:
      a.cwnd += min(newlyAcked, SctpMtu - Common)
    else:
      a.credit += newlyAcked
      if a.credit >= a.cwnd:
        a.credit -= a.cwnd
        a.cwnd += SctpMtu - Common
    a.cwnd = min(a.cwnd, BufferLimit)
  a.peerWindow = min(int(body.u32(4)), BufferLimit)
  if advance > 0 or highestNew >= 0 or a.probing: a.retries = 0
  if a.probing:
    a.probeAnswered = true
    if advance > 0 or a.peerWindow >= a.outgoing[0].size:
      # Resume at the measured timeout, not the idle probe interval.
      # Only a rejected probe needs to be sent again.
      a.probing = false
      a.probeAnswered = false
      a.rto = a.baseRto
      if advance == 0: a.queueRetry(0)
  if a.sent == 0:
    a.timer = 0
    if a.rto > InitialRto and a.srtt == 0: a.rto = InitialRto
  elif advance > 0:
    a.timer = now + a.rto

  a.advanceRetryHead()
  if a.canTransmit: a.probeAt = 0


proc resetResponse(a: SctpAssociation, seq, code: uint32) =
  var body: string
  body.put16(PResetResponse)
  body.put16(12)
  body.put32(seq)
  body.put32(code)
  a.queue(a.packet(a.peer.tag, CReconfig, body))

proc handleReset(a: SctpAssociation, param: string) =
  # RFC 6525 §5.2.2. Wait for every DATA TSN preceding the peer's close.
  # Our single data channel owns the association. Drain the reverse path
  # and then close the whole association instead of recycling stream IDs.
  if param.len < 16 or (param.len and 1) != 0: return
  let seq = param.u32(4)
  if seq == a.peerResetSeq - 1:
    a.resetResponse(seq, 1)
  elif seq != a.peerResetSeq:
    a.resetResponse(seq, 5)
  elif distance(param.u32(12), a.rxNext) >= 0:
    a.resetPending = param
    a.resetResponse(seq, 6)
  else:
    # An empty stream list selects all streams. A reset that names
    # only unused streams must not end the negotiated data channel.
    var applies = param.len == 16
    for i in countup(16, param.len - 2, 2):
      let id = param.u16(i)
      if id in a.rxSequences or id in a.txSequences or
          (a.partial.data.len > 0 and id == a.partial.id):
        applies = true
        break
    a.resetPending = ""
    inc a.peerResetSeq
    a.resetResponse(seq, 1)
    if applies: a.close()

proc reconfigure(a: SctpAssociation, body: string) =
  var i = 0
  while i+4 <= body.len:
    let size = int(body.u16(i+2))
    if size < 4 or size > body.len - i: return
    let kind = int(body.u16(i))
    if kind == PResetOutgoing: a.handleReset(body[i ..< i+size])
    elif kind != PResetResponse and size >= 8:
      a.resetResponse(body.u32(i+4), 2)
    i += aligned(size)

proc validChunks(s: string): bool =
  # Validate the complete envelope before processing bundled controls.
  var i = Common
  var seenData = false
  while i < s.len:
    if s.len - i < 4: return false
    let size = int(s.u16(i+2))
    if size < 4 or aligned(size) > s.len - i: return false
    let kind = ord(s[i])
    if kind in {CInit, CInitAck, CShutdownComplete} and
        (i != Common or i + aligned(size) != s.len): return false
    if kind in {CCookieEcho, CCookieAck} and i != Common: return false
    if kind == CData: seenData = true
    elif seenData and kind != CPad: return false
    i += aligned(size)
  true

proc receive*(a: SctpAssociation, packet: string, nowMs: int64) =
  ## Process one decrypted DTLS application record. All responses are
  ## emitted by step so synchronous traffic never recurses into DTLS.
  # A lost SHUTDOWN COMPLETE can cause a final ACK retry while DTLS
  # still owns this association. Never reopen or process late DATA.
  if a.closed and (not a.sentShutdownComplete or a.control.len != 0 or
      packet.len != Common + 4 or ord(packet[Common]) != CShutdownAck): return
  if packet.len notin (Common+4)..MaxRecord or
      packet.u16(0) != a.remotePort or packet.u16(2) != a.localPort or
      not checksumValid(packet) or not validChunks(packet): return
  let tag = packet.u32(4)
  if a.closed:
    if tag == a.tag: a.queue(a.packet(tag, CShutdownComplete, flags = 1))
    return
  var i = Common
  while i < packet.len:
    let kind = ord(packet[i])
    let flags = ord(packet[i+1])
    let size = int(packet.u16(i+2))
    let reflected = kind in {CAbort, CShutdownComplete} and (flags and 1) != 0
    if kind == CInit:
      if tag == 0: a.handleInit(packet[i+4 ..< i+size], nowMs)
      return
    if reflected:
      if a.peer.tag == 0 or tag != a.peer.tag: return
    elif tag != a.tag: return
    let body = packet.substr(i+4, i+size-1)
    i += aligned(size)
    case kind
    of CInitAck: a.handleInitAck(body)
    of CCookieEcho:
      if not a.handleCookie(body, nowMs): return
    of CCookieAck:
      if a.phase == echoing and size == 4: a.openedWith(a.peer)
    of CAbort:
      a.terminate("Peer aborted SCTP association")
      return
    of CError:
      if a.phase == echoing and body.len >= 4 and body.u16(0) == 3:
        # A stale cookie must never create an association.
        a.arm(initiating, a.initPacket(false))
    else:
      if a.phase < opened: return
      case kind
      of CData:
        # RFC 9260 §6.2. Pair consecutive near-MTU DATA packets during
        # a burst. Immediately report startup, small writes, message ends,
        # explicit ACK requests, bundled chunks, holes and duplicates.
        if nowMs - a.lastData >= BurstIdleMs: a.burstPackets = 0
        a.lastData = nowMs
        let expected = a.rxNext
        let pair = a.phase == opened and not a.sackPending and
          a.burstPackets == WarmupPackets and a.gaps.len == 0 and
          (flags and (ImmediateAck or EndFragment)) == 0 and
          size >= DataHeader + MaxPayload * 4 div 5 and
          i == packet.len and i == Common + aligned(size)
        a.acceptData(flags, body)
        a.sackDue = 0
        if a.rxNext == expected + 1 and a.gaps.len == 0:
          a.burstPackets = min(WarmupPackets, a.burstPackets + 1)
          if pair and a.receiveWindow >= MaxRecord: a.sackDue = nowMs + SackDelayMs
        else:
          a.burstPackets = 0
      of CSack: a.acknowledged(body, nowMs)
      of CHeartbeat:
        if body.len in 4..(SctpMtu-Common-4) and body.u16(0) == 1 and
            int(body.u16(2)) in 4..body.len:
          a.queue(a.packet(a.peer.tag, CHeartbeatAck, body))
      of CShutdown:
        if body.len != 4: return
        let advance = distance(body.u32(0), a.txAck)
        if advance > a.sent: return
        var ack = body
        ack.put32(a.peerWindow.uint32)
        ack.put32(0)
        a.acknowledged(ack, nowMs)
        if a.phase == shutdownAckSent:
          a.queue(a.handshake)
        else:
          a.phase = peerShuttingDown
          a.handshake = ""
      of CShutdownAck:
        if size == 4 and a.phase in {shuttingDown, shutdownAckSent}:
          a.terminate()
          a.sentShutdownComplete = true
          a.queue(a.packet(a.peer.tag, CShutdownComplete))
      of CShutdownComplete:
        if size == 4 and a.phase == shutdownAckSent: a.terminate()
      of CReconfig:
        if a.peer.reconfig: a.reconfigure(body)
      of CPad, CHeartbeatAck: discard
      else:
        # RFC 9260 §3.2: an unrecognized type's top two bits determine
        # report and skip actions. Bound the reflected error to one MTU.
        if (kind and 0x40) != 0 and size <= SctpMtu-Common-8:
          var cause: string
          cause.put16(6)
          cause.put16(size + 4)
          cause.add(packet[i-aligned(size) ..< i-aligned(size)+size])
          a.queue(a.packet(a.peer.tag, CError, cause))
        if (kind and 0x80) == 0: return
    if a.closed: return

proc advanceShutdown(a: SctpAssociation) =
  if a.outgoing.len != 0: return
  if a.phase == draining:
    var body: string
    body.put32(a.rxNext - 1)
    a.arm(shuttingDown, a.packet(a.peer.tag, CShutdown, body))
  elif a.phase == peerShuttingDown:
    a.arm(shutdownAckSent, a.packet(a.peer.tag, CShutdownAck))

proc dueControl(a: SctpAssociation, now: int64) =
  if a.phase == initiating and a.handshake.len == 0:
    a.arm(initiating, a.initPacket(false))
  if a.handshake.len == 0 or now < a.controlTime: return
  if a.controlCount >= InitAttempts:
    # On a peer-initiated shutdown our last ACK can outlive the peer's
    # transport. Both directions were already drained. Losing only the
    # final confirmation must not discard unread, cumulatively ACKed DATA.
    if a.phase == shutdownAckSent and a.outgoing.len == 0 and
        a.gaps.len == 0 and a.partial.data.len == 0:
      a.terminate()
    else:
      a.terminate("SCTP control handshake timed out")
    return
  inc a.controlCount
  a.queue(a.handshake)
  a.controlTime = now + a.controlRto
  a.controlRto = min(a.controlRto * 2, MaxRto)

proc sendRetry(a: SctpAssociation, now: int64, packets: var seq[string]) =
  let item = addr a.outgoing[a.retryHead]
  if a.retryHead == 0: a.timer = now + a.rto
  a.fastAllowance = false
  item.retransmitted = true
  a.transition(item[], txFlying)
  packets.add(item.packet)
  a.advanceRetryHead()

proc retransmit(a: SctpAssociation, now: int64, packets: var seq[string]) =
  # RFC 9260 §6.3.3. One T3 timer per DTLS path. Resend one packet now,
  # then drain the rest in TSN order as ACKs reopen the congestion window.
  if a.sent == 0: return
  if now >= a.timer:
    # The window can close *after* DATA entered flight. A receiver
    # answering probes is backpressured, even with no queued retries.
    if a.peerWindow < a.outgoing[0].size: a.probing = true
    if not (a.probing and a.probeAnswered):
      inc a.retries
      if a.retries > DataRetries:
        a.abortAssociation("SCTP DATA retransmission limit exceeded")
        return
    a.probeAnswered = false
    if not a.probing:
      a.markLost()
      a.cwnd = SctpMtu - Common
      a.recovering = false
    a.rto = min(MaxRto, a.rto * 2)
    a.timer = now + a.rto
    for i in 0..<a.sent: a.queueRetry(i)
    if a.retryPending > 0: a.sendRetry(now, packets)
    return
  while packets.len < MaxBurst and a.canRetry:
    a.sendRetry(now, packets)

proc transmit(a: SctpAssociation, now: int64): seq[string] =
  a.retransmit(now, result)
  if a.closed: return
  while result.len < MaxBurst and a.sent < a.outgoing.len:
    let item = addr a.outgoing[a.sent]
    if not a.canTransmit:
      if a.sent != 0: break
      # An advertised window smaller than a fragment cannot be consumed.
      # Probe after one RTO even if a reopening SACK was lost.
      if a.probeAt == 0: a.probeAt = now + a.rto
      if now < a.probeAt: break
      a.probing = true
      a.probeAnswered = false
    a.probeAt = 0
    if a.sent == 0: a.timer = now + a.rto
    item.sentAt = now
    result.add(item.packet)
    a.transition(item[], txFlying)
    inc a.sent

proc step*(a: SctpAssociation, nowMs: int64): seq[string] =
  ## Call after receiving, queueing or reading. Emit all pending responses
  ## and at most MaxBurst DATA packets, including due retransmissions.
  if not a.closed:
    if a.gaps.len > 0: a.advanceReceiver()
    if a.resetPending.len > 0 and distance(a.resetPending.u32(12), a.rxNext) < 0:
      a.handleReset(a.resetPending)
    a.advanceShutdown()
    a.dueControl(nowMs)
  while a.control.len > 0: result.add(a.control.popFirst())
  if a.closed: return
  if a.sackPending and (a.phase != opened or a.sackDue == 0 or nowMs >= a.sackDue):
    result.add(a.sack())
  if a.phase in {opened, draining, peerShuttingDown}:
    result.add(a.transmit(nowMs))
    while a.control.len > 0: result.add(a.control.popFirst())

proc nextSendMs(a: SctpAssociation, nowMs: int64): int =
  if a.control.len > 0: return 0
  if a.closed: return -1
  if a.phase == initiating and a.handshake.len == 0: return 0
  if a.handshake.len > 0: return int(max(0'i64, a.controlTime - nowMs))
  if a.phase in {draining, peerShuttingDown} and a.outgoing.len == 0: return 0
  if a.canTransmit or a.canRetry: return 0
  if a.sent > 0:
    return int(max(0'i64, a.timer - nowMs))
  if a.outgoing.len > 0: return int(max(0'i64, a.probeAt - nowMs))
  -1

proc nextTimeoutMs*(a: SctpAssociation, nowMs: int64): int =
  ## Relative time until step is needed. A zero also requests continuation
  ## after a burst. Negative means wait for input from DTLS or the caller.
  result = a.nextSendMs(nowMs)
  if a.sackPending:
    if a.phase != opened or a.sackDue == 0: return 0
    let delay = int(max(0'i64, a.sackDue - nowMs))
    if result < 0 or delay < result: result = delay
