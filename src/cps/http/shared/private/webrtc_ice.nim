## UDP ICE for a single bundled WebRTC data component (RFC 8445). Keep
## candidate discovery, authenticated checks and DTLS on the very same
## socket so a NAT never sees a different mapping at the handoff.
import std/[algorithm, atomics, base64, monotimes, nativesockets, net, strutils, sysrand, uri]
when defined(posix):
  from std/posix import SO_RCVBUF, connect, send, EINTR
  from std/os import osLastError
import cps/[runtime, eventloop]
import cps/io/[udp, dns, nat]
import ./webrtc_stun

const
  MaxServers = 8
  MaxPairs = 32
  GatherMs = 2500
  InitialRetryMs = 500
  StunAlternateMs = InitialRetryMs div 2
  NominationAttempts = 3
  GatherTailMs = 150
  CheckMs = 12000
  # RFC 8445 §14.2. Propose a lower Ta for an interactive data
  # channel. Without a peer proposal the standard default still applies.
  DefaultIcePaceMs* = 50'i64
  PreferredIcePaceMs* = 10'i64
  GlobalIcePaceNs = 5_000_000'i64
  ConsentExpiryMs = 30000

type
  IceCandidate* = object
    ip*, kind*, foundation*: string
    port*: int
    priority*: uint32

  IceSocket = ref object
    udp: UdpSocket
    ip: string
    port: int
    preference: uint32
    mappedPublic: bool

  IcePath = ref object
    local: IceSocket
    alternateFor: IcePath
    remote: IceCandidate
    pinned: bool
    transaction, request, cancelledTx: string
    due: int64
    attempts: int
    valid, nominating, peerNominated: bool

  EarlyCheck = object
    local: IceSocket
    ip: string
    port: int
    message: StunMessage
    expires: int64

  IcePhase = enum
    fresh, gathering, ready, checking, connected, closed

  IceAgent* = ref object
    ufrag*, password*, remoteIp*: string
    remotePort*: int
    onPacket*: proc(data: string) {.closure.}
    onClose*: proc() {.closure.}
    allowRemote*: proc(ip: string, port: int): bool {.closure.}
    phase: IcePhase
    controlling, publicOnly: bool
    tiebreaker: uint64
    bindIp, remoteUfrag, remotePassword: string
    servers: seq[tuple[host: string, port: int]]
    sockets: seq[IceSocket]
    candidates: seq[string]
    paths: seq[IcePath]
    early: seq[EarlyCheck]
    selected: IcePath
    queries: seq[CpsFuture[seq[string]]]
    unresolved: int
    starting: bool
    gatherFuture: CpsFuture[seq[string]]
    connectFuture: CpsVoidFuture
    timer: TimerHandle
    deadline, nextCheck, paceMs: int64
    consent: seq[string]

proc nowMs(): int64 {.inline.} =
  getMonoTime().ticks div 1_000_000

# The aggregate pacing floor applies across all concurrent agents, even
# when owned by different reactors. A cancelled wait owns no future slot.
var iceTransactionNs: Atomic[int64]

proc claimTransaction(slot: var Atomic[int64], nowNs: int64): int64 =
  # Return zero on admission or the earliest retry (absolute milliseconds).
  var free = slot.load(moRelaxed)
  if free <= nowNs and slot.compareExchange(free, nowNs + GlobalIcePaceNs, moRelaxed, moRelaxed):
    return 0
  (free + 999_999) div 1_000_000

proc newTiebreaker(): uint64 =
  for b in urandom(8): result = (result shl 8) or b.uint64

proc numericAddress(ip: string): string =
  if ip.len notin 1..45 or ip.find({'%', '\0'}) != -1: return
  try:
    let address = parseIpAddress(ip)
    if address.family == IpAddressFamily.IPv4:
      if address.address_v4[0].int notin 1..223: return
    else:
      let b = address.address_v6
      if b[0] == 255 or (b[0] == 254 and b[1].int in 128..191): return
      # An IPv4-mapped literal must never bypass the IPv4 filter.
      var prefix = 0'u8
      for i in 0..9: prefix = prefix or b[i]
      if prefix == 0 and
          ((b[10] == 255 and b[11] == 255) or
           (b[10] == 0 and b[11] == 0 and $address != "::1")): return
    result = $address
  except ValueError: discard

proc publicIceAddress*(ip: string): bool =
  ## Public signaling must not disclose or dial private, local, multicast,
  ## transitional or documentation addresses.
  if ip.len notin 1..45 or ip.find({'%', '\0'}) != -1: return false
  try:
    let address = parseIpAddress(ip)
    if address.family == IpAddressFamily.IPv6:
      let a = address.address_v6
      return a[0].int in 0x20..0x3f and not (a[0] == 0x20 and
        (a[1] == 2 or (a[1] == 1 and (a[2] < 2 or (a[2] == 13 and a[3] == 184))))) and
        not (a[0] == 0x3f and a[1] == 255 and a[2] < 16)
    let a = address.address_v4
    let x = a[0].int
    let y = a[1].int
    result = x in 1..223 and x notin [10, 127] and
      not (x == 100 and y in 64..127) and not (x == 169 and y == 254) and
      not (x == 172 and y in 16..31) and not (x == 192 and
        (y == 168 or (y == 0 and a[2] in [0'u8, 2]) or (y == 88 and a[2] == 99))) and
      not (x == 198 and (y in 18..19 or (y == 51 and a[2] == 100))) and
      not (x == 203 and y == 0 and a[2] == 113)
  except ValueError: discard

proc parseIceCandidate*(line: string): IceCandidate =
  ## Parse the numeric UDP endpoint of component one. DNS and mDNS names
  ## from untrusted SDP are never resolved. Port zero signals an unusable row.
  if line.len notin 1..1024 or line.find({'\0', '\r', '\n'}) >= 0: return
  let fields = line.splitWhitespace()
  if fields.len < 8 or fields[1] != "1" or fields[2].toLowerAscii != "udp" or
      fields[6] != "typ" or fields[7] notin ["host", "srflx", "prflx", "relay"]: return
  let entry = if fields[0].startsWith("a="): fields[0][2..^1] else: fields[0]
  if not entry.startsWith("candidate:") or entry.len notin 11..42: return
  let foundation = entry[10..^1]
  if not foundation.allCharsInSet(Letters + Digits + {'+', '/', '-', '_'}): return
  if fields[3].len > 10 or not fields[3].allCharsInSet(Digits) or
      fields[5].len > 5 or not fields[5].allCharsInSet(Digits): return
  let port = parseInt(fields[5])
  let priority = parseBiggestUInt(fields[3])
  let ip = numericAddress(fields[4])
  if ip.len == 0 or port notin 1..65535 or priority notin 1'u64..0x7fffffff'u64: return
  result = IceCandidate(ip: ip, port: port, priority: uint32(priority),
                        foundation: foundation, kind: fields[7])

proc stunServer(value: string): tuple[host: string, port: int] =
  if value.len notin 1..320 or value.find({'\0'..' ', '\127', '\\', '#', '@', '%'}) >= 0:
    raise newException(ValueError, "Invalid ICE server")
  var address = value
  if address.toLowerAscii.startsWith("stun:"):
    address = value[5..^1]
    if address.startsWith("//"): address = address[2..^1]
  let parsed = parseUri("stun://" & address)
  if parsed.hostname.len notin 1..253 or parsed.path.len > 0 or address.endsWith(":") or
      parsed.query.toLowerAscii notin ["", "transport=udp"] or
      not parsed.hostname.allCharsInSet(Letters + Digits + {'-', '.', ':'}) or
      (':' in parsed.hostname and numericAddress(parsed.hostname).len == 0) or
      parsed.port.len > 5 or not parsed.port.allCharsInSet(Digits):
    raise newException(ValueError, "Expected a STUN server over UDP")
  result = (parsed.hostname, if parsed.port.len == 0: 3478 else: parseInt(parsed.port))
  if result.port notin 1..65535: raise newException(ValueError, "Invalid STUN port")

proc newIceAgent*(controlling: bool, iceServers: seq[string], bindIp: string,
                  publicOnly = false): IceAgent =
  ## Create a fresh set of ICE credentials. Only explicitly configured
  ## STUN servers may be contacted for gathering.
  if iceServers.len > MaxServers: raise newException(ValueError, "Too many STUN servers")
  if bindIp notin ["", "0.0.0.0", "::"] and numericAddress(bindIp).len == 0:
    raise newException(ValueError, "Expected a local IP address")
  result = IceAgent(controlling: controlling, publicOnly: publicOnly, bindIp: bindIp,
                    ufrag: encode(urandom(9)), password: encode(urandom(24)),
                    tiebreaker: newTiebreaker())
  for value in iceServers:
    let server = stunServer(value)
    if server notin result.servers: result.servers.add(server)

proc cancelQueries(a: IceAgent) =
  let queries = move(a.queries)
  for query in queries:
    if not query.finished: query.cancel()

proc retireIceSocket(a: IceAgent, sock: UdpSocket) =
  # A failed ICE check can leave the last kernel close waiting on macOS.
  # Each ICE socket has its own ephemeral port and never needs rebinding.
  when compiles(sock.closeOn(getEventLoop(), deferRelease = true)):
    sock.closeOn(getEventLoop(), deferRelease = a.publicOnly)
  else:
    sock.close()

proc stop(a: IceAgent, reason: string) =
  if a == nil or a.phase == closed: return
  a.phase = closed
  a.timer.cancel()
  a.cancelQueries()
  for local in a.sockets: a.retireIceSocket(local.udp)
  a.sockets.setLen(0)
  a.paths.setLen(0)
  a.early.setLen(0)
  a.selected = nil
  let gathering = move(a.gatherFuture)
  let connecting = move(a.connectFuture)
  let notify = move(a.onClose)
  a.onPacket = nil
  a.allowRemote = nil
  if gathering != nil and not gathering.finished: gathering.fail(newException(IOError, reason))
  if connecting != nil and not connecting.finished: connecting.fail(newException(IOError, reason))
  if notify != nil: notify()

proc close*(a: IceAgent) =
  ## Abort gathering, connectivity checks or an established path exactly once.
  a.stop("ICE agent closed")

proc allowed(a: IceAgent, ip: string, port: int): bool =
  port in 1..65535 and (not a.publicOnly or publicIceAddress(ip)) and
    (a.allowRemote == nil or a.allowRemote(ip, port))

proc sameFamily(local: IceSocket, ip: string): bool =
  (local.udp.domain == AF_INET6) == (':' in ip)

proc pinRemote(path: IcePath) =
  # Only after authenticated nomination. Keep the same UDP socket, local
  # port and NAT mapping. Its only remaining destination is this peer.
  when defined(posix) and not defined(cpsIceUnconnected):
    let sock = path.local.udp
    if sock.closed: return
    var sa: Sockaddr_storage
    try:
      let n = sock.fillSockaddrForSocket(path.remote.ip, path.remote.port, sa)
      path.pinned = posix.connect(sock.fd, cast[ptr SockAddr](addr sa), n) == 0
    except CatchableError:
      discard # Addressed writes still work if the OS declined to pin it.

proc write(path: IcePath, data: string): bool =
  when defined(posix):
    if path.pinned:
      let sock = path.local.udp
      if sock.closed or data.len == 0 or data.len > high(cint).int: return false
      while true:
        let n = posix.send(sock.fd, unsafeAddr data[0], data.len, 0)
        if n >= 0: return n == data.len
        if osLastError().int != EINTR: return false
  try:
    result = path.local.udp.trySendToAddr(data, path.remote.ip, path.remote.port)
  except CatchableError:
    # One unreachable route must not abort checks on the other family.
    result = false

proc sendPacket*(a: IceAgent, data: string): bool =
  ## Send on the nominated address only, and never after consent expires.
  if a.phase != connected: return false
  if nowMs() >= a.deadline:
    a.stop("ICE consent expired")
    return false
  a.selected.write(data)

proc findPath(a: IceAgent, local: IceSocket, ip: string, port: int): IcePath =
  for path in a.paths:
    if path.local == local and path.remote.ip == ip and path.remote.port == port:
      return path

proc priority(local: IceSocket, preference: uint32): uint32 =
  (preference shl 24) or (local.preference shl 8) or 255'u32

proc orderPaths(a: IceAgent) =
  # RFC 8445 §6.1.2.3. The lower candidate priority dominates. The
  # role-dependent last bit gives both peers the same tie-breaking order.
  let controlling = a.controlling
  proc rank(path: IcePath): uint64 =
    let local = path.local.priority(126).uint64
    let remote = path.remote.priority.uint64
    let wins = if controlling: local > remote else: remote > local
    (min(local, remote) shl 32) + 2 * max(local, remote) + uint64(wins)
  a.paths.sort(proc(x, y: IcePath): int = cmp(rank(y), rank(x)))

proc candidate(a: IceAgent, local: IceSocket, ip: string, port: int, reflexive: bool) =
  if a.publicOnly and not publicIceAddress(ip): return
  let priority = local.priority(if reflexive: 100 else: 126)
  let kind = if reflexive: "srflx" else: "host"
  var row = "candidate:" & $(a.candidates.len + 1) & " 1 UDP " & $priority &
            " " & ip & " " & $port & " typ " & kind
  if reflexive:
    if a.publicOnly:
      row.add(if ':' in ip: " raddr :: rport 0" else: " raddr 0.0.0.0 rport 0")
    else:
      row.add " raddr " & local.ip & " rport " & $local.port
  for old in a.candidates:
    let entry = parseIceCandidate(old)
    if entry.ip == ip and entry.port == port: return
  a.candidates.add(row)

proc tick(a: IceAgent)

proc wake(a: IceAgent, due: int64) =
  a.timer.cancel()
  a.timer = getEventLoop().registerTimer(max(0, int(due - nowMs())), proc() =
    try: a.tick()
    except CatchableError as err: a.stop(err.msg)
  )

proc doneGathering(a: IceAgent) =
  a.phase = ready
  a.timer.cancel()
  a.cancelQueries()
  a.paths.setLen(0)
  let done = move(a.gatherFuture)
  done.complete(a.candidates)

proc trimGather(a: IceAgent, local: IceSocket) =
  # A non-trickle offer waits for its last probe. After a public mapping
  # arrives, retain a short tail for redundant servers. A family without
  # any public candidate gets an extra retransmission interval. Until a
  # public STUN success, keep the full budget even if LAN hosts exist.
  local.mappedPublic = true
  var grace = GatherTailMs
  for sock in a.sockets:
    if not sock.mappedPublic and not publicIceAddress(sock.ip):
      grace += InitialRetryMs
      break
  let cutoff = nowMs() + grace
  if cutoff < a.deadline:
    a.deadline = cutoff
    # Recompute the earliest wakeup, preserving outstanding retries.
    a.wake(nowMs())

proc nextConsent(): int64 =
  # RFC 7675 uses a fresh, unrepeated check every 4–6 seconds.
  4000 + int64(newTiebreaker() mod 2001)

proc selectPath(a: IceAgent, path: IcePath) =
  a.phase = connected
  a.selected = path
  a.remoteIp = path.remote.ip
  a.remotePort = path.remote.port
  a.paths = @[path]
  for local in a.sockets:
    if local != path.local: a.retireIceSocket(local.udp)
  a.sockets = @[path.local]
  path.pinRemote()
  let now = nowMs()
  a.deadline = now + ConsentExpiryMs
  a.nextCheck = now + nextConsent()
  a.wake(a.nextCheck)
  let done = move(a.connectFuture)
  done.complete()

proc checkPath(a: IceAgent, path: IcePath, now: int64) =
  if path.request.len == 0:
    path.transaction = stunTransaction()
    path.request = bindingRequest(path.transaction, a.remoteUfrag & ":" & a.ufrag,
      a.remotePassword, path.local.priority(110), a.controlling, a.tiebreaker, path.nominating)
  discard path.write(path.request)
  path.due = now + (InitialRetryMs shl min(2, path.attempts))
  inc path.attempts

proc tryCheck(a: IceAgent, path: IcePath, now: int64) =
  if now < max(path.due, a.nextCheck): return
  let retry = iceTransactionNs.claimTransaction(getMonoTime().ticks)
  if retry != 0:
    a.nextCheck = retry
    return
  a.checkPath(path, now)
  a.nextCheck = now + (if a.phase == gathering: PreferredIcePaceMs else: a.paceMs)

proc retryPath(a: IceAgent, pending: IcePath, now: int64): IcePath =
  # A route can vanish after its initial success. Allow the nomination
  # 500 + 1000 + 2000 ms, then use an already authenticated alternative.
  # Keep retransmitting if no other route has worked. Retire the expired
  # transaction before nominating another pair, within the same deadline.
  if a.controlling and pending.nominating and pending.attempts >= NominationAttempts and
      now >= pending.due:
    for candidate in a.paths:
      if candidate.valid and not candidate.nominating:
        result = candidate
        break
    if result != nil:
      a.paths.delete(a.paths.find(pending))
      result.nominating = true
      result.due = -2
      return
  result = pending

proc tick(a: IceAgent) =
  let now = nowMs()
  var due = a.deadline
  case a.phase
  of gathering:
    if now >= a.deadline or (a.unresolved == 0 and a.paths.len == 0):
      a.doneGathering()
      return
    for path in a.paths:
      a.tryCheck(path, now)
      due = min(due, max(a.nextCheck, path.due))
  of checking:
    if now >= a.deadline:
      a.stop("No ICE candidate pair connected")
      return
    var next: IcePath
    for path in a.paths:
      if path.valid and not path.nominating: continue
      if next == nil or path.due < next.due: next = path
    if next != nil:
      a.tryCheck(a.retryPath(next, now), now)
      for path in a.paths:
        if not path.valid or path.nominating:
          due = min(due, max(a.nextCheck, path.due))
  of connected:
    if now >= a.deadline:
      a.stop("ICE consent expired")
      return
    if now >= a.nextCheck:
      let tx = stunTransaction()
      if a.consent.len == 8: a.consent.delete(0)
      a.consent.add tx
      discard a.selected.write(bindingRequest(tx, a.remoteUfrag & ":" & a.ufrag, a.remotePassword))
      a.nextCheck = now + nextConsent()
    due = min(due, a.nextCheck)
  else: return
  a.wake(due)

proc resetCheck(path: IcePath) =
  path.transaction = ""
  path.cancelledTx = ""
  path.request = ""
  path.attempts = 0
  path.due = 0

proc changeRole(a: IceAgent) =
  a.controlling = not a.controlling
  a.tiebreaker = newTiebreaker()
  for path in a.paths:
    path.resetCheck()
    path.nominating = false
    path.peerNominated = false
    path.valid = false
  a.orderPaths()
  a.wake(nowMs())

proc acceptCheck(a: IceAgent, local: IceSocket, ip: string, port: int, msg: StunMessage) =
  if msg.username != a.ufrag & ":" & a.remoteUfrag or not a.allowed(ip, port): return
  var path = a.findPath(local, ip, port)
  if a.phase == connected:
    if path == nil: return
  elif a.phase == checking:
    if not msg.hasRole or msg.priority == 0 or msg.priority > 0x7fffffff'u32 or
        (msg.nominated and not msg.controlling): return
    if msg.controlling == a.controlling:
      # RFC 8445 §7.3.1.1: larger tie breaker becomes controlling.
      if (a.tiebreaker >= msg.tiebreaker) == a.controlling:
        discard local.udp.trySendToAddr(roleConflict(msg.transaction, a.password), ip, port)
        return
      a.changeRole()
    if path == nil:
      # A browser can signal only .local mDNS names, or its NAT can pick
      # a different mapping for us. Learn that endpoint after authentication.
      if a.paths.len >= MaxPairs: return
      path = IcePath(local: local, remote: IceCandidate(ip: ip, port: port,
                     kind: "prflx", priority: msg.priority))
      a.paths.add path
    if msg.nominated: path.peerNominated = true
  else: return
  discard path.write(bindingResponse(msg.transaction, ip, port, a.password))
  if a.phase == checking:
    if path.valid and path.peerNominated: a.selectPath(path)
    elif not path.valid and path.attempts < 2 and path.due >= 0 and path.cancelledTx.len == 0:
      # RFC 8445 §7.3.1.4. Replace an in-flight check only once, keeping
      # the original response eligible until validation or a role change.
      if path.attempts != 0:
        path.cancelledTx = move(path.transaction)
        path.request = ""
        path.attempts = 0
      path.due = -1
      a.wake(max(a.nextCheck, nowMs()))

proc acceptResponse(a: IceAgent, path: IcePath, data: string) =
  let tx = data[8..19]
  let cancelled = a.phase == checking and tx == path.cancelledTx
  let consent = if a.phase == connected: a.consent.find(tx) else: -1
  if a.phase == connected:
    if consent < 0: return
  elif not cancelled and (tx != path.transaction or path.attempts == 0): return
  let msg = decodeStun(data, if a.phase == gathering: "" else: a.remotePassword)
  if cancelled and msg.kind != StunSuccess: return
  if msg.kind == StunError:
    if a.phase == checking and msg.errorCode == 487: a.changeRole()
    elif a.phase == connected and msg.errorCode == 403: a.stop("Peer revoked ICE consent")
    elif a.phase == checking and msg.errorCode != 0:
      if path.nominating or path.peerNominated: a.stop("ICE nomination refused")
      else: a.paths.delete(a.paths.find(path))
    elif a.phase == gathering:
      a.paths.delete(a.paths.find(path))
      if a.unresolved == 0 and a.paths.len == 0: a.doneGathering()
    return
  if msg.kind != StunSuccess or msg.mappedPort == 0 or
      not path.local.sameFamily(msg.mappedIp) or numericAddress(msg.mappedIp).len == 0: return
  case a.phase
  of gathering:
    a.candidate(path.local, msg.mappedIp, msg.mappedPort, true)
    a.paths.delete(a.paths.find(path))
    if publicIceAddress(msg.mappedIp):
      # Only one public mapping is needed from this hostname and family.
      # Leave independent STUN servers and the other family undisturbed.
      for i, other in a.paths:
        if other.alternateFor == path or path.alternateFor == other:
          a.paths.delete(i)
          break
    if a.unresolved == 0 and a.paths.len == 0: a.doneGathering()
    elif publicIceAddress(msg.mappedIp): a.trimGather(path.local)
  of checking:
    path.valid = true
    path.resetCheck()
    if path.nominating or (not a.controlling and path.peerNominated):
      a.selectPath(path)
    elif a.controlling:
      for existing in a.paths:
        if existing.nominating: return
      path.nominating = true
      path.due = -2
      a.wake(max(a.nextCheck, nowMs()))
  of connected:
    a.consent.delete(consent)
    a.deadline = nowMs() + ConsentExpiryMs
  else: discard

proc receive(a: IceAgent, local: IceSocket, data, ip: string, port: int) =
  if data.len == 0 or a.phase == closed: return
  if a.phase == connected and nowMs() >= a.deadline:
    a.stop("ICE consent expired")
    return
  if ord(data[0]) in 20..63:
    # Only DTLS records from the selected 5-tuple cross the ICE boundary.
    if a.phase == connected and local == a.selected.local and
        ip == a.remoteIp and port == a.remotePort and a.onPacket != nil:
      a.onPacket(data)
    return
  if data.len notin 20..2048: return
  if data[0] == '\0' and data[1] == '\1':
    if a.phase == connected and a.findPath(local, ip, port) == nil: return
    if numericAddress(ip).len == 0: return
    let msg = decodeStun(data, a.password)
    if msg.kind != StunRequest: return
    if a.phase in {gathering, ready}:
      # Signaling can lag the peer's first UDP check. Remember a bounded
      # authenticated request, but send nothing until the remote username
      # and address policy can be checked against the actual answer.
      if not msg.hasRole or not msg.username.startsWith(a.ufrag & ":"): return
      let pending = EarlyCheck(local: local, ip: ip, port: port, message: msg,
                               expires: nowMs() + CheckMs)
      for old in a.early.mitems:
        if old.local == local and old.ip == ip and old.port == port:
          old = pending
          return
      if a.early.len == 4: a.early.delete(0)
      a.early.add pending
    else:
      a.acceptCheck(local, ip, port, msg)
  elif data[0] == '\1' and data[1] in {'\1', '\x11'}:
    let path = a.findPath(local, ip, port)
    if path != nil: a.acceptResponse(path, data)

proc openLocal(a: IceAgent, ip: string) =
  let family = if ':' in ip: AF_INET6 else: AF_INET
  let sock = newUdpSocket(family)
  try:
    # ICE hands this socket to DTLS. A fast peer can fill it with a single
    # 256 KiB data-channel write plus the kernel's per-datagram overhead.
    # Keep larger defaults and tolerate platforms with a smaller limit.
    when defined(posix) and declared(setBufferSizes):
      const receiveTarget = 1024 * 1024
      try:
        if sock.fd.getSockOptInt(SOL_SOCKET, SO_RCVBUF) < receiveTarget:
          sock.setBufferSizes(receiveBytes = receiveTarget)
      except OSError:
        discard
    sock.bindAddr(ip, 0)
    let local = IceSocket(udp: sock, ip: ip, port: sock.localPort(),
                          preference: if family == AF_INET6: 65535'u32 else: 65534'u32)
    let receivePacket: UdpRecvCallback = proc(data: string, sa: Sockaddr_storage, length: SockLen) =
      let (address, port) = extractEndpoint(cast[ptr SockAddr](unsafeAddr sa), length)
      if port > 0: a.receive(local, data, address, port)
    when declared(onRecvBurst):
      sock.onRecvBurst(16384, 32, receivePacket)
    else:
      # The published runtime 2.0.2 predates bounded receive bursts.
      sock.onRecv(16384, receivePacket)
    a.sockets.add local
    a.candidate(local, ip, local.port, false)
  except CatchableError:
    sock.close()
    raise

proc probe(a: IceAgent, local: IceSocket, address: string, port: int,
           alternateFor: IcePath = nil): IcePath {.discardable.} =
  if a.paths.len >= MaxPairs: return
  let ip = numericAddress(address)
  if ip.len == 0 or not local.sameFamily(ip) or a.findPath(local, ip, port) != nil: return
  let tx = stunTransaction()
  result = IcePath(local: local, remote: IceCandidate(ip: ip, port: port),
                   transaction: tx, request: bindingRequest(tx), alternateFor: alternateFor)
  if alternateFor != nil: result.due = nowMs() + StunAlternateMs
  a.paths.add result

proc probeResolved(a: IceAgent, local: IceSocket, answers: openArray[string], port: int) =
  # One delayed alternate per hostname and family. Do not spend the whole
  # gather budget retrying just the first address of a multi-address server.
  var primary: IcePath
  for ip in answers:
    # A configured STUN server may itself be local. Do not expand a
    # public-only session to any additional private DNS destination.
    if primary != nil and a.publicOnly and not publicIceAddress(ip): continue
    let path = a.probe(local, ip, port, primary)
    if path == nil: continue
    if primary != nil: break
    primary = path

proc resolveServer(a: IceAgent, local: IceSocket, host: string, port: int) =
  if net.isIpAddress(host):
    a.probe(local, host, port)
    return
  let query = dns.resolve(host, Port(port), local.udp.domain)
  a.queries.add query
  inc a.unresolved
  query.addCallback(proc() =
    if a.phase != gathering: return
    dec a.unresolved
    if not query.hasError:
      a.probeResolved(local, query.read(), port)
    if not a.starting: a.wake(nowMs())
  )

proc gather*(a: IceAgent): CpsFuture[seq[string]] =
  ## Return candidate SDP lines without the "a=" prefix. A failed STUN
  ## server does not prevent use of other valid addresses.
  if a.phase == gathering: return a.gatherFuture
  if a.phase == closed: return failedFuture[seq[string]](newException(IOError, "ICE agent closed"))
  if a.phase != fresh: return completedFuture(a.candidates)
  a.phase = gathering
  a.starting = true
  a.deadline = nowMs() + GatherMs
  let future = newCpsFuture[seq[string]]()
  result = future
  future.pinFutureRuntime()
  a.gatherFuture = future
  future.addCallback(proc() =
    if future.isCancelled: a.close()
  )
  try:
    if a.bindIp notin ["", "0.0.0.0", "::"]:
      a.openLocal(numericAddress(a.bindIp))
    else:
      # The kernel chooses default-route addresses without sending data.
      # Explicit binds are never silently widened to another interface.
      for family in [AF_INET6, AF_INET]:
        if (family == AF_INET6 and a.bindIp == "0.0.0.0") or
            (family == AF_INET and a.bindIp == "::"): continue
        let ip = if family == AF_INET6: getLocalIpv6() else: getLocalIp()
        if numericAddress(ip).len == 0: continue
        try: a.openLocal(ip)
        except CatchableError: discard
      if a.sockets.len == 0 and not a.publicOnly:
        a.openLocal(if a.bindIp == "::": "::1" else: "127.0.0.1")
    if a.sockets.len == 0: raise newException(IOError, "No local UDP interface for ICE")
    for local in a.sockets:
      for server in a.servers: a.resolveServer(local, server.host, server.port)
    a.starting = false
    a.tick()
  except CatchableError as err:
    a.stop(err.msg)

proc connect*(a: IceAgent, remoteUfrag, remotePassword: string,
              remoteCandidates: seq[string], remotePaceMs = DefaultIcePaceMs): CpsVoidFuture =
  ## Check signaled pairs and allow authenticated peer-reflexive discovery
  ## even if the remote browser hid every host candidate behind mDNS.
  if a.phase != ready: return failedVoidFuture(newException(IOError, "ICE agent is not ready"))
  const chars = Letters + Digits + {'+', '/', '-', '_'}
  if remoteUfrag.len notin 4..256 or remotePassword.len notin 22..256 or
      not remoteUfrag.allCharsInSet(chars) or not remotePassword.allCharsInSet(chars):
    return failedVoidFuture(newException(ValueError, "Invalid remote ICE credentials"))
  let future = newCpsVoidFuture()
  result = future
  future.pinFutureRuntime()
  a.connectFuture = future
  future.addCallback(proc() =
    if future.isCancelled: a.close()
  )
  a.phase = checking
  # A proposal longer than the setup deadline cannot permit a second
  # transaction. Capping it there keeps all timer arithmetic bounded.
  a.paceMs = clamp(remotePaceMs, PreferredIcePaceMs, int64(CheckMs))
  a.remoteUfrag = remoteUfrag
  a.remotePassword = remotePassword
  a.deadline = nowMs() + CheckMs
  try:
    for i, line in remoteCandidates:
      # Reserve room for peer-reflexive candidates as well.
      if i >= MaxPairs * 2 or a.paths.len >= MaxPairs - 4: break
      let remote = parseIceCandidate(line)
      if remote.port == 0 or not a.allowed(remote.ip, remote.port): continue
      for local in a.sockets:
        if local.sameFamily(remote.ip) and a.findPath(local, remote.ip, remote.port) == nil:
          a.paths.add IcePath(local: local, remote: remote)
    a.orderPaths()
    let early = move(a.early)
    for pending in early:
      if nowMs() < pending.expires:
        a.acceptCheck(pending.local, pending.ip, pending.port, pending.message)
    a.tick()
  except CatchableError as err:
    a.stop(err.msg)
