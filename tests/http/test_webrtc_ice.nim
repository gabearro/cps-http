## Wire vectors and loopback-only ICE tests. Including this private module
## lets consent expiry use a deterministic deadline instead of a 30s sleep.
include cps/http/shared/private/webrtc_ice

template eventually(condition: untyped) =
  block:
    let deadline = nowMs() + 2000
    while not (condition) and nowMs() < deadline: runCps(cpsSleep(5))
    doAssert condition

proc checkVectors() =
  # RFC 5769 sections 2.1 to 2.3. The arbitrary nonzero attribute padding
  # must be authenticated exactly as received.
  const key = "VOkJxbRl1RmTxUk/WvJxBt"
  const id = "2112a442b7e7a701bc34d686fa87dfae"
  let request = parseHexStr("00010058" & id &
    "802200105354554e207465737420636c69656e74002400046e0001ff80290008932ff9b151263b36" &
    "000600096576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf")
  let check = decodeStun(request, key)
  doAssert check.kind == StunRequest and check.username == "evtj:h6vY"
  doAssert check.priority == 0x6e0001ff and check.hasRole and not check.controlling
  doAssert check.tiebreaker == 0x932ff9b151263b36'u64
  let v4 = decodeStun(parseHexStr("0101003c" & id &
    "8022000b7465737420766563746f7220002000080001a147e112a643" &
    "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96"), key)
  let v6 = decodeStun(parseHexStr("01010048" & id &
    "8022000b7465737420766563746f7220002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9" &
    "00080014a382954e4be67bf11784c97c8292c275bfe3ed4180280004c8fb0b4c"), key)
  doAssert v4.mappedIp == "192.0.2.1" and v4.mappedPort == 32853
  doAssert v6.mappedIp == "2001:db8:1234:5678:11:2233:4455:6677" and v6.mappedPort == 32853
  for i in 0 ..< request.len:
    doAssert decodeStun(request[0 ..< i], key).kind == 0
  doAssert decodeStun(request, key & ".").kind == 0
  var corrupted = request
  corrupted[^1] = '\0'
  doAssert decodeStun(corrupted, key).kind == 0
  doAssert decodeStun(roleConflict(check.transaction, key), key).errorCode == 487
  echo "PASS: RFC 5769 Binding request, IPv4/IPv6 responses and authentication"

proc checkCandidates() =
  for ip in ["0.0.0.0", "127.0.0.1", "10.1.2.3", "100.64.0.1", "172.20.1.2",
             "192.168.3.2", "192.0.2.1", "224.1.1.1", "198.18.100.1", "::", "::1",
             "fc00::1", "fe80::1", "ff00::1", "2001:db8::1", "::ffff:10.0.0.1",
             "2002:7f00:1::1", "2001::1%lo", "wrong"]:
    doAssert not publicIceAddress(ip), ip
  doAssert publicIceAddress("8.8.8.8") and publicIceAddress("2606:4700:4700::1111")
  let valid = "candidate:1 1 UDP 1234 127.0.0.1 54321 typ host"
  doAssert parseIceCandidate("a=" & valid).port == 54321
  doAssert parseIceCandidate("candidate:2 1 udp 77 ::1 42 typ srflx raddr :: rport 0").ip == "::1"
  for bad in [valid.replace("UDP", "TCP"), valid.replace("54321", "65536"),
              valid.replace("1234", "99999999999"), valid.replace("127.0.0.1", "host.local"),
              valid.replace("127.0.0.1", "::ffff:127.0.0.1"), valid & "\r\nignored"]:
    doAssert parseIceCandidate(bad).port == 0
  doAssert stunServer("stun:[::1]:3478") == ("::1", 3478)
  doAssert stunServer("stun:example.invalid") == ("example.invalid", 3478)
  for uri in ["turn:local", "stuns:example.invalid:443", "stun:local?transport=tcp",
              "stun:local:0", "stun:local:65536", "stun:user@local"]:
    doAssertRaises(ValueError): discard stunServer(uri)
  echo "PASS: address policy, UDP candidates and STUN URIs"

proc gatherWithLoss() =
  let server = newUdpSocket()
  let other = newUdpSocket()
  defer:
    server.close()
    other.close()
  server.bindAddr("127.0.0.1", 0)
  other.bindAddr("127.0.0.1", 0)
  var requests: seq[string]
  server.onRecv(1500, proc(data: string, sa: Sockaddr_storage, length: SockLen) =
    let (ip, port) = extractEndpoint(cast[ptr SockAddr](unsafeAddr sa), length)
    let msg = decodeStun(data)
    doAssert msg.kind == StunRequest and msg.username.len == 0
    requests.add msg.transaction
    if requests.len == 1:
      # Neither a reply on another socket nor a different transaction on
      # the right socket can end gathering.
      discard other.trySendToAddr(bindingResponse(msg.transaction, "8.8.4.4", 10001), ip, port)
      discard server.trySendToAddr(bindingResponse(stunTransaction(), "8.8.4.4", 10002), ip, port)
    else:
      discard server.trySendToAddr(bindingResponse(msg.transaction, "8.8.8.8", 10003), ip, port)
  )
  let a = newIceAgent(true, @["stun:localhost:" & $server.localPort()], "127.0.0.1", true)
  defer: a.close()
  let candidates = runCps(a.gather())
  doAssert requests.len >= 2 and requests[0] == requests[1]
  doAssert candidates.len == 1 and candidates[0].endsWith("8.8.8.8 10003 typ srflx raddr 0.0.0.0 rport 0")
  doAssert "127.0.0.1" notin candidates[0]
  echo "PASS: CPS DNS, STUN retry, response matching and public-only signaling"

proc gatherResolved() =
  # Synthetic DNS answers and replies only. A healthy first address should
  # finish without waiting for or sending to its spare. A silent one should
  # not prevent a public mapping on the second address.
  for useAlternate in [false, true]:
    let a = newIceAgent(true, @[], "127.0.0.1", true)
    defer: a.close()
    a.openLocal("127.0.0.1")
    a.phase = gathering
    let gathering = newCpsFuture[seq[string]]()
    a.gatherFuture = gathering
    let before = nowMs()
    a.probeResolved(a.sockets[0], ["::1", "invalid", "8.8.8.8", "8.8.8.8",
                                   "127.0.0.1", "8.8.4.4", "1.1.1.1"], 3478)
    doAssert a.paths.len == 2
    let primary = a.paths[0]
    let alternate = a.paths[1]
    doAssert primary.remote.ip == "8.8.8.8" and primary.due == 0
    doAssert alternate.remote.ip == "8.8.4.4" and alternate.due >= before + StunAlternateMs
    doAssert alternate.transaction != primary.transaction
    primary.attempts = 1
    if useAlternate: alternate.attempts = 1
    let chosen = if useAlternate: alternate else: primary
    a.acceptResponse(chosen, bindingResponse(chosen.transaction, "8.8.8.8", 10303))
    doAssert gathering.finished and a.paths.len == 0 and a.phase == ready
    let rows = gathering.read()
    doAssert rows.len == 1 and rows[0].endsWith("8.8.8.8 10303 typ srflx raddr 0.0.0.0 rport 0")
  echo "PASS: bounded, staggered STUN DNS failover cancels only its redundant probe"

proc gatherTail() =
  # Keep the sockets silent and deliver a matching synthetic response to
  # each chosen path. Check deadlines directly, independent of host load.
  let first = newUdpSocket()
  let second = newUdpSocket()
  let third = newUdpSocket()
  defer:
    for sock in [first, second, third]: sock.close()
  var servers: seq[string]
  for sock in [first, second, third]:
    sock.bindAddr("127.0.0.1", 0)
    servers.add("stun:127.0.0.1:" & $sock.localPort())
  let a = newIceAgent(true, servers, "127.0.0.1", true)
  defer: a.close()
  let gathering = a.gather()
  let original = a.deadline
  eventually(a.paths.len == 3 and a.paths[2].attempts > 0)
  let privatePath = a.paths[0]
  a.acceptResponse(privatePath, bindingResponse(privatePath.transaction, "10.0.0.1", 10300))
  doAssert a.deadline == original and a.candidates.len == 0
  let publicPath = a.paths[0]
  let before = nowMs()
  a.acceptResponse(publicPath, bindingResponse(publicPath.transaction, "8.8.8.8", 10301))
  doAssert a.deadline in before + GatherTailMs .. nowMs() + GatherTailMs
  doAssert not gathering.finished and a.paths.len == 1
  let rows = runCps(gathering)
  doAssert rows.len == 1 and rows[0].endsWith("8.8.8.8 10301 typ srflx raddr 0.0.0.0 rport 0")
  doAssert a.paths.len == 0 and a.phase == ready
  echo "PASS: silent redundant STUN server cannot hold a public offer open"

proc gatherSlowerFamily() =
  let v4 = newUdpSocket()
  let v6 = newUdpSocket(AF_INET6)
  defer:
    v4.close()
    v6.close()
  v4.bindAddr("127.0.0.1", 0)
  v6.bindAddr("::1", 0)
  var probes = 0
  v6.onRecv(1500, proc(data: string, sa: Sockaddr_storage, length: SockLen) =
    inc probes
    if probes < 2: return
    let (ip, port) = extractEndpoint(cast[ptr SockAddr](unsafeAddr sa), length)
    let reply = bindingResponse(decodeStun(data).transaction, "2606:4700:4700::1111", 10302)
    discard v6.trySendToAddr(reply, ip, port)
  )
  let a = newIceAgent(true, @["stun:127.0.0.1:" & $v4.localPort(),
                             "stun:[::1]:" & $v6.localPort()], "127.0.0.1", true)
  defer: a.close()
  # Emulate both default routes using only loopback.
  a.openLocal("::1")
  let gathering = a.gather()
  let primary = a.findPath(a.sockets[1], "127.0.0.1", v4.localPort())
  eventually(primary.attempts > 0)
  let before = nowMs()
  a.acceptResponse(primary, bindingResponse(primary.transaction, "8.8.4.4", 10301))
  doAssert a.deadline >= before + InitialRetryMs + GatherTailMs
  let rows = runCps(gathering)
  doAssert rows.len == 2 and probes == 2
  doAssert rows[0].endsWith("8.8.4.4 10301 typ srflx raddr 0.0.0.0 rport 0")
  doAssert rows[1].endsWith("2606:4700:4700::1111 10302 typ srflx raddr :: rport 0")
  echo "PASS: a public mapping leaves time for a slower family's lost first response"

proc nominationFallback() =
  # A high-priority path answered its first check but then disappeared.
  # Simulate the retransmission deadlines without a multi-second sleep.
  const key = "123456789012345678901234"
  let v4 = newUdpSocket()
  let v6 = newUdpSocket(AF_INET6)
  let a = newIceAgent(true, @[], "127.0.0.1")
  defer:
    a.close()
    v4.close()
    v6.close()
  v4.bindAddr("127.0.0.1", 0)
  v6.bindAddr("::1", 0)
  a.openLocal("::1")
  discard runCps(a.gather())
  let pending = a.connect("abcd", key, @[
    "candidate:1 1 UDP 2130706175 127.0.0.1 " & $v4.localPort() & " typ host",
    "candidate:2 1 UDP 2130706431 ::1 " & $v6.localPort() & " typ host"])
  let deadline = a.deadline
  let primary = a.paths[0]
  let backup = a.paths[1]
  doAssert primary.remote.ip == "::1"
  eventually(primary.attempts > 0)
  a.acceptResponse(primary, bindingResponse(primary.transaction, "::1", primary.local.port, key))
  eventually(primary.nominating and primary.attempts > 0 and backup.attempts > 0)
  let stale = bindingResponse(primary.transaction, "::1", primary.local.port, key)
  a.acceptResponse(backup, bindingResponse(backup.transaction, "127.0.0.1", backup.local.port, key))
  doAssert backup.valid and not backup.nominating
  for attempt in 1 .. NominationAttempts:
    doAssert primary.attempts == attempt and not backup.nominating
    primary.due = 0
    a.wake(nowMs())
    eventually(backup.nominating or primary.attempts > attempt)
  eventually(backup.attempts > 0)
  doAssert a.paths == @[backup] and backup.nominating and a.deadline == deadline
  doAssert decodeStun(backup.request, key).nominated
  a.receive(primary.local, stale, "::1", v6.localPort())
  doAssert not pending.finished
  a.acceptResponse(backup, bindingResponse(backup.transaction, "127.0.0.1", backup.local.port, key))
  doAssert pending.finished and not pending.hasError and a.remoteIp == "127.0.0.1"
  echo "PASS: lost IPv6 nomination falls back to validated IPv4, ignoring the stale response"

proc crossingChecks() =
  let a = newIceAgent(true, @[], "127.0.0.1")
  let b = newIceAgent(false, @[], "127.0.0.1")
  defer:
    a.close()
    b.close()
  let local = parseIceCandidate(runCps(a.gather())[0])
  let peer = runCps(b.gather())
  let pending = a.connect(b.ufrag, b.password, peer, PreferredIcePaceMs)
  let path = a.paths[0]
  eventually(path.attempts == 1)
  let original = path.transaction
  let crossing = bindingRequest(stunTransaction(), a.ufrag & ":" & b.ufrag, a.password,
                                1234'u32, false, b.tiebreaker)
  a.acceptCheck(path.local, path.remote.ip, path.remote.port, decodeStun(crossing, a.password))
  eventually(path.attempts == 1 and path.transaction != original)
  let triggered = path.transaction
  doAssert triggered.len == 12 and path.cancelledTx == original
  a.acceptResponse(path, bindingResponse(original, local.ip, local.port, "wrong"))
  doAssert not path.valid
  # The cancelled check may still validate this pair, never the nomination.
  a.acceptResponse(path, bindingResponse(original, local.ip, local.port, b.password))
  doAssert path.valid and path.nominating and not pending.finished
  eventually(path.attempts == 1)
  let nomination = path.transaction
  for stale in [original, triggered]:
    doAssert stale != nomination
    a.acceptResponse(path, bindingResponse(stale, local.ip, local.port, b.password))
    doAssert not pending.finished
  a.acceptResponse(path, bindingResponse(nomination, local.ip, local.port, b.password))
  doAssert pending.finished and not pending.hasError and a.phase == connected
  echo "PASS: crossing requests use a fresh transaction and preserve authenticated replies"

proc checkPacing() =
  var gate: Atomic[int64]
  let start = 1_000_010'i64
  doAssert gate.claimTransaction(start) == 0
  let next = start + GlobalIcePaceNs
  doAssert gate.claimTransaction(next - 1) == 7 # round retry upward to milliseconds
  doAssert gate.claimTransaction(next) == 0
  echo "PASS: concurrent ICE agents share the 5 ms transaction floor"

proc pair(ip: string, controllingA, controllingB: bool, hidden = false,
          remotePace = DefaultIcePaceMs) =
  let a = newIceAgent(controllingA, @[], ip)
  let b = newIceAgent(controllingB, @[], ip)
  defer:
    a.close()
    b.close()
  let local = runCps(a.gather())
  let remote = runCps(b.gather())
  doAssert local.len == 1 and remote.len == 1
  doAssert a.ufrag != b.ufrag and a.password != b.password
  doAssert not a.sendPacket("\x16pending")
  let left = a.connect(b.ufrag, b.password, remote, remotePace)
  if hidden:
    # A browser can send UDP before its answer travels through the tracker.
    # An authenticated but early check waits for the matching credentials.
    eventually(b.early.len == 1)
    doAssert b.paths.len == 0 and not left.finished
  let right = b.connect(a.ufrag, a.password, (if hidden: @[] else: local), remotePace)
  doAssert a.paceMs == max(PreferredIcePaceMs, remotePace) and a.paceMs == b.paceMs
  if hidden: doAssert b.early.len == 0 and b.paths.len == 1
  runCps(left)
  runCps(right)
  doAssert a.controlling != b.controlling
  doAssert a.remoteIp == ip and b.remoteIp == ip
  when defined(posix) and not defined(cpsIceUnconnected):
    doAssert a.selected.pinned and b.selected.pinned
  doAssert a.remotePort == parseIceCandidate(remote[0]).port
  doAssert b.remotePort == parseIceCandidate(local[0]).port
  if hidden: doAssert b.selected.remote.kind == "prflx"
  var received: seq[string]
  b.onPacket = proc(data: string) = received.add data
  let stranger = newUdpSocket(a.selected.local.udp.domain)
  defer: stranger.close()
  stranger.bindAddr(ip, 0)
  doAssert stranger.trySendToAddr("\x16unrelated", ip, a.remotePort)
  doAssert a.sendPacket("\x16selected")
  eventually(received.len > 0)
  doAssert received == @["\x16selected"]
  # Force just the next consent timer. Do not shorten production intervals.
  a.timer.cancel()
  a.nextCheck = 0
  a.tick()
  doAssert a.consent.len == 1
  let tx = a.consent[0]
  a.acceptResponse(a.selected, bindingResponse(tx, ip, b.remotePort, "wrong"))
  doAssert a.consent.len == 1
  eventually(a.consent.len == 0)
  let renewed = a.deadline
  a.acceptResponse(a.selected, bindingResponse(tx, ip, b.remotePort, b.password))
  doAssert a.deadline == renewed
  var closedCount = 0
  a.onClose = proc() = inc closedCount
  a.deadline = 0
  doAssert not a.sendPacket("\x16late")
  a.close()
  doAssert closedCount == 1
  echo "PASS: ", ip, " nomination, controlling=", controllingA, "/", controllingB,
       ", hidden=", hidden, ", source pinning and consent"

proc checkFilterAndClose() =
  let a = newIceAgent(true, @[], "127.0.0.1")
  let b = newIceAgent(false, @[], "127.0.0.1")
  let local = runCps(a.gather())
  let remote = runCps(b.gather())
  var checked = 0
  b.allowRemote = proc(ip: string, port: int): bool =
    inc checked
    false
  let left = a.connect(b.ufrag, b.password, remote)
  let right = b.connect(a.ufrag, a.password, local)
  eventually(checked >= 2)
  doAssert checked >= 2 and b.paths.len == 0 and not left.finished and not right.finished
  a.close()
  b.close()
  doAssert left.hasError and right.hasError
  let c = newIceAgent(false, @["stun:127.0.0.1:3478"], "127.0.0.1")
  let pending = c.gather()
  c.close()
  doAssert pending.hasError and c.sockets.len == 0
  let hidden = newIceAgent(false, @[], "127.0.0.1", true)
  doAssert runCps(hidden.gather()).len == 0
  let waiting = hidden.connect(a.ufrag, a.password, local)
  doAssert hidden.paths.len == 0
  # Even an authenticated peer-reflexive check cannot promote a private
  # endpoint that was removed from an otherwise usable description.
  let packet = bindingRequest(stunTransaction(), hidden.ufrag & ":" & a.ufrag,
    hidden.password, 1234'u32, true, a.tiebreaker, true)
  hidden.receive(hidden.sockets[0], packet, "127.0.0.1", parseIceCandidate(local[0]).port)
  doAssert hidden.paths.len == 0 and not waiting.finished
  waiting.cancel()
  eventually(hidden.sockets.len == 0)
  echo "PASS: filters cover signaled and learned addresses, and close aborts active setup"

checkVectors()
checkCandidates()
gatherWithLoss()
gatherResolved()
gatherTail()
gatherSlowerFamily()
nominationFallback()
checkPacing()
crossingChecks()
pair("127.0.0.1", true, false)
pair("127.0.0.1", true, true, remotePace = 10)
pair("127.0.0.1", false, false, remotePace = 75)
pair("127.0.0.1", true, false, remotePace = 0)
pair("127.0.0.1", true, false, hidden = true)
pair("::1", true, false)
checkFilterAndClose()
