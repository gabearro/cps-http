## Deterministic WebRTC data channel tests. No network service, tracker, STUN
## server or browser is needed. The only sockets are bound to loopback.

import std/strutils
import cps/[runtime, eventloop]
import cps/io/[streams, timeouts]
import cps/io/udp
when defined(testWebRtcStress) and defined(posix):
  from std/posix import fcntl, F_GETFD
import cps/http/shared/webrtc
import cps/http/shared/private/[webrtc_dcep, webrtc_sdp]
when defined(testWebRtcMt):
  import cps/mt/mtruntime

template rejects(body: untyped) =
  block:
    var rejected = false
    try: body
    except WebRtcError: rejected = true
    doAssert rejected

proc check(f: CpsVoidFuture) =
  # runCps waits for void operations. Read explicitly to surface their errors.
  runCps(f)
  f.read()

const
  Timeout = 20_000
  Host = "127.0.0.1"
  Candidate = "a=candidate:1 1 UDP 2113958143 127.0.0.1 40507 typ host\r\n"
  Description = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n" &
    "a=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" &
    "c=IN IP4 0.0.0.0\r\na=mid:0\r\na=setup:actpass\r\n" &
    "a=ice-ufrag:AB+/\r\na=ice-pwd:ABCDabcd12/3456789+012\r\n" &
    "a=fingerprint:sha-256 " & repeat("AF:", 31) & "00\r\n" &
    "a=sctp-port:5000\r\n" & Candidate & "a=end-of-candidates\r\n"

block descriptions:
  let sdp = parseWebRtcSdp(Description)
  doAssert sdp.maxMessage == 65536 and sdp.sctpPort == 5000 and sdp.bundled
  doAssert sdp.candidates.len == 1 and sdp.icePaceMs == 50
  let paced = Description.replace("a=group:", "a=ice-pacing:75\r\na=group:")
  doAssert parseWebRtcSdp(paced).icePaceMs == 75
  doAssert parseWebRtcSdp(paced.replace("pacing:75", "pacing:9999999999")).icePaceMs == 9_999_999_999'i64
  for bad in ["", "-1", "1.5", "10000000000", "10\r\na=ice-pacing:75"]:
    rejects: validateWebRtcSdp(paced.replace("pacing:75", "pacing:" & bad))
  rejects: validateWebRtcSdp(Description & "a=ice-pacing:10\r\n")
  let unlimited = parseWebRtcSdp(Description & "a=max-message-size:0\r\n")
  doAssert unlimited.maxMessage == WebRtcMaxMessage
  let legacy = Description.replace("UDP/DTLS/SCTP webrtc-datachannel", "DTLS/SCTP 5000")
                          .replace("sctp-port:5000", "sctpmap:5000 webrtc-datachannel 1024")
  doAssert parseWebRtcSdp(legacy).legacy
  validateWebRtcSdp(Description.replace("\r\n", "\n"))
  validateWebRtcSdp(Description.replace(Host, "anonymous.local"))
  for ip in ["anonymous.local", "10.1.2.3", "172.20.1.2", "192.168.3.2",
             "100.64.0.1", "fd12::1"]:
    let hidden = Description.replace(Host, ip)
    doAssert parseWebRtcSdp(hidden, publicOnly = true).candidates.len == 0
    rejects: validateWebRtcSdp(hidden.replace("typ host", "typ srflx"), publicOnly = true)
  for ip in ["::1", "169.254.1.2", "192.0.2.1", "198.18.100.1", "2001:db8::1"]:
    rejects: validateWebRtcSdp(Description.replace(Host, ip), publicOnly = true)
  rejects: validateWebRtcSdp(Description.replace(Host, "8.8.8.8"), publicOnly = true,
      candidateFilter = proc(ip: string, port: int): bool = false)
  rejects: validateWebRtcSdp(Description, publicOnly = true)
  rejects: validateWebRtcSdp(Description, candidateFilter =
      proc(ip: string, port: int): bool = port != 40507)
  let mixed = Description.replace(Candidate, Candidate &
    Candidate.replace(Host, "8.8.8.8") & Candidate.replace("UDP", "TCP"))
  let filtered = parseWebRtcSdp(mixed, publicOnly = true)
  doAssert filtered.candidates.len == 1 and "8.8.8.8" in filtered.candidates[0]
  for bad in [
      "", repeat('x', MaxWebRtcSdpBytes + 1), Description & "a=ice-ufrag:other\r\n",
      Description.replace("v=0", "v=1"), Description.replace("9 UDP", "0 UDP"),
      Description.replace("application", "audio"),
      Description.replace("sha-256", "sha-1"), Description.replace("AF:", "XX:"),
      Description.replace(Candidate, ""), Description.replace(Host, "example.org"),
      Description.replace("40507", "70000"), Description.replace("5000", "65536"),
      Description.replace("5000", "9999999999999999999999999999999"),
      Description.replace("actpass", "holdconn"), Description.replace("ABCD", "a\x00c"),
      Description.replace("AB+/", "AB"), Description.replace("ABCD", "A"),
      Description.replace(Candidate, repeat(Candidate, 65)),
      Description & "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
      Description & "a=max-message-size:999999999999999999999\r\n"]:
    rejects: validateWebRtcSdp(bad)
  echo "PASS: WebRTC SDP validation, compatibility and address filtering"

block channelControl:
  let label = "café 🌐"
  let open = encodeDcepOpen(label)
  doAssert open[0..7] == "\x03\x00\x01\x00\x00\x00\x00\x00"
  doAssert decodeDcepOpen(open, 1, true).label == label
  doAssert decodeDcepOpen(open, 0, false).label == label
  doAssert decodeDcepOpen(encodeDcepOpen(""), 0, false).label.len == 0
  let longest = repeat('a', 65_535)
  doAssert decodeDcepOpen(encodeDcepOpen(longest), 0, false).label == longest
  rejects: discard encodeDcepOpen(longest & "x")
  rejects: discard encodeDcepOpen("\xff")
  rejects: discard decodeDcepOpen(open[0..^2], 0, false)
  rejects: discard decodeDcepOpen(open & "x", 0, false)
  rejects: discard decodeDcepOpen(open, 1, false)
  for kind in ['\x01', '\x02', '\x80', '\x81', '\x82', '\xff']:
    var invalid = open
    invalid[1] = kind
    rejects: discard decodeDcepOpen(invalid, 0, false)
  echo "PASS: DCEP rejects wrong parity, invalid labels and unreliable channels"

proc connectPair(host = Host): tuple[left, right: WebRtcStream] =
  let left = newWebRtcStream(true, bindIp = host, label = "binary", timeoutMs = Timeout)
  let right = newWebRtcStream(false, bindIp = host, timeoutMs = Timeout)
  try:
    doAssert left.roundTripMs() == 0.0 and right.roundTripMs() == 0.0
    let offer = runCps(left.localDescription())
    doAssert "a=setup:actpass" in offer and "a=end-of-candidates" in offer
    doAssert parseWebRtcSdp(offer).icePaceMs == 10
    doAssert offer == runCps(left.localDescription())
    let answerFuture = right.localDescription()
    right.setRemoteDescription(offer)
    let answer = runCps(answerFuture)
    doAssert "a=setup:active" in answer
    doAssert parseWebRtcSdp(answer).icePaceMs == 10
    left.setRemoteDescription(answer)
    check(left.waitOpen())
    check(right.waitOpen())
    doAssert left.remoteIp == host and right.remoteIp == host
    doAssert left.remotePort in 1..65535 and right.remotePort in 1..65535
    doAssert left.label == right.label and right.label == "binary"
    doAssert left.streamId == right.streamId and (left.streamId and 1) == 1
    rejects: left.setRemoteDescription(answer)
    result = (left, right)
  except:
    left.close()
    right.close()
    raise

proc readAll(stream: AsyncStream, n: int, readSize = 32768): string =
  result = newStringOfCap(n)
  while result.len < n:
    let chunk = runCps(stream.read(min(n - result.len, readSize)).withTimeout(Timeout))
    doAssert chunk.len > 0
    result.add(chunk)

when defined(testWebRtcMt):
  let reactor = initMtRuntime(numWorkers = 2, numBlockingThreads = 1)

proc waitForSample(s: WebRtcStream) =
  # SCTP acknowledgements may arrive after the corresponding read completes.
  for _ in 0..<200:
    if s.roundTripMs() > 0.0: return
    check(cpsSleep(10))
  doAssert s.roundTripMs() > 0.0

block bidirectional:
  doAssert WebRtcStream(nil).roundTripMs() == 0.0
  let (left, right) = connectPair()
  let cancelled = left.read(4)
  doAssert not cancelled.finished
  doAssert left.read(4).hasError
  cancelled.cancel()
  let first = left.read(2)
  check(right.write("\x00\x01\xff\xfe"))
  doAssert runCps(first.withTimeout(Timeout)) == "\x00\x01"
  doAssert left.readAll(2, 1) == "\xff\xfe"
  check(left.write("ready"))
  doAssert right.readAll(5, 2) == "ready"
  left.waitForSample()
  right.waitForSample()
  let eof = right.read(1)
  left.close()
  doAssert left.roundTripMs() == 0.0
  left.close()
  doAssert runCps(eof.withTimeout(Timeout)).len == 0
  doAssert right.roundTripMs() == 0.0
  right.close()
  echo "PASS: ICE, pinned DTLS, SCTP RTT, DCEP, binary I/O, cancelled read and EOF"

block backpressure:
  let (left, right) = connectPair()
  var payload = newString(2 * 1024 * 1024 + 97)
  for i in 0..<payload.len: payload[i] = char((i * 13 + i div 251) and 255)
  let send = left.write(payload)
  doAssert not send.finished
  doAssert left.write("concurrent").hasError
  check(cpsSleep(60))
  doAssert not send.finished
  # The reverse direction can make progress while the receiver is paused.
  check(right.write("reverse"))
  doAssert left.readAll(7) == "reverse"
  doAssert right.readAll(payload.len, 6101) == payload
  check(send.withTimeout(Timeout))
  left.close()
  right.close()
  echo "PASS: SCTP flow control and lossless resumption after a paused reader"

block finalWrite:
  let (left, right) = connectPair()
  let final = repeat("final frame", 8192)
  check(left.write(final))
  left.close()
  doAssert left.roundTripMs() == 0.0
  doAssert right.readAll(final.len) == final
  doAssert runCps(right.read(1).withTimeout(Timeout)) == ""
  right.close()
  let (sender, receiver) = connectPair()
  check(sender.write(final))
  sender.close()
  sender.abort()
  sender.abort()
  receiver.abort()
  discard getEventLoop().poll()
  doAssert getEventLoop().userIoHandleCount == 0
  echo "PASS: final accepted bytes drain on close, forced abort retires immediately"

block failurePaths:
  let privateOnly = newWebRtcStream(true, bindIp = Host, publicOnly = true)
  rejects: discard runCps(privateOnly.localDescription())
  privateOnly.close()
  let waiting = newWebRtcStream(false, bindIp = Host)
  let pendingAnswer = waiting.localDescription()
  let pendingOpen = waiting.waitOpen()
  waiting.close()
  doAssert pendingAnswer.hasError and pendingOpen.hasError
  let timeout = newWebRtcStream(false, bindIp = Host, timeoutMs = 25)
  rejects: check(timeout.waitOpen())
  timeout.close()
  let left = newWebRtcStream(true, bindIp = Host, timeoutMs = 3000)
  let right = newWebRtcStream(false, bindIp = Host, timeoutMs = 3000)
  let offer = runCps(left.localDescription())
  right.setRemoteDescription(offer)
  var answer = runCps(right.localDescription())
  let prefix = "a=fingerprint:sha-256 "
  let pos = answer.find(prefix) + prefix.len
  answer[pos] = if answer[pos] == '0': '1' else: '0'
  left.setRemoteDescription(answer)
  rejects: check(left.waitOpen())
  doAssert left.write("secret").hasError
  left.close()
  right.close()
  echo "PASS: WebRTC setup abort, timeout, privacy and fingerprint refusal"

proc checkReentrantCancellation() =
  # A user callback may run before the internal cancellation callback. It
  # cannot replace a cancelled waiter or restart a cancelled negotiation.
  let loop = getEventLoop()
  let responder = newWebRtcStream(false, bindIp = Host)
  let opened = responder.waitOpen()
  var secondOpen: CpsVoidFuture
  opened.addCallback(proc() = secondOpen = responder.waitOpen())
  opened.cancel()
  for i in 1..4: discard loop.poll()
  doAssert opened.isCancelled and secondOpen != nil and secondOpen.hasError
  doAssert loop.userIoHandleCount == 0 and loop.pendingTimerCount == 0
  for withOffer in [false, true]:
    let supplyOffer = withOffer
    let peer = newWebRtcStream(false, bindIp = Host)
    let answer = peer.localDescription()
    var secondAnswer: CpsFuture[string]
    answer.addCallback(proc() =
      if supplyOffer:
        try: peer.setRemoteDescription(Description)
        except WebRtcError: discard
      secondAnswer = peer.localDescription()
    )
    answer.cancel()
    for i in 1..4: discard loop.poll()
    doAssert answer.isCancelled and secondAnswer != nil and secondAnswer.hasError
    doAssert loop.userIoHandleCount == 0 and loop.pendingTimerCount == 0

checkReentrantCancellation()
echo "PASS: reentrant cancellation cannot restart WebRTC negotiation"

proc checkFilterFailure() =
  let caller = newWebRtcStream(true, bindIp = Host)
  var deny = false
  let peer = newWebRtcStream(false, bindIp = Host,
    candidateFilter = proc(ip: string, port: int): bool =
      if deny: raise newException(ValueError, "policy temporarily unavailable")
      true)
  try:
    rejects: peer.setRemoteDescription("malformed")
    peer.setRemoteDescription(runCps(caller.localDescription()))
    let answer = runCps(peer.localDescription())
    deny = true
    caller.setRemoteDescription(answer)
    rejects: check(peer.waitOpen().withTimeout(2000))
  finally:
    caller.abort()
    peer.abort()
  for i in 1..4: discard getEventLoop().poll()
  doAssert getEventLoop().stats.callbackErrors == 0
  doAssert getEventLoop().userIoHandleCount == 0 and getEventLoop().pendingTimerCount == 0

checkFilterFailure()
echo "PASS: invalid SDP is retryable and runtime ICE policy exceptions fail setup"

when defined(testWebRtcMt):
  proc checkWorkerDuplicate() =
    let (left, right) = connectPair()
    try:
      let answer = runCps(right.localDescription())
      let rejected = spawnBlocking(proc(): bool {.gcsafe.} =
        {.cast(gcsafe).}:
          try: left.setRemoteDescription(answer)
          except WebRtcError: return true
      )
      doAssert runCps(rejected.withTimeout(2000))
      check(left.write("ok"))
      doAssert right.readAll(2) == "ok"
      left.waitForSample()
      let sample = spawnBlocking(proc(): float {.gcsafe.} = left.roundTripMs())
      doAssert runCps(sample.withTimeout(2000)) > 0.0
    finally:
      left.abort()
      right.abort()
      doAssert left.roundTripMs() == 0.0 and right.roundTripMs() == 0.0
  checkWorkerDuplicate()
  echo "PASS: rejecting a duplicate answer from a worker preserves the channel"

proc abortDuringSetup(port: int, cancel: bool) =
  # Reserve a loopback sink so a real gathering/checking timeout cannot race
  # a reply. Neither operation should survive an explicit close.
  let gathering = newWebRtcStream(true, @["stun:127.0.0.1:" & $port], Host)
  let offer = gathering.localDescription()
  doAssert not offer.finished
  if cancel: offer.cancel()
  else: gathering.close()
  doAssert offer.hasError
  let checking = newWebRtcStream(false, bindIp = Host)
  checking.setRemoteDescription(Description.replace("40507", $port))
  discard runCps(checking.localDescription())
  let opening = checking.waitOpen()
  doAssert not opening.finished
  if cancel: opening.cancel()
  else: checking.close()
  doAssert opening.hasError

proc abortDuringIo(cancel: bool) =
  let (left, right) = connectPair()
  let read = left.read(1)
  let write = left.write(repeat('w', 512 * 1024))
  doAssert not read.finished and not write.finished
  if cancel: write.cancel()
  else: left.close()
  right.close()
  if cancel: discard getEventLoop().poll()
  doAssert read.finished and write.hasError

proc closeCycles(repetitions: int) =
  let sink = newUdpSocket()
  sink.bindAddr(Host, 0)
  try:
    let loop = getEventLoop()
    for i in 0..<repetitions:
      abortDuringSetup(sink.localPort, i mod 2 == 1)
      abortDuringIo(i mod 2 == 1)
      for turn in 1..3: discard loop.poll()
      doAssert loop.userIoHandleCount == 0
      doAssert loop.pendingTimerCount == 0
      doAssert loop.stats.callbackErrors == 0
  finally:
    sink.close()

block closeAfterNegotiation:
  # No application write was accepted. An outstanding one-byte DCEP ACK
  # must not extend the socket lifetime when a peer disappears immediately.
  let (left, right) = connectPair()
  left.abort()
  right.close()
  let loop = getEventLoop()
  for turn in 1..3: discard loop.poll()
  doAssert loop.userIoHandleCount == 0
  echo "PASS: closing directly after setup retires control-only channels"

block oneByteClose:
  # A single payload byte still receives normal graceful drain semantics.
  let (left, right) = connectPair()
  check(right.write("x"))
  right.close()
  doAssert left.readAll(1) == "x"
  left.close()

closeCycles(2)
echo "PASS: closing pending WebRTC operations releases every handle and timer"

when defined(testWebRtcStress):
  when defined(posix):
    proc descriptors(): int =
      for fd in 0.cint..1023.cint:
        if fcntl(fd, F_GETFD) != -1: inc result
    let baseline = descriptors()
  for i in 1..4:
    closeCycles(64)
    when defined(posix): doAssert descriptors() == baseline
    echo "WebRTC close/cancel cycles ", 64 * i, ", occupied Nim heap ", getOccupiedMem()

when defined(testWebRtcMt):
  shutdownMtRuntime(reactor)
