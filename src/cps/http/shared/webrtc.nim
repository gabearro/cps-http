## A single ordered and reliable WebRTC data channel as a CPS AsyncStream.
##
## Exchange localDescription() and setRemoteDescription() through an
## authenticated signaling channel. The remote SDP pins the DTLS certificate.
## There are no default STUN servers or implicit DNS lookups for candidates.
## The adapter gathers complete descriptions, without trickle ICE.
##
## Both peers can read and write simultaneously. Use one reader and one
## writer per stream. Writes are binary SCTP messages, split to the peer's
## advertised maximum. Reads are a byte stream, independent of message
## boundaries. Always close the stream, including during negotiation.

import std/[atomics, deques, monotimes]
import cps/[runtime, eventloop]
import cps/io/streams
import ./private/[webrtc_ice, webrtc_dtls, webrtc_sctp, webrtc_dcep, webrtc_sdp]

export WebRtcError, WebRtcCandidateFilter, MaxWebRtcSdpBytes, validateWebRtcSdp

const
  WriteChunk = 16_384 # Avoid monopolizing the SCTP association (RFC 8831).
  SendBufferFloor = 256 * 1024
  MaxReadBuffer = 256 * 1024
  MaxReadMessages = 512
  DtlsTickMs = 50
  CloseGraceMs = 2000
  ClosedRtt = -1.0

type
  WebRtcPhase = enum
    gathering, signaling, checking, handshaking, associating, negotiating,
    streaming, draining, ended

  DescriptionState = enum
    awaitingSdp, validatingSdp, acceptedSdp, closedSdp

  WebRtcStream* = ref object of AsyncStream
    ## A bidirectional WebRTC data channel. Read endpoint fields after waitOpen.
    remoteIp*: string            ## Address of the nominated, authenticated ICE pair.
    remotePort*: int             ## UDP port of that ICE pair.
    label*: string               ## UTF-8 channel label chosen by its initiator.
    protocol*: string            ## Negotiated DCEP subprotocol, empty by default.
    streamId*: uint16            ## SCTP stream used in both directions.
    loop: EventLoop
    phase: WebRtcPhase
    initiator, publicOnly, dtlsClient, remoteSet: bool
    descriptionState: Atomic[DescriptionState]
    candidateFilter: WebRtcCandidateFilter
    ice: IceAgent
    dtls: WebRtcDtls
    sctp: SctpAssociation
    rttSnapshot: Atomic[float]
    localSdp, failure: string
    remote: WebRtcDescription
    candidates, earlyPackets: seq[string]
    deadline, timer: TimerHandle
    tickAt: int64
    localWaiter, readWaiter: CpsFuture[string]
    openWaiter, writeWaiter: CpsVoidFuture
    incoming: Deque[string]
    available, consumed, readSize: int
    paused, acceptedPayload: bool
    writeData: string
    writePos: int

proc nowMs(): int64 {.inline.} = getMonoTime().ticks div 1_000_000

proc roundTripMs*(s: WebRtcStream): float {.inline.} =
  ## Last smoothed SCTP DATA acknowledgement delay in milliseconds.
  ## Safe to read outside the reactor. Zero before a sample or after close.
  if s == nil: return 0.0
  max(0.0, s.rttSnapshot.load(moRelaxed))

proc onReactor(s: WebRtcStream, cb: sink proc() {.closure.}) =
  # All transport transitions, UDP I/O and timer mutations share one owner.
  if s.loop.shouldProxyToReactor(): s.loop.scheduleCallback(move cb)
  else: cb()

proc sendPackets(s: WebRtcStream, packets: seq[string]) =
  for packet in packets:
    # DTLS and SCTP own retransmission after loss or transient UDP pressure.
    discard s.ice.sendPacket(packet)

proc consume(s: WebRtcStream, size: int): string =
  let count = min(size, s.available)
  result = newString(count)
  var offset = 0
  while offset < count:
    let n = min(count - offset, s.incoming[0].len - s.consumed)
    copyMem(addr result[offset], unsafeAddr s.incoming[0][s.consumed], n)
    inc offset, n
    inc s.consumed, n
    if s.consumed == s.incoming[0].len:
      discard s.incoming.popFirst()
      s.consumed = 0
  s.available -= count

proc deliverRead(s: WebRtcStream) =
  if s.readWaiter == nil or (s.available == 0 and s.phase != ended): return
  let pending = move(s.readWaiter)
  if s.failure.len != 0:
    pending.fail(newException(WebRtcError, s.failure))
    return
  when declared(tryClaimHandoff):
    # A timed-out read must never consume the next bytes.
    if pending.tryClaimHandoff():
      pending.completeHandoff(s.consume(s.readSize))
  else:
    # On runtime 2.0.2 complete() arbitrates against cancellation itself.
    # Commit the read before any synchronous success callback can reenter.
    # Restore the bytes if cancellation won, even if it is still publishing.
    if pending.finished: return
    let data = s.consume(s.readSize)
    pending.complete(data)
    if data.len != 0 and (not pending.finished or pending.isCancelled):
      if s.consumed > 0:
        s.incoming[0] = s.incoming[0].substr(s.consumed)
        s.consumed = 0
      s.available += data.len
      s.incoming.addFirst(data)

proc failSetup(s: WebRtcStream, reason: string) =
  let local = move(s.localWaiter)
  let opened = move(s.openWaiter)
  if local != nil: local.fail(newException(WebRtcError, reason))
  if opened != nil: opened.fail(newException(WebRtcError, reason))

proc endSession(s: WebRtcStream, failure = "") =
  if s.phase == ended: return
  let wasOpen = s.phase in {streaming, draining}
  s.phase = ended
  s.rttSnapshot.store(ClosedRtt, moRelaxed)
  # A worker validating SDP may still be using the filter. In that case the
  # validator arranges its release after the last callback returns.
  if s.descriptionState.exchange(closedSdp) != validatingSdp:
    s.candidateFilter = nil
  s.failure = failure
  if not wasOpen and failure.len == 0: s.failure = "WebRTC negotiation ended"
  s.deadline.cancel()
  s.timer.cancel()
  if s.ice != nil:
    s.ice.allowRemote = nil
    s.ice.onClose = nil
    s.ice.onPacket = nil
  if s.dtls != nil:
    try:
      if s.ice != nil and s.dtls.connected:
        if s.failure.len == 0 and s.writeWaiter == nil and
            s.sctp != nil and not s.sctp.closed:
          s.sctp.close()
          for packet in s.sctp.step(nowMs()):
            s.sendPackets(s.dtls.send(packet))
        s.sendPackets(s.dtls.shutdown())
    except CatchableError:
      discard # Cleanup must complete even after failure of the last datagram.
    s.dtls.close()
  if s.ice != nil: s.ice.close()
  s.ice = nil
  s.dtls = nil
  s.sctp = nil
  reset(s.remote)
  reset(s.localSdp)
  reset(s.candidates)
  reset(s.earlyPackets)
  reset(s.writeData)
  if s.closed or s.failure.len != 0:
    s.incoming.clear()
    s.available = 0
  let writer = move(s.writeWaiter)
  let reason = if s.failure.len != 0: s.failure else: "WebRTC stream closed"
  s.failSetup(reason)
  if writer != nil: writer.fail(newException(WebRtcError, reason))
  s.deliverRead()

proc watchSetup[F: CpsFuture[string] | CpsVoidFuture](s: WebRtcStream, f: F) =
  # A caller's shorter timeout cancels the setup future. Do not retain the
  # ICE sockets and certificate for the rest of the session deadline.
  # A user callback may run first and reenter us. Cancellation belongs to
  # this negotiation even after a waiter has been detached for completion.
  f.addCallback(proc() =
    if f.isCancelled:
      s.onReactor(proc() = s.endSession("WebRTC negotiation cancelled"))
  )

proc setupCancelled(s: WebRtcStream): bool =
  if (s.localWaiter != nil and s.localWaiter.isCancelled) or
      (s.openWaiter != nil and s.openWaiter.isCancelled):
    s.endSession("WebRTC negotiation cancelled")
    return true

proc watchPartialWrite(s: WebRtcStream, f: CpsVoidFuture) =
  let cancelled = proc() =
    if f.isCancelled:
      s.onReactor(proc() =
        # A partial SCTP message sequence cannot be withdrawn. Do not let a
        # later write silently continue a cancelled application frame.
        if s.writeWaiter == f:
          if s.writePos > 0: s.endSession("Partial WebRTC write cancelled")
          else:
            s.writeWaiter = nil
            reset(s.writeData)
      )
  # Avoid dispatching a callback on every successful write on runtimes
  # that provide the failure-only hook. Both paths check cancellation.
  when declared(addFailureCallback):
    f.addFailureCallback(cancelled)
  else:
    f.addCallback(cancelled)

proc drive(s: WebRtcStream, data = "", timerExpired = false)

proc arm(s: WebRtcStream, delayMs: int) =
  if delayMs < 0:
    s.timer.cancel()
    s.tickAt = 0
    return
  let delay = max(1, delayMs)
  let next = nowMs() + delay
  # Reuse an earlier wake, including during a burst of packets and ACKs.
  if s.tickAt != 0 and s.tickAt <= next: return
  s.timer.cancel()
  s.tickAt = next
  s.timer = s.loop.registerTimer(delay, proc() =
    s.tickAt = 0
    s.drive(timerExpired = true)
  )

proc sendControl(s: WebRtcStream, data: string) =
  if data.len > s.remote.maxMessage or
      not s.sctp.send(s.streamId, DcepPpid, data):
    raise newException(WebRtcError, "Cannot negotiate WebRTC data channel")

proc handleMessage(s: WebRtcStream, msg: sink SctpMessage) =
  if s.phase == draining: return
  if msg.unordered:
    raise newException(WebRtcError, "Unordered message on a WebRTC byte stream")
  if msg.ppid == DcepPpid:
    if s.phase != negotiating:
      raise newException(WebRtcError, "Unexpected WebRTC channel control message")
    if s.initiator:
      if msg.streamId != s.streamId or msg.data != DcepAck:
        raise newException(WebRtcError, "Invalid WebRTC channel acknowledgement")
    else:
      let open = decodeDcepOpen(msg.data, msg.streamId, s.dtlsClient)
      s.label = open.label
      s.protocol = open.protocol
      s.streamId = msg.streamId
      s.sendControl(DcepAck)
    s.phase = streaming
    s.deadline.cancel()
    return
  if s.phase != streaming or msg.streamId != s.streamId:
    raise newException(WebRtcError, "Unexpected WebRTC data stream")
  case msg.ppid
  of 51'u32, BinaryPpid:
    if msg.data.len > 0:
      inc s.available, msg.data.len
      s.incoming.addLast(move msg.data)
  of 56'u32, 57'u32: discard # Empty messages are not byte-stream EOF.
  else: raise newException(WebRtcError, "Unsupported WebRTC message type")

proc collectMessages(s: WebRtcStream, final = false) =
  # Leave completed messages in SCTP when our byte queue fills. Their size
  # counts against the advertised receive window until the reader catches up.
  var message: SctpMessage
  while final or s.available < MaxReadBuffer and s.incoming.len < MaxReadMessages:
    if not s.sctp.popMessage(message):
      s.paused = false
      return
    s.handleMessage(move message)
  s.paused = true

proc queueWrite(s: WebRtcStream) =
  if s.writeWaiter == nil: return
  if s.writeWaiter.finished:
    s.writeWaiter = nil
    reset(s.writeData)
    if s.writePos > 0:
      raise newException(WebRtcError, "WebRTC write cancelled after partial delivery")
    return
  let chunk = min(WriteChunk, s.remote.maxMessage)
  let budget = max(SendBufferFloor, s.sctp.sendQueueTarget)
  # Also bound the number of messages per turn when a peer negotiates a
  # very small receive limit. Its ACKs will make room to queue the rest.
  for i in 0..<32:
    if s.writePos >= s.writeData.len or s.sctp.bufferedAmount >= budget: break
    let last = min(s.writeData.len, s.writePos + chunk)
    # Most protocol writes fit a single data-channel message. Pass those
    # directly, and use a bulk copy when a larger write needs framing.
    let queued =
      if s.writePos == 0 and last == s.writeData.len:
        s.sctp.send(s.streamId, BinaryPpid, s.writeData)
      else:
        s.sctp.send(s.streamId, BinaryPpid, s.writeData.substr(s.writePos, last - 1))
    if not queued:
      if s.sctp.bufferedAmount > 0: break # SCTP fragment count reached first.
      raise newException(WebRtcError, "Failed to queue WebRTC data")
    s.writePos = last

proc pump(s: WebRtcStream, data: string, timerExpired: bool) =
  if s.phase notin {handshaking..draining}: return
  let now = nowMs()
  var packets: seq[string]
  if data.len != 0:
    let received = s.dtls.receive(data)
    s.sendPackets(received.outgoing)
    packets = received.plaintext
  elif timerExpired and s.phase == handshaking:
    s.sendPackets(s.dtls.tick())
  if s.dtls.connected and s.sctp == nil:
    if s.dtls.maxPlaintext < SctpMtu:
      raise newException(WebRtcError, "Insufficient WebRTC datagram capacity")
    # Both endpoints initiate SCTP (RFC 8841 §9.3). Only DCEP stream parity
    # depends on the DTLS role.
    s.sctp = newSctpAssociation(true, WebRtcSctpPort, s.remote.sctpPort,
                                WebRtcMaxMessage)
    s.phase = associating
  if s.sctp == nil:
    if s.dtls.closed: s.endSession()
    else: s.arm(DtlsTickMs)
    return
  for packet in packets: s.sctp.receive(packet, now)
  if s.phase == associating and s.sctp.established:
    s.phase = negotiating
    if s.initiator:
      s.streamId = dcepStreamId(s.dtlsClient)
      s.sendControl(encodeDcepOpen(s.label))
  s.collectMessages(final = s.dtls.closed or s.sctp.closed)
  if s.dtls.closed:
    s.endSession()
    return
  if s.phase == streaming and s.sctp.established: s.queueWrite()
  for packet in s.sctp.step(now):
    s.sendPackets(s.dtls.send(packet))
  if s.sctp.closed:
    s.collectMessages(final = true)
    s.endSession(s.sctp.error())
    return
  if not s.paused and s.sctp.receivedAmount != 0:
    # step() may have promoted a reordered packet after we freed a slot.
    s.collectMessages()
  s.arm(s.sctp.nextTimeoutMs(now))
  # User callbacks can synchronously close or start a new operation.
  if s.phase == streaming:
    # Only the reactor reads the association. A concurrent close/abort can
    # clear this snapshot before its cleanup reaches the reactor.
    let measured = s.sctp.roundTripMs()
    var previous = s.rttSnapshot.load(moRelaxed)
    if previous != ClosedRtt and previous != measured:
      discard s.rttSnapshot.compareExchange(previous, measured, moRelaxed, moRelaxed)
    if s.openWaiter != nil:
      let pending = move(s.openWaiter)
      pending.complete()
      if not pending.finished or pending.isCancelled:
        s.endSession("WebRTC negotiation cancelled")
        return
    if s.writeWaiter != nil and s.writePos == s.writeData.len:
      let pending = move(s.writeWaiter)
      s.acceptedPayload = true
      reset(s.writeData)
      s.writePos = 0
      when declared(tryClaimHandoff):
        if pending.tryClaimHandoff(): pending.completeHandoff()
        else: s.endSession("WebRTC write cancelled")
      else:
        pending.complete()
        if not pending.finished or pending.isCancelled:
          s.endSession("WebRTC write cancelled")
    s.deliverRead()

proc drive(s: WebRtcStream, data = "", timerExpired = false) =
  try:
    s.pump(data, timerExpired)
  except WebRtcError, WebRtcDtlsError:
    s.endSession(getCurrentExceptionMsg())
  except CatchableError:
    s.endSession("WebRTC transport failed")

# These callbacks retain the stream while ICE is live. endSession detaches
# them before releasing the protocol layers, even on failure during setup.
proc packetHandler(s: WebRtcStream): proc(data: string) {.closure.} =
  result = proc(packet: string) =
    if s.phase == checking:
      # The initial ClientHello can race the ICE completion callback.
      if packet.len <= 2048 and s.earlyPackets.len < 4: s.earlyPackets.add(packet)
    else:
      s.drive(packet)

proc iceClosed(s: WebRtcStream): proc() {.closure.} =
  result = proc() =
    # Consent can expire inside sendPacket. Finish that call before teardown.
    s.loop.scheduleCallback(proc() = s.endSession("WebRTC ICE connection closed"))

proc allowedPair(s: WebRtcStream, ip: string, port: int): bool =
  let filter = s.candidateFilter
  if s.phase == ended or filter == nil: return false
  try:
    result = filter(ip, port) and s.phase != ended
  except CatchableError:
    # A transport callback must not strand ICE on a policy exception. Defer
    # teardown until the currently executing ICE operation has returned.
    s.loop.scheduleCallback(proc() = s.endSession("WebRTC ICE candidate filter failed"))

proc pairFilter(s: WebRtcStream): WebRtcCandidateFilter =
  result = proc(ip: string, port: int): bool = s.allowedPair(ip, port)

proc didConnect(s: WebRtcStream, f: CpsVoidFuture) =
  if s.phase != checking: return
  if f.hasError:
    s.endSession("WebRTC ICE connectivity checks failed")
    return
  let ip = s.ice.remoteIp
  let port = s.ice.remotePort
  if ip.len == 0 or port notin 1..65535 or (s.publicOnly and not publicIceAddress(ip)) or
      (s.candidateFilter != nil and not s.allowedPair(ip, port)):
    s.endSession("Disallowed WebRTC ICE pair")
    return
  s.remoteIp = ip
  s.remotePort = port
  s.phase = handshaking
  try:
    s.sendPackets(s.dtls.start(s.remote.fingerprint, s.dtlsClient))
    s.arm(DtlsTickMs)
    let early = move(s.earlyPackets)
    for packet in early: s.drive(packet)
  except CatchableError:
    s.endSession("WebRTC DTLS setup failed")

proc signalReady(s: WebRtcStream) =
  if s.phase != signaling or not (s.initiator or s.remoteSet): return
  if s.setupCancelled(): return
  try:
    if s.localSdp.len == 0:
      let description = WebRtcDescription(
        ufrag: s.ice.ufrag, password: s.ice.password,
        fingerprint: s.dtls.fingerprint, candidates: move(s.candidates),
        setup: (if s.initiator: "actpass" elif s.dtlsClient: "active" else: "passive"),
        mid: (if s.initiator: "0" else: s.remote.mid),
        bundled: s.initiator or s.remote.bundled, legacy: not s.initiator and s.remote.legacy)
      s.localSdp = localWebRtcSdp(description, s.publicOnly)
    if s.remoteSet:
      s.phase = checking
      let f = s.ice.connect(s.remote.ufrag, s.remote.password, s.remote.candidates,
                            s.remote.icePaceMs)
      f.addCallback(proc() = s.onReactor(proc() = s.didConnect(f)))
    if s.localWaiter != nil:
      let pending = move(s.localWaiter)
      pending.complete(s.localSdp)
      if not pending.finished or pending.isCancelled:
        s.endSession("WebRTC negotiation cancelled")
  except CatchableError:
    s.endSession("WebRTC signaling failed")

proc didGather(s: WebRtcStream, f: CpsFuture[seq[string]]) =
  if s.phase != gathering: return
  if f.hasError:
    s.endSession("WebRTC ICE candidate gathering failed")
    return
  s.candidates = f.read()
  if s.candidates.len == 0:
    s.endSession("No eligible local WebRTC ICE candidates")
    return
  s.phase = signaling
  s.signalReady()

proc beginSession(s: WebRtcStream, iceServers: seq[string], bindIp: string,
                  timeoutMs: int) =
  if s.phase == ended: return
  try:
    s.deadline = s.loop.registerTimer(timeoutMs, proc() =
      s.endSession("WebRTC connection timed out")
    )
    s.ice = newIceAgent(s.initiator, iceServers, bindIp, s.publicOnly)
    if s.candidateFilter != nil: s.ice.allowRemote = s.pairFilter()
    s.ice.onPacket = s.packetHandler()
    s.ice.onClose = s.iceClosed()
    s.dtls = newWebRtcDtls()
    let f = s.ice.gather()
    f.addCallback(proc() = s.onReactor(proc() = s.didGather(f)))
  except CatchableError:
    s.endSession("WebRTC transport initialization failed")

proc rtcRead(base: AsyncStream, size: int): CpsFuture[string] =
  let s = WebRtcStream(base)
  let f = newCpsFuture[string]()
  f.pinFutureRuntime()
  f.ensureShared()
  s.onReactor(proc() =
    if f.finished: return
    if s.readWaiter != nil and not s.readWaiter.finished:
      f.fail(newException(WebRtcError, "Concurrent WebRTC reads are unsupported"))
    elif s.phase notin {streaming, ended}:
      f.fail(newException(WebRtcError, "WebRTC channel is not open"))
    else:
      s.readWaiter = f
      s.readSize = size
      s.deliverRead()
      if s.paused and s.available < MaxReadBuffer div 2 and
          s.incoming.len < MaxReadMessages div 2:
        s.drive()
  )
  f

proc rtcWrite(base: AsyncStream, data: string): CpsVoidFuture =
  let s = WebRtcStream(base)
  let f = newCpsVoidFuture()
  f.pinFutureRuntime()
  f.ensureShared()
  var payload = data
  s.onReactor(proc() =
    if f.finished: return
    if s.phase != streaming:
      f.fail(newException(WebRtcError, "WebRTC channel is not open"))
    elif s.writeWaiter != nil:
      f.fail(newException(WebRtcError, "Concurrent WebRTC writes are unsupported"))
    elif payload.len == 0:
      f.complete()
    else:
      s.writeWaiter = f
      s.writeData = move(payload)
      s.writePos = 0
      s.drive()
      if s.writeWaiter == f: s.watchPartialWrite(f)
  )
  f

proc rtcClose(base: AsyncStream) =
  let s = WebRtcStream(base)
  s.rttSnapshot.store(ClosedRtt, moRelaxed)
  s.onReactor(proc() =
    if s.phase == ended:
      s.incoming.clear()
      s.available = 0
    elif s.phase == streaming and s.writeWaiter == nil and
        s.acceptedPayload and s.sctp.bufferedAmount > 0:
      # A DCEP ACK by itself should never keep the socket alive on close.
      # Release the caller immediately. Let SCTP finish only the bytes the
      # adapter has already accepted, with a hard upper bound on teardown.
      s.phase = draining
      s.incoming.clear()
      s.available = 0
      s.sctp.close()
      s.deadline = s.loop.registerTimer(CloseGraceMs, proc() = s.endSession())
      let reader = move(s.readWaiter)
      if reader != nil: reader.complete("")
      s.drive()
    else:
      s.endSession()
  )

proc abort*(s: WebRtcStream) =
  ## Release immediately, including when a previous close is draining
  ## accepted writes. Drop outstanding SCTP data and fail pending operations.
  if s == nil: return
  s.rttSnapshot.store(ClosedRtt, moRelaxed)
  s.closed = true
  s.onReactor(proc() =
    s.endSession("WebRTC stream aborted")
    s.incoming.clear()
    s.available = 0
  )

proc newWebRtcStream*(initiator: bool, iceServers: seq[string] = @[],
                      bindIp = "", label = "data", publicOnly = false,
                      candidateFilter: WebRtcCandidateFilter = nil,
                      timeoutMs = 60_000): WebRtcStream =
  ## Begin gathering for an application-only, non-trickle WebRTC connection.
  ## The initiator makes the offer and opens the data channel. Supply the
  ## offer to the other peer before awaiting its local answer. Set publicOnly
  ## for untrusted signaling services. The optional candidate filter checks
  ## numeric remote addresses, including peer-reflexive ICE candidates.
  if timeoutMs notin 1..600_000:
    raise newException(WebRtcError, "Invalid WebRTC setup timeout")
  checkLabel(label)
  let s = WebRtcStream(loop: getEventLoop(), initiator: initiator, label: label,
                       publicOnly: publicOnly, candidateFilter: candidateFilter,
                       readProc: rtcRead, writeProc: rtcWrite, closeProc: rtcClose)
  s.onReactor(proc() = s.beginSession(iceServers, bindIp, timeoutMs))
  s

proc setRemoteDescription*(s: WebRtcStream, sdp: string) =
  ## Set the remote offer or answer once. Validate its data channel,
  ## fingerprint, ICE credentials and destinations before starting checks.
  if s == nil or s.closed or (not s.loop.shouldProxyToReactor() and s.setupCancelled()):
    raise newException(WebRtcError, "WebRTC stream closed")
  # Admit a single description before crossing runtimes. Reject duplicate
  # calls synchronously, including while another caller is validating SDP.
  var expected = awaitingSdp
  if not s.descriptionState.compareExchange(expected, validatingSdp):
    raise newException(WebRtcError, "WebRTC stream cannot accept a description")
  var remote: WebRtcDescription
  var valid = false
  var admitted = false
  try:
    remote = parseWebRtcSdp(sdp, s.publicOnly, s.candidateFilter)
    if s.initiator and (remote.setup == "actpass" or remote.mid != "0" or remote.legacy):
      raise newException(WebRtcError, "Invalid WebRTC answer")
    valid = true
  finally:
    expected = validatingSdp
    let next = if valid: acceptedSdp else: awaitingSdp
    admitted = s.descriptionState.compareExchange(expected, next)
    if not admitted: s.onReactor(proc() = s.candidateFilter = nil)
  if not admitted:
    raise newException(WebRtcError, "WebRTC stream closed")
  s.onReactor(proc() =
    if s.phase == ended: return
    s.remote = move(remote)
    s.remoteSet = true
    s.dtlsClient = s.remote.setup != "active"
    s.signalReady()
  )

proc localDescription*(s: WebRtcStream): CpsFuture[string] =
  ## Return the complete SDP after ICE gathering. Handle it as sensitive
  ## signaling data containing credentials and connection addresses.
  ## Cancelling the pending operation aborts negotiation.
  let f = newCpsFuture[string]()
  f.pinFutureRuntime()
  f.ensureShared()
  s.onReactor(proc() =
    if s.phase in {ended, draining}:
      let reason = if s.failure.len != 0: s.failure else: "WebRTC stream closed"
      f.fail(newException(WebRtcError, reason))
    elif s.localSdp.len > 0: f.complete(s.localSdp)
    elif s.localWaiter != nil:
      f.fail(newException(WebRtcError, "WebRTC description already pending"))
    else:
      s.localWaiter = f
      s.watchSetup(f)
  )
  f

proc waitOpen*(s: WebRtcStream): CpsVoidFuture =
  ## Wait for ICE nomination, certificate verification and reliable channel
  ## establishment. No user payload is sent before negotiation completes.
  ## Cancelling the pending operation aborts negotiation.
  let f = newCpsVoidFuture()
  f.pinFutureRuntime()
  f.ensureShared()
  s.onReactor(proc() =
    if s.phase == streaming: f.complete()
    elif s.phase in {ended, draining}:
      let reason = if s.failure.len != 0: s.failure else: "WebRTC stream closed"
      f.fail(newException(WebRtcError, reason))
    elif s.openWaiter != nil:
      f.fail(newException(WebRtcError, "WebRTC connection wait already pending"))
    else:
      s.openWaiter = f
      s.watchSetup(f)
  )
  f
