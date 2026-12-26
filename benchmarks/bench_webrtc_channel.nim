## Exercise a reliable WebRTC stream through a loopback UDP delay line.
## No signaling service, external interface or public STUN server is used.
## Compile with -d:release. Arguments are one-way delay (ms) and size (MiB).
import std/[monotimes, nativesockets, os, strutils]
import cps/[runtime, eventloop]
import cps/io/[udp, streams, timeouts]
import cps/http/shared/webrtc

const
  Host = "127.0.0.1"
  Timeout = 45_000
  FirstPiece = 128 * 1024
  MiB = 1024 * 1024

proc timeNs(): int64 = getMonoTime().ticks
proc ms(time: int64): string = formatFloat(float(time) / 1e6, ffDecimal, 2)

proc via(sdp: string, port: int, endpoint: var int): string =
  for line in sdp.splitLines():
    if line.len == 0: continue
    if line.startsWith("a=candidate:"):
      var fields = line.splitWhitespace()
      doAssert fields[4] == Host and endpoint == 0
      endpoint = parseInt(fields[5])
      fields[5] = $port
      result.add(fields.join(" "))
    else: result.add(line)
    result.add("\r\n")
  doAssert endpoint in 1..65535

proc check(f: CpsVoidFuture) =
  let done = f.withTimeout(Timeout)
  runCps(done)
  done.read()

proc run(delay, size: int) =
  let start = timeNs()
  let relay = newUdpSocket()
  relay.bindAddr(Host, 0)
  try: relay.setBufferSizes(receiveBytes=1024*1024)
  except OSError: discard
  let sender = newWebRtcStream(true, bindIp = Host, timeoutMs = Timeout)
  let receiver = newWebRtcStream(false, bindIp = Host, timeoutMs = Timeout)
  defer:
    sender.close()
    receiver.close()
    relay.close()

  var senderPort, receiverPort, sent, replies, drops: int
  proc forward(data: string, endpoint: int) =
    if relay.closed: return
    if not relay.trySendToAddr(data, Host, endpoint): inc drops
  proc onPacket(data: string, sa: Sockaddr_storage, length: SockLen) =
    let (ip, port) = extractEndpoint(cast[ptr SockAddr](unsafeAddr sa), length)
    if ip != Host or port notin [senderPort, receiverPort]: return
    let dest = if port == senderPort: receiverPort else: senderPort
    if port == senderPort: inc sent
    else: inc replies
    if delay == 0: forward(data, dest)
    else:
      discard getEventLoop().registerTimer(delay, proc() = forward(data, dest))
  relay.onRecvBurst(16384, 32, onPacket)
  let offer = via(runCps(sender.localDescription()), relay.localPort(), senderPort)
  receiver.setRemoteDescription(offer)
  let answer = via(runCps(receiver.localDescription()), relay.localPort(), receiverPort)
  sender.setRemoteDescription(answer)
  check(sender.waitOpen())
  check(receiver.waitOpen())
  doAssert sender.remotePort == relay.localPort() and receiver.remotePort == relay.localPort()
  let opened = timeNs()
  var payload = newString(size * MiB)
  for i in 0..<payload.len: payload[i] = char((i * 13 + i div 251) and 255)
  var received = newStringOfCap(payload.len)
  sent = 0
  replies = 0
  let begin = timeNs()
  let sending = sender.write(payload)
  var first: int64
  while received.len < payload.len:
    let data = runCps(receiver.read(65536).withTimeout(Timeout))
    doAssert data.len > 0
    received.add(data)
    if first == 0 and received.len >= FirstPiece: first = timeNs()
  check(sending)
  let finish = timeNs()
  doAssert received == payload and drops == 0
  echo "rttMs=", delay * 2, " sizeMiB=", size, " openMs=", ms(opened-start),
    " firstPieceMs=", ms(first-begin), " transferMs=", ms(finish-begin),
    " MiBps=", formatFloat(float(payload.len-FirstPiece)/MiB.float * 1e9/float(finish-first),ffDecimal,2),
    " forward=",sent," reverse=",replies

let delay = if paramCount() > 0: parseInt(paramStr(1)) else: 25
let size = if paramCount() > 1: parseInt(paramStr(2)) else: 8
doAssert delay in 0..250 and size in 1..256
run(delay, size)
