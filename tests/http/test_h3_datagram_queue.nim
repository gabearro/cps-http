## Exercise published MASQUE and WebTransport sequence fields across
## changes to queue depth, byte limits, retained snapshots and drains.
import cps/http/shared/masque as mq
import cps/http/shared/webtransport as wt

proc bytes(i, n: int): seq[byte] =
  result = newSeq[byte](n)
  for j in 0 ..< n: result[j] = byte((i + j) mod 256)

proc testLimits() =
  let m = mq.connectUdp("example.org", "example.org:8080")
  let w = wt.acceptWebTransportSession(7, "example.org", "/session")
  discard mq.openDatagramContext(m)
  let id = mq.openDatagramContext(m)
  var model: seq[seq[byte]]
  var labels: seq[uint64]
  var total = 0

  proc verify() =
    doAssert wt.queuedIncomingDatagrams(w) == model.len
    doAssert mq.queuedIncomingDatagrams(m) == model.len
    doAssert mq.queuedIncomingCapsules(m) == model.len
    doAssert wt.queuedIncomingDatagramBytes(w) == total
    doAssert mq.queuedIncomingDatagramBytes(m) == total
    doAssert mq.queuedIncomingCapsuleBytes(m) == total
    doAssert w.incomingDatagrams == model
    for j in 0 ..< model.len:
      doAssert m.incomingDatagrams[j].payload == model[j]
      doAssert m.incomingDatagrams[j].contextId == id
      doAssert m.incomingCapsules[j].payload == model[j]
      doAssert m.incomingCapsules[j].capsuleType == labels[j]

  proc remove() =
    total -= model[0].len
    model.delete(0)
    labels.delete(0)

  proc receive() =
    let saved = w.incomingDatagrams
    let retained = m.incomingDatagrams
    let allCapsules = m.incomingCapsules
    var item = wt.recvDatagram(w)
    var datagram = mq.recvDatagram(m)
    var capsule = mq.recvCapsule(m)
    doAssert item == model[0]
    doAssert datagram.payload == model[0] and datagram.contextId == id
    doAssert capsule.payload == model[0] and capsule.capsuleType == labels[0]
    item[0] = item[0] xor 1
    datagram.payload[0] = datagram.payload[0] xor 1
    capsule.payload[0] = capsule.payload[0] xor 1
    doAssert saved == model and retained[0].payload == model[0]
    doAssert allCapsules[0].payload == model[0]
    remove()
    verify()

  for i in 0 ..< 155:
    let phase = (i div 17) mod 5
    let count = [0, 3, 5, 0, 1][phase]
    let limit = [0, 0, 18, 8, 24][phase]
    w.maxIncomingDatagrams = count
    m.maxIncomingDatagrams = count
    m.maxIncomingCapsules = count
    w.maxIncomingDatagramBytes = limit
    m.maxIncomingDatagramBytes = limit
    m.maxIncomingCapsuleBytes = limit
    let n = 1 + (i * 3 mod 13)
    var payload = bytes(i, n)
    if limit <= 0 or n <= limit:
      model.add payload
      labels.add uint64(i)
      total += n
      while (count > 0 and model.len > count) or (limit > 0 and total > limit):
        remove()
    wt.ingestDatagram(w, payload)
    mq.ingestDatagram(m, id, payload)
    mq.ingestCapsule(m, uint64(i), payload)
    payload[0] = payload[0] xor 1
    verify()
    if model.len > 0 and i mod 4 == 2: receive()
  while model.len > 0: receive()
  doAssert wt.recvDatagram(w).len == 0
  doAssert mq.recvDatagram(m).payload.len == 0
  doAssert mq.recvCapsule(m).payload.len == 0

  wt.ingestDatagram(w, [])
  mq.ingestCapsule(m, 87, [])
  mq.ingestDatagram(m, id, [])
  doAssert wt.queuedIncomingDatagrams(w) == 0
  doAssert mq.recvCapsule(m).capsuleType == 87
  doAssert mq.recvDatagram(m).contextId == id

  const supplied = @[@[9'u8], @[3'u8, 4], @[5'u8]]
  w.incomingDatagrams = supplied
  w.incomingDatagramBytes = 4
  let snapshot = w.incomingDatagrams
  var head = wt.recvDatagram(w)
  head[0] = 8
  doAssert snapshot == supplied and snapshot[0][0] == 9
  doAssert w.incomingDatagrams == supplied[1 .. ^1]
  doAssert w.incomingDatagramBytes == 3

proc testOutgoing() =
  let m = mq.connectUdp("example.org", "example.org:8080")
  let w = wt.acceptWebTransportSession(1, "example.org", "/session")
  let id = mq.openDatagramContext(m)
  for i in 1 .. 4:
    wt.sendDatagram(w, bytes(i, i))
    mq.sendDatagram(m, id, bytes(i, i))
    mq.sendCapsule(m, uint64(i), bytes(i, i))
  let saved = w.outgoingDatagrams
  let other = m.outgoingDatagrams
  let retained = m.outgoingCapsules
  var a = wt.popOutgoingDatagrams(w)
  var b = mq.popOutgoingDatagrams(m)
  var c = mq.popOutgoingCapsules(m)
  doAssert a == saved and b == other and c == retained
  doAssert w.outgoingDatagrams.len == 0 and m.outgoingDatagrams.len == 0
  doAssert m.outgoingCapsules.len == 0
  a[0][0] = 13
  b[0].payload[0] = 14
  c[0].payload[0] = 15
  doAssert saved[0][0] == 1 and other[0].payload[0] == 1 and retained[0].payload[0] == 1
  wt.sendDatagram(w, [6'u8])
  doAssert wt.popOutgoingDatagrams(w) == @[@[6'u8]] and a.len == 4

testLimits()
testOutgoing()
echo "PASS: HTTP/3 public queue contents, limits, snapshots and outgoing ownership"
