## Exercise DTLS entirely in memory. Drop or replay whole ICE datagrams,
## without requiring a network, external certificates, or a relay.

import std/[algorithm, os, strutils]
import cps/http/shared/private/webrtc_dtls

template expectDtlsError(body: untyped) =
  block:
    var rejected = false
    try:
      body
    except WebRtcDtlsError:
      rejected = true
    doAssert rejected

proc deliver(peer: WebRtcDtls, packets: seq[string], mtu: int): seq[string] =
  for packet in packets:
    doAssert packet.len in 1..mtu
    let response = peer.receive(packet)
    doAssert response.plaintext.len == 0
    result.add response.outgoing

proc negotiate(client, server: WebRtcDtls, mtu: int, dropInitial = false) =
  doAssert server.start(client.fingerprint, false).len == 0
  var flight = client.start(server.fingerprint.toLowerAscii, true)
  doAssert flight.len > 0
  if dropInitial:
    for attempt in 0 ..< 30:
      sleep(50)
      flight = client.tick()
      if flight.len > 0: break
    doAssert flight.len > 0, "OpenSSL did not retransmit the lost ClientHello"
  for turn in 0 ..< 20:
    let answer = server.deliver(flight, mtu)
    flight = client.deliver(answer, mtu)
    if client.connected and server.connected: break
  doAssert client.connected and server.connected
  doAssert client.maxPlaintext in 1..<mtu
  doAssert server.maxPlaintext == client.maxPlaintext

block io:
  let a = newWebRtcDtls()
  let b = newWebRtcDtls()
  defer:
    a.close()
    b.close()
  doAssert a.fingerprint.len == 95 and a.fingerprint != b.fingerprint
  doAssert not a.connected and not a.closed and a.maxPlaintext == 0
  expectDtlsError: discard a.send("not open")
  expectDtlsError: discard a.receive("not started")
  expectDtlsError: discard a.start("sha-256 " & b.fingerprint, true)
  expectDtlsError: discard a.start(b.fingerprint.replace(':', '-'), true)
  expectDtlsError: discard a.start(repeat("GG:", 31) & "00", true)
  negotiate(a, b, 1200)
  expectDtlsError: discard a.start(b.fingerprint, true)
  expectDtlsError: discard a.send("")
  expectDtlsError: discard a.send(repeat("x", a.maxPlaintext + 1))
  let payload = repeat("\x00\xff", a.maxPlaintext div 2) &
    repeat("x", a.maxPlaintext mod 2)
  let packets = a.send(payload)
  doAssert packets.len == 1 and packets[0].len <= 1200
  doAssert payload notin packets[0]
  doAssert b.receive(packets[0]).plaintext == @[payload]
  doAssert b.receive(packets[0]).plaintext.len == 0 # duplicate
  let first = b.send("response\x00")[0]
  let second = b.send("another")[0]
  doAssert a.receive(second).plaintext == @["another"]
  doAssert a.receive(first).plaintext == @["response\x00"]
  let final = a.shutdown()
  doAssert a.closed and not a.connected and final.len == 1
  discard b.receive(final[0])
  doAssert b.closed
  doAssert b.shutdown().len == 0
  expectDtlsError: discard b.send("closed")
  echo "PASS: DTLS identities, mutual handshake, binary records, shutdown"

block timeout:
  let a = newWebRtcDtls(512)
  let b = newWebRtcDtls(512)
  defer:
    a.close()
    b.close()
  negotiate(a, b, 512, dropInitial = true)
  for packet in a.send("ok"):
    doAssert b.receive(packet).plaintext == @["ok"]
  echo "PASS: DTLS lost first flight and fragmented handshake"

block finalFlightLoss:
  let client = newWebRtcDtls(512)
  let server = newWebRtcDtls(512)
  defer:
    client.close()
    server.close()
  discard server.start(client.fingerprint, false)
  let hello = client.start(server.fingerprint, true)
  var fragments = server.deliver(hello, 512)
  doAssert fragments.len > 1
  fragments.reverse()
  let cert = client.deliver(fragments, 512)
  let lost = server.deliver(cert, 512)
  doAssert lost.len > 0 and server.connected and not client.connected
  # The server is already open and has stopped ticking. It must still
  # answer a repeated client flight when its own final datagram was lost.
  for attempt in 1..40:
    sleep(50)
    let retry = client.tick()
    if retry.len > 0:
      discard client.deliver(server.deliver(retry, 512), 512)
      if client.connected: break
  doAssert client.connected
  # A single datagram can carry several records ending with close_notify.
  let first = client.send("first")[0]
  let second = client.send("second")[0]
  let close = client.shutdown()[0]
  let received = server.receive(first & second & close)
  doAssert received.plaintext == @["first", "second"] and server.closed
  echo "PASS: DTLS reordered fragments, lost final flight and records before EOF"

block rejectedIdentities:
  for rejectServer in [false, true]:
    let a = newWebRtcDtls()
    let b = newWebRtcDtls()
    defer:
      a.close()
      b.close()
    discard b.start(if rejectServer: a.fingerprint else: b.fingerprint, false)
    var flight = a.start(if rejectServer: a.fingerprint else: b.fingerprint, true)
    var rejected = false
    try:
      for turn in 0 ..< 8:
        let answer = b.deliver(flight, 1200)
        flight = a.deliver(answer, 1200)
    except WebRtcDtlsError as e:
      rejected = "fingerprint mismatch" in e.msg
    doAssert rejected
    doAssert not a.connected and not b.connected
    doAssert (if rejectServer: a.closed else: b.closed)
  echo "PASS: both roles require the remote certificate from SDP"
