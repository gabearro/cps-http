## WebRTC data channel initiator. Use newWebRtcClient for out-of-band
## signaling, or connectWebRtc to exchange SDP over a dedicated HTTP stream.

import std/strutils
import cps/[runtime, transform]
import cps/io/[buffered, streams, timeouts]
import ../shared/webrtc as rtc
import ./http1

export rtc

proc newWebRtcClient*(iceServers: seq[string] = @[], bindIp = "", label = "data",
                      publicOnly = false, candidateFilter: WebRtcCandidateFilter = nil,
                      timeoutMs = 60_000): WebRtcStream =
  ## Start gathering an offer. Send localDescription() to the peer, apply its
  ## answer with setRemoteDescription(), then await waitOpen() before I/O.
  newWebRtcStream(true, iceServers, bindIp, label, publicOnly, candidateFilter, timeoutMs)

proc signalingHeaders(extra: seq[(string, string)]): seq[(string, string)] =
  result = @[("Content-Type", "application/sdp"), ("Accept", "application/sdp"),
             ("Accept-Encoding", "identity"), ("Cache-Control", "no-store"),
             ("Connection", "close")]
  for (key, value) in extra:
    if key.toLowerAscii in ["host", "content-type", "content-length", "content-encoding",
        "transfer-encoding", "accept", "accept-encoding", "cache-control", "connection",
        "upgrade", "expect"]:
      raise newException(WebRtcError, "Reserved WebRTC signaling header")
    result.add (key, value)

proc checkAnswer(resp: HttpResponse) =
  if resp.statusCode notin [200, 201]:
    raise newException(WebRtcError, "WebRTC signaling returned HTTP " & $resp.statusCode)
  var sdp = false
  for (name, value) in resp.headers:
    if cmpIgnoreCase(name, "content-type") == 0:
      if sdp or cmpIgnoreCase(value, "application/sdp") != 0:
        raise newException(WebRtcError, "Invalid WebRTC answer media type")
      sdp = true
    elif cmpIgnoreCase(name, "content-encoding") == 0 and
         cmpIgnoreCase(value, "identity") != 0:
      raise newException(WebRtcError, "Unsupported WebRTC answer encoding")
  if not sdp: raise newException(WebRtcError, "Missing WebRTC answer media type")

proc negotiate(peer: WebRtcStream, signaling: AsyncStream, host: string, port: int,
               path: string, headers: seq[(string, string)]): CpsFuture[WebRtcStream] {.cps.} =
  let offer = await peer.localDescription()
  let conn = Http1Connection(stream: signaling, reader: newBufferedReader(signaling),
                             host: host, port: port)
  var answer: HttpResponse
  try:
    await conn.sendRequest("POST", path, headers, offer)
    answer = await conn.recvResponse(maxBodyBytes = MaxWebRtcSdpBytes)
  except ValueError:
    # The HTTP parser can quote malformed lines. Keep untrusted text and
    # sensitive data out of errors passed to a signaling application.
    raise newException(WebRtcError, "Invalid WebRTC signaling message")
  signaling.close()
  checkAnswer(answer)
  peer.setRemoteDescription(answer.body)
  await peer.waitOpen()
  return peer

proc closeAfterFailure(signaling: AsyncStream, peer: WebRtcStream) =
  # A custom signaling transport can raise while closing. Preserve the
  # negotiation error and release the separate UDP session in that case too.
  try: signaling.close()
  except CatchableError: discard
  peer.close()

proc connectWebRtc*(signaling: AsyncStream, host: string, port: int,
                    path = "/webrtc", extraHeaders: seq[(string, string)] = @[],
                    iceServers: seq[string] = @[], bindIp = "", label = "data",
                    publicOnly = true, candidateFilter: WebRtcCandidateFilter = nil,
                    timeoutMs = 30_000): CpsFuture[WebRtcStream] =
  ## POST a complete SDP offer and return the open data channel. Takes ownership
  ## of an already authenticated HTTP/1.1 stream, closes it on every outcome,
  ## and never follows redirects. The deadline covers the entire exchange.
  ## Use verified TLS for remote signaling. Set publicOnly=false only when the
  ## signaling peer is trusted to direct ICE checks to local addresses.
  var peer: WebRtcStream
  try:
    if signaling == nil or signaling.closed or host.len == 0 or port notin 1..65535 or
        path.len == 0 or path[0] != '/' or '#' in path:
      raise newException(WebRtcError, "Invalid WebRTC signaling endpoint")
    let headers = signalingHeaders(extraHeaders)
    peer = newWebRtcClient(iceServers, bindIp, label, publicOnly, candidateFilter, timeoutMs)
    let pending = negotiate(peer, signaling, host, port, path, headers)
    # The outer deadline can lose ownership even after negotiation succeeds.
    # Older runtimes also leave the inner task running on explicit cancellation.
    let opening = withTimeout(pending, timeoutMs)
    opening.addCallback(proc() =
      if opening.hasError:
        closeAfterFailure(signaling, peer)
        if not pending.finished: pending.cancel())
    result = opening
  except CatchableError as err:
    closeAfterFailure(signaling, peer)
    result = failedFuture[WebRtcStream](err)
