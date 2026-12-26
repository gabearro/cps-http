## WebRTC data channel responder. Signaling can use any authenticated channel
## or an application/sdp POST routed by a CPS HTTP server.

import cps/[runtime, transform]
import cps/io/streams
import ../shared/webrtc as rtc
import ./types

export rtc

type
  WebRtcHttpAnswer* = object
    ## Send response before awaiting peer.waitOpen(). The peer is nil for
    ## rejected requests. The caller owns an accepted peer and must close it.
    response*: HttpResponseBuilder
    peer*: WebRtcStream

proc acceptWebRtcOffer*(offerSdp: string, iceServers: seq[string] = @[], bindIp = "",
                        publicOnly = false, candidateFilter: WebRtcCandidateFilter = nil,
                        timeoutMs = 60_000): WebRtcStream =
  ## Validate the offer before gathering. Forward localDescription() as the
  ## answer, then await waitOpen() before using the bidirectional byte stream.
  validateWebRtcSdp(offerSdp, publicOnly)
  result = newWebRtcStream(false, iceServers, bindIp, publicOnly = publicOnly,
                           candidateFilter = candidateFilter, timeoutMs = timeoutMs)
  try:
    result.setRemoteDescription(offerSdp)
  except CatchableError:
    result.close()
    raise

proc reject(status: int): WebRtcHttpAnswer =
  var headers = @[("Cache-Control", "no-store")]
  if status == 405: headers.add ("Allow", "POST")
  result.response = newResponse(status, "", headers)

proc checkRequest(req: HttpRequest): int =
  if req.meth != "POST": return 405
  if req.body.len > MaxWebRtcSdpBytes: return 413
  var sdp = false
  for header in req.headers:
    if header.name.eqCaseInsensitive("content-type"):
      if sdp or not header.value.eqCaseInsensitive("application/sdp"): return 415
      sdp = true
    elif header.name.eqCaseInsensitive("content-encoding") and
        not header.value.eqCaseInsensitive("identity"): return 415
  if not sdp: return 415
  if req.body.len == 0: return 400

proc gatherAnswer(peer: WebRtcStream): CpsFuture[WebRtcHttpAnswer] {.cps.} =
  try:
    let sdp = await peer.localDescription()
    let response = newResponse(200, sdp, @[("Content-Type", "application/sdp"),
                                            ("Cache-Control", "no-store")])
    return WebRtcHttpAnswer(response: response, peer: peer)
  except WebRtcError:
    return reject(503)

proc answerWebRtcRequest*(req: HttpRequest, iceServers: seq[string] = @[], bindIp = "",
                          publicOnly = true, candidateFilter: WebRtcCandidateFilter = nil,
                          timeoutMs = 30_000): CpsFuture[WebRtcHttpAnswer] =
  ## Handle an authenticated SDP POST. Route and authorize the request first.
  ## On success send the HTTP response immediately and let a separate task
  ## wait for the data channel to open. Never retain borrowed request bytes.
  let status = checkRequest(req)
  if status != 0: return completedFuture(reject(status))
  var peer: WebRtcStream
  try:
    peer = acceptWebRtcOffer(req.body.toString(), iceServers, bindIp, publicOnly,
                              candidateFilter, timeoutMs)
  except WebRtcError:
    return completedFuture(reject(400))
  except CatchableError as err:
    return failedFuture[WebRtcHttpAnswer](err)
  let pending = gatherAnswer(peer)
  # Transfer ownership only if a successful response was actually published.
  pending.addCallback(proc() =
    if pending.hasError or pending.read().peer == nil: peer.close())
  pending
