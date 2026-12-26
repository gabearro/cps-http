## Non-trickle SDP for one reliable WebRTC data channel (RFCs 8841 and 8842).
## ICE uses only the parsed candidate list. Neither c= nor o= is a dial target.

import std/[net, strutils, sysrand]
import cps/io/streams
import ./webrtc_ice

const
  MaxWebRtcSdpBytes* = 65_536
  WebRtcMaxMessage* = 262_144
  WebRtcSctpPort* = 5000'u16
  MaxCandidates = 64
  MaxSdpLines = 512

type
  WebRtcError* = object of AsyncIoError
    ## A WebRTC session could not be established or its transport failed.
  WebRtcCandidateFilter* = proc(ip: string, port: int): bool {.closure.}
    ## Return true to allow a numeric remote ICE endpoint.
  WebRtcDescription* = object
    ## The negotiated subset used by the single-association stream.
    ufrag*, password*, fingerprint*, setup*, mid*: string
    candidates*: seq[string]
    sctpPort*: uint16
    icePaceMs*: int64
    maxMessage*: int
    bundled*, legacy*: bool

proc invalid() {.noreturn.} =
  # Never include SDP in errors. ICE credentials and local addresses are private.
  raise newException(WebRtcError, "Invalid WebRTC data channel description")

proc number(value: string, minimum, maximum: int): int =
  if value.len == 0: invalid()
  for c in value:
    if c notin Digits: invalid()
    let digit = ord(c) - ord('0')
    if result > (maximum - digit) div 10: invalid()
    result = result * 10 + digit
  if result notin minimum..maximum: invalid()

proc assignOnce(field: var string, value: string) =
  if value.len == 0 or (field.len != 0 and field != value): invalid()
  field = value

proc validFingerprint(value: string): bool =
  if value.len != 95: return false
  for i, c in value:
    if i mod 3 == 2:
      if c != ':': return false
    elif c notin HexDigits: return false
  true

proc mdnsHost(line: string): bool =
  # A browser can hide its host address behind an mDNS label. Do not resolve
  # it. An authenticated peer-reflexive check can still form a valid pair.
  let parts = line.splitWhitespace()
  parts.len >= 8 and parts[1] == "1" and parts[2].toLowerAscii == "udp" and
    parts[4].len in 7..253 and parts[4].toLowerAscii.endsWith(".local") and
    parts[4].allCharsInSet(Letters + Digits + {'.', '-'}) and
    parts[5].len in 1..5 and parts[5].allCharsInSet(Digits) and
    parseInt(parts[5]) in 1..65535 and parts[6] == "typ" and parts[7] == "host"

proc privateHost(candidate: IceCandidate): bool =
  # Native peers behind NAT can disclose a private host in place of mDNS.
  # Treat only RFC 1918, carrier-grade NAT and IPv6 unique-local hosts as
  # hidden. Nothing here authorizes contacting the advertised address.
  if candidate.kind != "host": return false
  let address = parseIpAddress(candidate.ip)
  if address.family == IpAddressFamily.IPv6:
    return (address.address_v6[0] and 0xfe) == 0xfc
  let v4 = address.address_v4
  v4[0] == 10 or (v4[0] == 172 and v4[1].int in 16..31) or
    (v4[0] == 192 and v4[1] == 168) or (v4[0] == 100 and v4[1].int in 64..127)

proc parseWebRtcSdp*(sdp: string, publicOnly = false,
                     candidateFilter: WebRtcCandidateFilter = nil): WebRtcDescription =
  ## Validate the offer/answer envelope and retain eligible numeric UDP
  ## candidates. Ignore TCP and unknown extensions in mixed browser offers.
  if sdp.len notin 1..MaxWebRtcSdpBytes: invalid()
  result.maxMessage = 65_536
  result.icePaceMs = DefaultIcePaceMs
  var lineCount, candidateCount, legacyPort: int
  var media, hasHiddenHost, hasMessageSize, hasIcePace: bool
  var bundleMid: string
  for raw in sdp.split('\n'):
    inc lineCount
    if lineCount > MaxSdpLines: invalid()
    let line = if raw.endsWith("\r"): raw[0 ..< raw.len - 1] else: raw
    if lineCount == 1 and line != "v=0": invalid()
    if line.len == 0: continue
    if line.len notin 2..4096 or line[1] != '=' or line[0] notin {'a'..'z'} or
        line.find({'\0'..'\31', '\127'}) >= 0: invalid()
    if line[0] == 'm':
      let fields = line[2..^1].splitWhitespace()
      if media or fields.len != 4 or fields[0] != "application": invalid()
      discard number(fields[1], 1, 65535)
      case fields[2].toUpperAscii
      of "UDP/DTLS/SCTP":
        if fields[3] != "webrtc-datachannel": invalid()
      of "DTLS/SCTP":
        result.legacy = true
        legacyPort = number(fields[3], 1, 65535)
      else: invalid()
      media = true
    elif line[0] == 'a':
      let colon = line.find(':', 2)
      if colon < 0: continue
      let attribute = line[2 ..< colon]
      let value = line[colon + 1 .. ^1].strip()
      case attribute
      of "ice-ufrag": result.ufrag.assignOnce(value)
      of "ice-pwd": result.password.assignOnce(value)
      of "ice-pacing":
        # RFC 8839 §5.5 defines a session-level value of 1–10 digits.
        if media or hasIcePace or value.len notin 1..10 or not value.allCharsInSet(Digits):
          invalid()
        hasIcePace = true
        result.icePaceMs = parseBiggestInt(value)
      of "fingerprint":
        let pair = value.splitWhitespace()
        if pair.len != 2: invalid()
        if pair[0].toLowerAscii == "sha-256":
          if not validFingerprint(pair[1]): invalid()
          result.fingerprint.assignOnce(pair[1].toUpperAscii)
      of "setup":
        if value notin ["actpass", "active", "passive"]: invalid()
        result.setup.assignOnce(value)
      of "mid":
        if not media or value.len > 64 or not value.allCharsInSet(
            Letters + Digits + {'-', '.', '_', '~', '+', '/'}): invalid()
        result.mid.assignOnce(value)
      of "group":
        if value.startsWith("BUNDLE "): bundleMid.assignOnce(value[7..^1])
      of "sctp-port":
        if not media or result.legacy or result.sctpPort != 0: invalid()
        result.sctpPort = uint16(number(value, 1, 65535))
      of "sctpmap":
        let parts = value.splitWhitespace()
        if not result.legacy or result.sctpPort != 0 or parts.len notin 2..3 or
            parts[1] != "webrtc-datachannel" or
            number(parts[0], 1, 65535) != legacyPort: invalid()
        result.sctpPort = uint16(legacyPort)
      of "max-message-size":
        if not media or hasMessageSize: invalid()
        hasMessageSize = true
        let maximum = number(value, 0, int.high)
        result.maxMessage = if maximum == 0: WebRtcMaxMessage
                            else: min(maximum, WebRtcMaxMessage)
      of "candidate":
        inc candidateCount
        if not media or candidateCount > MaxCandidates: invalid()
        let candidate = line[2 .. ^1]
        let parsed = parseIceCandidate(candidate)
        if parsed.port == 0:
          hasHiddenHost = hasHiddenHost or mdnsHost(candidate)
        elif publicOnly and not publicIceAddress(parsed.ip):
          # Discard this endpoint. Only an authenticated check from an
          # allowed public source can then establish a peer-reflexive pair.
          hasHiddenHost = hasHiddenHost or privateHost(parsed)
        elif (candidateFilter == nil or candidateFilter(parsed.ip, parsed.port)) and
             candidate notin result.candidates:
          result.candidates.add(candidate)
      else: discard
  let iceChars = Letters + Digits + {'+', '/', '-', '_'}
  if not media or result.sctpPort == 0 or result.fingerprint.len == 0 or
      result.setup.len == 0 or result.ufrag.len notin 4..256 or
      result.password.len notin 22..256 or not result.ufrag.allCharsInSet(iceChars) or
      not result.password.allCharsInSet(iceChars): invalid()
  if result.mid.len == 0: result.mid = "0"
  if bundleMid.len > 0:
    if bundleMid != result.mid: invalid()
    result.bundled = true
  if result.candidates.len == 0 and not hasHiddenHost:
    raise newException(WebRtcError, "No eligible WebRTC ICE candidates")

proc validateWebRtcSdp*(sdp: string, publicOnly = false,
                        candidateFilter: WebRtcCandidateFilter = nil) =
  ## Reject malformed or unusable SDP before creating a peer session.
  discard parseWebRtcSdp(sdp, publicOnly, candidateFilter)

proc localWebRtcSdp*(description: WebRtcDescription, publicOnly: bool): string =
  ## Encode a gathered offer or answer. Use the placeholder connection address
  ## so ICE is the only source of network endpoints.
  if description.candidates.len notin 1..MaxCandidates:
    raise newException(WebRtcError, "No usable local WebRTC ICE candidates")
  let random = urandom(24)
  var sessionId = 0'u64
  for i in 0..7: sessionId = (sessionId shl 8) or random[i].uint64
  var tlsId: string
  for i in 8..23: tlsId.add(toHex(random[i], 2))
  result = "v=0\r\no=- " & $(sessionId shr 1) & " 2 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n"
  result.add("a=ice-pacing:" & $PreferredIcePaceMs & "\r\n")
  if description.bundled:
    result.add("a=group:BUNDLE " & description.mid & "\r\n")
  if description.legacy:
    result.add("m=application 9 DTLS/SCTP " & $WebRtcSctpPort & "\r\n")
  else:
    result.add("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n")
  result.add("c=IN IP4 0.0.0.0\r\na=mid:" & description.mid & "\r\n")
  result.add("a=ice-ufrag:" & description.ufrag & "\r\na=ice-pwd:" &
             description.password & "\r\n")
  result.add("a=fingerprint:sha-256 " & description.fingerprint & "\r\n")
  result.add("a=setup:" & description.setup & "\r\na=tls-id:" & tlsId & "\r\n")
  if description.legacy:
    result.add("a=sctpmap:" & $WebRtcSctpPort & " webrtc-datachannel 1024\r\n")
  else:
    result.add("a=sctp-port:" & $WebRtcSctpPort & "\r\n")
  result.add("a=max-message-size:" & $WebRtcMaxMessage & "\r\n")
  for candidate in description.candidates:
    let parsed = parseIceCandidate(candidate)
    if parsed.port == 0 or candidate.find({'\r', '\n'}) >= 0 or
        (publicOnly and not publicIceAddress(parsed.ip)): invalid()
    result.add("a=" & candidate & "\r\n")
  result.add("a=end-of-candidates\r\n")
