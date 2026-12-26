## RFC 8832 in-band negotiation for one reliable, ordered SCTP stream.

from std/unicode import validateUtf8
from ./webrtc_sdp import WebRtcError

const
  DcepPpid* = 50'u32
  BinaryPpid* = 53'u32
  DcepAck* = "\x02"

proc dcepStreamId*(dtlsClient: bool): uint16 =
  ## The DTLS client opens an even stream, the server an odd stream.
  if dtlsClient: 0'u16 else: 1'u16

proc checkLabel*(label: string) =
  ## DCEP transmits the UTF-8 byte length in a 16-bit field.
  if label.len > 65535 or label.validateUtf8() >= 0:
    raise newException(WebRtcError, "Invalid WebRTC channel label")

proc encodeDcepOpen*(label: string): string =
  ## Use normal priority (256), no retransmission limit and no subprotocol.
  checkLabel(label)
  result = "\x03\x00\x01\x00\x00\x00\x00\x00"
  result.add(char(label.len shr 8))
  result.add(char(label.len and 255))
  result.add("\x00\x00")
  result.add(label)

proc decodeDcepOpen*(message: string, streamId: uint16,
                     localDtlsClient: bool): tuple[label, protocol: string] =
  ## Refuse unordered or partially reliable channels. They cannot carry the
  ## byte-stream semantics promised by AsyncStream.
  if message.len < 12 or message[0] != '\x03' or message[1] != '\x00' or
      (streamId and 1'u16) == dcepStreamId(localDtlsClient):
    raise newException(WebRtcError, "Expected a reliable ordered WebRTC channel")
  let labelLen = ord(message[8]) * 256 + ord(message[9])
  let protocolLen = ord(message[10]) * 256 + ord(message[11])
  if message.len != 12 + labelLen + protocolLen:
    raise newException(WebRtcError, "Invalid WebRTC channel lengths")
  result.label = message[12 ..< 12 + labelLen]
  result.protocol = message[12 + labelLen .. ^1]
  checkLabel(result.label)
  if result.protocol.validateUtf8() >= 0:
    raise newException(WebRtcError, "Invalid WebRTC channel protocol")
