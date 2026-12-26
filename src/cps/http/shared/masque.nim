## MASQUE session and capsule primitives.

import std/tables
import std/strutils
import cps/quic/varint
import ./qpack
import ./private/incoming_queue

const
  MasqueConnectUdpProtocol* = "connect-udp"
  MasqueConnectIpProtocol* = "connect-ip"
  MasqueConnectIpDraft* = "draft-ietf-masque-connect-ip-08"
  DefaultMasqueMaxIncomingCapsules* = 256
  DefaultMasqueMaxIncomingDatagrams* = 1024
  DefaultMasqueMaxIncomingCapsuleBytes* = 1 * 1024 * 1024
  DefaultMasqueMaxIncomingDatagramBytes* = 4 * 1024 * 1024
  MasqueMaxDatagramContextId = QuicVarIntMax8

type
  MasqueMode* = enum
    mmConnectUdp
    mmConnectIp

  MasqueConnectRequest* = object
    mode*: MasqueMode
    authority*: string
    target*: string
    httpMethod*: string
    protocol*: string
    scheme*: string
    path*: string
    draftVersion*: string

  MasqueCapsule* = object
    capsuleType*: uint64
    payload*: seq[byte]

  MasqueDatagram* = object
    contextId*: uint64
    payload*: seq[byte]

  MasqueSession* = ref object
    mode*: MasqueMode
    authority*: string
    target*: string
    closed*: bool
    nextContextId*: uint64
    contexts*: Table[uint64, string]
    outgoingCapsules*: seq[MasqueCapsule]
    incomingCapsules*: seq[MasqueCapsule]
    outgoingDatagrams*: seq[MasqueDatagram]
    incomingDatagrams*: seq[MasqueDatagram]
    maxIncomingCapsules*: int
    maxIncomingDatagrams*: int
    maxIncomingCapsuleBytes*: int
    maxIncomingDatagramBytes*: int
    incomingCapsuleBytes*: int
    incomingDatagramBytes*: int

proc newMasqueSession(mode: MasqueMode, authority: string, target: string): MasqueSession =
  MasqueSession(
    mode: mode,
    authority: authority,
    target: target,
    closed: false,
    nextContextId: 0'u64,
    contexts: initTable[uint64, string](),
    outgoingCapsules: @[],
    incomingCapsules: @[],
    outgoingDatagrams: @[],
    incomingDatagrams: @[],
    maxIncomingCapsules: DefaultMasqueMaxIncomingCapsules,
    maxIncomingDatagrams: DefaultMasqueMaxIncomingDatagrams,
    maxIncomingCapsuleBytes: DefaultMasqueMaxIncomingCapsuleBytes,
    maxIncomingDatagramBytes: DefaultMasqueMaxIncomingDatagramBytes,
    incomingCapsuleBytes: 0,
    incomingDatagramBytes: 0
  )

proc connectUdp*(authority: string, targetHostPort: string): MasqueSession =
  ## Create a MASQUE CONNECT-UDP request.
  newMasqueSession(mmConnectUdp, authority, targetHostPort)

proc connectIp*(authority: string, targetIpPrefix: string): MasqueSession =
  ## Create a MASQUE CONNECT-IP request.
  newMasqueSession(mmConnectIp, authority, targetIpPrefix)

proc buildMasqueConnectUdpHeaders*(authority: string,
                                   targetHostPort: string): seq[QpackHeaderField] =
  ## Build masque connect UDP headers from the supplied state.
  @[
    (":method", "CONNECT"),
    (":scheme", "https"),
    (":authority", authority),
    (":path", "/.well-known/masque/udp/" & targetHostPort),
    (":protocol", MasqueConnectUdpProtocol),
    ("connect-udp-target", targetHostPort)
  ]

proc buildMasqueConnectIpHeaders*(authority: string,
                                  targetIpPrefix: string,
                                  draftVersion: string = MasqueConnectIpDraft): seq[QpackHeaderField] =
  ## Build masque connect ip headers from the supplied state.
  @[
    (":method", "CONNECT"),
    (":scheme", "https"),
    (":authority", authority),
    (":path", "/.well-known/masque/ip/" & targetIpPrefix),
    (":protocol", MasqueConnectIpProtocol),
    ("connect-ip-target", targetIpPrefix),
    ("connect-ip-draft", draftVersion)
  ]

proc parseMasqueConnectRequest*(headers: openArray[QpackHeaderField]): MasqueConnectRequest =
  ## Parse masque connect request from its encoded representation.
  var protocol = ""
  var target = ""
  var authority = ""
  var httpMethod = ""
  var scheme = ""
  var path = ""
  var draftVersion = ""
  for (k, v) in headers:
    case k
    of ":protocol":
      protocol = v.toLowerAscii
    of "connect-udp-target", "connect-ip-target":
      target = v
    of ":authority":
      authority = v
    of ":method":
      httpMethod = v
    of ":scheme":
      scheme = v
    of ":path":
      path = v
    of "connect-ip-draft":
      draftVersion = v
    else:
      discard

  let mode =
    if protocol == MasqueConnectIpProtocol: mmConnectIp
    else: mmConnectUdp
  MasqueConnectRequest(
    mode: mode,
    authority: authority,
    target: target,
    httpMethod: httpMethod,
    protocol: protocol,
    scheme: scheme,
    path: path,
    draftVersion: draftVersion
  )

proc isMasqueConnectRequest*(headers: openArray[QpackHeaderField]): bool =
  ## Return whether the headers describe a MASQUE CONNECT request.
  let req = parseMasqueConnectRequest(headers)
  req.httpMethod == "CONNECT" and
    req.protocol in [MasqueConnectUdpProtocol, MasqueConnectIpProtocol] and
    req.target.len > 0

proc openDatagramContext*(session: MasqueSession, label: string = ""): uint64 =
  ## Open datagram context and initialize its protocol state.
  if session.isNil or session.closed:
    raise newException(ValueError, "MASQUE session is closed")
  if session.nextContextId > MasqueMaxDatagramContextId:
    raise newException(ValueError, "MASQUE exhausted datagram context identifiers")
  result = session.nextContextId
  if session.nextContextId == MasqueMaxDatagramContextId:
    session.nextContextId = MasqueMaxDatagramContextId + 1'u64
  else:
    session.nextContextId += 1
  session.contexts[result] = label

proc sendCapsule*(session: MasqueSession, capsuleType: uint64, payload: openArray[byte]) =
  ## Send capsule through the active transport.
  if session.isNil or session.closed:
    raise newException(ValueError, "MASQUE session is closed")
  session.outgoingCapsules.add MasqueCapsule(capsuleType: capsuleType, payload: @payload)

proc recvCapsule*(session: MasqueSession): MasqueCapsule =
  ## Receive capsule from the active transport.
  if session.isNil or session.incomingCapsules.len == 0:
    return MasqueCapsule(capsuleType: 0'u64, payload: @[])
  result = takeIncoming(session.incomingCapsules, session.incomingCapsuleBytes)

proc ingestCapsule*(session: MasqueSession, capsuleType: uint64, payload: openArray[byte]) =
  ## Parse and queue an incoming MASQUE capsule.
  if session.isNil or session.closed:
    return
  if session.maxIncomingCapsuleBytes > 0 and payload.len > session.maxIncomingCapsuleBytes:
    return
  session.incomingCapsules.add MasqueCapsule(capsuleType: capsuleType, payload: @payload)
  if payload.len > 0:
    session.incomingCapsuleBytes += payload.len
  trimIncoming(session.incomingCapsules, session.incomingCapsuleBytes,
               session.maxIncomingCapsules, session.maxIncomingCapsuleBytes)

proc sendDatagram*(session: MasqueSession, contextId: uint64, payload: openArray[byte]) =
  ## Send datagram through the active transport.
  if session.isNil or session.closed:
    raise newException(ValueError, "MASQUE session is closed")
  if contextId notin session.contexts:
    raise newException(ValueError, "unknown MASQUE datagram context")
  session.outgoingDatagrams.add MasqueDatagram(contextId: contextId, payload: @payload)

proc recvDatagram*(session: MasqueSession): MasqueDatagram =
  ## Receive datagram from the active transport.
  if session.isNil or session.incomingDatagrams.len == 0:
    return MasqueDatagram(contextId: 0'u64, payload: @[])
  result = takeIncoming(session.incomingDatagrams, session.incomingDatagramBytes)

proc ingestDatagram*(session: MasqueSession, contextId: uint64, payload: openArray[byte]) =
  ## Parse and queue an incoming protocol datagram.
  if session.isNil or session.closed:
    return
  if contextId notin session.contexts:
    # Unknown contexts are not implicitly created from peer datagrams.
    return
  if session.maxIncomingDatagramBytes > 0 and payload.len > session.maxIncomingDatagramBytes:
    return
  session.incomingDatagrams.add MasqueDatagram(contextId: contextId, payload: @payload)
  if payload.len > 0:
    session.incomingDatagramBytes += payload.len
  trimIncoming(session.incomingDatagrams, session.incomingDatagramBytes,
               session.maxIncomingDatagrams, session.maxIncomingDatagramBytes)

proc closeSession*(session: MasqueSession) =
  ## Close session and release its owned resources.
  if session.isNil:
    return
  session.closed = true

proc queuedIncomingCapsules*(session: MasqueSession): int =
  ## Return the number of queued incoming MASQUE capsules.
  if session.isNil:
    return 0
  session.incomingCapsules.len

proc queuedIncomingCapsuleBytes*(session: MasqueSession): int =
  ## Return the bytes held by queued incoming MASQUE capsules.
  if session.isNil:
    return 0
  session.incomingCapsuleBytes

proc queuedIncomingDatagrams*(session: MasqueSession): int =
  ## Return the number of queued incoming datagrams.
  if session.isNil:
    return 0
  session.incomingDatagrams.len

proc queuedIncomingDatagramBytes*(session: MasqueSession): int =
  ## Return the bytes held by queued incoming datagrams.
  if session.isNil:
    return 0
  session.incomingDatagramBytes

proc popOutgoingCapsules*(session: MasqueSession): seq[MasqueCapsule] =
  ## Drain the MASQUE capsules waiting for transmission.
  if session.isNil:
    return @[]
  result = move(session.outgoingCapsules)

proc popOutgoingDatagrams*(session: MasqueSession): seq[MasqueDatagram] =
  ## Drain the MASQUE datagrams waiting for transmission.
  if session.isNil:
    return @[]
  result = move(session.outgoingDatagrams)

proc encodeCapsuleWire*(capsuleType: uint64, payload: openArray[byte]): seq[byte] =
  ## Encode capsule wire into its wire representation.
  result = @[]
  result.appendQuicVarInt(capsuleType)
  result.appendQuicVarInt(uint64(payload.len))
  if payload.len > 0:
    result.add payload

proc decodeCapsuleWire*(wire: openArray[byte], offset: var int): MasqueCapsule =
  ## Decode capsule wire from its wire representation.
  let typ = decodeQuicVarInt(wire, offset)
  let len = decodeQuicVarInt(wire, offset)
  if offset + int(len) > wire.len:
    raise newException(ValueError, "MASQUE capsule truncated")
  result.capsuleType = typ
  result.payload = if len > 0: wire[offset ..< offset + int(len)] else: @[]
  offset += int(len)

proc encodeMasqueDatagramWire*(contextId: uint64, payload: openArray[byte]): seq[byte] =
  ## Encode masque datagram wire into its wire representation.
  result = @[]
  result.appendQuicVarInt(contextId)
  if payload.len > 0:
    result.add payload

proc decodeMasqueDatagramWire*(wire: openArray[byte]): MasqueDatagram =
  ## Decode masque datagram wire from its wire representation.
  var off = 0
  let contextId = decodeQuicVarInt(wire, off)
  result = MasqueDatagram(
    contextId: contextId,
    payload: if off < wire.len: wire[off .. ^1] else: @[]
  )
