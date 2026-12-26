## STUN Binding messages for ICE (RFCs 8489 and 8445). This deliberately
## handles only Binding, short-term credentials and the ICE attributes.
import std/[net, openssl, sysrand]
import zippy/crc

const
  StunRequest* = 0x0001
  StunSuccess* = 0x0101
  StunError* = 0x0111
  Cookie = "\x21\x12\xa4\x42"
  FingerprintMask = 0x5354554e'u32
  Username = 0x0006
  MessageIntegrity = 0x0008
  ErrorCode = 0x0009
  XorMapped = 0x0020
  Priority = 0x0024
  UseCandidate = 0x0025
  Fingerprint = 0x8028
  IceControlled = 0x8029
  IceControlling = 0x802a

type StunMessage* = object
  kind*, errorCode*: int
  transaction*, username*, mappedIp*: string
  mappedPort*: int
  priority*: uint32
  hasRole*, controlling*, nominated*: bool
  tiebreaker*: uint64

proc CRYPTO_memcmp(a, b: pointer, n: csize_t): cint {.cdecl, importc, dynlib: DLLUtilName.}

proc stunTransaction*(): string =
  ## Each distinct request has a 96-bit transaction ID. Retries reuse it.
  result = newString(12)
  if not urandom(result.toOpenArrayByte(0, 11)):
    raise newException(IOError, "Cannot generate STUN transaction ID")

proc read16(data: string, off: int): int {.inline.} =
  (ord(data[off]) shl 8) or ord(data[off + 1])

proc read32(data: string, off: int): uint32 {.inline.} =
  (read16(data, off).uint32 shl 16) or read16(data, off + 2).uint32

proc bytes16(value: int): string =
  result = newString(2)
  result[0] = char((value shr 8) and 255)
  result[1] = char(value and 255)

proc bytes32(value: uint32): string =
  bytes16(int(value shr 16)) & bytes16(int(value and 0xffff))

proc setBodySize(data: var string, length: int) =
  data[2] = char(length shr 8)
  data[3] = char(length and 255)

proc attribute(data: var string, tag: int, value: string) =
  data.add bytes16(tag)
  data.add bytes16(value.len)
  data.add value
  while data.len mod 4 != 0: data.add '\0'

proc header(kind: int, transaction: string): string =
  if transaction.len != 12: raise newException(ValueError, "Invalid STUN transaction ID")
  bytes16(kind) & "\0\0" & Cookie & transaction

proc integrity(data, password: string): string =
  # ICE short-term credentials use the RFC 8489 MESSAGE-INTEGRITY form.
  result = newString(20)
  var written: cuint
  if HMAC(EVP_sha1(), unsafeAddr password[0], password.len.cint,
          data.cstring, data.len.csize_t, cast[cstring](addr result[0]), addr written) == nil or written != 20:
    raise newException(IOError, "Cannot authenticate STUN message")

proc finish(data: var string, password: string) =
  if password.len > 0:
    # The length includes MESSAGE-INTEGRITY, but the HMAC excludes its TLV.
    data.setBodySize(data.len - 20 + 24)
    let digest = integrity(data, password)
    data.attribute(MessageIntegrity, digest)
  data.setBodySize(data.len - 20 + 8)
  let checksum = crc32(data) xor FingerprintMask
  data.attribute(Fingerprint, bytes32(checksum))

proc bindingRequest*(transaction: string, username = "", password = "",
                     priority = 0'u32, controlling = false, tiebreaker = 0'u64,
                     nominate = false): string =
  ## Construct a server query, ICE connectivity check or fresh consent request.
  result = header(StunRequest, transaction)
  if username.len > 0: result.attribute(Username, username)
  if priority > 0:
    result.attribute(Priority, bytes32(priority))
    result.attribute(if controlling: IceControlling else: IceControlled,
      bytes32(uint32(tiebreaker shr 32)) & bytes32(uint32(tiebreaker and 0xffffffff'u64)))
    if nominate: result.attribute(UseCandidate, "")
  result.finish(password)

proc bindingResponse*(transaction, ip: string, port: int, password = ""): string =
  ## Encode the observed source endpoint in XOR-MAPPED-ADDRESS.
  result = header(StunSuccess, transaction)
  let address = parseIpAddress(ip)
  let v4 = address.family == IpAddressFamily.IPv4
  var mapped = (if v4: "\x00\x01" else: "\x00\x02") & bytes16(port xor 0x2112)
  for i in 0 ..< (if v4: 4 else: 16):
    let value = if v4: address.address_v4[i] else: address.address_v6[i]
    mapped.add char(int(value) xor ord(result[4 + i]))
  result.attribute(XorMapped, mapped)
  result.finish(password)

proc roleConflict*(transaction, password: string): string =
  ## Answer a conflicting ICE role with an authenticated 487 response.
  result = header(StunError, transaction)
  result.attribute(ErrorCode, "\x00\x00\x04\x57Role Conflict")
  result.finish(password)

proc decodeStun*(data: string, password = ""): StunMessage =
  ## Return kind=0 on any failure. Never act on attributes following the
  ## authenticated prefix. Gathering responses can omit the fingerprint.
  if data.len notin 20..2048 or data.len mod 4 != 0 or
      data[4 .. 7] != Cookie or read16(data, 2) != data.len - 20: return
  var msg = StunMessage(kind: read16(data, 0), transaction: data[8 .. 19])
  if msg.kind notin [StunRequest, StunSuccess, StunError]: return
  var at = 20
  var signed, fingerprinted: bool
  while at < data.len:
    let tag = read16(data, at)
    let size = read16(data, at + 2)
    let start = at + 4
    let past = start + size
    if past > data.len or (signed and tag != Fingerprint): return
    case tag
    of Username:
      if msg.username.len != 0 or size notin 1..513: return
      msg.username = data[start ..< past]
    of Priority:
      if size != 4 or msg.priority != 0: return
      msg.priority = read32(data, start)
      if msg.priority == 0: return
    of IceControlled, IceControlling:
      if size != 8 or msg.hasRole: return
      msg.hasRole = true
      msg.controlling = tag == IceControlling
      msg.tiebreaker = (read32(data, start).uint64 shl 32) or read32(data, start + 4).uint64
    of UseCandidate:
      if size != 0 or msg.nominated: return
      msg.nominated = true
    of XorMapped:
      if msg.mappedIp.len > 0 or size notin [8, 20]: return
      let v4 = size == 8
      if ord(data[start + 1]) != (if v4: 1 else: 2): return
      msg.mappedPort = read16(data, start + 2) xor 0x2112
      if msg.mappedPort == 0: return
      var ip = IpAddress(family: if v4: IpAddressFamily.IPv4 else: IpAddressFamily.IPv6)
      for i in 0 ..< size - 4:
        let value = byte(ord(data[start + 4 + i]) xor ord(data[4 + i]))
        if v4: ip.address_v4[i] = value
        else: ip.address_v6[i] = value
      msg.mappedIp = $ip
    of ErrorCode:
      if size < 4 or msg.errorCode != 0: return
      msg.errorCode = (ord(data[start + 2]) and 7) * 100 + ord(data[start + 3])
      if msg.errorCode notin 300..699 or ord(data[start + 3]) > 99: return
    of MessageIntegrity:
      if size != 20 or password.len == 0: return
      var prefix = data[0 ..< at]
      prefix.setBodySize(past - 20)
      let digest = integrity(prefix, password)
      if CRYPTO_memcmp(unsafeAddr data[start], unsafeAddr digest[0], 20) != 0: return
      signed = true
    of Fingerprint:
      if size != 4 or past != data.len: return
      if (crc32(unsafeAddr data[0], at) xor FingerprintMask) != read32(data, start): return
      fingerprinted = true
    of 0x0001, 0x0004, 0x0005, 0x0007, 0x000a, 0x000b, 0x0014, 0x0015:
      # MAPPED-ADDRESS and legacy discovery metadata from public servers.
      if password.len > 0: return
    else:
      if tag < 0x8000: return
    at = (past + 3) and not 3
  if password.len > 0 and not (signed and fingerprinted): return
  msg
