## DTLS 1.2 for WebRTC data channels using the same OpenSSL 3 as CPS TLS.
## The reactor gives OpenSSL one ICE datagram at a time. No socket, timer
## thread or blocking call is hidden here. All calls belong to one owner.

import std/[openssl, strutils]
from cps/io/streams import AsyncIoError

type
  WebRtcDtlsError* = object of AsyncIoError
  Digest = array[32, byte]
  CertPin = object
    expected: Digest
    checked, matches: bool
  DatagramIo = object
    mtu: int
    input: pointer
    inputLen: int
    outgoing: seq[string]
    overflow: bool
  Native = object
    ssl: SslPtr
    bioMethod: pointer
  Phase = enum fresh, handshaking, open, stopped
  WebRtcDtls* = ref object
    native: Native
    io: DatagramIo
    pin: CertPin
    localDigest: Digest
    payloadLimit: int
    phase: Phase
  VerifyCert = proc(store, arg: pointer): cint {.cdecl.}
  BioTransfer = proc(b: BIO, data: pointer, size: cint): cint {.cdecl.}
  BioCtrl = proc(b: BIO, cmd: cint, num: clong, arg: pointer): clong {.cdecl.}

# Additional OpenSSL 3 entry points absent from std/openssl.
{.pragma: crypto, cdecl, dynlib: DLLUtilName, importc.}
{.pragma: tls, cdecl, dynlib: DLLSSLName, importc.}
proc ERR_clear_error() {.crypto.}
proc RAND_bytes(buf: pointer, n: cint): cint {.crypto.}
proc CRYPTO_memcmp(a, b: pointer, n: csize_t): cint {.crypto.}
proc EVP_PKEY_CTX_new_from_name(lib: pointer, name, prop: cstring): EVP_PKEY_CTX {.crypto.}
proc EVP_PKEY_keygen_init(ctx: EVP_PKEY_CTX): cint {.crypto.}
proc EVP_PKEY_CTX_set_group_name(ctx: EVP_PKEY_CTX, name: cstring): cint {.crypto.}
proc EVP_PKEY_generate(ctx: EVP_PKEY_CTX, key: ptr EVP_PKEY): cint {.crypto.}
proc X509_new(): PX509 {.crypto.}
proc X509_free(cert: PX509) {.crypto.}
proc X509_set_version(cert: PX509, version: clong): cint {.crypto.}
proc X509_get_serialNumber(cert: PX509): pointer {.crypto.}
proc ASN1_INTEGER_set_uint64(num: pointer, value: uint64): cint {.crypto.}
proc X509_getm_notBefore(cert: PX509): pointer {.crypto.}
proc X509_getm_notAfter(cert: PX509): pointer {.crypto.}
proc X509_gmtime_adj(t: pointer, offset: clong): pointer {.crypto.}
proc X509_set_pubkey(cert: PX509, key: EVP_PKEY): cint {.crypto.}
proc X509_get_subject_name(cert: PX509): pointer {.crypto.}
proc X509_NAME_add_entry_by_txt(name: pointer, field: cstring, format: cint,
                                 bytes: cstring, length, loc, kind: cint): cint {.crypto.}
proc X509_set_issuer_name(cert: PX509, name: pointer): cint {.crypto.}
proc X509_sign(cert: PX509, key: EVP_PKEY, digest: EVP_MD): cint {.crypto.}
proc X509_digest(cert: PX509, digest: EVP_MD, dest: pointer, length: ptr cuint): cint {.crypto.}
proc X509_STORE_CTX_get0_cert(store: pointer): PX509 {.crypto.}
proc X509_STORE_CTX_set_error(store: pointer, error: cint) {.crypto.}
proc BIO_get_new_index(): cint {.crypto.}
proc BIO_meth_new(kind: cint, name: cstring): pointer {.crypto.}
proc BIO_meth_free(meth: pointer) {.crypto.}
proc BIO_meth_set_write(meth: pointer, cb: BioTransfer): cint {.crypto.}
proc BIO_meth_set_read(meth: pointer, cb: BioTransfer): cint {.crypto.}
proc BIO_meth_set_ctrl(meth: pointer, cb: BioCtrl): cint {.crypto.}
proc BIO_new(meth: pointer): BIO {.crypto.}
proc BIO_get_data(b: BIO): pointer {.crypto.}
proc BIO_set_data(b: BIO, data: pointer) {.crypto.}
proc BIO_set_init(b: BIO, init: cint) {.crypto.}
proc BIO_set_flags(b: BIO, flags: cint) {.crypto.}
proc BIO_clear_flags(b: BIO, flags: cint) {.crypto.}
proc DTLS_method(): PSSL_METHOD {.tls.}
proc DTLS_get_data_mtu(ssl: SslPtr): csize_t {.tls.}
proc SSL_CTX_use_certificate(ctx: SslCtx, cert: PX509): cint {.tls.}
proc SSL_CTX_use_PrivateKey(ctx: SslCtx, key: EVP_PKEY): cint {.tls.}
proc SSL_CTX_set_cert_verify_callback(ctx: SslCtx, cb: VerifyCert, arg: pointer) {.tls.}
proc SSL_CTX_set_options(ctx: SslCtx, flags: uint64): uint64 {.tls.}
proc SSL_CTX_set_tlsext_use_srtp(ctx: SslCtx, profiles: cstring): cint {.tls.}
proc SSL_set_bio(ssl: SslPtr, input, output: BIO) {.tls.}
proc SSL_set_connect_state(ssl: SslPtr) {.tls.}
proc SSL_set_accept_state(ssl: SslPtr) {.tls.}
proc SSL_do_handshake(ssl: SslPtr): cint {.tls.}
proc SSL_read_ex(ssl: SslPtr, data: pointer, size: csize_t, count: ptr csize_t): cint {.tls.}
proc SSL_write_ex(ssl: SslPtr, data: pointer, size: csize_t, count: ptr csize_t): cint {.tls.}

const
  Dtls12 = 0xfefd
  SetMinVersion = 123
  SetMaxVersion = 124
  HandleTimeout = 74
  NoQueryMtu = 1'u64 shl 12
  NoTickets = 1'u64 shl 14
  NoRenegotiation = 1'u64 shl 30
  FailWithoutPeerCert = 2
  ApplicationVerificationError = 50
  BioRetryMask = 0x0f
  BioRetryRead = 0x09
  MaxDatagrams = 64
  MaxPlaintext = 16 * 1024
  MaxWireBytes = MaxPlaintext + 2048 + 13

proc release(native: var Native) {.raises: [].} =
  if native.ssl != nil:
    SSL_free(native.ssl) # Also owns its context and datagram BIO.
    native.ssl = nil
  if native.bioMethod != nil:
    BIO_meth_free(native.bioMethod)
    native.bioMethod = nil

proc `=destroy`(native: var Native) {.raises: [].} = native.release()
proc `=copy`(dest: var Native, source: Native) {.error.}

proc close*(d: WebRtcDtls) =
  ## Free native state even after a partial handshake. Safe to repeat.
  if d != nil:
    d.phase = stopped
    d.native.release()
    d.io.outgoing.setLen(0)
    d.payloadLimit = 0

proc connected*(d: WebRtcDtls): bool =
  ## True only after both the handshake and fingerprint check succeeded.
  d != nil and d.phase == open

proc closed*(d: WebRtcDtls): bool =
  ## True after close_notify, a fatal protocol error, or explicit teardown.
  d == nil or d.phase == stopped

proc maxPlaintext*(d: WebRtcDtls): int =
  ## Largest SCTP packet permitted by the negotiated DTLS record overhead.
  if d.connected: d.payloadLimit else: 0

proc fingerprint*(d: WebRtcDtls): string =
  ## SHA-256 fingerprint for the local SDP, excluding the algorithm prefix.
  result = newStringOfCap(95)
  for b in d.localDigest:
    if result.len != 0: result.add(':')
    result.add(toHex(b, 2))

proc require(ok: bool, message: string) {.inline.} =
  if not ok: raise newException(WebRtcDtlsError, message)

proc readPin(text: string): Digest =
  const invalid = "Invalid WebRTC SHA-256 fingerprint"
  require(text.len == 95, invalid)
  for i in 0 ..< result.len:
    let j = i * 3
    require((i == 0 or text[j-1] == ':') and text[j] in HexDigits and
            text[j+1] in HexDigits, invalid)
    result[i] = byte(parseHexInt(text[j .. j+1]))

proc digest(cert: PX509, output: var Digest): bool {.raises: [].} =
  var n: cuint
  cert != nil and X509_digest(cert, EVP_sha256(), addr output[0], addr n) == 1 and
    n == output.len.cuint

proc checkCertificate(store, arg: pointer): cint {.cdecl, raises: [].} =
  # WebRTC authenticates the leaf against the supplied SDP fingerprint.
  # Authenticate *inside* the handshake, before releasing the Finished flight.
  let pin = cast[ptr CertPin](arg)
  var actual: Digest
  pin.checked = true
  pin.matches = digest(X509_STORE_CTX_get0_cert(store), actual) and
    CRYPTO_memcmp(addr pin.expected[0], addr actual[0], actual.len.csize_t) == 0
  if pin.matches:
    X509_STORE_CTX_set_error(store, X509_V_OK)
    return 1
  X509_STORE_CTX_set_error(store, ApplicationVerificationError)

proc installIdentity(ctx: SslCtx): Digest =
  # Never persist the private key or reuse a certificate across peers.
  const failed = "Could not create ephemeral WebRTC certificate"
  let generator = EVP_PKEY_CTX_new_from_name(nil, "EC", nil)
  require(generator != nil, failed)
  defer: EVP_PKEY_CTX_free(generator)
  var key: EVP_PKEY
  defer:
    if key != nil: EVP_PKEY_free(key)
  require(EVP_PKEY_keygen_init(generator) == 1 and
    EVP_PKEY_CTX_set_group_name(generator, "prime256v1") == 1 and
    EVP_PKEY_generate(generator, addr key) == 1, failed)
  let cert = X509_new()
  require(cert != nil, failed)
  defer: X509_free(cert)
  let subject = X509_get_subject_name(cert)
  var serial: uint64
  const Ascii = 0x1001
  require(subject != nil and RAND_bytes(addr serial, sizeof(serial).cint) == 1 and
    X509_set_version(cert, 2) == 1 and
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), max(1'u64, serial)) == 1 and
    X509_gmtime_adj(X509_getm_notBefore(cert), -86400) != nil and
    X509_gmtime_adj(X509_getm_notAfter(cert), 30 * 86400) != nil and
    X509_set_pubkey(cert, key) == 1 and
    X509_NAME_add_entry_by_txt(subject, "CN", Ascii, "WebRTC", -1, -1, 0) == 1 and
    X509_set_issuer_name(cert, subject) == 1 and X509_sign(cert, key, EVP_sha256()) > 0 and
    digest(cert, result) and SSL_CTX_use_certificate(ctx, cert) == 1 and
    SSL_CTX_use_PrivateKey(ctx, key) == 1 and SSL_CTX_check_private_key(ctx) == 1, failed)

# A memory stream BIO can merge separate datagrams or split a handshake
# flight. These synchronous callbacks preserve the UDP boundaries on all
# OpenSSL 3 versions, including 3.0 without BIO_s_dgram_mem.
proc readPacket(b: BIO, data: pointer, size: cint): cint {.cdecl, raises: [].} =
  let io = cast[ptr DatagramIo](BIO_get_data(b))
  BIO_clear_flags(b, BioRetryMask)
  if io.inputLen == 0:
    BIO_set_flags(b, BioRetryRead)
    return -1
  if data == nil or size <= 0: return 0
  result = min(size, io.inputLen.cint)
  copyMem(data, io.input, result.int)
  io.inputLen = 0

proc writePacket(b: BIO, data: pointer, size: cint): cint {.cdecl, raises: [].} =
  let io = cast[ptr DatagramIo](BIO_get_data(b))
  BIO_clear_flags(b, BioRetryMask)
  if data == nil or size <= 0: return 0
  if size > io.mtu or io.outgoing.len >= MaxDatagrams:
    io.overflow = true
    return -1
  var packet = newString(size)
  copyMem(addr packet[0], data, size.int)
  io.outgoing.add(move packet)
  size

proc control(b: BIO, cmd: cint, num: clong, arg: pointer): clong {.cdecl, raises: [].} =
  let io = cast[ptr DatagramIo](BIO_get_data(b))
  if io == nil: return 0
  case cmd
  of 10: io.inputLen.clong       # BIO_CTRL_PENDING
  of 11, 45: 1                   # FLUSH, DGRAM_SET_NEXT_TIMEOUT
  of 40, 41, 47: io.mtu.clong    # QUERY_MTU, GET_MTU, GET_FALLBACK_MTU
  else: 0

proc installBio(d: WebRtcDtls) =
  const failed = "Could not initialize DTLS datagram transport"
  let datagramType {.global.} = BIO_get_new_index() or 0x0400 # BIO_TYPE_SOURCE_SINK
  let meth = BIO_meth_new(datagramType, "CPS WebRTC datagrams")
  d.native.bioMethod = meth
  require(meth != nil and BIO_meth_set_write(meth, writePacket) == 1 and
    BIO_meth_set_read(meth, readPacket) == 1 and BIO_meth_set_ctrl(meth, control) == 1, failed)
  let b = BIO_new(meth)
  require(b != nil, failed)
  BIO_set_data(b, addr d.io)
  BIO_set_init(b, 1)
  SSL_set_bio(d.native.ssl, b, b)
  require(SSL_ctrl(d.native.ssl, SSL_CTRL_SET_MTU, d.io.mtu, nil) > 0, failed)

proc newWebRtcDtls*(mtu: int = 1200): WebRtcDtls =
  ## Create a DTLS endpoint. The MTU counts UDP payload bytes, including
  ## the DTLS header and authentication tag. No ICE packets are sent here.
  require(mtu in 512..MaxPlaintext, "Invalid WebRTC datagram MTU")
  const failed = "Could not initialize WebRTC DTLS 1.2"
  ERR_clear_error()
  let ctx = SSL_CTX_new(DTLS_method())
  require(ctx != nil, failed)
  defer: SSL_CTX_free(ctx)
  require(SSL_CTX_ctrl(ctx, SetMinVersion, Dtls12, nil) == 1 and
    SSL_CTX_ctrl(ctx, SetMaxVersion, Dtls12, nil) == 1 and
    SSL_CTX_set_cipher_list(ctx,
      "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:" &
      "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:" &
      "ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384") == 1, failed)
  discard SSL_CTX_set_options(ctx, NoTickets or NoRenegotiation or NoQueryMtu)
  # Some WebRTC stacks require use_srtp even for an application-only SDP.
  # Negotiating the extension is optional on the wire. This endpoint
  # delivers only DTLS application data to SCTP and accepts no media.
  require(SSL_CTX_set_tlsext_use_srtp(ctx,
    "SRTP_AEAD_AES_256_GCM:SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80") == 0, failed)
  discard SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_MODE, 0, nil)
  discard SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_CERT_LIST, 64 * 1024, nil)
  result = WebRtcDtls(localDigest: installIdentity(ctx))
  result.io.mtu = mtu
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER or FailWithoutPeerCert, nil)
  SSL_CTX_set_cert_verify_callback(ctx, checkCertificate, addr result.pin)
  result.native.ssl = SSL_new(ctx)
  require(result.native.ssl != nil, failed)
  result.installBio()

proc takePackets(d: WebRtcDtls): seq[string] =
  if d.io.overflow:
    d.close()
    raise newException(WebRtcDtlsError, "DTLS output exceeds datagram limits")
  result = move d.io.outgoing

proc failed(d: WebRtcDtls, message: string) {.noreturn.} =
  let mismatch = d.pin.checked and not d.pin.matches
  d.close()
  ERR_clear_error()
  if mismatch:
    raise newException(WebRtcDtlsError, "WebRTC certificate fingerprint mismatch")
  raise newException(WebRtcDtlsError, message)

proc handshake(d: WebRtcDtls) =
  let ssl = d.native.ssl
  ERR_clear_error()
  let rc = SSL_do_handshake(ssl)
  if rc != 1:
    if SSL_get_error(ssl, rc) == SSL_ERROR_WANT_READ: return
    d.failed("WebRTC DTLS handshake failed")
  if not d.pin.checked or not d.pin.matches or SSL_get_verify_result(ssl) != X509_V_OK:
    d.failed("Unverified WebRTC certificate")
  d.payloadLimit = DTLS_get_data_mtu(ssl).int
  if d.payloadLimit notin 1..d.io.mtu:
    d.failed("Invalid negotiated DTLS datagram size")
  d.phase = open

proc start*(d: WebRtcDtls, remoteFingerprint: string, isClient: bool): seq[string] =
  ## Bind this association to the signaled SHA-256 digest and start DTLS.
  ## The peer with SDP setup:active is the DTLS client.
  require(d != nil and d.phase == fresh, "DTLS already started or closed")
  d.pin.expected = readPin(remoteFingerprint)
  d.phase = handshaking
  if isClient: SSL_set_connect_state(d.native.ssl)
  else: SSL_set_accept_state(d.native.ssl)
  d.handshake()
  d.takePackets()

proc tick*(d: WebRtcDtls): seq[string] =
  ## Ask OpenSSL to retransmit a handshake flight only when its timer expires.
  if d == nil or d.phase != handshaking: return
  ERR_clear_error()
  if SSL_ctrl(d.native.ssl, HandleTimeout, 0, nil) < 0:
    d.failed("WebRTC DTLS retransmission failed")
  d.takePackets()

proc shutdown*(d: WebRtcDtls): seq[string] =
  ## Return the authenticated close_notify if available. Release immediately
  ## instead of waiting for a peer that may already have left the ICE pair.
  if d.connected:
    ERR_clear_error()
    discard SSL_shutdown(d.native.ssl)
    result = move d.io.outgoing
  d.close()

proc receive*(d: WebRtcDtls, datagram: string):
    tuple[outgoing: seq[string], plaintext: seq[string]] =
  ## Consume one datagram from the selected ICE pair. Each returned plaintext
  ## is one authenticated SCTP packet. A close_notify finishes the association.
  require(d != nil and d.phase in {handshaking, open}, "DTLS is not active")
  if datagram.len notin 1..MaxWireBytes: return
  d.io.input = unsafeAddr datagram[0]
  d.io.inputLen = datagram.len
  defer:
    d.io.input = nil
    d.io.inputLen = 0
  if d.phase == handshaking: d.handshake()
  if d.connected:
    var buffer {.noinit.}: array[MaxPlaintext, byte]
    while true:
      var n: csize_t
      ERR_clear_error()
      let rc = SSL_read_ex(d.native.ssl, addr buffer[0], buffer.len.csize_t, addr n)
      if rc != 1:
        case SSL_get_error(d.native.ssl, rc)
        of SSL_ERROR_WANT_READ: break
        of SSL_ERROR_ZERO_RETURN:
          result.outgoing = d.shutdown()
          return
        else: d.failed("WebRTC DTLS receive failed")
      if n == 0 or n > buffer.len.csize_t or result.plaintext.len >= MaxDatagrams:
        d.failed("WebRTC DTLS input exceeds datagram limits")
      var payload = newString(n.int)
      copyMem(addr payload[0], addr buffer[0], n.int)
      result.plaintext.add(move payload)
  result.outgoing = d.takePackets()

proc send*(d: WebRtcDtls, plaintext: string): seq[string] =
  ## Encrypt one complete SCTP packet. Never coalesce it with another packet.
  require(d.connected, "DTLS is not connected")
  require(plaintext.len in 1..d.payloadLimit, "Invalid WebRTC SCTP packet size")
  var n: csize_t
  ERR_clear_error()
  if SSL_write_ex(d.native.ssl, unsafeAddr plaintext[0], plaintext.len.csize_t, addr n) != 1 or
      n != plaintext.len.csize_t:
    d.failed("WebRTC DTLS send failed")
  d.takePackets()
