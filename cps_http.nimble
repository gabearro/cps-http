version = "3.0.0"
author = "Gabriel Arrouye"
description = "HTTP/1.1, HTTP/2 and HTTP/3 clients and servers for the CPS Nim runtime."
license = "MIT"
srcDir = "src"
skipDirs = @["tests", "examples", "benchmarks", ".github"]

requires "nim >= 2.4.4"
requires "https://github.com/gabearro/cps-runtime == 3.0.0"
requires "https://github.com/gabearro/cps-tls == 3.0.0"
requires "https://github.com/gabearro/cps-quic == 3.0.0"
requires "checksums >= 0.2.2"
requires "zippy >= 0.10.0"

task checkDocs, "Verify developer documentation coverage":
  exec "python3 scripts/check_dev_docs.py"

task docs, "Generate the HTML API reference":
  exec "python3 scripts/build_docs.py"

task testWebRtc, "WebRTC data channels, HTTP signaling and cancellation on loopback":
  let flags = " --threads:on --mm:atomicArc --nimcache:.nimcache/webrtc --outdir:.nimcache/webrtc"
  for suite in ["webrtc_ice", "webrtc_dtls", "webrtc_sctp", "webrtc", "webrtc_signaling"]:
    exec "nim c -r" & flags & " tests/http/test_" & suite & ".nim"
  for suite in ["webrtc", "webrtc_signaling"]:
    exec "nim c -r" & flags & " -d:testWebRtcMt tests/http/test_" & suite & ".nim"

const httpSuites = [
  "compression", "http_dsl", "http_server", "http_shutdown_owner", "http_idle_handoff",
  "http_idle_ready", "http_idle_batch", "http_idle_lease", "http_idle_lease_cancel",
  "http_idle_lease_errors",
  "http_exchange", "http_exchange_lifetime", "http_exchange_offsets", "http_fixed_reply", "private_reply",
  "layout_plans", "field_capacity", "pool_eviction",
  "qpack_capacity", "h2_adapter_queue", "h2_writer_queue", "h3_datagram_queue", "ws_hardening"
]

task test, "Run the project test suite":
  for suite in httpSuites:
    exec "nim c -r tests/http/test_" & suite & ".nim"

task testMms, "Run HTTP under ARC, ORC, and AtomicARC":
  const managers = ["arc", "orc", "atomicArc"]
  let selected = getEnv("CPS_TEST_MM")
  if selected.len > 0 and selected notin managers:
    quit "CPS_TEST_MM must be arc, orc or atomicArc", 1
  for mm in managers:
    if selected.len > 0 and selected != mm: continue
    let dir = ".nimcache/tests-" & mm
    let flags = " --threads:on --mm:" & mm & " --nimcache:" & dir & " --outdir:" & dir
    for suite in httpSuites:
      exec "nim c -r" & flags & " tests/http/test_" & suite & ".nim"
    exec "nim c -r" & flags & " tests/http/test_http_server_mt.nim"
