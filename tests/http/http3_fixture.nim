## Test-only local certificate shared by HTTP/3 transport and browser tests.
## Consumers of the QUIC package do not get its private test helpers.
import std/[exitprocs, os, osproc, tempfiles]

var certificateDir: string

proc generateTestCert*(): (string, string) =
  if certificateDir.len == 0:
    certificateDir = createTempDir("cps-http3-", "")
    addExitProc(proc() = removeDir(certificateDir))
    let cmd = "openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem " &
      "-days 1 -nodes -subj /CN=localhost -addext " &
      quoteShell("subjectAltName=DNS:localhost,IP:127.0.0.1")
    let (output, status) = execCmdEx(cmd, workingDir = certificateDir)
    doAssert status == 0, "Failed to generate HTTP/3 test certificate: " & output
  (certificateDir / "cert.pem", certificateDir / "key.pem")
