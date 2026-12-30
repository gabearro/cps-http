## Run the same real TCP test with the peer waiting for socket input.
import cps/io/tcp
when declared(watchReadyTcp):
  const testReadySharing = true
  include ./test_http_idle_handoff
else:
  echo "SKIP: needs the native Linux readiness sharing API"
