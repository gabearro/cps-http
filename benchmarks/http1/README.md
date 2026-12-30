# HTTP/1.1 measurements

[HTTP 2.1.8 on two hosts](release-2.1.8.md) covers the current adapter
with a live HTTP date, all 288 measured windows and paired comparisons
with 2.1.7. The earlier series below uses shorter responses.

## Earlier adapter

The [measurements](measurements.csv) cover the CPS HTTP router serving
`GET /` and `POST /user`. Both routes return an empty 200 response.
The POST has an empty body and a `text/plain` content type. These requests
exercise TCP, HTTP parsing, routing and response handling. They do not
include TLS, database access or JSON serialization.

## What ran

The server used [CPS HTTP 4c42ef4](https://github.com/gabearro/cps-http/commit/4c42ef4df612d550760079bcc0efdff8df9ad0cd)
and [CPS Runtime f518af8](https://github.com/gabearro/cps-runtime/commit/f518af84baee5f734ed52543e90aa6c5537b9a13).
The [adapter](https://github.com/the-benchmarker/web-frameworks/blob/cececc8898ba1e7d353ece057197f854a4c81e73/nim/cps-http/server.nim)
starts one reactor per worker with port reuse and TCP_NODELAY. It was
compiled with ARC, threads, speed optimization, link-time optimization,
native CPU tuning and danger mode. Danger mode disables runtime checks.
The responses measured 38 bytes including headers. The
[updated adapter](https://github.com/the-benchmarker/web-frameworks/pull/11156)
adds a current HTTP date, so the results below apply to the earlier adapter.
These are project measurements, independent of the upstream leaderboard.

The load generator was zrk in closed-loop mode with one outstanding request
per persistent connection, an eight-second timeout and the upstream
[GET](https://github.com/the-benchmarker/web-frameworks/blob/cececc8898ba1e7d353ece057197f854a4c81e73/.load_scripts/default.lua)
and [POST](https://github.com/the-benchmarker/web-frameworks/blob/cececc8898ba1e7d353ece057197f854a4c81e73/.load_scripts/user_post.lua)
scripts. Each round warmed both routes for five seconds each at 50
connections. Each measured run lasted 15 seconds. The client checked the
response status during load. Separate route checks verified response bodies.

## Same-VM loopback

The server and client used disjoint CPU sets in one ARM64 Linux VM on
Apple Silicon. Docker assigned CPUs 0–3 to the server and 4–9 to the client.
The README shows the complete six-workload series (`loopback`), including
rounds across changes in host power mode. The table adds server CPU time
and longer latency percentiles to that same series.

| Route | Connections | CPU/reply | p50 | p99.9 | Median run maximum | Slowest reply |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GET `/` | 64 | 3.10 µs | 47 µs | 168 µs | 5.97 ms | 23.65 ms |
| POST `/user` | 64 | 3.17 µs | 49 µs | 176 µs | 6.23 ms | 14.46 ms |
| GET `/` | 256 | 3.10 µs | 194 µs | 596 µs | 17.30 ms | 46.34 ms |
| POST `/user` | 256 | 3.12 µs | 194 µs | 636 µs | 19.17 ms | 26.80 ms |
| GET `/` | 512 | 3.09 µs | 410 µs | 1,118 µs | 24.02 ms | 28.46 ms |
| POST `/user` | 512 | 3.14 µs | 397 µs | 1,335 µs | 26.49 ms | 34.69 ms |

Repeat series used separate launches for 64 and 256 connections
(`repeat-low`) and for 512 connections (`repeat-512`). At 512 the repeat
measured 1,280,872 GETs/s and 1,268,520 POSTs/s. Median p99 was 845 µs
for GET and 718 µs for POST. Each series stands on its own.

## Two Linux hosts

With the same HTTP and runtime sources on two x86-64 VPSs, network and
guest scheduling costs enter the measurement. Each machine had four
virtual CPUs. The client ran on a different host from the server. All
46,372,800 responses in the `two-host` series were successful.

| Route | Connections | Responses/s | CPU/reply | p99 | p99.9 | Slowest reply |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GET `/` | 64 | 44,216 | 42.68 µs | 5.65 ms | 16.82 ms | 462.59 ms |
| POST `/user` | 64 | 52,170 | 42.03 µs | 5.00 ms | 11.58 ms | 469.76 ms |
| GET `/` | 256 | 69,945 | 38.72 µs | 16.61 ms | 130.95 ms | 484.35 ms |
| POST `/user` | 256 | 65,620 | 39.05 µs | 17.06 ms | 140.94 ms | 480.77 ms |
| GET `/` | 512 | 77,292 | 37.47 µs | 40.37 ms | 215.42 ms | 839.17 ms |
| POST `/user` | 512 | 74,402 | 37.02 µs | 38.56 ms | 186.05 ms | 862.72 ms |

## Reading the data

Group the CSV by study, route and connections. Each group contains eight
rows, one for each measured round. Rates and latency percentiles are medians
of run-level estimates. A p99 is the time by which 99% of responses arrived
in one run. The slowest reply is the largest of the eight run maxima.
Server CPU per response is the service container's user plus system CPU
time over the measurement interval divided by successful responses.
It excludes client CPU. No measured rounds were discarded.
