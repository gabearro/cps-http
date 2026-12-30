# HTTP/1.1 on two hosts with CPS HTTP 2.1.8

These project measurements use the [current upstream adapter](https://github.com/the-benchmarker/web-frameworks/blob/9d64d68c8ed9d13a33ef3d2b54da3b71d7be84f3/nim/cps-http/server.nim).
It returns an empty 200 response with a current HTTP date. Every measured response
was 75 bytes. The [earlier measurements](README.md) include a same-VM test
with 38-byte responses. Hardware, network and wire format differ.

## Default configuration

All 69,345,323 requests to the default 2.1.8 server succeeded.

| Route | Connections | Responses/s | CPU/reply | p50 | p99 | p99.9 | Median maximum | Slowest reply |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GET `/` | 64 | 50,884 | 46.87 µs | 0.85 ms | 5.92 ms | 11.70 ms | 225.86 ms | 463.10 ms |
| POST `/user` | 64 | 45,763 | 47.80 µs | 1.07 ms | 4.77 ms | 9.28 ms | 218.81 ms | 257.02 ms |
| GET `/` | 256 | 73,821 | 40.81 µs | 2.31 ms | 16.71 ms | 207.49 ms | 257.02 ms | 827.39 ms |
| POST `/user` | 256 | 70,993 | 41.95 µs | 2.43 ms | 16.53 ms | 59.74 ms | 254.78 ms | 435.45 ms |
| GET `/` | 512 | 75,217 | 40.51 µs | 4.56 ms | 38.30 ms | 214.14 ms | 376.83 ms | 857.60 ms |
| POST `/user` | 512 | 69,451 | 41.47 µs | 4.87 ms | 38.62 ms | 212.99 ms | 339.58 ms | 489.98 ms |

Each row summarizes 12 separate 15-second windows. The final column shows
the largest recorded latency. The other measurements show medians. The latency
values are histogram estimates from the client. CPU is server user plus system
time per successful response, measured from the service cgroup around the
client window. This excludes work charged to other contexts.

## Method

The server and load generator ran on separate Linux virtual machines, each
with four virtual CPUs. The server used four unpinned workers, port reuse,
TCP_NODELAY and the operating system's default recovery timers. The builds
used Nim 2.4.4, ARC, threads, speed optimization, link-time optimization,
native CPU tuning and danger mode. Danger mode disables runtime checks.

The zrk client used four threads in closed-loop mode with one request
outstanding per connection. It ran the upstream
[GET](https://github.com/the-benchmarker/web-frameworks/blob/9d64d68c8ed9d13a33ef3d2b54da3b71d7be84f3/.load_scripts/default.lua)
and [POST](https://github.com/the-benchmarker/web-frameworks/blob/9d64d68c8ed9d13a33ef3d2b54da3b71d7be84f3/.load_scripts/user_post.lua)
workloads. The POST has an empty body. Neither route uses TLS, storage or JSON.
Each launch warmed both methods at 50 connections for five seconds each,
then ran both methods at all three connection counts. Measurements include
the first request and naturally occurring stalls.

All **274,381,576** responses in the 288 measured windows succeeded. No scored
window was dropped. The 96 warmup windows are separate and had
0 errors or non-2xx responses. Median CPU steal was
8.78% (range 2.77–22.05%) on the service guest and 7.83% (range 2.03–21.24%) on the generator.
The two guests can experience correlated scheduling delays. Other sources
of variation include TCP recovery, client load and packet processing.

## Comparison with 2.1.7

The default configuration showed no clear change in throughput, CPU cost
or p99 at any of the three connection counts. With handoff enabled, p99
fell at 512 connections for both methods. Throughput remained uncertain.
A lower p99 does not guarantee a lower maximum.

Each of 12 blocks used a randomized, balanced order of four launches.

- [HTTP 2.1.7](https://github.com/gabearro/cps-http/tree/v2.1.7) and Runtime 2.1.6 set the baseline.
- A repeat of the same baseline executable measures within-block variation.
- [HTTP 2.1.8](https://github.com/gabearro/cps-http/tree/v2.1.8) and [Runtime 2.1.7](https://github.com/gabearro/cps-runtime/tree/v2.1.7) use the default, owner-local path.
- The same versions with [idle handoff](../../docs/development.md#optional-idle-connection-handoff) allow one claim per 2 ms timer after a 12 ms heartbeat lapse. The upstream adapter leaves this option disabled.

Each row compares a configuration with the 2.1.7 baseline in the same block.
Throughput and p99 use the geometric mean of paired ratios. CPU uses
mean paired differences in nanoseconds per response. Higher throughput
is better. Lower CPU and latency are better. Intervals spanning zero
leave the direction unresolved.

| Method | Connections | 2.1.8 mode | Responses/s change | CPU change (ns) | p99 change |
| --- | ---: | --- | ---: | ---: | ---: |
| GET | 64 | Default | -1.94% [-23.51%, +25.70%] | +1,205 [-2,625, +5,035] | +9.44% [-16.04%, +42.66%] |
| GET | 64 | Handoff | +5.04% [-13.44%, +27.45%] | +1,021 [-2,486, +4,527] | -5.68% [-25.61%, +19.60%] |
| POST | 64 | Default | -2.17% [-18.52%, +17.47%] | +1,131 [-1,531, +3,793] | -0.73% [-18.89%, +21.49%] |
| POST | 64 | Handoff | +2.70% [-13.44%, +21.85%] | +1,572 [-1,434, +4,578] | -4.71% [-16.41%, +8.64%] |
| GET | 256 | Default | +5.47% [-8.10%, +21.05%] | -504 [-2,785, +1,776] | -1.48% [-9.73%, +7.53%] |
| GET | 256 | Handoff | +1.82% [-14.63%, +21.44%] | +189 [-2,903, +3,281] | -4.43% [-11.56%, +3.27%] |
| POST | 256 | Default | +3.60% [-3.71%, +11.47%] | -223 [-1,543, +1,097] | +0.90% [-3.96%, +6.00%] |
| POST | 256 | Handoff | +2.55% [-11.34%, +18.61%] | -80 [-2,935, +2,775] | -4.32% [-12.97%, +5.19%] |
| GET | 512 | Default | -1.24% [-15.00%, +14.74%] | +363 [-2,787, +3,513] | +4.72% [-3.61%, +13.76%] |
| GET | 512 | Handoff | -3.44% [-11.61%, +5.48%] | -1,035 [-3,802, +1,732] | -16.38% [-26.95%, -4.28%] |
| POST | 512 | Default | +1.64% [-6.04%, +9.94%] | -273 [-1,752, +1,207] | -1.11% [-7.12%, +5.30%] |
| POST | 512 | Handoff | +0.23% [-8.82%, +10.19%] | -1,938 [-3,821, -55] | -17.66% [-25.96%, -8.42%] |

Brackets are simultaneous 95% bootstrap intervals over all 36 contrasts.
The analysis resamples whole matched blocks jointly across all workloads,
using the 95th percentile of the largest absolute centered, standardized
deviation as the common multiplier. With 50,000 resamples and seed 218037,
that multiplier was 2.977.
Twelve blocks offer limited precision, particularly for rare events.
Individual requests in one window are correlated.

[All 288 windows](release-2.1.8.csv) · [Unrounded estimates and bounds](release-2.1.8-effects.csv) · [Other HTTP measurements](README.md)
