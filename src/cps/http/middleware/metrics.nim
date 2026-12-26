## Prometheus-compatible HTTP metrics middleware.
## Tracks request counts and latency by method, path pattern, and status code.

import std/[tables, strutils, times, locks]
import cps/runtime
import ../server/types
import ../server/router

type
  HistogramBucket = object
    le: float  # upper bound
    count: int

  RouteMetrics = object
    requestCount: int
    statusCounts: Table[int, int]  # status code -> count
    buckets: seq[HistogramBucket]
    sumMs: float

  MetricsCollector* = ref object
    lock: Lock
    routes: Table[string, RouteMetrics]  # "METHOD /pattern" -> metrics
    defaultBuckets: seq[float]

proc newMetricsCollector*(): MetricsCollector =
  ## Create a new metrics collector with default histogram buckets (in milliseconds).
  result = MetricsCollector(
    routes: initTable[string, RouteMetrics](),
    defaultBuckets: @[5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0]
  )
  initLock(result.lock)

proc newMetricsCollector*(buckets: seq[float]): MetricsCollector =
  ## Create a new metrics collector with custom histogram buckets (in milliseconds).
  result = MetricsCollector(
    routes: initTable[string, RouteMetrics](),
    defaultBuckets: buckets
  )
  initLock(result.lock)

proc recordKey(collector: MetricsCollector, key: string, status: int, durationMs: float) =
  acquire(collector.lock)
  defer: release(collector.lock)
  # The entry stays in place under the lock. Copying it would copy every
  # status count and histogram bucket on every request.
  let m = addr collector.routes.mgetOrPut(key, RouteMetrics())
  if m.requestCount == 0:
    m.buckets = newSeqOfCap[HistogramBucket](collector.defaultBuckets.len)
    for bound in collector.defaultBuckets:
      m.buckets.add HistogramBucket(le: bound)
  inc m.requestCount
  inc m.statusCounts.mgetOrPut(status, 0)
  m.sumMs += durationMs
  for bucket in m.buckets.mitems:
    if durationMs <= bucket.le: inc bucket.count

proc record*(collector: MetricsCollector, meth, pattern: string, status: int, durationMs: float) =
  ## Record a completed request metric. Updates to a route share the collector lock.
  collector.recordKey(meth & " " & pattern, status, durationMs)

proc renderPrometheus*(collector: MetricsCollector): string =
  ## Render all collected metrics in Prometheus exposition format.
  acquire(collector.lock)
  defer: release(collector.lock)
  result = ""
  result.add "# HELP http_requests_total Total number of HTTP requests\n"
  result.add "# TYPE http_requests_total counter\n"
  for key, m in collector.routes:
    let parts = key.split(' ', 1)
    let meth = parts[0]
    let pattern = if parts.len > 1: parts[1] else: "/"
    for status, count in m.statusCounts:
      result.add "http_requests_total{method=\"" & meth &
        "\",path=\"" & pattern &
        "\",status=\"" & $status &
        "\"} " & $count & "\n"

  result.add "# HELP http_request_duration_ms HTTP request duration in milliseconds\n"
  result.add "# TYPE http_request_duration_ms histogram\n"
  for key, m in collector.routes:
    let parts = key.split(' ', 1)
    let meth = parts[0]
    let pattern = if parts.len > 1: parts[1] else: "/"
    let labels = "method=\"" & meth & "\",path=\"" & pattern & "\""
    for bucket in m.buckets:
      result.add "http_request_duration_ms_bucket{" & labels &
        ",le=\"" & $bucket.le &
        "\"} " & $bucket.count & "\n"
    result.add "http_request_duration_ms_bucket{" & labels &
      ",le=\"+Inf\"} " & $m.requestCount & "\n"
    result.add "http_request_duration_ms_sum{" & labels &
      "} " & $m.sumMs & "\n"
    result.add "http_request_duration_ms_count{" & labels &
      "} " & $m.requestCount & "\n"

type RequestSample = object
  collector: MetricsCollector
  started: float
  key: string

proc sampleKey(req: HttpRequest): string =
  # Take one owned snapshot before invoking downstream middleware. The
  # pattern in a shared request context can change while the result is pending.
  var path = req.path
  if req.context != nil and req.context.hasKey("route_pattern"):
    path = view(req.context["route_pattern"])
  else:
    let query = path.find('?')
    if query >= 0: path.len = query
  result = newString(req.meth.len + 1 + path.len)
  if req.meth.len > 0: copyMem(addr result[0], req.meth.data, req.meth.len)
  result[req.meth.len] = ' '
  if path.len > 0: copyMem(addr result[req.meth.len + 1], path.data, path.len)

proc recordStatus(sample: RequestSample, status: int, err: ref CatchableError) =
  let duration = (epochTime() - sample.started) * 1000.0
  sample.collector.recordKey(sample.key, status, duration)

proc metricsMiddleware*(collector: MetricsCollector): Middleware =
  ## Measure the downstream request once, using the route pattern if present.
  ## Failed requests count as status 500. Query strings are excluded from paths.
  result = proc(req: HttpRequest, next: HttpHandler): CpsFuture[HttpResponseBuilder] =
    let sample = RequestSample(collector: collector, started: epochTime(), key: sampleKey(req))
    observeStatus(next(req), sample, recordStatus)

proc metricsHandler*(collector: MetricsCollector): HttpHandler =
  ## Create an HTTP handler that serves the /metrics endpoint in Prometheus format.
  ##
  ## Typically registered as:
  ##   router.get("/metrics", collector.metricsHandler())
  let cap = collector
  result = proc(req: HttpRequest): CpsFuture[HttpResponseBuilder] {.closure.} =
    var response = newResponse(200, cap.renderPrometheus())
    response.headers = @[("Content-Type", "text/plain; version=0.0.4; charset=utf-8")]
    when declared(completedFutureOwned): completedFutureOwned(move(response))
    else: completedFuture(response)
