## Pool eviction order and synchronous close hooks. No sockets required.
import std/[tables, options, times]
import cps/io/streams
import cps/http/client/[http1, client]

proc fake(i: int): Http1Connection =
  Http1Connection(stream: AsyncStream(), host: "idle-" & $i, port: i, keepAlive: true)

proc host(i: int): PoolKey =
  PoolKey(host: "host-" & $i, port: i + 1024, useTls: i mod 2 == 0)

proc checkLayout(t: var Table[PoolKey, seq[PooledConnection]], key: PoolKey,
                 expected: openArray[Http1Connection]) =
  doAssert key in t
  doAssert t[key].len == expected.len
  for i in 0 ..< expected.len:
    doAssert t[key][i].conn == expected[i]

proc basic() =
  let key = host(0)
  let other = host(1)
  let pool = ConnectionPool(connections: initTable[PoolKey, seq[PooledConnection]](),
                            maxPerHost: 3, maxIdleSeconds: 1000)
  var a = fake(1)
  let b = fake(2)
  let c = fake(3)
  let d = fake(4)
  let e = fake(5)
  doAssert pool.acquire(key).isNone
  for entry in [a, b, c]: pool.release(key, entry)
  pool.release(other, e)
  checkLayout(pool.connections, key, [a, b, c])
  let snapshot = pool.connections[key]
  pool.release(key, d)
  doAssert snapshot[0].conn == a and snapshot[2].conn == c
  doAssert a.stream.closed and not b.stream.closed
  checkLayout(pool.connections, key, [b, c, d])
  pool.release(key, a)
  doAssert pool.poolSize(key) == 3 and pool.totalPoolSize() == 4
  d.stream.close()
  pool.connections[key][1].lastUsed = epochTime() - 3_000
  doAssert pool.acquire(key).get() == b
  doAssert not b.stream.closed and c.stream.closed
  doAssert key notin pool.connections and pool.acquire(key).isNone
  doAssert pool.acquire(other).get() == e
  doAssert pool.connections.len == 0
  pool.connections[key] = @[]
  doAssert pool.acquire(key).isNone and key notin pool.connections
  pool.release(key, b)
  pool.release(key, e)
  pool.closeAll()
  doAssert b.stream.closed and e.stream.closed and pool.totalPoolSize() == 0
  pool.closeAll()

proc changes() =
  let key = host(7)
  let pool = newConnectionPool(67, 1_000.0)
  var entries: seq[Http1Connection]
  var survivors: seq[Http1Connection]
  var expectedClosed, closed: seq[int]
  proc record(i: int): proc(s: AsyncStream) {.closure.} =
    result = proc(s: AsyncStream) = closed.add(i)
  for i in 0 ..< 67:
    let item = fake(i)
    item.stream.closeProc = record(i)
    entries.add item
    pool.release(key, item)
    if i mod 3 != 1:
      pool.connections[key][i].lastUsed = 0
      expectedClosed.add i
    else:
      survivors.add item
  pool.evictExpired()
  checkLayout(pool.connections, key, survivors)
  doAssert closed == expectedClosed
  for i in countdown(survivors.high, 0):
    doAssert pool.acquire(key).get() == survivors[i]
  doAssert key notin pool.connections
  for item in entries:
    item.stream.closeProc = nil
    item.stream.close()

proc resize(pool: ConnectionPool) =
  for i in 0 ..< 96:
    pool.release(PoolKey(host: "new-" & $i, port: i), fake(i))

proc exercise() =
  let key = PoolKey(host: "shared", port: 443, useTls: true)
  block full:
    let pool = newConnectionPool(2)
    let oldest = fake(1)
    let middle = fake(2)
    let replacement = fake(3)
    let nested = fake(4)
    pool.release(key, oldest)
    pool.release(key, middle)
    oldest.stream.closeProc = proc(s: AsyncStream) =
      doAssert s.closed and pool.poolSize(key) == 2
      doAssert pool.connections[key][0].conn == middle
      doAssert pool.connections[key][1].conn == replacement
      resize(pool)
      pool.release(key, nested)
    pool.release(key, replacement)
    oldest.stream.closeProc = nil
    doAssert oldest.stream.closed and middle.stream.closed
    doAssert pool.acquire(key).get() == nested
    doAssert pool.acquire(key).get() == replacement
    doAssert pool.totalPoolSize() == 96
    pool.closeAll()
  block acquire:
    let pool = newConnectionPool(3)
    let previous = fake(11)
    let stale = fake(12)
    let nested = fake(13)
    pool.release(key, previous)
    pool.release(key, stale)
    pool.connections[key][1].lastUsed = 0
    stale.stream.closeProc = proc(s: AsyncStream) =
      doAssert pool.poolSize(key) == 1
      resize(pool)
      pool.release(key, nested)
    doAssert pool.acquire(key).get() == nested
    stale.stream.closeProc = nil
    doAssert pool.acquire(key).get() == previous
    doAssert key notin pool.connections
    pool.closeAll()
  block expire:
    let pool = newConnectionPool(4)
    let a = fake(20)
    let b = fake(21)
    let live = fake(22)
    let fresh = fake(23)
    for c in [a, b, live]: pool.release(key, c)
    for i in 0 .. 1: pool.connections[key][i].lastUsed = 0
    a.stream.closeProc = proc(s: AsyncStream) =
      doAssert pool.poolSize(key) == 1
      resize(pool)
      pool.release(key, fresh)
      raise newException(ValueError, "first")
    b.stream.closeProc = proc(s: AsyncStream) =
      doAssert a.stream.closed and pool.poolSize(key) == 2
      raise newException(ValueError, "second")
    var raised = false
    try: pool.evictExpired()
    except ValueError as err:
      doAssert err.msg == "first"
      raised = true
    a.stream.closeProc = nil
    b.stream.closeProc = nil
    doAssert raised and a.stream.closed and b.stream.closed
    doAssert pool.acquire(key).get() == fresh
    doAssert pool.acquire(key).get() == live
    pool.closeAll()
  block shutdown:
    let pool = newConnectionPool(2)
    let a = fake(31)
    let b = fake(32)
    let fresh = fake(33)
    pool.release(key, a)
    pool.release(key, b)
    a.stream.closeProc = proc(s: AsyncStream) =
      doAssert pool.totalPoolSize() == 0
      pool.closeAll()
      resize(pool)
      pool.release(key, fresh)
      raise newException(system.IOError, "closing")
    var raised = false
    try: pool.closeAll()
    except system.IOError as err:
      doAssert err.msg == "closing"
      raised = true
    a.stream.closeProc = nil
    doAssert raised and a.stream.closed and b.stream.closed and not fresh.stream.closed
    doAssert pool.totalPoolSize() == 97
    pool.closeAll()
    doAssert fresh.stream.closed and pool.totalPoolSize() == 0
  block releaseError:
    let pool = newConnectionPool(1)
    let first = fake(41)
    let second = fake(42)
    pool.release(key, first)
    first.stream.closeProc = proc(s: AsyncStream) = raise newException(system.IOError, "displaced")
    var raised = false
    try: pool.release(key, second)
    except system.IOError as err:
      doAssert err.msg == "displaced"
      raised = true
    doAssert raised and first.stream.closed and pool.acquire(key).get() == second

basic()
changes()
exercise()
echo "PASS connection reuse, expiry and reentrant close hooks"
