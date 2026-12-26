# Included by router.nim so the generated matcher can use private path
# views and the same validators and capture storage as ordinary matching.
import std/macros

proc withSelector(router: Router, selectRoute: RouteSelector,
                  canonical: CanonicalSelector): HttpHandler =
  for route in router.routes.mitems:
    if route.hasCompiledMiddlewares and route.handler == route.adapter:
      if route.compiledMiddlewares.len == 0:
        if route.immediate != nil: route.bound = directAction
      elif router.directHooksMatch(route):
        route.bound = hookAction
  router.selectRoute = selectRoute
  router.canonical = canonical
  toHandler(router)

proc finalParam(path: ByteView, prefix, name, kind: static[string],
                captures: var RouteParams): bool {.inline.} =
  if path.len <= prefix.len or not path.startsWith(prefix): return false
  let part = path[prefix.len ..< path.len]
  for ch in part:
    if ch in {'/', '?', '%', '+'}: return false
  if not validateFixedType(part, kind): return false
  captures.addParam(name, part)
  true

macro fixedHandler*(router: Router, specs: static[seq[(string, seq[PathSegment])]],
                    actions: untyped = nil): untyped =
  ## Internal DSL helper. Pass the declarations in registration order
  ## when the handler owns a closed router. Use toHandler on mutable routers.
  # Capture a local value. Older Nim VMs do not reliably capture
  # a static sequence parameter directly in a nested compile-time proc.
  let patterns = specs
  # Keep expression depth and total emitted code bounded. Larger
  # tables still benefit from parsing the literal paths at compile time.
  if patterns.len == 0 or patterns.len > 256:
    return newCall(bindSym"toHandler", router)
  var size = 0
  for pattern in patterns:
    size += pattern[1].len
    if pattern[1].len > 32 or size > 1536:
      return newCall(bindSym"toHandler", router)
  let verb = genSym(nskParam, "verb")
  let parts = genSym(nskParam, "parts")
  let params = genSym(nskParam, "captures")
  let allowed = genSym(nskParam, "allowed")
  let count = newDotExpr(parts, ident"len")

  proc attempt(index, size: int, checkSize: bool): NimNode =
    let (meth, segments) = patterns[index]
    var conditions: NimNode
    var collect = newStmtList()
    proc require(test: NimNode) =
      if conditions == nil: conditions = test
      else: conditions = infix(conditions, "and", test)
    if checkSize:
      let wildcard = segments.len > 0 and segments[^1].kind == pskWildcard
      require(infix(count, if wildcard: ">=" else: "==", newLit(size)))
    if meth != "*":
      require(infix(newCall(bindSym"==", verb, newLit(meth)), "or",
                    infix(allowed, "!=", newNilLit())))
    for i in 0 ..< size:
      let part = newCall(bindSym"[]", parts, newLit(i))
      let segment = segments[i]
      case segment.kind
      of pskLiteral:
        require(newCall(bindSym"==", part, newLit(segment.value)))
      of pskParam:
        if segment.paramType.len > 0:
          require(newCall(bindSym"validateFixedType", part, newLit(segment.paramType)))
        collect.add newCall(bindSym"addParam", params, newLit(segment.paramName), part)
      of pskWildcard:
        discard
    collect.add nnkReturnStmt.newTree(newLit(index))
    let label = newLit(meth)
    let accept = quote do:
      if `allowed` != nil:
        if addMethod(`allowed`[], `label`): return -1
      else:
        `collect`
    collect = newStmtList(accept)
    if conditions == nil: return collect
    newIfStmt((conditions, collect))

  # Distinguish large groups using one byte common to the layout
  # of every candidate. A bucket still checks the complete literal.
  proc forSize(size: int, entries: seq[int]): NimNode =
    var column, offset: int
    var best = 1
    if entries.len >= 6:
      for j in 0 ..< size:
        var bytes = 32
        for index in entries:
          let item = patterns[index][1][j]
          if item.kind != pskLiteral:
            bytes = 0
            break
          bytes = min(bytes, item.value.len)
        for k in 0 ..< bytes:
          var seen: set[char]
          for index in entries:
            seen.incl patterns[index][1][j].value[k]
          if card(seen) > best:
            best = card(seen)
            column = j
            offset = k
    if best == 1:
      result = newStmtList()
      for index in entries: result.add attempt(index, size, false)
      return
    var split = initOrderedTable[char, NimNode]()
    for index in entries:
      let key = patterns[index][1][column].value[offset]
      split.mgetOrPut(key, newStmtList()).add attempt(index, size, false)
    let subject = newCall(bindSym"[]", parts, newLit(column))
    let byte = newLit(offset)
    var choose = nnkCaseStmt.newTree(newCall(bindSym"[]", subject, byte))
    for key, branch in split: choose.add nnkOfBranch.newTree(newLit(key), branch)
    if split.len < 256:
      choose.add nnkElse.newTree(newStmtList(nnkDiscardStmt.newTree(newEmptyNode())))
    newIfStmt((infix(newDotExpr(subject, ident"len"), ">", byte), newStmtList(choose)))

  # Partition only where candidates cannot overlap. A wildcard can
  # match every longer path, so emit it between ordered groups.
  var code = newStmtList()
  var groups = initOrderedTable[int, seq[int]]()
  proc flush() =
    if groups.len == 0: return
    var choose = nnkCaseStmt.newTree(count)
    for size, entries in groups:
      let branch = forSize(size, entries)
      choose.add nnkOfBranch.newTree(newLit(size), branch)
    choose.add nnkElse.newTree(newStmtList(nnkDiscardStmt.newTree(newEmptyNode())))
    code.add choose
    groups.clear()
  for i, pattern in patterns:
    let segments = pattern[1]
    if segments.len > 0 and segments[^1].kind == pskWildcard:
      flush()
      code.add attempt(i, segments.high, true)
    else:
      groups.mgetOrPut(segments.len, @[]).add(i)
      if segments.len > 0 and segments[^1].kind == pskParam and segments[^1].optional:
        groups.mgetOrPut(segments.high, @[]).add(i)
  flush()

  # Before splitting or decoding, try a bounded prefix in declaration
  # order. Stop at any candidate that could shadow a later match, including
  # optional parameters, catch-alls and patterns requiring normalization.
  let target = genSym(nskLet, "path")
  let directVerb = genSym(nskLet, "method")
  let outParams = genSym(nskVar, "params")
  let request = genSym(nskParam, "request")
  let plan = genSym(nskParam, "plan")
  let state = genSym(nskParam, "state")
  let output = genSym(nskParam, "output")
  let direct = genSym(nskProc, "canonicalRoute")
  var tests = newStmtList()
  block prefix:
    for i, pattern in patterns:
      if i >= 8 or pattern[0] == "*": break
      let segments = pattern[1]
      var path = ""
      var match: NimNode
      for j, seg in segments:
        path.add '/'
        case seg.kind
        of pskLiteral:
          if seg.value.len == 0 or seg.value.find({'/', '?', '%', '+'}) >= 0: break prefix
          path.add seg.value
        of pskParam:
          if j != segments.high or seg.optional: break prefix
          match = newCall(bindSym"finalParam", target, newLit(path),
              newLit(seg.paramName), newLit(seg.paramType), outParams)
        of pskWildcard:
          break prefix
      # Only patterns with a capture need mutable parameter storage.
      let params = if match == nil: newDotExpr(plan, ident"emptyParams") else: outParams
      if match == nil:
        if path.len == 0: path = "/"
        match = newCall(bindSym"==", target, newLit(path))
      let test = infix(newCall(bindSym"==", directVerb, newLit(pattern[0])), "and", match)
      let index = newLit(i)
      var action = quote do: `plan`.routes[`index`].immediate
      when declared(CpsPoll):
        if actions.kind == nnkBracket and actions.len == patterns.len and
            actions[i].kind != nnkNilLit:
          action = actions[i]
      let found = quote do:
        return invokeSelected(`plan`, `request`, `index`, `params`,
                              `plan`.emptyParams, `state`, `output`, nil, true, `action`)
      tests.add newIfStmt((test, found))

  let choose = genSym(nskProc, "chooseRoute")
  let selector = if tests.len > 0: direct else: newNilLit()
  result = quote do:
    block:
      proc `choose`(`verb`: ByteView, `parts`: RequestParts,
                    `params`: var RouteParams,
                    `allowed`: ptr AllowedMethods): int {.nimcall.} =
        `code`
        return -1
      proc `direct`(`plan`: Router, `request`: HttpRequest, `state`: var RouteStep,
                    `output`: var HttpResponseBuilder): RouteStatus {.closure, used.} =
        let `directVerb` = `request`.meth
        let `target` = `request`.path
        var `outParams`: RouteParams
        `tests`
        return rsPass
      withSelector(`router`, `choose`, `selector`)
