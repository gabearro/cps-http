# Included by router.nim so the generated matcher can use private path
# views and the same validators and capture storage as ordinary matching.
import std/macros

# Test the action itself. Assignment could invoke an application
# converter and prove the effects of a different callback.
type
  ReadyAction = proc(req: HttpRequest, pp, qp: RouteParams): HttpResponseBuilder {.
    closure, raises: [].}
  ReadyProc = proc(req: HttpRequest, pp, qp: RouteParams): HttpResponseBuilder {.
    nimcall, raises: [].}

proc continuePassed(plan: Router, req: HttpRequest, next: int,
                    value: var HttpResponseBuilder,
                    pending: var CpsFuture[HttpResponseBuilder]) {.noinline.} =
  # The action has already run. Settle its response once, then continue
  # strictly after the selected declaration. Keep the step off ready paths.
  var step = RouteStep(next: next)
  let current = settleRoute(plan, req, step, value, nil)
  finishRoutes(plan, req, step, current, value, pending)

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

const requiresPathScan = block:
  # Reject a second segment, a query or a byte needing URL decoding.
  # ByteView iterates bytes, so all indices are in range.
  var stop: array[char, bool]
  for ch in "/?%+": stop[ch] = true
  stop

proc finalParam(path: ByteView, prefix, kind: static[string]): ByteView {.inline, noinit.} =
  # A valid trailing capture is nonempty. An empty view sends this
  # candidate through the ordinary ordered scan if no other test matches.
  block candidate:
    if path.len <= prefix.len or not path.startsWith(prefix): break candidate
    let part = view(path.data, prefix.len, path.len - prefix.len)
    for ch in part:
      if requiresPathScan[ch]: break candidate
    if validateFixedType(part, kind): return part
  result.data = nil
  result.len = 0

proc finalCapture(part: ByteView, name: static[string]): RouteParams {.inline.} =
  # The selector has already verified the prefix and exactly one
  # non-empty, undecoded trailing parameter.
  const key = name
  result.count = 1
  result.entries[0] = (view(key), part)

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
  let request = genSym(nskParam, "request")
  let plan = genSym(nskParam, "plan")
  let pending = genSym(nskParam, "pending")
  let output = genSym(nskParam, "output")
  let direct = genSym(nskProc, "canonicalRoute")
  let fixed = genSym(nskParam, "fixedReply")
  var byMethod = initOrderedTable[string, NimNode]()
  block prefix:
    for i, pattern in patterns:
      if i >= 8 or pattern[0] == "*": break
      let segments = pattern[1]
      var path = ""
      var match, capture, suffix: NimNode
      for j, seg in segments:
        path.add '/'
        case seg.kind
        of pskLiteral:
          if seg.value.len == 0 or seg.value.find({'/', '?', '%', '+'}) >= 0: break prefix
          path.add seg.value
        of pskParam:
          if j != segments.high or seg.optional: break prefix
          suffix = genSym(nskLet, "suffix")
          match = newCall(bindSym"finalParam", target, newLit(path), newLit(seg.paramType))
          capture = newCall(bindSym"finalCapture", suffix, newLit(seg.paramName))
        of pskWildcard:
          break prefix
      # Keep parameter storage and its cleanup inside the matching branch.
      let params = if capture == nil: newDotExpr(plan, ident"emptyParams") else: genSym(nskLet, "params")
      if match == nil:
        if path.len == 0: path = "/"
        match = newCall(bindSym"==", target, newLit(path))
      let index = newLit(i)
      var action = quote do: `plan`.routes[`index`].immediate
      when declared(CpsPoll):
        if actions.kind == nnkBracket and actions.len == patterns.len and
            actions[i].kind != nnkNilLit:
          action = actions[i]
      var branch = newStmtList()
      # selectorAction encodes a whole literal reply as (proc, code, bytes).
      # Its registered adapter handles previous owners and wrapped routes.
      let invariant = action.kind == nnkTupleConstr and action.len == 3 and
        action[0].kind == nnkSym and action[0].symKind == nskProc and
        action[1].kind == nnkIntLit and action[1].intVal >= 0 and
        action[2].kind in {nnkStrLit..nnkTripleStrLit}
      if invariant:
        let code = action[1]
        let bytes = action[2]
        let reset = bindSym"resetBorrowed"
        # selectorAction verified the whole handler and all its arguments.
        # Limit the extra literal retained in a binary for large static assets.
        var offer = newStmtList()
        if code.intVal > 0 and bytes.strVal.len <= 4096:
          let message = fixedResponse(code.intVal.int, bytes.strVal)
          let wire = newLit(message.wire)
          let prefix = newLit(message.headLen)
          offer.add quote do:
            if `fixed` != nil and not (`fixed`[].close or `fixed`[].http10 or `fixed`[].head):
              # A global immutable descriptor keeps the literal available
              # through a partial write on any worker.
              const encoded = `wire`
              let descriptor {.global.} = FixedHttp1Reply(bytes: view(encoded), headLen: `prefix`)
              `fixed`[].prepared = unsafeAddr descriptor
              return
        branch.add quote do:
          if `plan`.routes[`index`].bound == directAction:
            `offer`
            if not `reset`(`output`): system.reset(`output`)
            const text = `bytes`
            `output`.statusCode = `code`
            `output`.body = view(text)
            return
      if capture != nil: branch.add newLetStmt(params, capture)
      if invariant:
        branch.add quote do:
          pollStored(`plan`, `request`, `index`, `params`, `output`, `pending`)
          return
      else:
        # A factory may throw before it returns the callback. Inspect only
        # named procedures and let normal invocation resolve other expressions.
        var noThrow = newLit(false)
        if action.kind == nnkSym and action.symKind == nskProc:
          noThrow = quote do: typeof(`action`) is ReadyProc or typeof(`action`) is ReadyAction
        branch.add quote do:
          when `noThrow`:
            if `plan`.routes[`index`].bound != directAction:
              pollStored(`plan`, `request`, `index`, `params`, `output`, `pending`)
            elif not publishSelected(`output`, `action`(`request`, `params`, `plan`.emptyParams)):
              continuePassed(`plan`, `request`, `index` + 1, `output`, `pending`)
          else:
            var step: RouteStep
            let current = invokeSelected(`plan`, `request`, `index`, `params`,
                                         `plan`.emptyParams, step, `output`, nil, true, `action`, true)
            finishRoutes(`plan`, `request`, step, current, `output`, `pending`)
          return
      if suffix == nil:
        branch = newIfStmt((match, branch))
      else:
        let matched = branch
        branch = quote do:
          let `suffix` = `match`
          if `suffix`.len > 0:
            `matched`
      byMethod.mgetOrPut(pattern[0], newStmtList()).add branch

  # Prefix entries have exact methods. Keep registration order within
  # each verb, including explicit pass, then let the ordinary scan handle
  # implicit HEAD, OPTIONS, wildcards, optional captures and misses.
  var tests = newStmtList()
  if byMethod.len > 0:
    let selectVerb = newNimNode(nnkIfStmt)
    for meth, candidates in byMethod:
      let matches = newCall(bindSym"==", directVerb, newLit(meth))
      selectVerb.add nnkElifBranch.newTree(matches, candidates)
    tests.add selectVerb

  let choose = genSym(nskProc, "chooseRoute")
  let selector = if tests.len > 0: direct else: newNilLit()
  result = quote do:
    block:
      proc `choose`(`verb`: ByteView, `parts`: RequestParts,
                    `params`: var RouteParams,
                    `allowed`: ptr AllowedMethods): int {.nimcall.} =
        `code`
        return -1
      proc `direct`(`plan`: Router, `request`: HttpRequest, `output`: var HttpResponseBuilder,
                    `pending`: var CpsFuture[HttpResponseBuilder],
                    `fixed`: ptr Http1ReplyPolicy) {.closure, used.} =
        let `directVerb` = `request`.meth
        let `target` = `request`.path
        `tests`
        pollStored(`plan`, `request`, -1, `plan`.emptyParams, `output`, `pending`)
      withSelector(`router`, `choose`, `selector`)
