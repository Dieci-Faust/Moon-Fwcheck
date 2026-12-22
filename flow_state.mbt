///|
/// Definite branches retain exact interface partitions. Possible branches
/// also include paths through unmodeled predicates. Keep each branch's
/// explanation and earliest source location with its own boxes.
priv struct FlowBranch[T] {
  mut boxes : Array[T]
  mut reasons : Array[String]
  mut span : SourceSpan?
}

///|
fn[T] FlowBranch::new(boxes : Array[T]) -> FlowBranch[T] {
  { boxes, reasons: [], span: None, }
}

///|
/// Used for both traffic still scanning a chain and traffic returning from it.
priv struct ProbeFlow {
  exact : FlowBranch[ProbeBox]
  possible : FlowBranch[ProbeBox]
}

///|
fn ProbeFlow::new(boxes : Array[ProbeBox]) -> ProbeFlow {
  { exact: FlowBranch::new(boxes), possible: FlowBranch::new([]), }
}

///|
/// Unknown destination scope cannot establish exposure of a named service.
/// Each AcceptedBox retains its own contributing spans and port provenance.
priv struct AcceptedFlow {
  exact : FlowBranch[AcceptedBox]
  possible : FlowBranch[AcceptedBox]
  mut unknown : Array[AcceptedBox]
  mut unknown_reasons : Array[String]
  mut overflow_explicit : Bool
  mut overflow_any : Bool
  mut overflow_unknown : Bool
}

///|
fn AcceptedFlow::new() -> AcceptedFlow {
  {
    exact: FlowBranch::new([]),
    possible: FlowBranch::new([]),
    unknown: [],
    unknown_reasons: [],
    overflow_explicit: false,
    overflow_any: false,
    overflow_unknown: false,
  }
}

///|
/// One mutable state per (chain, protocol, port) evaluation.
priv struct ChainFlowState {
  // The active chain can be a user chain even when a prefix is evaluated
  // independently of the call stack. Keep the original hook on the flow.
  entry_chain : String
  mut required_entry : String?
  mut remaining : ProbeFlow
  returned : ProbeFlow
  accepted : AcceptedFlow
  mut overflow_may_return : Bool
  mut aborted_by_budget : Bool
  mut hit_cycle : Bool
}

///|
fn new_chain_flow_state(
  incoming : Array[ProbeBox],
  entry_chain : String,
) -> ChainFlowState {
  {
    entry_chain,
    required_entry: None,
    remaining: ProbeFlow::new(copy_probe_boxes(incoming)),
    returned: ProbeFlow::new([]),
    accepted: AcceptedFlow::new(),
    overflow_may_return: false,
    aborted_by_budget: false,
    hit_cycle: false,
  }
}

///|
/// A finished evaluation transfers its branches to this result. Callers
/// only read them: a memoized result can serve several incoming edges.
priv struct ChainFlowResult {
  // None means no evaluated rule or child depended on the entry hook.
  required_entry : String?
  returned : ProbeFlow
  accepted : AcceptedFlow
  overflow_may_return : Bool
  aborted_by_budget : Bool
  hit_cycle : Bool
}

///|
fn empty_chain_flow_result() -> ChainFlowResult {
  {
    required_entry: None,
    returned: ProbeFlow::new([]),
    accepted: AcceptedFlow::new(),
    overflow_may_return: false,
    aborted_by_budget: false,
    hit_cycle: false,
  }
}

///|
/// Unified rule-order control-flow evaluator shared by built-in entry chains and nested
/// `JUMP`/`GOTO` subchains (P0-1, P1-1, P1-2, P1-3, P2-1).
///
/// Explicitly distinguishes natural end-of-chain fall-through, explicit `RETURN`/`GOTO`,
/// and early step-budget abortion so unscanned flow is never promoted into `returned.exact.boxes`.
fn eval_chain_for_flow(
  table_opt : Table?,
  chain : Chain,
  incoming : Array[ProbeBox],
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
  budget : FlowEvalBudget,
  entry_chain? : String,
) -> ChainFlowResult {
  let st = new_chain_flow_state(
    incoming,
    entry_chain.unwrap_or(visited.get(0).unwrap_or(chain.name)),
  )
  for rule in chain.rules {
    if st.remaining.exact.boxes.is_empty() &&
      st.remaining.possible.boxes.is_empty() {
      break
    }
    let executed = step_chain_flow_by_rule(
      table_opt,
      chain.name,
      st,
      rule,
      target_proto,
      port,
      visited,
      budget,
    )
    if !executed {
      // Early step-budget abort: `step_chain_flow_by_rule` already demoted unscanned `remaining.exact.boxes`
      // into `remaining.possible.boxes`; break immediately without letting unscanned flow enter `returned.exact.boxes`.
      break
    }
  }
  // Remaining `remaining.exact.boxes` only exists when all rules completed naturally without aborting.
  if !st.remaining.exact.boxes.is_empty() {
    let (next_ret_def, ov) = append_probe_boxes(
      st.returned.exact.boxes,
      st.remaining.exact.boxes,
    )
    st.returned.exact.boxes = next_ret_def
    if ov {
      st.overflow_may_return = true
      let ov_span = merge_min_opt_span(
        st.remaining.exact.span,
        Some(chain.span),
      )
      st.returned.possible.add_evidence(
        st.remaining.exact.reasons,
        st.remaining.exact.span,
      )
      st.returned.possible.add_evidence(
        ["flow region limit (\{max_probe_boxes} per bucket) exceeded"],
        ov_span,
      )
      st.remaining.possible.add_evidence(
        ["flow region limit (\{max_probe_boxes} per bucket) exceeded"],
        ov_span,
      )
    }
    if has_conditional_iface_boxes(st.remaining.exact.boxes) {
      st.returned.exact.reasons = merge_flow_reasons(
        st.returned.exact.reasons,
        st.remaining.exact.reasons,
      )
      st.returned.exact.span = merge_min_opt_span(
        st.returned.exact.span,
        st.remaining.exact.span,
      )
    }
  }
  if !st.remaining.possible.boxes.is_empty() {
    let (next_ret_may, ov) = append_probe_boxes(
      st.returned.possible.boxes,
      st.remaining.possible.boxes,
    )
    st.returned.possible.boxes = next_ret_may
    if ov {
      st.overflow_may_return = true
      let ov_span = merge_min_opt_span(
        st.remaining.possible.span,
        Some(chain.span),
      )
      st.returned.possible.add_evidence(
        ["flow region limit (\{max_probe_boxes} per bucket) exceeded"],
        ov_span,
      )
      st.remaining.possible.add_evidence(
        ["flow region limit (\{max_probe_boxes} per bucket) exceeded"],
        ov_span,
      )
    }
    st.returned.possible.reasons = merge_flow_reasons(
      st.returned.possible.reasons,
      st.remaining.possible.reasons,
    )
    st.returned.possible.span = merge_min_opt_span(
      st.returned.possible.span,
      st.remaining.possible.span,
    )
  }
  {
    required_entry: st.required_entry,
    returned: st.returned,
    accepted: st.accepted,
    overflow_may_return: st.overflow_may_return,
    aborted_by_budget: st.aborted_by_budget,
    hit_cycle: st.hit_cycle,
  }
}

///|
/// Demotes all unscanned `st.remaining.exact.boxes` flow into `st.remaining.possible.boxes` when the shared step budget is
/// exhausted before evaluating a rule, preserving already-proven `st.accepted.exact.boxes`/`st.returned.exact.boxes` (P0-1).
fn demote_remaining_on_budget_exhaustion(
  st : ChainFlowState,
  span : SourceSpan,
) -> Unit {
  let budget_reason = "flow evaluation step budget exceeded"
  st.aborted_by_budget = true
  st.overflow_may_return = true
  if !st.remaining.exact.boxes.is_empty() {
    let (moved, _) = append_probe_boxes(
      st.remaining.possible.boxes,
      st.remaining.exact.boxes,
    )
    st.remaining.possible.boxes = moved
    st.remaining.exact.boxes = []
    st.remaining.exact.reasons = []
    st.remaining.exact.span = None
  }
  st.remaining.possible.reasons = merge_flow_reasons(
    st.remaining.possible.reasons,
    [budget_reason],
  )
  st.remaining.possible.span = pick_min_span(st.remaining.possible.span, span)
  st.returned.possible.reasons = merge_flow_reasons(
    st.returned.possible.reasons,
    [budget_reason],
  )
  st.returned.possible.span = pick_min_span(st.returned.possible.span, span)
  st.accepted.possible.reasons = merge_flow_reasons(
    st.accepted.possible.reasons,
    [budget_reason],
  )
  st.accepted.possible.span = pick_min_span(st.accepted.possible.span, span)
}

///|
/// Looks up `target` in `table_opt` and evaluates it recursively with memoization (P2-1),
/// cycle protection, and shared step budget.
fn eval_named_chain_for_flow(
  table_opt : Table?,
  target : String,
  incoming : Array[ProbeBox],
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
  call_span : SourceSpan,
  budget : FlowEvalBudget,
  is_jump~ : Bool = true,
  entry_chain? : String,
) -> ChainFlowResult {
  if incoming.is_empty() {
    return empty_chain_flow_result()
  }
  guard table_opt is Some(table) else {
    return uncertain_target_flow(incoming, call_span, target)
  }
  if is_builtin_chain_in_table(table.name, target) {
    return uncertain_target_flow(
      incoming,
      call_span,
      "invalid target '\{target}' (built-in chain)",
    )
  }
  if contains_string(visited, target) {
    return {
      ..uncertain_target_flow(incoming, call_span, target),
      hit_cycle: true,
    }
  }
  guard budget.call_targets(table).get(target) is Some(idx) else {
    if is_jump && is_verdict_capable_extension(target) {
      return uncertain_verdict_extension_flow(incoming, call_span, target)
    }
    return uncertain_target_flow(incoming, call_span, target)
  }
  let sub_chain = table.chains[idx]
  let entry_chain = entry_chain.unwrap_or(visited.get(0).unwrap_or(""))
  if budget.lookup(target, target_proto, port, incoming, entry_chain)
    is Some(result) {
    return result
  }
  // A cached summary costs no stack. Never cache a truncated traversal.
  if visited.length() >= max_flow_depth {
    if budget.depth_limit_span is None {
      budget.depth_limit_span = Some(call_span)
    }
    return {
      ..uncertain_target_flow(
        incoming, call_span, "flow evaluation depth limit",
      ),
      aborted_by_budget: true,
    }
  }
  let next_visited : Array[String] = []
  for seen in visited {
    next_visited.push(seen)
  }
  next_visited.push(target)
  let res = eval_chain_for_flow(
    table_opt,
    sub_chain,
    incoming,
    target_proto,
    port,
    next_visited,
    budget,
    entry_chain~,
  )
  budget.remember(target, target_proto, port, incoming, res)
  res
}

///|
fn is_verdict_capable_extension(target : String) -> Bool {
  target is ("NFQUEUE" | "QUEUE" | "SYNPROXY" | "CLUSTERIP")
}

///|
/// Verdict-capable extensions (e.g. NFQUEUE/QUEUE/SYNPROXY) may either accept
/// traffic or continue matching, so treat them conservatively on both branches.
fn uncertain_verdict_extension_flow(
  incoming : Array[ProbeBox],
  call_span : SourceSpan,
  target : String,
) -> ChainFlowResult {
  let reason = "unmodeled target '\{target}'"
  {
    ..uncertain_target_flow(incoming, call_span, reason),
    accepted: {
      exact: FlowBranch::new([]),
      possible: FlowBranch::new([]),
      unknown: make_accepted_boxes(incoming, false, call_span),
      unknown_reasons: [reason],
      overflow_explicit: false,
      overflow_any: false,
      overflow_unknown: false,
    },
  }
}

///|
/// An unresolved target cannot prove acceptance, denial or certain return.
fn uncertain_target_flow(
  incoming : Array[ProbeBox],
  call_span : SourceSpan,
  reason : String,
) -> ChainFlowResult {
  {
    ..empty_chain_flow_result(),
    returned: {
      exact: FlowBranch::new([]),
      possible: {
        boxes: copy_probe_boxes(incoming),
        reasons: [reason],
        span: Some(call_span),
      },
    },
  }
}
