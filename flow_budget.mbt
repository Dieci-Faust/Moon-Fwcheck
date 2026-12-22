///|
/// Memoized subchain summary keyed by target, channel, incoming boxes and,
/// only for hook-dependent summaries, the original entry chain.
/// Each `ProbeBox` in `incoming` already carries its exact `ifaces` constraints.
priv struct SubchainMemoEntry {
  target : String
  proto : Protocol
  port : Int32
  incoming : Array[ProbeBox]
  result : ChainFlowResult
}

///|
/// Shared work-budget, memoization, and candidate-comparison metrics for table analysis (P2-1).
priv struct FlowEvalBudget {
  adaptive : Bool
  mut switched_axes : Bool
  step_budget : Int32
  mut steps_used : Int32
  mut cache_hits : Int32
  mut occlusion_candidate_visits : Int32
  mut occlusion_comparisons : Int32
  mut overlap_comparisons : Int32
  mut overlap_reports : Int32
  mut overlap_truncated : Bool
  mut depth_limit_span : SourceSpan?
  mut budget_exhausted : Bool
  mut target_indices : Map[String, Int32]?
  memo : Array[SubchainMemoEntry]
}

///|
/// Minimum shared recursive rule-step budget for control-flow evaluation across a table (P2-1).
let min_flow_step_budget : Int32 = 4096

///|
/// A linear step budget alone cannot bound the call stack of a long chain.
let max_flow_depth : Int32 = 64

///|
/// Maximum memoized subchain summaries retained per table analysis pass (P2-1).
let max_flow_memo_entries : Int32 = 512

///|
/// Per-path explanation budget. Each opaque rule contributes a distinct
/// source line even when all of its options are identical.
let max_flow_reasons : Int32 = 64

///|
let omitted_flow_reasons : String = "... additional flow reasons omitted"

///|
/// Maximum disjoint abstract probe boxes tracked per bucket during control-flow evaluation
/// before degrading conservatively to `FW008`.
let max_probe_boxes : Int32 = 32

///|
let flow_region_limit_reason : String = "flow region limit (\{max_probe_boxes} per bucket) exceeded"

///|
/// Adds a non-negative delta to a diagnostic budget counter, saturating at
/// `Int32` max instead of wrapping on very large rule sets.
fn saturating_add_counter(current : Int32, delta : Int32) -> Int32 {
  if delta <= 0 {
    current
  } else if current > 2147483647 - delta {
    2147483647
  } else {
    current + delta
  }
}

///|
/// Creates a fresh `FlowEvalBudget` capped at `step_budget` recursive rule steps.
fn new_flow_eval_budget(
  step_budget : Int32,
  adaptive~ : Bool = true,
) -> FlowEvalBudget {
  {
    adaptive,
    switched_axes: false,
    step_budget,
    steps_used: 0,
    cache_hits: 0,
    occlusion_candidate_visits: 0,
    occlusion_comparisons: 0,
    overlap_comparisons: 0,
    overlap_reports: 0,
    overlap_truncated: false,
    depth_limit_span: None,
    budget_exhausted: false,
    target_indices: None,
    memo: [],
  }
}

///|
/// Multiply a non-negative count by a positive scaling factor without wrapping.
fn scaled_budget(count : Int32, scale : Int32, floor : Int32) -> Int32 {
  if count > 2147483647 / scale {
    return 2147483647
  }
  let scaled = count * scale
  if scaled > floor {
    scaled
  } else {
    floor
  }
}

///|
/// Computes the default shared control-flow step budget for `table`.
fn default_table_step_budget(table : Table) -> Int32 {
  let mut rule_count = 0
  for chain in table.chains {
    rule_count = saturating_add_counter(rule_count, chain.rules.length())
  }
  scaled_budget(rule_count, 32, min_flow_step_budget)
}

///|
/// Build the callable chain index once for this table. Excluding built-in
/// targets here keeps propagation, downstream truncation and recursive flow
/// evaluation consistent with topology and packet tracing.
fn FlowEvalBudget::call_targets(
  self : FlowEvalBudget,
  table : Table,
) -> Map[String, Int32] {
  if self.target_indices is Some(index) {
    return index
  }
  let index : Map[String, Int32] = Map([])
  for i, chain in table.chains {
    if !is_builtin_chain_in_table(table.name, chain.name) {
      index[chain.name] = i
    }
  }
  self.target_indices = Some(index)
  index
}

///|
/// All entry hooks and recursive calls share this table's budget. Charge even
/// skipped rules, but never charge a memo hit or an empty incoming region.
fn FlowEvalBudget::take_step(self : FlowEvalBudget) -> Bool {
  if self.steps_used >= self.step_budget {
    self.budget_exhausted = true
    return false
  }
  self.steps_used += 1
  true
}

///|
/// Check the cache after rejecting invalid and cyclic edges, before charging depth.
fn FlowEvalBudget::lookup(
  self : FlowEvalBudget,
  target : String,
  target_proto : Protocol,
  port : Int32,
  incoming : Array[ProbeBox],
  entry_chain : String,
) -> ChainFlowResult? {
  for entry in self.memo {
    if entry.target == target &&
      entry.proto == target_proto &&
      entry.port == port &&
      (
        entry.result.required_entry is None ||
        entry.result.required_entry == Some(entry_chain)
      ) &&
      entry.incoming == incoming {
      self.cache_hits = saturating_add_counter(self.cache_hits, 1)
      return Some(entry.result)
    }
  }
  None
}

///|
/// Only complete, acyclic summaries are safe for other callers of this table.
fn FlowEvalBudget::remember(
  self : FlowEvalBudget,
  target : String,
  target_proto : Protocol,
  port : Int32,
  incoming : Array[ProbeBox],
  res : ChainFlowResult,
) -> Unit {
  if !res.hit_cycle &&
    !res.aborted_by_budget &&
    !self.budget_exhausted &&
    self.memo.length() < max_flow_memo_entries {
    self.memo.push({
      target,
      proto: target_proto,
      port,
      incoming: copy_probe_boxes(incoming),
      result: res,
    })
  }
}

///|
fn FlowEvalBudget::needs_counter_notice(
  self : FlowEvalBudget,
  diagnostics : Array[Diagnostic],
) -> Bool {
  self.budget_exhausted &&
  !diagnostics.any(d => {
    d.code == "FW008" && d.message.contains("flow evaluation step budget")
  })
}

///|
fn FlowEvalBudget::counter_notice(
  budget : FlowEvalBudget,
  table : Table,
  anchor : Chain,
) -> Diagnostic {
  {
    code: "FW008",
    severity: Info,
    table: table.name,
    chain: anchor.name,
    line: anchor.span.line,
    span: anchor.span,
    related_line: None,
    related_span: None,
    message: "flow evaluation step budget (\{budget.steps_used}/\{budget.step_budget} steps, cache_hits=\{budget.cache_hits}, candidate_visits=\{budget.occlusion_candidate_visits}, occlusion_cmp=\{budget.occlusion_comparisons}, overlap_cmp=\{budget.overlap_comparisons}) exceeded in table '\{table.name}'; remaining control-flow paths were truncated and require manual review",
  }
}

///|
fn FlowEvalBudget::append_depth_notice(
  budget : FlowEvalBudget,
  table : Table,
  diagnostics : Array[Diagnostic],
) -> Unit {
  if budget.depth_limit_span is Some(span) {
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table.name,
      chain: "",
      line: span.line,
      span,
      related_line: None,
      related_span: None,
      message: "flow evaluation depth limit (\{max_flow_depth} active chains) exceeded in table '\{table.name}'. Review truncated call paths manually.",
    })
  }
}
