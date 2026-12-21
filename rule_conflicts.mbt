///|
/// Pairwise partial overlaps can produce quadratic output. Bound FW003
/// independently from flow evaluation so the rest of the audit can finish.
let max_overlap_reports : Int32 = 4096

///|
/// `FW003` only compares allow against deny, so overlap candidates are indexed
/// by verdict polarity and each query reads only the opposite side.
priv struct OverlapRuleIndex {
  allow : RuleCandidateIndex
  deny : RuleCandidateIndex
}

///|
/// Creates an empty pair of polarity-separated overlap indexes.
fn new_overlap_rule_index(axes : CandidateAxes) -> OverlapRuleIndex {
  {
    allow: new_rule_candidate_index(axes~),
    deny: new_rule_candidate_index(axes~),
  }
}

///|
/// Returns `true` for allow verdicts (`ACCEPT`) and `false` for deny verdicts (`DROP`/`REJECT`).
fn is_allow_action(action : PolicyAction) -> Bool {
  match action {
    Accept => true
    _ => false
  }
}

///|
/// Returns `true` if any of the 5-tuple match predicates on `rule` is negated with `!`.
fn has_tuple_negation(rule : Rule) -> Bool {
  rule.negate_src_ip ||
  rule.negate_dst_ip ||
  rule.negate_proto ||
  rule.negate_src_port ||
  rule.negate_dst_port
}

///|
/// Record axis changes for the table's budget-exhaustion replay. An earlier
/// chain's choice must survive subsequent chains that use the default axes.
fn FlowEvalBudget::candidate_axes(
  self : FlowEvalBudget,
  rules : Array[Rule],
) -> CandidateAxes {
  if !self.adaptive {
    return default_axes
  }
  let axes = choose_candidate_axes(rules)
  if axes.source_ports || axes.destination_ip {
    self.switched_axes = true
  }
  axes
}

///|
/// Collect on one port axis, then check the other before full containment.
fn collect_cover_candidates_from_index(
  index : RuleCandidateIndex,
  cur : Rule,
  rules : Array[Rule],
  budget : FlowEvalBudget,
) -> Array[Int32] {
  let raw = raw_cover_candidates(index, cur)
  budget.occlusion_candidate_visits = saturating_add_counter(
    budget.occlusion_candidate_visits,
    raw.length(),
  )
  let out : Array[Int32] = []
  for i in raw {
    if rules[i].match_space.src_port.contains(cur.match_space.src_port) &&
      (
        !index.axes.source_ports ||
        rules[i].match_space.dst_port.contains(cur.match_space.dst_port)
      ) {
      out.push(i)
    }
  }
  out
}

///|
/// Precomputes context-independent static rule occlusion (`earliest_cover[j]`) ONCE for `chain`
/// using the protocol/port/IP candidate index; records raw candidate visits and exact
/// comparisons in `budget` (P2-1).
fn compute_chain_occlusion(
  chain : Chain,
  budget : FlowEvalBudget,
) -> Array[Int32?] {
  let rules = chain.rules
  let result : Array[Int32?] = []
  let index = new_rule_candidate_index(axes=budget.candidate_axes(rules))
  for j in 0..<rules.length() {
    let cur = rules[j]
    let mut earliest_cover : Int32? = None
    if !has_tuple_negation(cur) {
      let candidates = collect_cover_candidates_from_index(
        index, cur, rules, budget,
      )
      // Bucket order is unrelated to execution order, especially after -I.
      for i in candidates {
        budget.occlusion_comparisons = saturating_add_counter(
          budget.occlusion_comparisons,
          1,
        )
        if rules[i].covers_match(cur) {
          match earliest_cover {
            None => earliest_cover = Some(i)
            Some(best) => if i < best { earliest_cover = Some(i) }
          }
        }
      }
    }
    result.push(earliest_cover)
    if earliest_cover is None &&
      cur.action.terminates_current_chain() &&
      cur.is_exact_match_space() {
      insert_rule_into_candidate_index(index, cur, j)
    }
  }
  result
}

///|
/// Precomputes context-independent rule occlusion once for every chain in `table` (P2-1).
fn compute_table_occlusion(
  table : Table,
  budget : FlowEvalBudget,
) -> Array[Array[Int32?]] {
  let out : Array[Array[Int32?]] = []
  for chain in table.chains {
    out.push(compute_chain_occlusion(chain, budget))
  }
  out
}

///|
/// Anchor both the primary and related locations to the original source rules.
fn rule_pair_diagnostic(
  code : String,
  severity : Severity,
  table : String,
  chain : String,
  cur : Rule,
  prev : Rule,
  message : String,
) -> Diagnostic {
  {
    code,
    severity,
    table,
    chain,
    line: cur.line,
    span: cur.span,
    related_line: Some(prev.line),
    related_span: Some(prev.span),
    message,
  }
}

///|
fn occlusion_diagnostic(
  table : String,
  chain : String,
  cur : Rule,
  prev : Rule,
) -> Diagnostic {
  if prev.action == cur.action {
    rule_pair_diagnostic(
      "FW002",
      Warning,
      table,
      chain,
      cur,
      prev,
      "redundant rule (\{cur.action.to_string()}) is completely covered by earlier rule at line \{prev.line} (\{prev.action.to_string()})",
    )
  } else {
    rule_pair_diagnostic(
      "FW001",
      Error,
      table,
      chain,
      cur,
      prev,
      "shadowed rule (\{cur.action.to_string()}) is completely occluded by earlier rule at line \{prev.line} (\{prev.action.to_string()})",
    )
  }
}

///|
/// Only live, exact terminal verdicts participate. A chain's FW003 index is
/// local, but the limit and first omitted pair are shared across the table.
fn OverlapRuleIndex::report_conflicts(
  self : OverlapRuleIndex,
  table : String,
  chain : Chain,
  cur : Rule,
  budget : FlowEvalBudget,
  diagnostics : Array[Diagnostic],
) -> Unit {
  if budget.overlap_truncated ||
    !cur.action.is_terminal_verdict() ||
    !cur.is_exact_match_space() {
    return
  }
  let opposite = if is_allow_action(cur.action) {
    self.deny
  } else {
    self.allow
  }
  let candidates = collect_overlap_candidates_from_index(opposite, cur)
  // Sort the deduplicated rule indices, never physical source line numbers.
  candidates.sort()
  for i in candidates {
    let prev = chain.rules[i]
    budget.overlap_comparisons = saturating_add_counter(
      budget.overlap_comparisons,
      1,
    )
    if prev.action.is_terminal_verdict() &&
      is_allow_action(prev.action) != is_allow_action(cur.action) &&
      prev.overlaps_match(cur) &&
      !prev.covers_match(cur) &&
      !cur.covers_match(prev) {
      if budget.overlap_reports >= max_overlap_reports {
        budget.overlap_truncated = true
        diagnostics.push(
          rule_pair_diagnostic(
            "FW008",
            Info,
            table,
            chain.name,
            cur,
            prev,
            "FW003 report limit (\{max_overlap_reports}) reached. Further conflicting pairs in this analysis were omitted. Review remaining rules manually.",
          ),
        )
        break
      }
      budget.overlap_reports += 1
      diagnostics.push(
        rule_pair_diagnostic(
          "FW003",
          Warning,
          table,
          chain.name,
          cur,
          prev,
          "conflicting partial overlap with earlier rule at line \{prev.line} (\{prev.action.to_string()} vs \{cur.action.to_string()})",
        ),
      )
    }
  }
}

///|
fn OverlapRuleIndex::insert_live(
  self : OverlapRuleIndex,
  cur : Rule,
  j : Int32,
  budget : FlowEvalBudget,
) -> Unit {
  if !budget.overlap_truncated &&
    cur.action.is_terminal_verdict() &&
    cur.is_exact_match_space() {
    let index = if is_allow_action(cur.action) { self.allow } else { self.deny }
    insert_rule_into_candidate_index(index, cur, j)
  }
}
