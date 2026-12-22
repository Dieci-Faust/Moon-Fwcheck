///|
/// A call shares the budget, channel and active path of its caller. Only
/// the matched branch changes between the exact and possible evaluations.
priv struct FlowCall {
  table_opt : Table?
  target : String
  rule : Rule
  proto : Protocol
  port : Int32
  visited : Array[String]
  budget : FlowEvalBudget
  reason : String
}

///|
fn FlowCall::evaluate(
  self : FlowCall,
  st : ChainFlowState,
  matched : ProbeFlow,
  split_hit : Bool,
) -> Unit {
  // Exact paths spend their steps first. This order also determines which
  // evidence survives when a box or explanation limit is reached.
  for possible in [false, true] {
    let branch = if possible { matched.possible } else { matched.exact }
    if branch.boxes.is_empty() {
      continue
    }
    let rule = self.rule
    let jump = rule.action is Jump(_)
    let sub = eval_named_chain_for_flow(
      self.table_opt,
      self.target,
      branch.boxes,
      self.proto,
      self.port,
      self.visited,
      rule.span,
      self.budget,
      is_jump=jump,
      entry_chain=st.entry_chain,
    )
    // A cached child has the same effect on its caller's scope as a fresh one.
    if sub.required_entry is Some(_) {
      st.required_entry = sub.required_entry
    }
    st.hit_cycle = st.hit_cycle || sub.hit_cycle
    st.aborted_by_budget = st.aborted_by_budget || sub.aborted_by_budget
    if !possible && !rule.has_unmodeled_match {
      merge_sub_accept_exact(
        st,
        sub,
        rule.has_explicit_dst_port,
        branch.reasons,
        branch.span,
        rule.span,
      )
      merge_exact_return(st, sub, branch, jump, rule.span)
      continue
    }
    let (reasons, span) = if rule.has_unmodeled_match {
      conditional_evidence(branch, possible, rule, self.reason)
    } else {
      (branch.reasons, branch.span)
    }
    if rule.has_unmodeled_match && !rule.has_explicit_dst_port {
      merge_sub_accept_opaque_unknown_dst(st, sub, reasons, span)
    } else {
      merge_sub_accept_may(
        st,
        sub,
        reasons,
        span,
        rule.has_explicit_dst_port,
        rule.span,
      )
    }
    if jump && rule.has_unmodeled_match {
      merge_opaque_jump(st, sub, branch, reasons, span, !possible && !split_hit)
    } else {
      merge_possible_return(st, sub, reasons, span, jump)
    }
  }
}

///|
/// Returning from JUMP resumes scanning. Complementary interface paths
/// can then cover the same region unconditionally, clearing their causes.
fn resume_exact(
  dst : FlowBranch[ProbeBox],
  boxes : Array[ProbeBox],
  reasons : Array[String],
  span : SourceSpan?,
) -> Bool {
  let (all, overflow) = append_probe_boxes(dst.boxes, boxes)
  dst.boxes = collapse_complementary_iface_boxes(all)
  if !has_conditional_iface_boxes(dst.boxes) {
    dst.reasons = []
    dst.span = None
  } else if has_conditional_iface_boxes(boxes) {
    dst.add_evidence(reasons, span)
  }
  overflow
}

///|
/// GOTO contributes directly to this chain's return. JUMP instead carries
/// the child's return evidence forward to the next rule.
fn merge_exact_return(
  st : ChainFlowState,
  sub : ChainFlowResult,
  edge : FlowBranch[ProbeBox],
  jump : Bool,
  call_span : SourceSpan,
) -> Unit {
  let dst = if jump { st.remaining } else { st.returned }
  let exact = sub.returned.exact
  let possible = sub.returned.possible
  let reasons = merge_flow_reasons(edge.reasons, exact.reasons)
  let span = merge_min_opt_span(edge.span, exact.span)
  let ov1 = if jump {
    resume_exact(dst.exact, exact.boxes, reasons, span)
  } else {
    let (all, overflow) = append_probe_boxes(dst.exact.boxes, exact.boxes)
    dst.exact.boxes = all
    if has_conditional_iface_boxes(exact.boxes) {
      dst.exact.add_evidence(reasons, span)
    }
    overflow
  }
  let (all, ov2) = append_probe_boxes(dst.possible.boxes, possible.boxes)
  dst.possible.boxes = all
  let poss_reasons = merge_flow_reasons(edge.reasons, possible.reasons)
  let poss_span = merge_min_opt_span(edge.span, possible.span)
  if ov1 || ov2 || sub.overflow_may_return {
    st.overflow_may_return = true
    let ov_reasons = if ov1 || ov2 {
      ["flow region limit (\{max_probe_boxes} per bucket) exceeded"]
    } else {
      []
    }
    let ev_reasons = if ov1 {
      merge_flow_reasons(ov_reasons, merge_flow_reasons(reasons, poss_reasons))
    } else {
      merge_flow_reasons(ov_reasons, poss_reasons)
    }
    let ev_span = if ov1 {
      merge_min_opt_span(Some(call_span), merge_min_opt_span(span, poss_span))
    } else if ov2 {
      merge_min_opt_span(Some(call_span), poss_span)
    } else {
      poss_span
    }
    st.returned.possible.add_evidence(ev_reasons, ev_span)
    if ov1 || ov2 {
      st.remaining.possible.add_evidence(
        merge_flow_reasons(ov_reasons, reasons),
        merge_min_opt_span(Some(call_span), span),
      )
    }
  }
  if !possible.boxes.is_empty() || sub.overflow_may_return {
    dst.possible.add_evidence(poss_reasons, poss_span)
  }
}

///|
/// An uncertain caller cannot promote a definite child return to certainty.
fn merge_possible_return(
  st : ChainFlowState,
  sub : ChainFlowResult,
  edge_reasons : Array[String],
  edge_span : SourceSpan?,
  jump : Bool,
) -> Unit {
  let dst = if jump { st.remaining.possible } else { st.returned.possible }
  let exact = sub.returned.exact
  let possible = sub.returned.possible
  let (first, ov1) = append_probe_boxes(dst.boxes, exact.boxes)
  let (all, ov2) = append_probe_boxes(first, possible.boxes)
  dst.boxes = all
  let reasons = merge_flow_reasons(
    edge_reasons,
    merge_flow_reasons(possible.reasons, exact.reasons),
  )
  let span = merge_min_opt_span(
    edge_span,
    merge_min_opt_span(possible.span, exact.span),
  )
  if ov1 || ov2 || sub.overflow_may_return {
    st.overflow_may_return = true
    if jump {
      st.returned.possible.add_evidence(reasons, span)
    }
  }
  if !exact.boxes.is_empty() ||
    !possible.boxes.is_empty() ||
    sub.overflow_may_return {
    dst.add_evidence(reasons, span)
  }
}

///|
/// An opaque predicate might skip the call entirely. Only an unsplit,
/// exact input that comes back in full can resume with certainty.
fn merge_opaque_jump(
  st : ChainFlowState,
  sub : ChainFlowResult,
  edge : FlowBranch[ProbeBox],
  reasons : Array[String],
  span : SourceSpan?,
  unsplit_exact : Bool,
) -> Unit {
  let possible = sub.returned.possible
  if unsplit_exact &&
    !sub.aborted_by_budget &&
    sub.returned.exact.boxes == edge.boxes &&
    possible.boxes.is_empty() &&
    !sub.overflow_may_return {
    if resume_exact(st.remaining.exact, edge.boxes, edge.reasons, edge.span) {
      st.overflow_may_return = true
      st.returned.possible.add_evidence(reasons, span)
      st.remaining.possible.add_evidence(reasons, span)
    }
  } else {
    let dst = st.remaining.possible
    let (all, overflow) = append_probe_boxes(dst.boxes, edge.boxes)
    dst.boxes = all
    let merged_reasons = merge_flow_reasons(reasons, possible.reasons)
    let merged_span = merge_min_opt_span(span, possible.span)
    if overflow || sub.overflow_may_return {
      st.overflow_may_return = true
      st.returned.possible.add_evidence(merged_reasons, merged_span)
    }
    dst.add_evidence(merged_reasons, merged_span)
  }
}
