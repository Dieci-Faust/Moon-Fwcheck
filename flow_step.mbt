///|
/// Merge into the caller only. An incoming array may be shared by cached results.
fn[T] FlowBranch::add_evidence(
  self : FlowBranch[T],
  reasons : Array[String],
  span : SourceSpan?,
) -> Unit {
  self.reasons = merge_flow_reasons(self.reasons, reasons)
  self.span = merge_min_opt_span(self.span, span)
}

///|
/// A rule cause keeps the recorded location when two spans share a line.
fn[T] FlowBranch::note_rule(
  self : FlowBranch[T],
  reasons : Array[String],
  span : SourceSpan,
) -> Unit {
  self.reasons = merge_flow_reasons(self.reasons, reasons)
  self.span = pick_min_span(self.span, span)
}

///|
/// Each retained interface split gets this rule's evidence. An exact
/// unconditional region no longer depends on earlier interface tests.
fn split_branch(
  st : ChainFlowState,
  previous : FlowBranch[ProbeBox],
  whole : Array[ProbeBox],
  split : Array[ProbeBox],
  exact~ : Bool,
  reason : String,
  span : SourceSpan,
) -> FlowBranch[ProbeBox] {
  let (boxes, overflow) = append_probe_boxes(whole, split)
  if overflow {
    st.overflow_may_return = true
    let ov_reason = "flow region limit (\{max_probe_boxes} per bucket) exceeded"
    st.returned.possible.note_rule([reason, ov_reason], span)
    st.remaining.possible.note_rule([reason, ov_reason], span)
  }
  let keep_evidence = if exact {
    has_conditional_iface_boxes(whole)
  } else {
    !boxes.is_empty()
  }
  let branch : FlowBranch[ProbeBox] = if keep_evidence {
    { ..previous, boxes, }
  } else {
    FlowBranch::new(boxes)
  }
  if !split.is_empty() && (exact || !boxes.is_empty()) {
    branch.note_rule([reason], span)
  }
  branch
}

///|
fn note_split_overflow(
  st : ChainFlowState,
  rule : Rule,
  reason : String,
) -> Unit {
  st.overflow_may_return = true
  st.returned.possible.note_rule([reason], rule.span)
  st.remaining.possible.note_rule([reason], rule.span)
  if rule.action != Accept {
    return
  }
  if rule.has_unmodeled_match && !rule.has_explicit_dst_port {
    st.accepted.overflow_unknown = true
    st.accepted.unknown_reasons = merge_flow_reasons(
      st.accepted.unknown_reasons,
      [reason],
    )
  } else {
    st.accepted.note_overflow(rule.has_explicit_dst_port)
    st.accepted.possible.note_rule([reason], rule.span)
  }
}

///|
/// A packet that matches the modeled fields can still skip an opaque
/// condition. For JUMP, `merge_opaque_jump` decides whether the path can
/// stay exact and accounts for any resulting overflow with provenance.
fn include_opaque_skip(
  st : ChainFlowState,
  matched : ProbeFlow,
  skipped : ProbeFlow,
  rule : Rule,
  reason : String,
) -> Unit {
  if !(rule.action is Jump(_)) {
    let (first, ov1) = append_probe_boxes(
      skipped.possible.boxes,
      matched.exact.boxes,
    )
    let (all, ov2) = append_probe_boxes(first, matched.possible.boxes)
    if ov1 || ov2 {
      st.overflow_may_return = true
      st.returned.possible.add_evidence(
        st.remaining.possible.reasons,
        st.remaining.possible.span,
      )
      st.returned.possible.add_evidence(
        matched.exact.reasons,
        matched.exact.span,
      )
      st.returned.possible.add_evidence([reason], Some(rule.span))
    }
    skipped.possible.boxes = all
    skipped.possible.add_evidence(
      st.remaining.possible.reasons,
      st.remaining.possible.span,
    )
    skipped.possible.add_evidence(matched.exact.reasons, matched.exact.span)
    skipped.possible.add_evidence([reason], Some(rule.span))
  }
}

///|
/// Charge once per visited rule. The only false result is a step limit
/// reached before evaluation, when even the unscanned suffix is uncertain.
fn step_chain_flow_by_rule(
  table_opt : Table?,
  chain_name : String,
  st : ChainFlowState,
  rule : Rule,
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
  budget : FlowEvalBudget,
) -> Bool {
  let incoming = st.remaining
  if incoming.exact.boxes.is_empty() && incoming.possible.boxes.is_empty() {
    return true
  }
  if !budget.take_step() {
    demote_remaining_on_budget_exhaustion(st, rule.span)
    return false
  }
  if rule.action is (Log | Count) ||
    !rule_can_match_probe_l4(rule, target_proto, port) {
    return true
  }
  let entry_chain = st.entry_chain
  // Record the dependency before rejecting a rule. A wildcard that cannot
  // match at INPUT may be unconditional at FORWARD (and vice versa).
  if rule.out_iface == Some("+") {
    st.required_entry = Some(entry_chain)
  }
  if classify_rule_iface_gate(rule, entry_chain~) is LoopbackOnly {
    return true
  }
  let reason = describe_conditional_rule(chain_name, rule)
  let (hit, split_hit, miss, split_miss, ov1) = split_probe_boxes_full(
    incoming.exact.boxes,
    rule,
    entry_chain~,
  )
  let (maybe, split_maybe, rest, split_rest, ov2) = split_probe_boxes_full(
    incoming.possible.boxes,
    rule,
    entry_chain~,
  )
  if ov1 || ov2 {
    note_split_overflow(st, rule, reason)
  }
  if hit.is_empty() &&
    split_hit.is_empty() &&
    maybe.is_empty() &&
    split_maybe.is_empty() {
    return true
  }
  let matched : ProbeFlow = {
    exact: split_branch(
      st,
      incoming.exact,
      hit,
      split_hit,
      exact=true,
      reason,
      rule.span,
    ),
    possible: split_branch(
      st,
      incoming.possible,
      maybe,
      split_maybe,
      exact=false,
      reason,
      rule.span,
    ),
  }
  let skipped : ProbeFlow = {
    exact: split_branch(
      st,
      incoming.exact,
      miss,
      split_miss,
      exact=true,
      reason,
      rule.span,
    ),
    possible: split_branch(
      st,
      incoming.possible,
      rest,
      split_rest,
      exact=false,
      reason,
      rule.span,
    ),
  }
  if rule.has_unmodeled_match {
    include_opaque_skip(st, matched, skipped, rule, reason)
  }
  st.remaining = skipped
  match rule.action {
    Accept => accept_matched(st.accepted, matched, rule, reason)
    Return => return_matched(st, matched, rule, reason)
    Jump(target) | Goto(target) => {
      let call : FlowCall = {
        table_opt,
        target,
        rule,
        proto: target_proto,
        port,
        visited,
        budget,
        reason,
      }
      call.evaluate(st, matched, !split_hit.is_empty())
    }
    Drop | Reject | Log | Count => ()
  }
  true
}

///|
fn AcceptedFlow::note_overflow(self : AcceptedFlow, explicit : Bool) -> Unit {
  if explicit {
    self.overflow_explicit = true
  } else {
    self.overflow_any = true
  }
}

///|
/// The first conditional rule supplies the source of uncertainty for
/// previously exact paths. Already uncertain paths retain earlier locations.
fn conditional_evidence(
  matched : FlowBranch[ProbeBox],
  prior_possible : Bool,
  rule : Rule,
  reason : String,
) -> (Array[String], SourceSpan?) {
  let span = if prior_possible {
    pick_min_span(matched.span, rule.span)
  } else {
    Some(rule.span)
  }
  (merge_flow_reasons(matched.reasons, [reason]), span)
}

///|
/// ACCEPT and RETURN use the same source evidence for each matched path.
fn[T] FlowBranch::record_match(
  dst : FlowBranch[T],
  branch : FlowBranch[ProbeBox],
  possible : Bool,
  rule : Rule,
  reason : String,
) -> Unit {
  if rule.has_unmodeled_match {
    let (reasons, span) = conditional_evidence(branch, possible, rule, reason)
    if possible {
      dst.add_evidence(reasons, span)
    } else {
      dst.note_rule(reasons, rule.span)
    }
  } else if possible || has_conditional_iface_boxes(branch.boxes) {
    dst.add_evidence(branch.reasons, branch.span)
  }
}

///|
fn accept_matched(
  accepted : AcceptedFlow,
  matched : ProbeFlow,
  rule : Rule,
  reason : String,
) -> Unit {
  if rule.has_unmodeled_match && !rule.has_explicit_dst_port {
    let (boxes, ov1) = append_probe_boxes(
      matched.exact.boxes,
      matched.possible.boxes,
    )
    let entries = make_accepted_boxes(boxes, false, rule.span)
    let (all, ov2_exp, ov2_any) = append_accepted_boxes(
      accepted.unknown,
      entries,
    )
    accepted.unknown = all
    if ov1 || ov2_exp || ov2_any {
      accepted.overflow_unknown = true
    }
    accepted.unknown_reasons = merge_flow_reasons(
      accepted.unknown_reasons,
      merge_flow_reasons(
        [reason],
        merge_flow_reasons(matched.exact.reasons, matched.possible.reasons),
      ),
    )
    return
  }
  for possible in [false, true] {
    let branch = if possible { matched.possible } else { matched.exact }
    if branch.boxes.is_empty() {
      continue
    }
    let dst = if possible || rule.has_unmodeled_match {
      accepted.possible
    } else {
      accepted.exact
    }
    let entries = make_accepted_boxes(
      branch.boxes,
      rule.has_explicit_dst_port,
      rule.span,
    )
    let (all, ov_exp, ov_any) = append_accepted_boxes(dst.boxes, entries)
    dst.boxes = all
    if ov_exp || ov_any {
      accepted.note_overflow(rule.has_explicit_dst_port)
      if !possible && !rule.has_unmodeled_match {
        accepted.possible.note_rule(
          ["flow region limit (\{max_probe_boxes} per bucket) exceeded"],
          rule.span,
        )
      }
    }
    dst.record_match(branch, possible, rule, reason)
  }
}

///|
fn return_matched(
  st : ChainFlowState,
  matched : ProbeFlow,
  rule : Rule,
  reason : String,
) -> Unit {
  for possible in [false, true] {
    let branch = if possible { matched.possible } else { matched.exact }
    if branch.boxes.is_empty() {
      continue
    }
    let uncertain = possible || rule.has_unmodeled_match
    let dst = if uncertain { st.returned.possible } else { st.returned.exact }
    let (all, overflow) = append_probe_boxes(dst.boxes, branch.boxes)
    dst.boxes = all
    if overflow {
      st.overflow_may_return = true
      let ov_reason = "flow region limit (\{max_probe_boxes} per bucket) exceeded"
      if !uncertain {
        st.returned.possible.note_rule([reason, ov_reason], rule.span)
      }
      st.remaining.possible.note_rule([reason, ov_reason], rule.span)
    }
    dst.record_match(branch, possible, rule, reason)
  }
}
