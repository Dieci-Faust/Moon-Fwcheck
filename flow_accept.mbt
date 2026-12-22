///|
/// Append in execution order and charge discarded entries to their own
/// destination scope. A port on the call edge can supply that scope.
fn AcceptedFlow::append_known(
  self : AcceptedFlow,
  dst : FlowBranch[AcceptedBox],
  boxes : Array[AcceptedBox],
  promote_explicit : Bool,
) -> Bool {
  if boxes.is_empty() {
    return false
  }
  let entries = if promote_explicit {
    mark_accepted_explicit(boxes)
  } else {
    boxes
  }
  let (all, explicit, any) = append_accepted_boxes(dst.boxes, entries)
  dst.boxes = all
  self.overflow_explicit = self.overflow_explicit || explicit
  self.overflow_any = self.overflow_any || any
  explicit || any
}

///|
/// An uncertain call demotes even definite child accepts. Combine possible
/// evidence first to preserve the original tie and truncation order.
fn AcceptedFlow::add_conditional_evidence(
  self : AcceptedFlow,
  child : AcceptedFlow,
  reasons : Array[String],
  span : SourceSpan?,
) -> Unit {
  self.possible.add_evidence(
    merge_flow_reasons(
      reasons,
      merge_flow_reasons(child.possible.reasons, child.exact.reasons),
    ),
    merge_min_opt_span(
      span,
      merge_min_opt_span(child.possible.span, child.exact.span),
    ),
  )
}

///|
/// Keep exact and possible traffic separate on a definite edge. On an
/// uncertain edge, route both to possible, still appending exact first.
fn merge_sub_accept(
  st : ChainFlowState,
  sub : ChainFlowResult,
  rule : Rule,
  reasons : Array[String],
  span : SourceSpan?,
  conditional~ : Bool,
) -> Unit {
  let dst = st.accepted
  let exact = sub.accepted.exact
  let possible = sub.accepted.possible
  let promote_explicit = rule.has_explicit_dst_port
  if conditional {
    ignore(dst.append_known(dst.possible, exact.boxes, promote_explicit))
  } else {
    if dst.append_known(dst.exact, exact.boxes, promote_explicit) {
      dst.possible.note_rule([flow_region_limit_reason], rule.span)
    }
    if has_conditional_iface_accepted(exact.boxes) {
      dst.exact.add_evidence(
        merge_flow_reasons(reasons, exact.reasons),
        merge_min_opt_span(span, exact.span),
      )
    }
  }
  ignore(dst.append_known(dst.possible, possible.boxes, promote_explicit))
  if sub.accepted.overflow_explicit ||
    (promote_explicit && sub.accepted.overflow_any) {
    dst.overflow_explicit = true
  }
  if !promote_explicit && sub.accepted.overflow_any {
    dst.overflow_any = true
  }
  let has_possible = !possible.boxes.is_empty() ||
    sub.accepted.overflow_explicit ||
    sub.accepted.overflow_any
  if conditional && (has_possible || !exact.boxes.is_empty()) {
    dst.add_conditional_evidence(sub.accepted, reasons, span)
  } else if has_possible {
    dst.possible.add_evidence(
      merge_flow_reasons(reasons, possible.reasons),
      merge_min_opt_span(span, possible.span),
    )
  }
  merge_sub_accept_unknown(st, sub, promote_explicit, reasons, span, rule.span)
}

///|
/// An explicitly port-scoped call was evaluated only for ports allowed by its
/// predicate. It supplies port provenance to uncertain accepts on the way back,
/// leaving the memoized subchain result independent of its callers.
fn merge_sub_accept_unknown(
  st : ChainFlowState,
  sub : ChainFlowResult,
  explicit_dst : Bool,
  edge_reasons : Array[String],
  edge_span : SourceSpan?,
  call_span : SourceSpan,
) -> Unit {
  if sub.accepted.unknown.is_empty() && !sub.accepted.overflow_unknown {
    return
  }
  let reasons = merge_flow_reasons(edge_reasons, sub.accepted.unknown_reasons)
  if explicit_dst {
    let entries = mark_accepted_explicit(sub.accepted.unknown)
    let (next, ov_exp, ov_any) = append_accepted_boxes(
      st.accepted.possible.boxes,
      entries,
    )
    st.accepted.possible.boxes = next
    let overflow = ov_exp || ov_any || sub.accepted.overflow_unknown
    st.accepted.overflow_explicit = st.accepted.overflow_explicit || overflow
    let span = if overflow {
      merge_min_opt_span(edge_span, Some(call_span))
    } else {
      edge_span
    }
    st.accepted.possible.add_evidence(reasons, span)
  } else {
    let (next, ov_exp, ov_any) = append_accepted_boxes(
      st.accepted.unknown,
      sub.accepted.unknown,
    )
    st.accepted.unknown = next
    st.accepted.overflow_unknown = st.accepted.overflow_unknown ||
      ov_exp ||
      ov_any ||
      sub.accepted.overflow_unknown
    st.accepted.unknown_reasons = merge_flow_reasons(
      st.accepted.unknown_reasons,
      reasons,
    )
  }
}

///|
/// Merges accepted flows from a subchain reached via an opaque call edge that does NOT explicitly
/// constrain destination ports (`rule.has_unmodeled_match && !rule.has_explicit_dst_port`, P1-1):
/// - Subchain accepts WITH `explicit_dst == true` are preserved into `st.accepted.possible.boxes` (never `accepted.exact`)
///   with the call edge's conditions merged in;
/// - Subchain accepts WITHOUT `explicit_dst` are routed strictly to `st.accepted.unknown` so unverified
///   concrete services are never fabricated.
fn merge_sub_accept_opaque_unknown_dst(
  st : ChainFlowState,
  sub : ChainFlowResult,
  extra_reasons : Array[String],
  extra_span : SourceSpan?,
) -> Unit {
  let explicit_entries : Array[AcceptedBox] = []
  let unknown_entries : Array[AcceptedBox] = []
  for e in sub.accepted.exact.boxes {
    if e.explicit_dst {
      explicit_entries.push(e)
    } else {
      unknown_entries.push(e)
    }
  }
  for e in sub.accepted.possible.boxes {
    if e.explicit_dst {
      explicit_entries.push(e)
    } else {
      unknown_entries.push(e)
    }
  }
  if !explicit_entries.is_empty() || sub.accepted.overflow_explicit {
    let (next_may, ov_exp, ov_any) = append_accepted_boxes(
      st.accepted.possible.boxes,
      explicit_entries,
    )
    st.accepted.possible.boxes = next_may
    if ov_exp || ov_any || sub.accepted.overflow_explicit {
      st.accepted.overflow_explicit = true
    }
    st.accepted.add_conditional_evidence(
      sub.accepted,
      extra_reasons,
      extra_span,
    )
  }
  let (u1, ovu1_exp, ovu1_any) = append_accepted_boxes(
    st.accepted.unknown,
    unknown_entries,
  )
  let (u2, ovu2_exp, ovu2_any) = append_accepted_boxes(u1, sub.accepted.unknown)
  if !unknown_entries.is_empty() ||
    !sub.accepted.unknown.is_empty() ||
    sub.accepted.overflow_any ||
    sub.accepted.overflow_unknown {
    st.accepted.unknown = u2
    if ovu1_exp ||
      ovu1_any ||
      ovu2_exp ||
      ovu2_any ||
      sub.accepted.overflow_any ||
      sub.accepted.overflow_unknown {
      st.accepted.overflow_unknown = true
    }
    st.accepted.unknown_reasons = merge_flow_reasons(
      st.accepted.unknown_reasons,
      merge_flow_reasons(
        extra_reasons,
        merge_flow_reasons(
          sub.accepted.unknown_reasons,
          merge_flow_reasons(
            sub.accepted.exact.reasons,
            sub.accepted.possible.reasons,
          ),
        ),
      ),
    )
  }
}
