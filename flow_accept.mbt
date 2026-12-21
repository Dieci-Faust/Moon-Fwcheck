///|
/// Merges accepted flows from a pure (non-unmodeled) `Jump`/`Goto` subchain into `st`,
/// promoting `explicit_dst` to `true` when the call edge itself constrains destination ports.
fn merge_sub_accept_exact(
  st : ChainFlowState,
  sub : ChainFlowResult,
  promote_explicit : Bool,
  edge_iface_reasons : Array[String],
  edge_iface_span : SourceSpan?,
  call_span : SourceSpan,
) -> Unit {
  if !sub.accepted.exact.boxes.is_empty() {
    let entries = if promote_explicit {
      mark_accepted_explicit(sub.accepted.exact.boxes)
    } else {
      sub.accepted.exact.boxes
    }
    let (next_acc_def, ov_exp, ov_any) = append_accepted_boxes(
      st.accepted.exact.boxes,
      entries,
    )
    st.accepted.exact.boxes = next_acc_def
    if ov_exp {
      st.accepted.overflow_explicit = true
    }
    if ov_any {
      st.accepted.overflow_any = true
    }
    if ov_exp || ov_any {
      st.accepted.possible.note_rule(
        ["flow region limit (\{max_probe_boxes} per bucket) exceeded"],
        call_span,
      )
    }
    if has_conditional_iface_accepted(entries) {
      st.accepted.exact.reasons = merge_flow_reasons(
        st.accepted.exact.reasons,
        merge_flow_reasons(edge_iface_reasons, sub.accepted.exact.reasons),
      )
      st.accepted.exact.span = merge_min_opt_span(
        st.accepted.exact.span,
        merge_min_opt_span(edge_iface_span, sub.accepted.exact.span),
      )
    }
  }
  let sub_acc_ov = sub.accepted.overflow_explicit || sub.accepted.overflow_any
  if !sub.accepted.possible.boxes.is_empty() || sub_acc_ov {
    let entries = if promote_explicit {
      mark_accepted_explicit(sub.accepted.possible.boxes)
    } else {
      sub.accepted.possible.boxes
    }
    let (next_acc_may, ov_exp, ov_any) = append_accepted_boxes(
      st.accepted.possible.boxes,
      entries,
    )
    st.accepted.possible.boxes = next_acc_may
    if sub.accepted.overflow_explicit ||
      (promote_explicit && sub.accepted.overflow_any) ||
      ov_exp {
      st.accepted.overflow_explicit = true
    }
    if (!promote_explicit && sub.accepted.overflow_any) || ov_any {
      st.accepted.overflow_any = true
    }
    st.accepted.possible.reasons = merge_flow_reasons(
      st.accepted.possible.reasons,
      merge_flow_reasons(edge_iface_reasons, sub.accepted.possible.reasons),
    )
    st.accepted.possible.span = merge_min_opt_span(
      st.accepted.possible.span,
      merge_min_opt_span(edge_iface_span, sub.accepted.possible.span),
    )
  }
  merge_sub_accept_unknown(
    st, sub, promote_explicit, edge_iface_reasons, edge_iface_span, call_span,
  )
}

///|
/// Merges accepted flows from a conditionally taken `Jump`/`Goto` subchain (with known destination
/// port scope on the call edge) into `st.accepted.possible.boxes`.
fn merge_sub_accept_may(
  st : ChainFlowState,
  sub : ChainFlowResult,
  extra_reasons : Array[String],
  extra_span : SourceSpan?,
  promote_explicit : Bool,
  call_span : SourceSpan,
) -> Unit {
  let sub_acc_ov = sub.accepted.overflow_explicit || sub.accepted.overflow_any
  if !sub.accepted.exact.boxes.is_empty() ||
    !sub.accepted.possible.boxes.is_empty() ||
    sub_acc_ov {
    let def_entries = if promote_explicit {
      mark_accepted_explicit(sub.accepted.exact.boxes)
    } else {
      sub.accepted.exact.boxes
    }
    let may_entries = if promote_explicit {
      mark_accepted_explicit(sub.accepted.possible.boxes)
    } else {
      sub.accepted.possible.boxes
    }
    let (a1, ov1_exp, ov1_any) = append_accepted_boxes(
      st.accepted.possible.boxes,
      def_entries,
    )
    let (a2, ov2_exp, ov2_any) = append_accepted_boxes(a1, may_entries)
    st.accepted.possible.boxes = a2
    if sub.accepted.overflow_explicit ||
      (promote_explicit && sub_acc_ov) ||
      ov1_exp ||
      ov2_exp {
      st.accepted.overflow_explicit = true
    }
    if (!promote_explicit && sub.accepted.overflow_any) || ov1_any || ov2_any {
      st.accepted.overflow_any = true
    }
    let sub_rs = merge_flow_reasons(
      sub.accepted.possible.reasons,
      sub.accepted.exact.reasons,
    )
    let sub_sp = merge_min_opt_span(
      sub.accepted.possible.span,
      sub.accepted.exact.span,
    )
    st.accepted.possible.reasons = merge_flow_reasons(
      st.accepted.possible.reasons,
      merge_flow_reasons(extra_reasons, sub_rs),
    )
    st.accepted.possible.span = merge_min_opt_span(
      st.accepted.possible.span,
      merge_min_opt_span(extra_span, sub_sp),
    )
  }
  merge_sub_accept_unknown(
    st, sub, promote_explicit, extra_reasons, extra_span, call_span,
  )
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
    st.accepted.possible.reasons = merge_flow_reasons(
      st.accepted.possible.reasons,
      reasons,
    )
    let span = merge_min_opt_span(
      edge_span,
      if overflow {
        Some(call_span)
      } else {
        None
      },
    )
    st.accepted.possible.span = merge_min_opt_span(
      st.accepted.possible.span,
      span,
    )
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
    let sub_rs = merge_flow_reasons(
      sub.accepted.possible.reasons,
      sub.accepted.exact.reasons,
    )
    let sub_sp = merge_min_opt_span(
      sub.accepted.possible.span,
      sub.accepted.exact.span,
    )
    st.accepted.possible.reasons = merge_flow_reasons(
      st.accepted.possible.reasons,
      merge_flow_reasons(extra_reasons, sub_rs),
    )
    st.accepted.possible.span = merge_min_opt_span(
      st.accepted.possible.span,
      merge_min_opt_span(extra_span, sub_sp),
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
