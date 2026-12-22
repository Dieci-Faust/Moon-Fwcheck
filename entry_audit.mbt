///|
/// Evidence accumulated across the sensitive channels of a single entry hook.
/// Overflow can leave a finding without spans. Keep the channel in that case.
priv struct EntryEvidence {
  channels : Array[SensitiveChannelKey]
  spans : Array[SourceSpan]
  mut reasons : Array[String]
}

///|
fn EntryEvidence::new() -> EntryEvidence {
  { channels: [], spans: [], reasons: [], }
}

///|
fn EntryEvidence::record(
  self : EntryEvidence,
  ch : SensitiveChannelKey,
  spans : Array[SourceSpan],
) -> Unit {
  push_unique_channel(self.channels, ch)
  for sp in spans {
    push_unique_span(self.spans, sp)
  }
}

///|
priv struct EntryAudit {
  chain : Chain
  reported : ReportedFindings
  promoted_direct : Array[ConfirmedExposure]
  default_confirmed : Array[SensitiveChannelKey]
  mut default_uncertain : Array[SensitiveChannelKey]
  mut default_evidence : Array[
    (SensitiveChannelKey, Array[String], SourceSpan?),
  ]
  confirmed : EntryEvidence
  uncertain : EntryEvidence
  unknown : EntryEvidence
  mut confirmed_count : Int32
  region_truncated : Array[SensitiveChannelKey]
  mut region_span : SourceSpan?
  budget_truncated : Array[SensitiveChannelKey]
  mut budget_span : SourceSpan?
}

///|
/// Evaluate each channel once in catalog order with the same table-wide budget.
/// Emit only after collecting all channels, preserving diagnostic order.
fn audit_entry_hook_policy(
  table_name : String,
  table_opt : Table?,
  chain : Chain,
  budget : FlowEvalBudget,
  reported : ReportedFindings,
  promoted_direct : Array[ConfirmedExposure],
  diagnostics : Array[Diagnostic],
) -> Unit {
  let audit : EntryAudit = {
    chain,
    reported,
    promoted_direct,
    default_confirmed: [],
    default_uncertain: [],
    default_evidence: [],
    confirmed: EntryEvidence::new(),
    uncertain: EntryEvidence::new(),
    unknown: EntryEvidence::new(),
    confirmed_count: 0,
    region_truncated: [],
    region_span: None,
    budget_truncated: [],
    budget_span: None,
  }
  let any = if chain.is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  let root_box : ProbeBox = {
    src_ip: any,
    dst_ip: any,
    src_port: PortSet::any(),
    ifaces: [],
  }
  for ch in sensitive_channels_catalog() {
    let res = eval_chain_for_flow(
      table_opt,
      chain,
      [root_box],
      ch.proto,
      ch.port,
      [chain.name],
      budget,
    )
    audit.record_channel(ch, res, budget.budget_exhausted)
  }
  audit.emit(table_name, diagnostics)
}

///|
priv enum DefaultExposure {
  NoFinding
  Confirmed
  Uncertain
}

///|
/// Conditional returns contribute to both the default-policy notice and
/// combined ACCEPT evidence. A possible return alone cannot prove exposure.
fn return_evidence(
  res : ChainFlowResult,
  collapsed : Array[ProbeBox],
) -> (Array[String], SourceSpan?) {
  let mut reasons : Array[String] = []
  let mut span : SourceSpan? = None
  if !res.returned.possible.boxes.is_empty() || res.overflow_may_return {
    reasons = merge_flow_reasons(
      res.returned.possible.reasons,
      collect_box_iface_labels(res.returned.possible.boxes),
    )
    span = res.returned.possible.span
  }
  let conditional = filter_conditional_boxes(collapsed)
  if !conditional.is_empty() {
    let labels = if res.returned.exact.reasons.is_empty() {
      collect_box_iface_labels(conditional)
    } else {
      res.returned.exact.reasons
    }
    reasons = merge_flow_reasons(reasons, labels)
    span = merge_min_opt_span(span, res.returned.exact.span)
  }
  (reasons, span)
}

///|
fn EntryAudit::audit_default(
  self : EntryAudit,
  ch : SensitiveChannelKey,
  res : ChainFlowResult,
  collapsed : Array[ProbeBox],
) -> DefaultExposure {
  if self.chain.default_policy != ChainPolicy::Accept {
    return NoFinding
  }
  let v6 = self.chain.is_ipv6
  if reaches_broad_internet(filter_unconditional_boxes(collapsed), v6) {
    push_unique_channel(self.default_confirmed, ch)
    return Confirmed
  }
  if res.overflow_may_return ||
    reaches_broad_internet_union(collapsed, res.returned.possible.boxes, v6) {
    push_unique_channel(self.default_uncertain, ch)
    let (reasons, span) = return_evidence(res, collapsed)
    self.default_evidence.push((ch, reasons, span))
    return Uncertain
  }
  NoFinding
}

///|
fn EntryAudit::record_channel(
  self : EntryAudit,
  ch : SensitiveChannelKey,
  res : ChainFlowResult,
  budget_exhausted : Bool,
) -> Unit {
  // A dropped region may contain the only traffic reaching a later ACCEPT,
  // even under default DROP with no surviving ACCEPT spans.
  let accepted = res.accepted
  if !(res.aborted_by_budget && budget_exhausted) &&
    (
      res.overflow_may_return ||
      accepted.overflow_explicit ||
      accepted.overflow_any ||
      accepted.overflow_unknown
    ) {
    self.region_truncated.push(ch)
    self.region_span = merge_min_opt_span(
      self.region_span,
      merge_min_opt_span(res.returned.possible.span, accepted.possible.span),
    )
  }
  let chain = self.chain
  let returns = collapse_complementary_iface_boxes(res.returned.exact.boxes)
  let policy = self.audit_default(ch, res, returns)
  let spans = collect_accepted_spans(accepted.exact.boxes)
  let rule_direct = any_span_reported(
    chain.name,
    spans,
    ch,
    self.reported.direct,
  )
  if policy is Confirmed || rule_direct {
    if rule_direct {
      self.default_uncertain = self.default_uncertain.filter(c => c != ch)
      self.default_evidence = self.default_evidence.filter(e => e.0 != ch)
    }
    self.confirmed_count += 1
    return
  }
  // The declaration supplies the span for default acceptance. Collapse
  // complementary interface conditions across rule and policy paths together.
  let entries = copy_accepted_boxes(accepted.exact.boxes)
  if chain.default_policy == ChainPolicy::Accept {
    for box in res.returned.exact.boxes {
      entries.push({ box, explicit_dst: true, spans: [chain.span], })
    }
  }
  let collapsed = collapse_accepted_boxes(entries)
  let exact = filter_unconditional_accepted(collapsed)
  if reaches_broad_internet(accepted_to_boxes(exact), chain.is_ipv6) {
    self.confirmed_count += 1
    self.default_uncertain = self.default_uncertain.filter(c => c != ch)
    self.default_evidence = self.default_evidence.filter(e => e.0 != ch)
    self.confirmed.record(ch, collect_accepted_spans(exact))
    self.promoted_direct.push({
      key: ch,
      entry_chain: chain.name,
      entries: exact,
    })
    return
  }
  for sp in collect_accepted_spans(accepted.possible.boxes) {
    push_unique_span(spans, sp)
  }
  let known_reviewed = policy is Uncertain ||
    any_span_reported(chain.name, spans, ch, self.reported.gated)
  if !known_reviewed ||
    !accepted.unknown.is_empty() ||
    accepted.overflow_unknown {
    self.record_possible(
      ch,
      res,
      spans,
      accepted_to_boxes(collapsed),
      returns,
      known_reviewed,
      budget_exhausted,
    )
  }
}

///|
/// Prefer independent findings. Only when both scopes fall short separately
/// can their source union require a new, generic review. Return true if that
/// review also needs the known paths' source lines and conditions.
fn EntryAudit::record_unknown(
  self : EntryAudit,
  ch : SensitiveChannelKey,
  accepted : AcceptedFlow,
  collapsed : Array[ProbeBox],
  effective : Array[ProbeBox],
  known_broad : Bool,
) -> Bool {
  if accepted.unknown.is_empty() && !accepted.overflow_unknown {
    return false
  }
  let spans = collect_accepted_spans(accepted.unknown)
  if spans.any(sp => self.reported.unknown.contains((self.chain.name, sp.line))) {
    return false
  }
  let unknown = accepted_to_boxes(accepted.unknown)
  let v6 = self.chain.is_ipv6
  let independent = accepted.overflow_unknown ||
    reaches_broad_internet(unknown, v6)
  if !independent &&
    (
      known_broad ||
      !reaches_broad_internet_union(
        unknown,
        concat_probe_boxes_unbounded(collapsed, effective),
        v6,
      )
    ) {
    return false
  }
  self.unknown.record(ch, spans)
  self.unknown.reasons = merge_flow_reasons(
    self.unknown.reasons,
    accepted.unknown_reasons,
  )
  !independent
}

///|
/// Unscanned traffic after budget exhaustion may require review even when no
/// concrete ACCEPT survived. Keep that notice separate from conditional evidence.
fn EntryAudit::record_possible(
  self : EntryAudit,
  ch : SensitiveChannelKey,
  res : ChainFlowResult,
  spans : Array[SourceSpan],
  collapsed : Array[ProbeBox],
  returns : Array[ProbeBox],
  known_reviewed : Bool,
  budget_exhausted : Bool,
) -> Unit {
  let default_accept = self.chain.default_policy == ChainPolicy::Accept
  let accepted = res.accepted
  let possible = accepted_to_boxes(accepted.possible.boxes)
  let effective = if default_accept {
    concat_probe_boxes_unbounded(possible, res.returned.possible.boxes)
  } else {
    possible
  }
  let overflow = accepted.overflow_explicit || accepted.overflow_any
  let may_reach = known_reviewed ||
    overflow ||
    (default_accept && res.overflow_may_return) ||
    reaches_broad_internet_union(collapsed, effective, self.chain.is_ipv6)
  let mixed = self.record_unknown(ch, accepted, collapsed, effective, may_reach)
  if known_reviewed {
    return
  }
  let has_return = default_accept &&
    (
      !res.returned.exact.boxes.is_empty() ||
      !res.returned.possible.boxes.is_empty()
    )
  let named = may_reach && (!spans.is_empty() || has_return)
  if named || mixed {
    let evidence = if mixed { self.unknown } else { self.uncertain }
    evidence.record(ch, spans)
    if has_return {
      push_unique_span(evidence.spans, self.chain.span)
    }
    if !accepted.possible.boxes.is_empty() || overflow {
      evidence.reasons = merge_flow_reasons(
        evidence.reasons,
        accepted.possible.reasons,
      )
    }
    let conditional = filter_conditional_boxes(collapsed)
    if !conditional.is_empty() {
      let labels = if accepted.exact.reasons.is_empty() {
        collect_box_iface_labels(conditional)
      } else {
        accepted.exact.reasons
      }
      evidence.reasons = merge_flow_reasons(evidence.reasons, labels)
    }
    if default_accept {
      let (reasons, _) = return_evidence(res, returns)
      evidence.reasons = merge_flow_reasons(evidence.reasons, reasons)
    }
  }
  if !named && res.aborted_by_budget && budget_exhausted {
    self.budget_truncated.push(ch)
    self.budget_span = merge_min_opt_span(
      self.budget_span,
      merge_min_opt_span(accepted.possible.span, res.returned.possible.span),
    )
  }
}

///|
/// Sorting is for source evidence only. Diagnostic categories and service
/// lists retain the order in which the policy audit collected them.
fn EntryEvidence::locations(
  self : EntryEvidence,
  fallback : SourceSpan,
) -> (SourceSpan, SourceSpan?, String) {
  sort_spans_by_line(self.spans)
  let primary = if self.spans.is_empty() { fallback } else { self.spans[0] }
  let related = if self.spans.length() >= 2 {
    Some(self.spans[1])
  } else {
    None
  }
  (primary, related, format_span_lines(self.spans))
}

///|
fn EntryAudit::emit(
  self : EntryAudit,
  table_name : String,
  diagnostics : Array[Diagnostic],
) -> Unit {
  let chain = self.chain
  let any_cidr = if chain.is_ipv6 { "::/0" } else { "0.0.0.0/0" }
  let emit = fn(
    code : String,
    severity : Severity,
    span : SourceSpan,
    related : SourceSpan?,
    message : String,
  ) {
    diagnostics.push(
      Diagnostic::new(
        code,
        severity,
        table_name,
        chain.name,
        span.line,
        span,
        related.map(sp => sp.line),
        related,
        message,
      ),
    )
  }
  if !self.default_confirmed.is_empty() {
    let ports_str = format_channel_list(self.default_confirmed)
    emit(
      "FW007",
      Warning,
      chain.span,
      None,
      "default chain policy ACCEPT exposes sensitive port(s) [\{ports_str}] to worldwide traffic (\{any_cidr})",
    )
  }
  if !self.default_uncertain.is_empty() {
    let ports_str = format_channel_list(self.default_uncertain)
    let mut default_reasons : Array[String] = []
    let mut default_span : SourceSpan? = None
    for entry in self.default_evidence {
      default_reasons = merge_flow_reasons(default_reasons, entry.1)
      default_span = merge_min_opt_span(default_span, entry.2)
    }
    let reasons_str = join_comma(default_reasons)
    emit(
      "FW008",
      Info,
      chain.span,
      default_span,
      "default chain policy ACCEPT (\{any_cidr}) may be reached on sensitive port(s) [\{ports_str}] due to conditional/unverified control flow [\{reasons_str}]; manual review required",
    )
  }
  if !self.confirmed.channels.is_empty() {
    let (primary, related, lines_str) = self.confirmed.locations(chain.span)
    let ports_str = format_channel_list(self.confirmed.channels)
    emit(
      "FW007",
      Warning,
      primary,
      related,
      "combined ACCEPT rules at lines [\{lines_str}] expose sensitive port(s) [\{ports_str}] to broad worldwide traffic (\{any_cidr})",
    )
  }
  if !self.uncertain.channels.is_empty() {
    let (primary, related, lines_str) = self.uncertain.locations(chain.span)
    let ports_str = format_channel_list(self.uncertain.channels)
    let reasons_str = join_comma(self.uncertain.reasons)
    emit(
      "FW008",
      Info,
      primary,
      related,
      "combined ACCEPT rules at lines [\{lines_str}] may expose sensitive port(s) [\{ports_str}] to broad worldwide traffic (\{any_cidr}) under condition(s) [\{reasons_str}]; manual review required",
    )
  }
  if !self.unknown.channels.is_empty() &&
    self.confirmed_count < total_sensitive_channel_count {
    let (primary, related, lines_str) = self.unknown.locations(chain.span)
    let reasons_str = join_comma(self.unknown.reasons)
    emit(
      "FW008",
      Info,
      primary,
      related,
      "combined ACCEPT rules at lines [\{lines_str}] with unmodeled condition(s) [\{reasons_str}] have unknown effective destination port scope; manual review required to rule out sensitive-port exposure",
    )
  }
  if !self.region_truncated.is_empty() {
    let ports_str = format_channel_list(self.region_truncated)
    emit(
      "FW008",
      Info,
      chain.span,
      self.region_span,
      "flow region limit (\{max_probe_boxes} per bucket) exceeded while auditing chain '\{chain.name}' on sensitive port(s) [\{ports_str}]. Review truncated paths manually.",
    )
  }
  if !self.budget_truncated.is_empty() {
    let ports_str = format_channel_list(self.budget_truncated)
    emit(
      "FW008",
      Info,
      chain.span,
      self.budget_span,
      "flow evaluation step budget exceeded while auditing chain '\{chain.name}' on sensitive port(s) [\{ports_str}]; remaining control-flow paths were truncated and require manual review",
    )
  }
}
