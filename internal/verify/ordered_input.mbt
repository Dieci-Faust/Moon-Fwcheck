///|
/// The side is part of the identity even when both sources have the same URI.
#derive(Eq, Debug)
pub(all) enum PolicySide {
  Left
  Right
}

///|
pub struct PolicyOrigin {
  side : PolicySide
  source_uri : String
  table_index : Int32
  table : String
  table_span : @lib.SourceSpan
  chain : String
  chain_span : @lib.SourceSpan
}

///|
/// Narrower than PolicyAction and TraceVerdict. No REJECT or implicit default.
priv enum InputAction {
  Accept
  Drop
}

///|
fn InputAction::verdict(self : InputAction) -> @lib.TraceVerdict {
  match self {
    Accept => Accept
    Drop => Drop
  }
}

///|
/// Index in PreparedInput.rules is execution order, independent of source line.
priv struct OrderedRule {
  space : @lib.MatchSpace
  action : InputAction
  span : @lib.SourceSpan
}

///|
/// Only the adapter constructs this snapshot. Selection hides the mutable AST.
/// Keep the decoded text for the original coordinates and independent replay.
pub struct PreparedInput {
  origin : PolicyOrigin
  text : String
  original : @compare.Selection
  priv rules : ReadOnlyArray[OrderedRule]
  // Calls, RETURN, interfaces and exclusions need the original rules.
  priv multi : Map[String, Array[@lib.Chain]]?
  priv fallback : InputAction
}

///|
/// One nonempty IPv4 TCP or UDP domain. There is no expected verdict.
pub struct PreparedComparison {
  left : PreparedInput
  right : PreparedInput
  region : Region
  proto : @lib.Protocol
  in_iface : String?
  max_regions : Int32
  max_total_steps : Int32
  max_steps : Int32
}

///|
/// Reuse the request bounds when consuming a package-local snapshot.
fn validate_comparison_options(
  regions : Int32,
  total : Int32,
  steps : Int32,
  proto : @lib.Protocol,
  in_iface : String?,
) -> Unit raise VerifyError {
  guard proto is (Tcp | Udp) else {
    raise Invalid("compare-range requires proto tcp or udp")
  }
  guard 0 <= regions && regions <= 256 else {
    raise Invalid("maxRegions must be in 0..256")
  }
  guard 0 <= total && total <= 50000 else {
    raise Invalid("maxTotalSteps must be in 0..50000")
  }
  guard 1 <= steps && steps <= 100000 else {
    raise Invalid("maxSteps must be in 1..100000")
  }
  if in_iface is Some(name) &&
    (name.is_empty() || @terminal.check_name(name) is Some(_)) {
    raise Invalid("invalid inIface name")
  }
}

///|
/// A StepLimit span identifies the next unexecuted point, never a rule hit.
pub struct InputDecision {
  origin : PolicyOrigin
  packet : @lib.Packet
  steps : Int32
  outcome : @lib.TraceOutcome
  stop_span : @lib.SourceSpan
  rule_index : Int32?
}

///|
/// Evaluate one admitted packet, independently of the original trace engine.
/// The two aggregate budgets constrain trace_regions, not this probe.
pub fn PreparedComparison::evaluate_packet(
  self : PreparedComparison,
  side : PolicySide,
  packet : @lib.Packet,
) -> InputDecision raise VerifyError {
  validate_comparison_options(
    self.max_regions,
    self.max_total_steps,
    self.max_steps,
    self.proto,
    self.in_iface,
  )
  guard packet.proto == self.proto &&
    packet.in_iface == self.in_iface &&
    packet.out_iface is None &&
    packet.src_ip is V4(src) &&
    packet.dst_ip is V4(dst) &&
    self.region.src is V4(sources) &&
    self.region.dst is V4(destinations) &&
    sources.start <= src.value &&
    src.value <= sources.end &&
    destinations.start <= dst.value &&
    dst.value <= destinations.end &&
    self.region.sport.contains_port(packet.src_port) &&
    self.region.dport.contains_port(packet.dst_port) else {
    raise Invalid("packet outside the declared IPv4 comparison domain")
  }
  let input = match side {
    Left => self.left
    Right => self.right
  }
  if input.multi is Some(_) {
    return input.walk_chains(packet, self.max_steps)
  }
  fn finish(
    steps : Int32,
    outcome : @lib.TraceOutcome,
    stop_span : @lib.SourceSpan,
    rule_index : Int32?,
  ) -> InputDecision {
    { origin: input.origin, packet, steps, outcome, stop_span, rule_index, }
  }
  for i in 0..<input.rules.length() {
    let rule = input.rules[i]
    if i == self.max_steps {
      return finish(i, StepLimit, rule.span, None)
    }
    if rule.space.matches_v4(
        src,
        dst,
        packet.proto,
        packet.src_port,
        packet.dst_port,
      ) {
      return finish(
        i + 1,
        RuleVerdict(rule.action.verdict()),
        rule.span,
        Some(i),
      )
    }
  }
  let n = input.rules.length()
  let span = input.origin.chain_span
  if n == self.max_steps {
    finish(n, StepLimit, span, None)
  } else {
    finish(n + 1, DefaultPolicy(input.fallback.verdict()), span, None)
  }
}
