///|
// One explicit filter table per side, with a shared built-in entry.
const ComparisonTable : String = "filter"

///|
const DefaultComparisonEntry : String = "INPUT"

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
// Keep only the immutable declaration and query context checked at admission.
// Never scan the AST again when probing individual packets.
priv struct InputAdmission {
  origin : PolicyOrigin
  default_policy : @lib.ChainPolicy
  in_iface : String?
  out_iface : String?
  ctstate : String?
  ipv6 : Bool
}

///|
/// Only the adapter constructs this snapshot. Selection hides the mutable AST.
/// Keep the decoded text for the original coordinates and independent replay.
pub struct PreparedInput {
  origin : PolicyOrigin
  text : String
  original : @compare.Selection
  // The selected policy can have no rules from which to infer a family.
  priv ipv6 : Bool
  priv admission : InputAdmission
  priv rules : ReadOnlyArray[OrderedRule]
  // Calls, RETURN, interfaces and exclusions need the original rules.
  priv multi : Map[String, Array[@lib.Chain]]?
  priv fallback : InputAction
}

///|
/// One nonempty TCP or UDP domain. There is no expected verdict.
pub struct PreparedComparison {
  left : PreparedInput
  right : PreparedInput
  region : Region
  proto : @lib.Protocol
  chain : String
  in_iface : String?
  out_iface : String?
  ctstate : String?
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
  chain : String,
  in_iface : String?,
  out_iface : String?,
  ctstate : String?,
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
  guard @lib.is_builtin_chain_in_table(ComparisonTable, chain) else {
    raise Invalid("chain must be INPUT, OUTPUT or FORWARD")
  }
  if ctstate is Some(state) && !@lib.is_ctstate(state) {
    raise Invalid("ctstate must be NEW, ESTABLISHED or RELATED")
  }
  if chain == "INPUT" && out_iface is Some(_) {
    raise Invalid("outIface does not apply to INPUT")
  }
  if chain == "OUTPUT" && in_iface is Some(_) {
    raise Invalid("inIface does not apply to OUTPUT")
  }
  if in_iface is Some(name) &&
    (name.is_empty() || @terminal.check_name(name) is Some(_)) {
    raise Invalid("invalid inIface name")
  }
  if out_iface is Some(name) &&
    (name.is_empty() || @terminal.check_name(name) is Some(_)) {
    raise Invalid("invalid outIface name")
  }
}

///|
fn Region::matches_family(self : Region, ipv6 : Bool) -> Bool {
  self.src.is_v6() == ipv6 && self.dst.is_v6() == ipv6
}

///|
fn PreparedInput::matches_admission(
  self : PreparedInput,
  side : PolicySide,
  pair : PreparedComparison,
) -> Bool {
  let origin = self.origin
  let admitted = self.admission.origin
  origin.table_index == 0 &&
  origin.table == ComparisonTable &&
  origin.chain == pair.chain &&
  origin.side == side &&
  origin.side == admitted.side &&
  origin.source_uri == admitted.source_uri &&
  origin.table_index == admitted.table_index &&
  self.original.index == Some(origin.table_index) &&
  origin.table == admitted.table &&
  origin.table_span == admitted.table_span &&
  origin.chain == admitted.chain &&
  origin.chain_span == admitted.chain_span &&
  self.ipv6 == self.admission.ipv6 &&
  pair.in_iface == self.admission.in_iface &&
  pair.out_iface == self.admission.out_iface &&
  pair.ctstate == self.admission.ctstate &&
  (self.fallback, self.admission.default_policy)
  is ((Accept, Accept) | (Drop, Drop))
}

///|
/// Check both snapshots even when no region or step can be assigned.
fn PreparedComparison::validate(
  self : PreparedComparison,
) -> Unit raise VerifyError {
  validate_comparison_options(
    self.max_regions,
    self.max_total_steps,
    self.max_steps,
    self.proto,
    self.chain,
    self.in_iface,
    self.out_iface,
    self.ctstate,
  )
  guard self.left.ipv6 == self.right.ipv6 &&
    self.region.matches_family(self.left.ipv6) else {
    raise Invalid("comparison domain and policies must use one address family")
  }
  guard self.left.matches_admission(Left, self) &&
    self.right.matches_admission(Right, self) else {
    raise Invalid("comparison policy does not match the admitted input")
  }
}

///|
fn comparison_contains_ip(range : @lib.IpRange, ip : @lib.IpAddr) -> Bool {
  match (range, ip) {
    (V4(r), V4(a)) => r.start <= a.value && a.value <= r.end
    (V6(r), V6(a)) => r.start <= a && a <= r.end
    _ => false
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
  self.validate()
  guard packet.proto == self.proto &&
    packet.in_iface == self.in_iface &&
    packet.out_iface == self.out_iface &&
    packet.ctstate == self.ctstate &&
    comparison_contains_ip(self.region.src, packet.src_ip) &&
    comparison_contains_ip(self.region.dst, packet.dst_ip) &&
    self.region.sport.contains_port(packet.src_port) &&
    self.region.dport.contains_port(packet.dst_port) else {
    raise Invalid("packet outside the declared comparison domain")
  }
  let input = match side {
    Left => self.left
    Right => self.right
  }
  input.walk_packet(packet, self.max_steps)
}

///|
// The probe and the trace checker use the same ordered evaluator. Checking
// a trace needs no second array and never visits more than its charged steps.
fn PreparedInput::walk_packet(
  self : PreparedInput,
  packet : @lib.Packet,
  limit : Int32,
  trace? : @lib.TraceResult,
  region? : Region,
) -> InputDecision raise VerifyError {
  let result = if self.multi is Some(_) {
    self.walk_chains(packet, limit, trace?, region?)
  } else {
    self.walk_flat(packet, limit, trace?, region?)
  }
  if trace is Some(t) {
    guard t.packet == packet &&
      t.table == self.origin.table &&
      t.entry_chain == self.origin.chain &&
      t.steps.length() == result.steps &&
      t.outcome == result.outcome &&
      t.stop_chain == result.origin.chain &&
      t.stop_span == Some(result.stop_span) else {
      raise Invalid("inconsistent comparison trace source, stop or step count")
    }
  }
  result
}

///|
fn check_comparison_step(
  trace : @lib.TraceResult,
  i : Int32,
  chain : String,
  span : @lib.SourceSpan,
  event : @lib.TraceEvent,
) -> Unit raise VerifyError {
  guard trace.steps.get(i) is Some(step) &&
    step.chain == chain &&
    step.span == span &&
    step.event == event else {
    raise Invalid("inconsistent comparison trace instruction")
  }
}

///|
fn PreparedInput::walk_flat(
  self : PreparedInput,
  packet : @lib.Packet,
  limit : Int32,
  trace? : @lib.TraceResult,
  region? : Region,
) -> InputDecision raise VerifyError {
  let matches : (@lib.MatchSpace) -> Bool = match
    (packet.src_ip, packet.dst_ip) {
    (V4(src), V4(dst)) if !self.ipv6 =>
      space => {
        space.matches_v4(
          src,
          dst,
          packet.proto,
          packet.src_port,
          packet.dst_port,
        )
      }
    (V6(src), V6(dst)) if self.ipv6 =>
      space => {
        space.matches_v6(
          src,
          dst,
          packet.proto,
          packet.src_port,
          packet.dst_port,
        )
      }
    _ => raise Invalid("mixed address families in comparison packet")
  }
  fn finish(
    steps : Int32,
    outcome : @lib.TraceOutcome,
    stop_span : @lib.SourceSpan,
    rule_index : Int32?,
  ) -> InputDecision {
    { origin: self.origin, packet, steps, outcome, stop_span, rule_index, }
  }
  for i, rule in self.rules {
    if i == limit {
      return finish(i, StepLimit, rule.span, None)
    }
    let hit = matches(rule.space)
    if region is Some(domain) {
      check_uniform_match(domain, packet.proto, rule.space, hit)
    }
    if trace is Some(t) {
      let action : @lib.PolicyAction = match rule.action {
        Accept => Accept
        Drop => Drop
      }
      check_comparison_step(
        t,
        i,
        self.origin.chain,
        rule.span,
        if hit {
          Matched(action)
        } else {
          Skipped(action)
        },
      )
    }
    if hit {
      return finish(
        i + 1,
        RuleVerdict(rule.action.verdict()),
        rule.span,
        Some(i),
      )
    }
  }
  let n = self.rules.length()
  let span = self.origin.chain_span
  if n == limit {
    finish(n, StepLimit, span, None)
  } else {
    if trace is Some(t) {
      check_comparison_step(t, n, self.origin.chain, span, EndOfChain)
    }
    finish(n + 1, DefaultPolicy(self.fallback.verdict()), span, None)
  }
}
