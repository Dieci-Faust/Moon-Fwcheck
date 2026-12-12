///|
/// A concrete IPv4 or IPv6 address.
#derive(Eq, Debug)
pub(all) enum IpAddr {
  V4(Ipv4Addr)
  V6(Ipv6Addr)
}

///|
pub fn IpAddr::parse(text : String) -> IpAddr? {
  if Ipv4Addr::parse(text) is Some(addr) {
    Some(V4(addr))
  } else {
    Ipv6Addr::parse(text).map(addr => V6(addr))
  }
}

///|
pub fn IpAddr::to_string(self : IpAddr) -> String {
  match self {
    V4(addr) => addr.to_string()
    V6(addr) => addr.to_string()
  }
}

///|
/// A concrete five-tuple with optional names for the input and output interfaces.
#derive(Eq, Debug)
pub struct Packet {
  src_ip : IpAddr
  dst_ip : IpAddr
  proto : Protocol
  src_port : Int32
  dst_port : Int32
  in_iface : String?
  out_iface : String?
}

///|
/// Validates the address family, protocol, and port bounds. For protocols
/// without modeled ports, the port values are ignored by rule matching.
pub fn Packet::new(
  src_ip : IpAddr,
  dst_ip : IpAddr,
  proto : Protocol,
  src_port : Int32,
  dst_port : Int32,
  in_iface? : String,
  out_iface? : String,
) -> Packet? {
  match (src_ip, dst_ip) {
    (V4(_), V4(_)) | (V6(_), V6(_)) => ()
    _ => return None
  }
  let proto = match proto {
    Other(number) =>
      match Protocol::parse(number.to_string()) {
        Some(canonical) => canonical
        None => return None
      }
    _ => proto
  }
  let ports = PortRange::any()
  if proto == Any ||
    !ports.contains_port(src_port) ||
    !ports.contains_port(dst_port) ||
    in_iface == Some("") ||
    out_iface == Some("") {
    return None
  }
  match (src_ip, proto) {
    (V4(_), Icmpv6) | (V6(_), Icmp) => None
    _ =>
      Some({ src_ip, dst_ip, proto, src_port, dst_port, in_iface, out_iface, })
  }
}

///|
#derive(Eq, Debug)
pub(all) enum TraceVerdict {
  Accept
  Drop
  Reject
}

///|
#derive(Eq, Debug)
pub(all) enum TraceUncertainty {
  MissingInputInterface
  MissingOutputInterface
  UnmodeledMatch(Array[String])
}

///|
#derive(Eq, Debug)
pub(all) enum TraceEvent {
  Skipped(PolicyAction)
  Matched(PolicyAction)
  Uncertain(PolicyAction, Array[TraceUncertainty])
  EndOfChain
}

///|
/// Each event is anchored to a rule or to the declaration of an exhausted chain.
#derive(Eq, Debug)
pub struct TraceStep {
  chain : String
  span : SourceSpan
  event : TraceEvent
}

///|
/// Why the selected table cannot support a definitive packet trace.
#derive(Eq, Debug)
pub(all) enum TraceIncompleteReason {
  MissingCommit
  ParseErrors
}

///|
/// The stop reason. Only rule verdicts and default policies give a verdict.
#derive(Eq, Debug)
pub(all) enum TraceOutcome {
  RuleVerdict(TraceVerdict)
  DefaultPolicy(TraceVerdict)
  IncompletePolicy(TraceIncompleteReason)
  NoDefaultPolicy
  UncertainMatch
  MissingTable
  MissingEntryChain
  FamilyMismatch
  MissingTarget(String)
  InvalidTarget(String)
  UnmodeledTarget(String)
  Loop(String)
  StepLimit
}

///|
/// Ordered steps followed by the stop reason and its source location, if available.
#derive(Eq, Debug)
pub struct TraceResult {
  packet : Packet
  table : String
  entry_chain : String
  steps : Array[TraceStep]
  outcome : TraceOutcome
  stop_chain : String
  stop_span : SourceSpan?
}

///|
priv struct TraceFrame {
  chain : Chain
  mut next_rule : Int32
  // Goto replaces the frame while retaining its active chain history for loop detection.
  history : Array[String]
}

///|
/// Traces a packet through one table, starting at the named chain. Each rule
/// evaluation and chain fall-through consumes one step. Evaluation stops at
/// the first undecidable match, leaving the preceding path available. A table
/// without `COMMIT` or with rejected rule lines yields `IncompletePolicy`
/// instead of a verdict, because its rule list may be truncated.
pub fn trace_packet(
  policy : PolicyFile,
  packet : Packet,
  table : String,
  entry_chain : String,
  max_steps~ : Int32 = 10000,
) -> TraceResult {
  let steps : Array[TraceStep] = []
  let finish = fn(
    outcome : TraceOutcome,
    stop_chain : String,
    stop_span : SourceSpan?,
  ) {
    { packet, table, entry_chain, steps, outcome, stop_chain, stop_span, }
  }
  let selected_table = match policy.find_table(table) {
    Some(selected) => selected
    None => return finish(MissingTable, entry_chain, None)
  }
  let is_ipv6 = packet.src_ip is V6(_)
  if selected_table.is_ipv6 != is_ipv6 {
    return finish(FamilyMismatch, entry_chain, Some(selected_table.span))
  }
  if !selected_table.committed {
    return finish(
      IncompletePolicy(MissingCommit),
      entry_chain,
      Some(selected_table.span),
    )
  }
  if selected_table.has_parse_errors {
    return finish(
      IncompletePolicy(ParseErrors),
      entry_chain,
      Some(selected_table.span),
    )
  }
  let entry = match selected_table.find_chain(entry_chain) {
    Some(chain) => chain
    None =>
      return finish(MissingEntryChain, entry_chain, Some(selected_table.span))
  }
  if entry.is_ipv6 != is_ipv6 {
    return finish(FamilyMismatch, entry_chain, Some(entry.span))
  }
  let chain_index = build_chain_index(selected_table)
  let callers : Array[TraceFrame] = []
  let active : Map[String, Bool] = Map([(entry_chain, true)])
  let mut frame : TraceFrame = {
    chain: entry,
    next_rule: 0,
    history: [entry_chain],
  }
  while steps.length() < max_steps {
    let chain = frame.chain
    let rule = chain.rules.get(frame.next_rule)
    let span = match rule {
      Some(rule) => rule.span
      None => chain.span
    }
    let action : PolicyAction = match rule {
      Some(rule) => {
        let event = trace_rule_match(rule, packet)
        steps.push({ chain: chain.name, span, event, })
        frame.next_rule += 1
        match event {
          Skipped(_) => continue
          Uncertain(_) => return finish(UncertainMatch, chain.name, Some(span))
          _ => rule.action
        }
      }
      None => {
        steps.push({ chain: chain.name, span, event: EndOfChain, })
        Return
      }
    }
    match action {
      Accept => return finish(RuleVerdict(Accept), chain.name, Some(span))
      Drop => return finish(RuleVerdict(Drop), chain.name, Some(span))
      Reject => return finish(RuleVerdict(Reject), chain.name, Some(span))
      Log | Count => ()
      Return =>
        match callers.pop() {
          Some(caller) => {
            for name in frame.history {
              active.remove(name)
            }
            frame = caller
          }
          None => {
            let outcome = match entry.default_policy {
              ChainPolicy::Accept => DefaultPolicy(Accept)
              ChainPolicy::Drop => DefaultPolicy(Drop)
              ChainPolicy::None => NoDefaultPolicy
            }
            return finish(outcome, entry.name, Some(entry.span))
          }
        }
      Jump(target) | Goto(target) => {
        if is_builtin_chain_in_table(table, target) {
          return finish(InvalidTarget(target), chain.name, Some(span))
        }
        let next = match chain_index.get(target) {
          Some(idx) => selected_table.chains[idx]
          None => {
            let outcome = if action is Jump(_) &&
              is_builtin_target_extension(target) {
              UnmodeledTarget(target)
            } else {
              MissingTarget(target)
            }
            return finish(outcome, chain.name, Some(span))
          }
        }
        if next.is_ipv6 != is_ipv6 {
          return finish(FamilyMismatch, next.name, Some(next.span))
        }
        if active.contains(target) {
          return finish(Loop(target), chain.name, Some(span))
        }
        active[target] = true
        let history = if action is Jump(_) {
          callers.push(frame)
          [target]
        } else {
          frame.history.push(target)
          frame.history
        }
        frame = { chain: next, next_rule: 0, history, }
      }
    }
  }
  let span = match frame.chain.rules.get(frame.next_rule) {
    Some(rule) => rule.span
    None => frame.chain.span
  }
  finish(StepLimit, frame.chain.name, Some(span))
}

///|
fn trace_rule_match(rule : Rule, packet : Packet) -> TraceEvent {
  let tuple_status = trace_tuple_status(rule, packet)
  // A trustworthy mismatch in any single field rules the rule out, even when
  // another field is ambiguous.
  if tuple_status is TupleMismatch {
    return Skipped(rule.action)
  }
  let in_match = trace_interface_matches(
    rule.in_iface,
    rule.negate_in_iface,
    packet.in_iface,
  )
  let out_match = trace_interface_matches(
    rule.out_iface,
    rule.negate_out_iface,
    packet.out_iface,
  )
  if in_match == Some(false) || out_match == Some(false) {
    return Skipped(rule.action)
  }
  let reasons : Array[TraceUncertainty] = []
  if in_match is None {
    reasons.push(MissingInputInterface)
  }
  if out_match is None {
    reasons.push(MissingOutputInterface)
  }
  if rule.has_unmodeled_match {
    reasons.push(UnmodeledMatch(collect_unmodeled_condition_list(rule)))
  } else if tuple_status is TupleUnknown {
    // Defensive: an ambiguous tuple field must never produce a definite match.
    reasons.push(UnmodeledMatch([]))
  }
  if reasons.is_empty() {
    Matched(rule.action)
  } else {
    Uncertain(rule.action, reasons)
  }
}

///|
/// Per-field tuple state. `TupleMismatch` is only reported when a field is
/// unambiguous and definitely does not match the packet.
priv enum TraceTupleStatus {
  TupleMatch
  TupleMismatch
  TupleUnknown
}

///|
/// Which tuple fields came from repeated options and therefore have a lossy
/// modeled projection.
priv struct TraceTupleAmbiguity {
  mut src_ip : Bool
  mut dst_ip : Bool
  mut proto : Bool
  mut src_port : Bool
  mut dst_port : Bool
}

///|
fn trace_tuple_ambiguity(rule : Rule) -> TraceTupleAmbiguity {
  let ambiguity : TraceTupleAmbiguity = {
    src_ip: false,
    dst_ip: false,
    proto: false,
    src_port: false,
    dst_port: false,
  }
  for flag in rule.unmodeled_flags {
    match flag {
      "-s" | "--source" | "--src" => ambiguity.src_ip = true
      "-d" | "--destination" | "--dst" => ambiguity.dst_ip = true
      "-p" | "--protocol" => ambiguity.proto = true
      "--sport" | "--source-port" | "--sports" | "--source-ports" =>
        ambiguity.src_port = true
      "--dport" | "--destination-port" | "--dports" | "--destination-ports" =>
        ambiguity.dst_port = true
      // `-m multiport --ports` matches either transport port, so both are lossy.
      "--ports" => {
        ambiguity.src_port = true
        ambiguity.dst_port = true
      }
      _ => ()
    }
  }
  ambiguity
}

///|
fn trace_merge_tuple_status(
  left : TraceTupleStatus,
  right : TraceTupleStatus,
) -> TraceTupleStatus {
  match (left, right) {
    (TupleMismatch, _) | (_, TupleMismatch) => TupleMismatch
    (TupleUnknown, _) | (_, TupleUnknown) => TupleUnknown
    _ => TupleMatch
  }
}

///|
fn trace_ip_field_status(
  range : IpRange,
  negated : Bool,
  addr : IpAddr,
) -> TraceTupleStatus {
  let raw = match (range, addr) {
    (V4(r), V4(a)) => r.contains({ start: a.value, end: a.value, })
    (V6(r), V6(a)) => r.contains({ start: a, end: a, })
    _ => return TupleMismatch
  }
  if raw != negated {
    TupleMatch
  } else {
    TupleMismatch
  }
}

///|
fn trace_bool_field_status(matches : Bool) -> TraceTupleStatus {
  if matches {
    TupleMatch
  } else {
    TupleMismatch
  }
}

///|
/// Evaluates each modeled tuple field independently so that an ambiguous field
/// does not hide a definite mismatch in another field.
fn trace_tuple_status(rule : Rule, packet : Packet) -> TraceTupleStatus {
  let ambiguity = trace_tuple_ambiguity(rule)
  let mut status = TupleMatch
  let src_status = if ambiguity.src_ip {
    TupleUnknown
  } else {
    trace_ip_field_status(
      rule.match_space.src_ip,
      rule.negate_src_ip,
      packet.src_ip,
    )
  }
  status = trace_merge_tuple_status(status, src_status)
  let dst_status = if ambiguity.dst_ip {
    TupleUnknown
  } else {
    trace_ip_field_status(
      rule.match_space.dst_ip,
      rule.negate_dst_ip,
      packet.dst_ip,
    )
  }
  status = trace_merge_tuple_status(status, dst_status)
  let proto_status = if ambiguity.proto {
    TupleUnknown
  } else {
    trace_bool_field_status(
      rule.match_space.proto.contains(packet.proto) != rule.negate_proto,
    )
  }
  status = trace_merge_tuple_status(status, proto_status)
  let sport_status = if ambiguity.src_port {
    TupleUnknown
  } else {
    trace_bool_field_status(
      match_port_set(
        rule.match_space.src_port,
        rule.negate_src_port,
        packet.proto,
        packet.src_port,
      ),
    )
  }
  status = trace_merge_tuple_status(status, sport_status)
  let dport_status = if ambiguity.dst_port {
    TupleUnknown
  } else {
    trace_bool_field_status(
      match_port_set(
        rule.match_space.dst_port,
        rule.negate_dst_port,
        packet.proto,
        packet.dst_port,
      ),
    )
  }
  trace_merge_tuple_status(status, dport_status)
}

///|
fn trace_interface_matches(
  pattern : String?,
  negated : Bool,
  interface : String?,
) -> Bool? {
  match (pattern, interface) {
    (None, _) => Some(true)
    (Some(pattern), Some(name)) =>
      Some(iface_pattern_covers(pattern, name) != negated)
    (Some(_), None) => None
  }
}
