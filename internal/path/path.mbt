///|
priv struct Stop {
  stage : String
  reason : String
  chain : String?
  span : @lib.SourceSpan?
}

///|
priv struct Stage {
  index : Int32?
  packet : @lib.Packet
  entry : String
  trace : @lib.TraceResult?
  stop : Stop
  remaining : Int32
}

///|
priv enum NatResult {
  Unchanged
  Dnat(@lib.Packet)
  Drop
  Unknown
}

///|
priv struct Routing {
  dst : @lib.IpAddr
  entry : String?
}

///|
priv struct PathResult {
  nat : (Stage, NatResult)?
  routing : Routing?
  filter : Stage?
  verdict : @lib.TraceVerdict?
  stop : Stop
}

///|
fn stop_reason(outcome : @lib.TraceOutcome) -> String {
  match outcome {
    RuleVerdict(_) => "ruleVerdict"
    DefaultPolicy(_) => "defaultPolicy"
    IncompletePolicy(MissingCommit) => "missingCommit"
    IncompletePolicy(ParseErrors) => "parseErrors"
    NoDefaultPolicy => "noDefaultPolicy"
    UncertainMatch => "uncertainMatch"
    MissingTable => "missingTable"
    MissingEntryChain => "missingEntryChain"
    FamilyMismatch => "familyMismatch"
    MissingTarget(_) => "missingTarget"
    InvalidTarget(_) => "invalidTarget"
    UnmodeledTarget(_) => "unmodeledTarget"
    Loop(_) => "loop"
    StepLimit => "stepLimit"
  }
}

///|
/// Quotes and negation can end a token without consuming any whitespace.
/// Index by physical line, then check in execution order (including -I).
/// A quoted value of an opaque --option= is not itself a selector boundary.
fn joined_lines(tokens : Array[@lib.Token]) -> Map[Int32, Bool] {
  let lines = Map([])
  for i, token in tokens {
    if token.kind is (Quoted(_) | Bang) &&
      tokens.get(i + 1) is Some(next) &&
      !(next.kind is Newline) &&
      next.span.line == token.span.line &&
      next.span.col == token.span.col + token.span.len {
      lines[token.span.line] = true
    }
  }
  lines
}

///|
/// Never select one of multiple snapshots or execute a synthesized filter
/// fragment. The parser already marks missing declarations in explicit tables
/// as parse errors. The root trace checks these and COMMIT before taking steps.
fn trace_stage(
  policy : @lib.PolicyFile,
  tokens : Array[@lib.Token],
  joined : Map[Int32, Bool],
  packet : @lib.Packet,
  table : String,
  entry : String,
  budget : Int32,
) -> Stage {
  fn blocked(
    index : Int32?,
    reason : String,
    span : @lib.SourceSpan?,
  ) -> Stage {
    {
      index,
      packet,
      entry,
      trace: None,
      remaining: budget,
      stop: { stage: table, reason, chain: Some(entry), span, },
    }
  }
  let mut index = None
  for i, candidate in policy.tables {
    if candidate.name == table {
      if index is Some(_) {
        return blocked(None, "duplicateTable", None)
      }
      index = Some(i)
    }
  }
  if index is Some(i) {
    let span = policy.tables[i].span
    if !tokens.any(t => t.span == span && t.kind == @lib.TableHeader(table)) {
      return blocked(index, "implicitTable", Some(span))
    }
  }
  let trace = @lib.trace_packet(policy, packet, table, entry, max_steps=budget)
  // Even a skipped rule could have relied on the joined selector. Re-trace
  // only the trusted prefix so neither a later verdict nor a later mapping
  // survives this stop. A rule beyond the shared budget is never inspected.
  if !joined.is_empty() {
    for i, step in trace.steps {
      if !(step.event is EndOfChain) && joined.contains(step.span.line) {
        let prefix = @lib.trace_packet(
          policy,
          packet,
          table,
          entry,
          max_steps=i,
        )
        return {
          index,
          packet,
          entry,
          trace: Some(prefix),
          stop: {
            stage: table,
            reason: "missingSeparator",
            chain: Some(step.chain),
            span: Some(step.span),
          },
          remaining: budget - i,
        }
      }
    }
  }
  {
    index,
    packet,
    entry,
    trace: Some(trace),
    stop: {
      stage: table,
      reason: stop_reason(trace.outcome),
      chain: Some(trace.stop_chain),
      span: trace.stop_span,
    },
    remaining: budget - trace.steps.length(),
  }
}

///|
/// Packet and route fields were validated on input. The only new values
/// come from a validated IPv4 DNAT target or the supplied forward interface.
fn with_destination(
  packet : @lib.Packet,
  dst : @lib.IpAddr,
  port : Int32,
  out_iface : String?,
) -> @lib.Packet {
  @lib.Packet::new(
    packet.src_ip,
    dst,
    packet.proto,
    packet.src_port,
    port,
    in_iface?=packet.in_iface,
    out_iface?,
  ).unwrap()
}

///|
/// Preserve the original single-table evidence, including the uncertain
/// event. Only this path interpreter can resolve its verified DNAT suffix.
fn nat_result(
  policy : @lib.PolicyFile,
  tokens : Array[@lib.Token],
  stage : Stage,
) -> (NatResult, Stop) {
  let stop = stage.stop
  guard stage.trace is Some(trace) && stage.index is Some(i) else {
    return (Unknown, stop)
  }
  match trace.outcome {
    RuleVerdict(Accept) | DefaultPolicy(Accept) => (Unchanged, stop)
    // iptables rejects -j DROP in nat, but accepts a DROP chain policy.
    DefaultPolicy(Drop) => (Drop, stop)
    RuleVerdict(Drop) | RuleVerdict(Reject) | DefaultPolicy(Reject) =>
      (Unknown, { ..stop, reason: "unsupportedNatAction", })
    _ =>
      match dnat_evidence(tokens, i, policy, trace) {
        Rewrite(address, port) => {
          let original = stage.packet
          let output = with_destination(
            original,
            V4(address),
            port.unwrap_or(original.dst_port),
            None,
          )
          (Dnat(output), stop)
        }
        Unsupported => (Unknown, { ..stop, reason: "unsupportedDnat", })
        Unrelated => (Unknown, stop)
      }
  }
}

///|
fn trace_path(
  source : String,
  policy : @lib.PolicyFile,
  query : Query,
) -> PathResult {
  guard query.first_packet == Some(true) else {
    let reason = if query.first_packet is None {
      "missingFirstPacket"
    } else {
      "unsupportedConnection"
    }
    return {
      nat: None,
      routing: None,
      filter: None,
      verdict: None,
      stop: { stage: "entry", reason, chain: None, span: None, },
    }
  }
  let tokens = @lib.lex_iptables(source).tokens
  let joined = joined_lines(tokens)
  let stage = trace_stage(
    policy,
    tokens,
    joined,
    query.packet,
    "nat",
    "PREROUTING",
    query.max_steps,
  )
  let (result, stop) = nat_result(policy, tokens, stage)
  let nat = Some((stage, result))
  let packet = match result {
    Unchanged => query.packet
    Dnat(output) => output
    Drop | Unknown => {
      let verdict : @lib.TraceVerdict? = if result is Drop {
        Some(Drop)
      } else {
        None
      }
      return { nat, routing: None, filter: None, verdict, stop, }
    }
  }
  // Routing is a prerequisite, not a rule evaluation. Check it even if the
  // final available step was consumed by a NAT rule or a chain fall-through.
  let dst = packet.dst_ip
  guard query.route is Some(route) && dst == @lib.V4(route.dst) else {
    let reason = if query.route is None {
      "missingRoute"
    } else {
      "routeDestinationMismatch"
    }
    return {
      nat,
      routing: Some({ dst, entry: None, }),
      filter: None,
      verdict: None,
      stop: { stage: "routing", reason, chain: None, span: None, },
    }
  }
  let entry = if route.kind == "local" { "INPUT" } else { "FORWARD" }
  let incoming = with_destination(packet, dst, packet.dst_port, route.out_iface)
  let filter = trace_stage(
    policy,
    tokens,
    joined,
    incoming,
    "filter",
    entry,
    stage.remaining,
  )
  let verdict = match filter.trace {
    Some({ outcome: RuleVerdict(v) | DefaultPolicy(v), .. }) => Some(v)
    _ => None
  }
  {
    nat,
    routing: Some({ dst, entry: Some(entry), }),
    filter: Some(filter),
    verdict,
    stop: filter.stop,
  }
}
