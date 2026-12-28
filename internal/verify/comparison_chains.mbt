///|
// Re-evaluate selectors, including exclusions, in execution order. With a
// trace, check every instruction against this side's own source, including
// the pending instruction at a limit. No recursion or second trace array.
fn PreparedInput::walk_chains(
  self : PreparedInput,
  packet : @lib.Packet,
  limit : Int32,
  trace? : @lib.TraceResult,
) -> InputDecision raise VerifyError {
  guard self.multi is Some(index) &&
    index.get("INPUT") is Some([entry]) &&
    packet.src_ip is V4(src) &&
    packet.dst_ip is V4(dst) else {
    raise Invalid("invalid chain comparison input")
  }
  if trace is Some(t) {
    guard t.packet == packet && t.table == "filter" && t.entry_chain == "INPUT" else {
      raise Invalid("unexpected chain trace source")
    }
  }
  let mut spent = 0
  fn finish(
    chain : @lib.Chain,
    span : @lib.SourceSpan,
    outcome : @lib.TraceOutcome,
    rule_index : Int32?,
  ) -> InputDecision raise VerifyError {
    if trace is Some(t) {
      guard t.steps.length() == spent &&
        t.outcome == outcome &&
        t.stop_chain == chain.name &&
        t.stop_span == Some(span) else {
        raise Invalid("inconsistent chain stop or step count")
      }
    }
    {
      origin: { ..self.origin, chain: chain.name, chain_span: chain.span, },
      packet,
      steps: spent,
      outcome,
      stop_span: span,
      rule_index,
    }
  }
  let callers : Array[(@lib.Chain, Int32)] = []
  let mut chain = entry
  let mut pc = 0
  while spent < limit {
    let rule = chain.rules.get(pc)
    let span = match rule {
      Some(r) => r.span
      None => chain.span
    }
    let event : @lib.TraceEvent = match rule {
      None => EndOfChain
      Some(r) =>
        if interface_matches(r.in_iface, r.negate_in_iface, packet.in_iface) ==
          Some(true) &&
          r.matches_v4(src, dst, packet.proto, packet.src_port, packet.dst_port) {
          Matched(r.action)
        } else {
          Skipped(r.action)
        }
    }
    if trace is Some(t) {
      guard t.steps.get(spent) is Some(step) &&
        step.chain == chain.name &&
        step.span == span &&
        step.event == event else {
        raise Invalid("inconsistent chain trace instruction")
      }
    }
    spent += 1
    match event {
      Skipped(_) => pc += 1
      Matched(Accept) =>
        return finish(chain, span, RuleVerdict(Accept), Some(pc))
      Matched(Drop) => return finish(chain, span, RuleVerdict(Drop), Some(pc))
      Matched(Jump(name) | Goto(name)) => {
        guard index.get(name) is Some([target]) else {
          raise Invalid("unresolved comparison target")
        }
        if event is Matched(Jump(_)) {
          callers.push((chain, pc + 1))
        }
        chain = target
        pc = 0
      }
      EndOfChain | Matched(Return) => {
        // A goto can exhaust the last frame in a user chain. The policy
        // belongs to INPUT and consumes no further step in this case.
        guard callers.pop() is Some((parent, next)) else {
          return finish(
            entry,
            entry.span,
            DefaultPolicy(self.fallback.verdict()),
            None,
          )
        }
        chain = parent
        pc = next
      }
      _ => raise Invalid("unsupported instruction after comparison preflight")
    }
  }
  let pending = chain.rules.get(pc).map(r => r.span).unwrap_or(chain.span)
  finish(chain, pending, StepLimit, None)
}
