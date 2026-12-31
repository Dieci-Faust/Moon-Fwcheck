///|
// Re-evaluate selectors, including exclusions, in execution order. With a
// trace, check every instruction against this side's own source, including
// the pending instruction at a limit. No recursion or second trace array.
fn PreparedInput::walk_chains(
  self : PreparedInput,
  packet : @lib.Packet,
  limit : Int32,
  trace? : @lib.TraceResult,
  region? : Region,
) -> InputDecision raise VerifyError {
  guard self.multi is Some(index) &&
    index.get(self.origin.chain) is Some([entry]) else {
    raise Invalid("invalid chain comparison input")
  }
  let matches : (@lib.Rule) -> Bool = match (packet.src_ip, packet.dst_ip) {
    (V4(src), V4(dst)) if !self.ipv6 =>
      r => {
        r.matches_v4(src, dst, packet.proto, packet.src_port, packet.dst_port)
      }
    (V6(src), V6(dst)) if self.ipv6 =>
      r => {
        r.matches_v6(src, dst, packet.proto, packet.src_port, packet.dst_port)
      }
    _ => raise Invalid("packet and chain use different address families")
  }
  let mut spent = 0
  fn finish(
    chain : @lib.Chain,
    span : @lib.SourceSpan,
    outcome : @lib.TraceOutcome,
    rule_index : Int32?,
  ) -> InputDecision {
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
      Some(r) => {
        // Admission validated the sole selector and owns this private AST.
        // Recheck membership directly, without taking a public snapshot
        // for every instruction in every cell. Skips still cost one step.
        let state_matches = if r.has_unmodeled_match {
          guard packet.ctstate is Some(state) && r.state_clauses is [clause] else {
            raise Invalid("unresolved comparison condition after preflight")
          }
          clause.states.any(item => item == state)
        } else {
          true
        }
        let active = comparison_interface(
            r,
            packet.in_iface,
            out_iface?=packet.out_iface,
          ) &&
          state_matches
        let hit = active && matches(r)
        if active && region is Some(domain) {
          check_uniform_match(
            domain,
            packet.proto,
            r.match_space,
            hit,
            negate_src=r.negate_src_ip,
            negate_dst=r.negate_dst_ip,
            negate_sport=r.negate_src_port,
            negate_dport=r.negate_dst_port,
          )
        }
        if hit {
          Matched(r.action)
        } else {
          Skipped(r.action)
        }
      }
    }
    if trace is Some(t) {
      check_comparison_step(t, spent, chain.name, span, event)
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
        // belongs to the selected entry and consumes no further step here.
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
