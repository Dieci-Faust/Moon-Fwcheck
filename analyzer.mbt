///|
/// High-risk sensitive service port entry used by `FW007`/`FW008` exposure analysis.
priv struct SensitivePort {
  port : Int32
  service : String
  tcp_only : Bool
}

///|
/// Precomputed source CIDR classification computed once per rule during chain analysis.
priv enum CachedSrcCidr {
  V4Cidr(Ipv4Cidr)
  V6Cidr(Ipv6Cidr)
  V4NonCidr
  V6NonCidr
}

///|
/// Structured interface match constraint (`-i`, `! -i`, `-o`, `! -o`) shared across
/// explicit exposure checks, inbound call contexts, and default-policy control flow (P1-2).
#derive(Eq)
priv struct IfaceConstraint {
  is_out : Bool
  name : String
  negated : Bool
}

///|
/// Shared classification of a rule's interface predicates against external inbound traffic:
/// - `Unrestricted`: no interface restriction (or `! -i lo` alone, which every external packet satisfies);
/// - `LoopbackOnly`: positive `-i lo`, which external internet packets never match;
/// - `Conditional`: one or more non-loopback `-i`/`-o` constraints that cannot be statically proven external.
priv enum IfaceGateKind {
  Unrestricted
  LoopbackOnly
  Conditional(Array[IfaceConstraint])
}

///|
/// Records a single sensitive `(port, proto)` channel that may have been conditionally
/// intercepted by an earlier rule or `JUMP` subchain along the caller's path (P1-3).
#derive(Eq)
priv struct CondChannelBlock {
  port : Int32
  proto : Protocol
  reasons : Array[String]
}

///|
/// Worldwide inbound call-path constraint propagated from `INPUT`/`FORWARD` entry hooks
/// along live (non-shadowed) `Jump`/`Goto` edges so every custom-chain exposure alert
/// corresponds to a satisfiable inbound call path.
#derive(Eq)
priv struct InboundContext {
  dst_ip : IpRange
  proto : Protocol
  src_port : PortSet
  dst_port : PortSet
  dst_port_unknown : Bool
  has_unmodeled_gate : Bool
  iface_constraints : Array[IfaceConstraint]
  caller_conditions : Array[String]
  blocked_tcp_ports : Array[Int32]
  blocked_udp_ports : Array[Int32]
  cond_blocked_channels : Array[CondChannelBlock]
}

///|
/// Result and work-budget statistics of inbound call-context propagation (P2-1).
priv struct InboundContextStats {
  contexts_per_chain : Array[Array[InboundContext]]
  truncated_chains : Array[Bool]
  expansions_per_chain : Array[Int32]
  processed_per_chain : Array[Array[InboundContext]]
  total_expansions : Int32
  max_total_expansions : Int32
}

///|
/// Exact 3-tuple abstract traffic box for a fixed `(target_proto, port)` probe during
/// unified control-flow evaluation (`eval_chain_for_flow` / `step_chain_flow_by_rule`).
#derive(Eq)
priv struct ProbeBox {
  src_ip : IpRange
  dst_ip : IpRange
  src_port : PortSet
}

///|
/// Mutable incremental control-flow state for stepping through a chain rule-by-rule on a
/// single `(target_proto, port)` channel (shared by default-`ACCEPT` audit, explicit
/// exposure checks, and caller-context propagation).
priv struct ChainFlowState {
  mut rem_def : Array[ProbeBox]
  mut rem_may : Array[ProbeBox]
  mut rem_may_reasons : Array[String]
  mut rem_may_span : SourceSpan?
  mut ret_def : Array[ProbeBox]
  mut ret_may : Array[ProbeBox]
  mut ret_may_reasons : Array[String]
  mut ret_may_span : SourceSpan?
  mut overflow_may_return : Bool
}

///|
/// Unified control-flow outcome returned by `eval_chain_for_flow` for any chain
/// (built-in entry hook or nested `JUMP`/`GOTO` subchain):
/// - `ret_def`: exact boxes provably returning to the caller / default policy;
/// - `ret_may`: boxes that may return due to opaque predicates, cycles, or missing targets;
/// - `overflow_may_return`: fail-safe flag when box-splitting budget is exceeded.
priv struct ChainFlowResult {
  ret_def : Array[ProbeBox]
  ret_may : Array[ProbeBox]
  may_reasons : Array[String]
  may_span : SourceSpan?
  overflow_may_return : Bool
}

///|
/// Transport-specific sensitive channel key `(port, proto)` so dual-transport services
/// (e.g. `3389/RDP` on TCP vs UDP) never drop one transport's `FW008` due to the other's `FW007`.
#derive(Eq)
priv struct SensitiveChannelKey {
  port : Int32
  proto : Protocol
}

///|
/// Per-channel gated exposure finding pairing `(port, proto)` with merged unmodeled conditions.
priv struct GatedChannelFinding {
  key : SensitiveChannelKey
  mut conditions : Array[String]
}

///|
/// Maximum non-dominated inbound call contexts tracked per chain before emitting an explicit
/// `FW008` truncation notice (never silently drops unanalyzed paths).
let max_inbound_contexts_per_chain : Int32 = 32

///|
/// Upper bound on buffered deferred contexts waiting for slot reclamation during antichain pruning.
let max_deferred_contexts_per_chain : Int32 = 128

///|
/// Maximum context expansions allowed per chain during fixed-point propagation (P2-1).
let max_inbound_expansions_per_chain : Int32 = 64

///|
/// Minimum global expansion cap across a table (scales with `chains * max_inbound_expansions_per_chain`).
let max_total_inbound_expansions_floor : Int32 = 256

///|
/// Maximum disjoint abstract probe boxes tracked per bucket during control-flow evaluation
/// before degrading conservatively to `FW008` (`overflow_may_return = true`).
let max_probe_boxes : Int32 = 32

///|
/// Total number of sensitive `(port, proto)` channels (7 TCP + 1 UDP for 3389/RDP).
let total_sensitive_channel_count : Int32 = 8

///|
/// Canonical list of high-risk management/database ports checked by `FW007`/`FW008`.
fn sensitive_ports_catalog() -> Array[SensitivePort] {
  [
    { port: 22, service: "SSH", tcp_only: true, },
    { port: 2375, service: "Docker", tcp_only: true, },
    { port: 3306, service: "MySQL", tcp_only: true, },
    { port: 3389, service: "RDP", tcp_only: false, },
    { port: 5432, service: "PostgreSQL", tcp_only: true, },
    { port: 6379, service: "Redis", tcp_only: true, },
    { port: 27017, service: "MongoDB", tcp_only: true, },
  ]
}

///|
/// Runs the full M3 static analysis pipeline (`FW001`–`FW008`) on a parsed `PolicyFile`:
/// 1. Chain jump/goto topology analysis (`FW004`–`FW006`)
/// 2. Sequential 5-tuple rule conflict, call-path-aware exposure, default-`ACCEPT` audit,
///    and unmodeled-extension review (`FW001`–`FW003`, `FW007`–`FW008`)
pub fn analyze_policy(policy : PolicyFile) -> Array[Diagnostic] {
  let diagnostics = analyze_topology(policy)
  let rule_diags = analyze_rules(policy)
  for d in rule_diags {
    diagnostics.push(d)
  }
  diagnostics
}

///|
/// Runs sequential 5-tuple rule analysis (`FW001`–`FW003`, `FW007`–`FW008`) across all tables and chains.
pub fn analyze_rules(policy : PolicyFile) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  for table in policy.tables {
    let table_diags = analyze_table_rules(table)
    for d in table_diags {
      diagnostics.push(d)
    }
  }
  diagnostics
}

///|
/// Runs sequential 5-tuple rule analysis across all chains in a single `Table`, propagating
/// caller jump/goto constraints from `INPUT`/`FORWARD` entry hooks into downstream custom chains.
pub fn analyze_table_rules(table : Table) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  let stats = compute_inbound_contexts_with_stats(table)
  for i in 0..<table.chains.length() {
    let chain = table.chains[i]
    let chain_diags = analyze_chain_rules_internal(
      table.name,
      Some(table),
      chain,
      stats.contexts_per_chain[i],
    )
    for d in chain_diags {
      diagnostics.push(d)
    }
    if stats.truncated_chains[i] {
      let msg = if stats.expansions_per_chain[i] >=
        max_inbound_expansions_per_chain ||
        stats.total_expansions >= stats.max_total_expansions {
        "inbound call-path context budget (expansion work limit \{max_inbound_expansions_per_chain}/chain, \{stats.total_expansions}/\{stats.max_total_expansions} total; processed=\{stats.processed_per_chain[i].length()}) exceeded for chain '\{chain.name}'; remaining inbound paths were truncated and require manual review"
      } else {
        "inbound call-path context budget (\{max_inbound_contexts_per_chain}) exceeded for chain '\{chain.name}'; remaining inbound paths were truncated and require manual review"
      }
      diagnostics.push({
        code: "FW008",
        severity: Info,
        table: table.name,
        chain: chain.name,
        line: chain.span.line,
        span: chain.span,
        related_line: None,
        related_span: None,
        message: msg,
      })
    }
  }
  diagnostics
}

///|
/// Analyzes a single chain's ordered rules top-to-bottom using path-compressed Radix Tries
/// (`Ipv4Trie` / `Ipv6Trie`) to accelerate source-CIDR covering/overlapping candidate lookup.
///
/// Consistency guarantee: uses `chain.is_ipv6` directly (never guesses IPv4 on empty IPv6 chains),
/// and gives identical results to `analyze_table_rules`/`analyze_rules` for active built-in
/// inbound entry hooks without table-level `Jump`/`Goto` targets; custom chains require table-level
/// caller context via `analyze_table_rules`/`analyze_rules`.
pub fn analyze_chain_rules(
  table_name : String,
  chain : Chain,
) -> Array[Diagnostic] {
  let inbound_contexts : Array[InboundContext] = if is_inbound_entry_hook(
      table_name, chain,
    ) {
    [root_inbound_context(chain.is_ipv6)]
  } else {
    []
  }
  analyze_chain_rules_internal(table_name, None, chain, inbound_contexts)
}

///|
/// Returns `true` if `chain` is an active inbound/forwarded built-in entry hook
/// (`INPUT` or `FORWARD` in `filter` / `security` tables).
fn is_inbound_entry_hook(table_name : String, chain : Chain) -> Bool {
  (table_name == "filter" || table_name == "security") &&
  chain.is_builtin_entry(table_name) &&
  (chain.name == "INPUT" || chain.name == "FORWARD")
}

///|
/// Constructs the unconstrained worldwide inbound context for an entry hook.
fn root_inbound_context(is_ipv6 : Bool) -> InboundContext {
  let any_ip = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  {
    dst_ip: any_ip,
    proto: Any,
    src_port: PortSet::any(),
    dst_port: PortSet::any(),
    dst_port_unknown: false,
    has_unmodeled_gate: false,
    iface_constraints: [],
    caller_conditions: [],
    blocked_tcp_ports: [],
    blocked_udp_ports: [],
    cond_blocked_channels: [],
  }
}

///|
/// Canonical ordered list of all 8 sensitive `(port, proto)` channels.
fn sensitive_channels_catalog() -> Array[SensitiveChannelKey] {
  let out : Array[SensitiveChannelKey] = []
  for sp in sensitive_ports_catalog() {
    out.push({ port: sp.port, proto: Tcp, })
    if !sp.tcp_only {
      out.push({ port: sp.port, proto: Udp, })
    }
  }
  out
}

///|
/// Propagates satisfiable worldwide inbound call contexts from `INPUT`/`FORWARD` hooks
/// along live (non-shadowed) `Jump`/`Goto` edges within `table`.
///
/// Key invariants (P1-3, P2-1):
/// - Separates pending queue entries from the compressed `processed` antichain (never charges
///   expansions or records history for contexts evicted before dequeue).
/// - Maintains non-dominated antichains for active (`per_chain`), `deferred`, and `processed`
///   sets, compacting consumed queue prefixes to bound memory.
/// - Enforces explicit per-chain and global expansion work caps (`max_inbound_expansions_per_chain`,
///   `max_total_expansions`) and marks incomplete chains `truncated = true` (emitting `FW008`).
/// - Advances per-channel control flow (`step_chain_flow_by_rule`) along `u_chain.rules` so
///   prior `JUMP` subchain terminations and conditional drops are inherited by downstream calls.
fn compute_inbound_contexts_with_stats(table : Table) -> InboundContextStats {
  let n = table.chains.length()
  let per_chain : Array[Array[InboundContext]] = []
  let processed : Array[Array[InboundContext]] = []
  let deferred : Array[Array[InboundContext]] = []
  let deferred_overflow : Array[Bool] = []
  let truncated : Array[Bool] = []
  let expansions_per_chain : Array[Int32] = []
  for _ in 0..<n {
    per_chain.push([])
    processed.push([])
    deferred.push([])
    deferred_overflow.push(false)
    truncated.push(false)
    expansions_per_chain.push(0)
  }
  if table.name != "filter" && table.name != "security" {
    return {
      contexts_per_chain: per_chain,
      truncated_chains: truncated,
      expansions_per_chain,
      processed_per_chain: processed,
      total_expansions: 0,
      max_total_expansions: max_total_inbound_expansions_floor,
    }
  }
  let chain_index : Map[String, Int32] = Map([])
  for i in 0..<n {
    chain_index[table.chains[i].name] = i
  }
  let mut queue : Array[(Int32, InboundContext)] = []
  let root = root_inbound_context(table.is_ipv6)
  for i in 0..<n {
    if is_inbound_entry_hook(table.name, table.chains[i]) {
      per_chain[i].push(root)
      queue.push((i, root))
    }
  }
  let scaled_cap = n * max_inbound_expansions_per_chain
  let max_total_expansions = if scaled_cap > max_total_inbound_expansions_floor {
    scaled_cap
  } else {
    max_total_inbound_expansions_floor
  }
  let channels = sensitive_channels_catalog()
  let any_src = if table.is_ipv6 {
    IpRange::any_v6()
  } else {
    IpRange::any_v4()
  }
  let mut total_expansions : Int32 = 0
  let mut head = 0
  while head < queue.length() {
    let (u_idx, ctx) = queue[head]
    head += 1
    // Reclaim consumed queue prefix periodically so memory stays bounded.
    if head >= 64 && head * 2 >= queue.length() {
      let compacted : Array[(Int32, InboundContext)] = []
      for k in head..<queue.length() {
        compacted.push(queue[k])
      }
      queue = compacted
      head = 0
    }
    // Skip stale or already-covered contexts WITHOUT charging expansion work or touching history.
    if !contains_context(per_chain[u_idx], ctx) ||
      is_subsumed_by_any(processed[u_idx], ctx) {
      continue
    }
    if expansions_per_chain[u_idx] >= max_inbound_expansions_per_chain ||
      total_expansions >= max_total_expansions {
      truncated[u_idx] = true
      continue
    }
    expansions_per_chain[u_idx] = expansions_per_chain[u_idx] + 1
    total_expansions += 1
    insert_compressed_antichain(processed[u_idx], ctx)
    let u_chain = table.chains[u_idx]
    let prior_exact : Array[Rule] = []
    // Track per-channel surviving flow across `u_chain.rules` using the unified flow stepper.
    let base_box : ProbeBox = {
      src_ip: any_src,
      dst_ip: ctx.dst_ip,
      src_port: ctx.src_port,
    }
    let ch_states : Array[ChainFlowState] = []
    for ch in channels {
      let already_blocked = is_port_blocked_in_ctx(ctx, ch.proto, ch.port)
      let st = if already_blocked {
        new_chain_flow_state([])
      } else {
        match find_cond_block_in_ctx(ctx, ch.proto, ch.port) {
          Some(reasons) => {
            let s = new_chain_flow_state([])
            s.rem_may = [base_box]
            s.rem_may_reasons = reasons
            s
          }
          None => new_chain_flow_state([base_box])
        }
      }
      ch_states.push(st)
    }
    let visited : Array[String] = [u_chain.name]
    for rule in u_chain.rules {
      // Skip shadowed/dead rules (including shadowed Jump/Goto edges).
      if is_rule_occluded_by_prior(rule, prior_exact) {
        continue
      }
      match rule.action.target_chain() {
        Some(target) =>
          match chain_index.get(target) {
            Some(v_idx) => {
              let cur_blocked_tcp : Array[Int32] = []
              let cur_blocked_udp : Array[Int32] = []
              let cur_cond_blocks : Array[CondChannelBlock] = []
              for c_idx in 0..<channels.length() {
                let ch = channels[c_idx]
                let st = ch_states[c_idx]
                if !reaches_broad_internet(st.rem_def, table.is_ipv6) {
                  if st.overflow_may_return ||
                    reaches_broad_internet_union(
                      st.rem_def,
                      st.rem_may,
                      table.is_ipv6,
                    ) {
                    cur_cond_blocks.push({
                      port: ch.port,
                      proto: ch.proto,
                      reasons: st.rem_may_reasons,
                    })
                  } else {
                    match ch.proto {
                      Tcp => push_unique_int(cur_blocked_tcp, ch.port)
                      Udp => push_unique_int(cur_blocked_udp, ch.port)
                      _ => ()
                    }
                  }
                }
              }
              let next_contexts = narrow_context_by_rule(
                ctx, rule, cur_blocked_tcp, cur_blocked_udp, cur_cond_blocks,
              )
              for next_ctx in next_contexts {
                admit_inbound_context(
                  v_idx, next_ctx, per_chain, processed, deferred, deferred_overflow,
                  queue, head,
                )
              }
            }
            None => ()
          }
        None => ()
      }
      // Advance every sensitive channel's surviving flow past `rule` (consuming prior JUMPs & drops).
      for c_idx in 0..<channels.length() {
        let ch = channels[c_idx]
        step_chain_flow_by_rule(
          Some(table),
          u_chain.name,
          ch_states[c_idx],
          rule,
          ch.proto,
          ch.port,
          visited,
        )
      }
      if rule.action.terminates_current_chain() && rule.is_exact_match_space() {
        prior_exact.push(rule)
      }
    }
  }
  // Determine final truncation from expansion exhaustion OR remaining non-subsumed deferred contexts.
  for i in 0..<n {
    if deferred_overflow[i] {
      truncated[i] = true
    } else if !truncated[i] {
      for dctx in deferred[i] {
        if !is_subsumed_by_any(per_chain[i], dctx) {
          truncated[i] = true
          break
        }
      }
    }
  }
  // Propagate truncation status downstream so chains only reachable past a truncated hub
  // also report incomplete analysis rather than silent safety.
  let trunc_queue : Array[Int32] = []
  for i in 0..<n {
    if truncated[i] {
      trunc_queue.push(i)
    }
  }
  let mut t_head = 0
  while t_head < trunc_queue.length() {
    let cur_idx = trunc_queue[t_head]
    t_head += 1
    for rule in table.chains[cur_idx].rules {
      match rule.action.target_chain() {
        Some(target) =>
          match chain_index.get(target) {
            Some(next_idx) =>
              if !truncated[next_idx] {
                truncated[next_idx] = true
                trunc_queue.push(next_idx)
              }
            None => ()
          }
        None => ()
      }
    }
  }
  {
    contexts_per_chain: per_chain,
    truncated_chains: truncated,
    expansions_per_chain,
    processed_per_chain: processed,
    total_expansions,
    max_total_expansions,
  }
}

///|
/// Inserts `ctx` into a compressed non-dominated antichain `antichain` in place,
/// evicting any older entries subsumed by `ctx`.
fn insert_compressed_antichain(
  antichain : Array[InboundContext],
  ctx : InboundContext,
) -> Unit {
  if is_subsumed_by_any(antichain, ctx) {
    return
  }
  let retained : Array[InboundContext] = []
  for old in antichain {
    if !context_subsumes(ctx, old) {
      retained.push(old)
    }
  }
  antichain.clear()
  for kept in retained {
    antichain.push(kept)
  }
  antichain.push(ctx)
}

///|
/// Returns `true` if the unconsumed suffix of `queue[head..]` already holds a pending item
/// for `v_idx` that subsumes `candidate`.
fn is_pending_subsumed(
  queue : Array[(Int32, InboundContext)],
  head : Int32,
  v_idx : Int32,
  candidate : InboundContext,
) -> Bool {
  for k in head..<queue.length() {
    let (q_idx, q_ctx) = queue[k]
    if q_idx == v_idx && context_subsumes(q_ctx, candidate) {
      return true
    }
  }
  false
}

///|
/// Admits `candidate` into chain `v_idx`'s non-dominated antichain `per_chain[v_idx]`.
/// When `candidate` subsumes older narrower contexts, those slots are reclaimed immediately
/// and buffered `deferred[v_idx]` candidates are retried. Pending queue entries are NOT
/// recorded in `processed` until actually dequeued and expanded.
fn admit_inbound_context(
  v_idx : Int32,
  candidate : InboundContext,
  per_chain : Array[Array[InboundContext]],
  processed : Array[Array[InboundContext]],
  deferred : Array[Array[InboundContext]],
  deferred_overflow : Array[Bool],
  queue : Array[(Int32, InboundContext)],
  head : Int32,
) -> Unit {
  if is_subsumed_by_any(per_chain[v_idx], candidate) {
    return
  }
  // Reclaim slots occupied by any previously stored context strictly subsumed by `candidate`.
  let retained : Array[InboundContext] = []
  for old in per_chain[v_idx] {
    if !context_subsumes(candidate, old) {
      retained.push(old)
    }
  }
  let freed_slots = retained.length() < per_chain[v_idx].length()
  per_chain[v_idx] = retained
  if per_chain[v_idx].length() < max_inbound_contexts_per_chain {
    per_chain[v_idx].push(candidate)
    if !is_subsumed_by_any(processed[v_idx], candidate) &&
      !is_pending_subsumed(queue, head, v_idx, candidate) {
      queue.push((v_idx, candidate))
    }
    if freed_slots && !deferred[v_idx].is_empty() {
      let pending = deferred[v_idx]
      deferred[v_idx] = []
      for dctx in pending {
        admit_inbound_context(
          v_idx, dctx, per_chain, processed, deferred, deferred_overflow, queue,
          head,
        )
      }
    }
  } else if !is_subsumed_by_any(deferred[v_idx], candidate) {
    // Also maintain `deferred[v_idx]` as a non-dominated antichain so broader deferred contexts
    // reclaim deferred slots from narrower deferred contexts.
    let kept_deferred : Array[InboundContext] = []
    for old_def in deferred[v_idx] {
      if !context_subsumes(candidate, old_def) {
        kept_deferred.push(old_def)
      }
    }
    deferred[v_idx] = kept_deferred
    if deferred[v_idx].length() < max_deferred_contexts_per_chain {
      deferred[v_idx].push(candidate)
    } else {
      deferred_overflow[v_idx] = true
    }
  }
}

///|
/// Returns `true` if `xs` already contains `target`.
fn contains_context(
  xs : Array[InboundContext],
  target : InboundContext,
) -> Bool {
  for x in xs {
    if x == target {
      return true
    }
  }
  false
}

///|
/// Returns `true` if `candidate` is equal to or strictly dominated by any context in `existing`,
/// meaning `candidate` cannot expose any additional sensitive port or stronger severity.
fn is_subsumed_by_any(
  existing : Array[InboundContext],
  candidate : InboundContext,
) -> Bool {
  for broader in existing {
    if context_subsumes(broader, candidate) {
      return true
    }
  }
  false
}

///|
/// Returns `true` if `broader` covers at least every exposure reachable under `narrower`
/// with equal or stronger diagnostic certainty (direct `FW007` dominates gated `FW008`).
fn context_subsumes(
  broader : InboundContext,
  narrower : InboundContext,
) -> Bool {
  if broader == narrower {
    return true
  }
  let gate_ok = !broader.has_unmodeled_gate ||
    (
      narrower.has_unmodeled_gate &&
      broader.caller_conditions == narrower.caller_conditions &&
      broader.iface_constraints == narrower.iface_constraints
    )
  let unknown_ok = !narrower.dst_port_unknown || broader.dst_port_unknown
  broader.dst_ip.contains(narrower.dst_ip) &&
  broader.proto.contains(narrower.proto) &&
  broader.src_port.contains(narrower.src_port) &&
  broader.dst_port.contains(narrower.dst_port) &&
  gate_ok &&
  unknown_ok &&
  is_int_subset(broader.blocked_tcp_ports, narrower.blocked_tcp_ports) &&
  is_int_subset(broader.blocked_udp_ports, narrower.blocked_udp_ports) &&
  cond_blocks_subsumed(broader.cond_blocked_channels, narrower)
}

///|
/// Returns `true` if every conditionally-blocked channel in `broader_conds` is at least as
/// restricted in `narrower` (either fully blocked or conditionally blocked with identical reasons).
fn cond_blocks_subsumed(
  broader_conds : Array[CondChannelBlock],
  narrower : InboundContext,
) -> Bool {
  for bc in broader_conds {
    if is_port_blocked_in_ctx(narrower, bc.proto, bc.port) {
      continue
    }
    match find_cond_block_in_ctx(narrower, bc.proto, bc.port) {
      Some(reasons) => if reasons != bc.reasons { return false }
      None => return false
    }
  }
  true
}

///|
/// Returns `true` if `(proto, port)` is recorded as completely blocked in `ctx`.
fn is_port_blocked_in_ctx(
  ctx : InboundContext,
  proto : Protocol,
  port : Int32,
) -> Bool {
  match proto {
    Tcp => contains_int(ctx.blocked_tcp_ports, port)
    Udp => contains_int(ctx.blocked_udp_ports, port)
    _ => true
  }
}

///|
/// Looks up conditional-block reasons for `(proto, port)` in `ctx`, if present.
fn find_cond_block_in_ctx(
  ctx : InboundContext,
  proto : Protocol,
  port : Int32,
) -> Array[String]? {
  for cb in ctx.cond_blocked_channels {
    if cb.proto == proto && cb.port == port {
      return Some(cb.reasons)
    }
  }
  None
}

///|
/// Returns `true` if every integer in `sub` also appears in `sup`.
fn is_int_subset(sub : Array[Int32], sup : Array[Int32]) -> Bool {
  for x in sub {
    if !contains_int(sup, x) {
      return false
    }
  }
  true
}

///|
/// Returns `true` if `rule` (without 5-tuple negations) is completely occluded by `prior_exact`.
fn is_rule_occluded_by_prior(rule : Rule, prior_exact : Array[Rule]) -> Bool {
  if has_tuple_negation(rule) {
    return false
  }
  for prev in prior_exact {
    if prev.covers_match(rule) {
      return true
    }
  }
  false
}

///|
/// Computes the exact address-interval set difference `a \ b` for same-family `IpRange` values.
/// Returns `[]` when `b` completely covers `a`, `[a]` when disjoint, 1 interval when `b` trims
/// one end, or `[left, right]` when `b` carves an interior hole inside `a`.
fn subtract_ip_range(a : IpRange, b : IpRange) -> Array[IpRange] {
  match (a, b) {
    (V4(ra), V4(rb)) => {
      if rb.contains(ra) {
        return []
      }
      if !ra.overlaps(rb) {
        return [a]
      }
      let out : Array[IpRange] = []
      if ra.start < rb.start {
        out.push(V4({ start: ra.start, end: rb.start - 1U, }))
      }
      if rb.end < ra.end {
        out.push(V4({ start: rb.end + 1U, end: ra.end, }))
      }
      out
    }
    (V6(ra), V6(rb)) => {
      if rb.contains(ra) {
        return []
      }
      if !ra.overlaps(rb) {
        return [a]
      }
      let out : Array[IpRange] = []
      if ra.start < rb.start {
        out.push(V6({ start: ra.start, end: ipv6_sub_one(rb.start), }))
      }
      if rb.end < ra.end {
        out.push(V6({ start: ipv6_add_one(rb.end), end: ra.end, }))
      }
      out
    }
    _ => []
  }
}

///|
/// Adds `1` to a 128-bit `Ipv6Addr` (caller guarantees `addr < max_ipv6`).
fn ipv6_add_one(addr : Ipv6Addr) -> Ipv6Addr {
  if addr.lo == 0xFFFF_FFFF_FFFF_FFFFUL {
    Ipv6Addr::new(addr.hi + 1UL, 0UL)
  } else {
    Ipv6Addr::new(addr.hi, addr.lo + 1UL)
  }
}

///|
/// Subtracts `1` from a 128-bit `Ipv6Addr` (caller guarantees `addr > ::`).
fn ipv6_sub_one(addr : Ipv6Addr) -> Ipv6Addr {
  if addr.lo == 0UL {
    Ipv6Addr::new(addr.hi - 1UL, 0xFFFF_FFFF_FFFF_FFFFUL)
  } else {
    Ipv6Addr::new(addr.hi, addr.lo - 1UL)
  }
}

///|
/// Narrows `base` by a positive or negated IP predicate, returning 0, 1, or 2 exact intervals.
fn narrow_ip_range(
  base : IpRange,
  pred : IpRange,
  negated : Bool,
) -> Array[IpRange] {
  if negated {
    subtract_ip_range(base, pred)
  } else {
    match base.intersect(pred) {
      Some(ip) => [ip]
      None => []
    }
  }
}

///|
/// Computes the effective port-bearing protocol after intersecting `ctx_proto` with a rule's
/// protocol predicate (supporting both positive `-p` and negated `! -p`).
fn intersect_effective_protocol(
  ctx_proto : Protocol,
  rule_proto : Protocol,
  negated : Bool,
) -> Protocol? {
  let eff = if negated {
    match rule_proto {
      Any => return None
      Tcp =>
        match ctx_proto {
          Tcp => return None
          Udp => Udp
          Any => Udp
          _ => return None
        }
      Udp =>
        match ctx_proto {
          Udp => return None
          Tcp => Tcp
          Any => Tcp
          _ => return None
        }
      _ => if ctx_proto == rule_proto { return None } else { ctx_proto }
    }
  } else {
    match ctx_proto.intersect(rule_proto) {
      Some(p) => p
      None => return None
    }
  }
  if eff.supports_ports() {
    Some(eff)
  } else {
    None
  }
}

///|
/// Computes the effective `PortSet` after applying a positive or negated port predicate onto `base`.
fn narrow_port_set(base : PortSet, pred : PortSet, negated : Bool) -> PortSet? {
  if negated {
    subtract_port_set(base, pred)
  } else {
    base.intersect(pred)
  }
}

///|
/// Classifies a rule's interface predicates (`-i`, `! -i`, `-o`, `! -o`) uniformly across
/// explicit exposure checks, inbound call contexts, and default-policy evaluation (P1-2):
/// - Positive `-i lo` => `LoopbackOnly` (external packets never match).
/// - `! -i lo` with no `-o` => `Unrestricted` (every external packet matches).
/// - Any other `-i` / `-o` constraint => `Conditional(...)` (requires `FW008` review).
fn classify_rule_iface_gate(rule : Rule) -> IfaceGateKind {
  if rule.in_iface == Some("lo") && !rule.negate_in_iface {
    return LoopbackOnly
  }
  let constraints : Array[IfaceConstraint] = []
  match rule.in_iface {
    Some("lo") => ()
    Some(name) =>
      constraints.push({ is_out: false, name, negated: rule.negate_in_iface, })
    None => ()
  }
  match rule.out_iface {
    Some(name) =>
      constraints.push({ is_out: true, name, negated: rule.negate_out_iface, })
    None => ()
  }
  if constraints.is_empty() {
    Unrestricted
  } else {
    Conditional(constraints)
  }
}

///|
/// Formats an `IfaceConstraint` in canonical `iptables` syntax (e.g. `"-i eth0"`, `"! -o docker0"`).
fn format_iface_constraint(c : IfaceConstraint) -> String {
  let flag = if c.is_out { "-o" } else { "-i" }
  if c.negated {
    "! \{flag} \{c.name}"
  } else {
    "\{flag} \{c.name}"
  }
}

///|
/// Formats an array of `IfaceConstraint`s into human-readable condition strings.
fn format_iface_constraint_list(cs : Array[IfaceConstraint]) -> Array[String] {
  let out : Array[String] = []
  for c in cs {
    out.push(format_iface_constraint(c))
  }
  out
}

///|
/// Returns `true` if `iptables` interface pattern `pat` (supporting trailing `+` wildcard)
/// covers every interface matched by `other`.
fn iface_pattern_covers(pat : String, other : String) -> Bool {
  if pat == other {
    return true
  }
  if pat.has_suffix("+") {
    let prefix = pat[0:pat.length() - 1].to_owned()
    other.has_prefix(prefix)
  } else {
    false
  }
}

///|
/// Returns `true` if two positive `iptables` interface patterns can match a common interface.
fn iface_patterns_overlap(a : String, b : String) -> Bool {
  iface_pattern_covers(a, b) || iface_pattern_covers(b, a)
}

///|
/// Merges `added` interface constraints onto `existing`, returning `None` if contradictory
/// (e.g. `-i eth0` combined with `! -i eth0`, or `-i eth0` combined with disjoint `-i wg0`).
fn merge_iface_constraints(
  existing : Array[IfaceConstraint],
  added : Array[IfaceConstraint],
) -> Array[IfaceConstraint]? {
  let out : Array[IfaceConstraint] = []
  for e in existing {
    out.push(e)
  }
  for c in added {
    for e in out {
      if e.is_out != c.is_out {
        continue
      }
      if e.name == c.name && e.negated != c.negated {
        return None
      }
      if !e.negated && !c.negated && !iface_patterns_overlap(e.name, c.name) {
        return None
      }
      if !e.negated && c.negated && iface_pattern_covers(c.name, e.name) {
        return None
      }
      if e.negated && !c.negated && iface_pattern_covers(e.name, c.name) {
        return None
      }
    }
    let mut dup = false
    for e in out {
      if e == c {
        dup = true
        break
      }
    }
    if !dup {
      out.push(c)
    }
  }
  out.sort_by(fn(a, b) {
    if a.is_out != b.is_out {
      if a.is_out {
        1
      } else {
        -1
      }
    } else if a.negated != b.negated {
      if a.negated {
        1
      } else {
        -1
      }
    } else {
      a.name.compare(b.name)
    }
  })
  Some(out)
}

///|
/// Intersects `ctx` with a caller `Jump`/`Goto` `rule`, returning 0, 1, or 2 narrowed contexts
/// (2 when negated `! -d` splits `ctx.dst_ip` into exact left/right intervals).
/// Preserves interface constraints (P1-2) and canonicalizes blocked/conditional channel lists
/// against `(next_proto, next_dst_port)` so irrelevant channels never pollute subsumption.
fn narrow_context_by_rule(
  ctx : InboundContext,
  rule : Rule,
  blocked_tcp : Array[Int32],
  blocked_udp : Array[Int32],
  cond_blocks : Array[CondChannelBlock],
) -> Array[InboundContext] {
  if is_established_return_heuristic(rule) {
    return []
  }
  let rule_iface_constraints = match classify_rule_iface_gate(rule) {
    LoopbackOnly => return []
    Unrestricted => []
    Conditional(cs) => cs
  }
  let next_iface_constraints = match
    merge_iface_constraints(ctx.iface_constraints, rule_iface_constraints) {
    Some(cs) => cs
    None => return []
  }
  if rule.negate_src_ip {
    if rule.match_space.src_ip.is_any() {
      return []
    }
  } else if !rule.match_space.src_ip.is_any() {
    return []
  }
  let next_dst_ips = narrow_ip_range(
    ctx.dst_ip,
    rule.match_space.dst_ip,
    rule.negate_dst_ip,
  )
  if next_dst_ips.is_empty() {
    return []
  }
  let next_proto = match
    intersect_effective_protocol(
      ctx.proto,
      rule.match_space.proto,
      rule.negate_proto,
    ) {
    Some(p) => p
    None => return []
  }
  let next_src_port = match
    narrow_port_set(
      ctx.src_port,
      rule.match_space.src_port,
      rule.negate_src_port,
    ) {
    Some(ps) => ps
    None => return []
  }
  let mut next_dst_port = ctx.dst_port
  let mut next_dst_port_unknown = ctx.dst_port_unknown
  if rule.has_unmodeled_match && !rule.has_explicit_dst_port {
    next_dst_port_unknown = true
  } else {
    match
      narrow_port_set(
        ctx.dst_port,
        rule.match_space.dst_port,
        rule.negate_dst_port,
      ) {
      Some(ps) => next_dst_port = ps
      None => return []
    }
  }
  let rule_has_gate = rule.has_unmodeled_match ||
    !rule_iface_constraints.is_empty()
  let next_has_gate = ctx.has_unmodeled_gate || rule_has_gate
  let rule_all_conds = merge_sorted_strings(
    collect_unmodeled_condition_list(rule),
    format_iface_constraint_list(rule_iface_constraints),
  )
  let next_conds = merge_sorted_strings(ctx.caller_conditions, rule_all_conds)
  // Canonicalize per-channel block/conditional lists to channels reachable under `(next_proto, next_dst_port)`.
  let next_btcp : Array[Int32] = []
  if next_proto.contains(Tcp) {
    for p in blocked_tcp {
      if next_dst_port_unknown || next_dst_port.contains_port(p) {
        push_unique_int(next_btcp, p)
      }
    }
    next_btcp.sort()
  }
  let next_budp : Array[Int32] = []
  if next_proto.contains(Udp) {
    for p in blocked_udp {
      if next_dst_port_unknown || next_dst_port.contains_port(p) {
        push_unique_int(next_budp, p)
      }
    }
    next_budp.sort()
  }
  let next_cond_blocks : Array[CondChannelBlock] = []
  for cb in cond_blocks {
    let proto_rel = next_proto.contains(cb.proto)
    let port_rel = next_dst_port_unknown || next_dst_port.contains_port(cb.port)
    let already_hard_blocked = match cb.proto {
      Tcp => contains_int(next_btcp, cb.port)
      Udp => contains_int(next_budp, cb.port)
      _ => true
    }
    if proto_rel && port_rel && !already_hard_blocked {
      next_cond_blocks.push(cb)
    }
  }
  let out : Array[InboundContext] = []
  for dst_ip in next_dst_ips {
    out.push({
      dst_ip,
      proto: next_proto,
      src_port: next_src_port,
      dst_port: next_dst_port,
      dst_port_unknown: next_dst_port_unknown,
      has_unmodeled_gate: next_has_gate,
      iface_constraints: next_iface_constraints,
      caller_conditions: next_conds,
      blocked_tcp_ports: next_btcp,
      blocked_udp_ports: next_budp,
      cond_blocked_channels: next_cond_blocks,
    })
  }
  out
}

///|
/// Computes exact set difference `a \ b` for two `PortSet`s, returning `None` if empty.
fn subtract_port_set(a : PortSet, b : PortSet) -> PortSet? {
  let mut cur = a.ranges()
  for rem in b.ranges() {
    let next : Array[PortRange] = []
    for seg in cur {
      if rem.end < seg.start || rem.start > seg.end {
        next.push(seg)
      } else {
        if seg.start < rem.start {
          next.push({ start: seg.start, end: rem.start - 1, })
        }
        if rem.end < seg.end {
          next.push({ start: rem.end + 1, end: seg.end, })
        }
      }
    }
    cur = next
  }
  PortSet::from_ranges(cur)
}

///|
/// Internal chain analyzer parameterized by optional parent `Table` and satisfiable inbound contexts.
fn analyze_chain_rules_internal(
  table_name : String,
  table_opt : Table?,
  chain : Chain,
  inbound_contexts : Array[InboundContext],
) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  let rules = chain.rules
  let v4_trie : Ipv4Trie[Int32] = Ipv4Trie::new()
  let v6_trie : Ipv6Trie[Int32] = Ipv6Trie::new()
  let v4_non_cidr : Array[Int32] = []
  let v6_non_cidr : Array[Int32] = []
  let v4_all_live : Array[Int32] = []
  let v6_all_live : Array[Int32] = []
  for j in 0..<rules.length() {
    let cur = rules[j]
    let src_cidr = cache_src_cidr(cur.match_space.src_ip)
    // 1. Check full containment by an earlier live exact chain-terminating rule (FW001 / FW002).
    let mut is_dead = false
    let mut cover_candidates : Array[Int32] = []
    if !cur.negate_src_ip {
      cover_candidates = collect_cover_candidates(
        src_cidr, v4_trie, v6_trie, v4_non_cidr, v6_non_cidr, v4_all_live, v6_all_live,
      )
    }
    if !has_tuple_negation(cur) {
      let mut earliest_cover : Int32? = None
      for i in cover_candidates {
        if rules[i].covers_match(cur) {
          match earliest_cover {
            None => earliest_cover = Some(i)
            Some(best) => if i < best { earliest_cover = Some(i) }
          }
        }
      }
      if earliest_cover is Some(i) {
        let prev = rules[i]
        is_dead = true
        if prev.action == cur.action {
          diagnostics.push({
            code: "FW002",
            severity: Warning,
            table: table_name,
            chain: chain.name,
            line: cur.line,
            span: cur.span,
            related_line: Some(prev.line),
            related_span: Some(prev.span),
            message: "redundant rule (\{cur.action.to_string()}) is completely covered by earlier rule at line \{prev.line} (\{prev.action.to_string()})",
          })
        } else {
          diagnostics.push({
            code: "FW001",
            severity: Error,
            table: table_name,
            chain: chain.name,
            line: cur.line,
            span: cur.span,
            related_line: Some(prev.line),
            related_span: Some(prev.span),
            message: "shadowed rule (\{cur.action.to_string()}) is completely occluded by earlier rule at line \{prev.line} (\{prev.action.to_string()})",
          })
        }
      }
    }
    if is_dead {
      continue
    }
    // 2. Check partial conflicting overlap (FW003) between two live exact allow/deny verdict rules.
    if cur.action.is_terminal_verdict() && cur.is_exact_match_space() {
      let overlap_candidates = collect_overlap_candidates(
        src_cidr, v4_trie, v6_trie, v4_non_cidr, v6_non_cidr, v4_all_live, v6_all_live,
      )
      overlap_candidates.sort()
      let mut last_seen = -1
      for i in overlap_candidates {
        if i == last_seen {
          continue
        }
        last_seen = i
        let prev = rules[i]
        if prev.action.is_terminal_verdict() &&
          is_allow_action(prev.action) != is_allow_action(cur.action) &&
          prev.overlaps_match(cur) &&
          !prev.covers_match(cur) &&
          !cur.covers_match(prev) {
          diagnostics.push({
            code: "FW003",
            severity: Warning,
            table: table_name,
            chain: chain.name,
            line: cur.line,
            span: cur.span,
            related_line: Some(prev.line),
            related_span: Some(prev.span),
            message: "conflicting partial overlap with earlier rule at line \{prev.line} (\{prev.action.to_string()} vs \{cur.action.to_string()})",
          })
        }
      }
    }
    // 3. Check worldwide exposure of unblocked sensitive ports under active inbound call contexts.
    if !inbound_contexts.is_empty() {
      check_sensitive_port_exposure(
        table_name, table_opt, chain, j, cur, inbound_contexts, diagnostics,
      )
    }
    // 4. Index live exact chain-terminating rules into the family-specific Radix Trie once.
    if cur.action.terminates_current_chain() && cur.is_exact_match_space() {
      match src_cidr {
        V4Cidr(cidr) => {
          v4_all_live.push(j)
          v4_trie.insert(cidr, j)
        }
        V4NonCidr => {
          v4_all_live.push(j)
          v4_non_cidr.push(j)
        }
        V6Cidr(cidr) => {
          v6_all_live.push(j)
          v6_trie.insert(cidr, j)
        }
        V6NonCidr => {
          v6_all_live.push(j)
          v6_non_cidr.push(j)
        }
      }
    }
  }
  // 5. Audit default `ACCEPT` policy on inbound/forwarded entry hooks using the unified
  //    control-flow evaluator (handles non-exact early exits, `RETURN`, `JUMP`, and `GOTO`).
  if is_inbound_entry_hook(table_name, chain) &&
    chain.default_policy == ChainPolicy::Accept {
    audit_default_accept_chain(table_name, table_opt, chain, diagnostics)
  }
  diagnostics
}

///|
/// Audits whether worldwide sensitive-port traffic can reach a built-in inbound chain's
/// default `ACCEPT` policy, using `eval_chain_for_flow` uniformly across the entry chain
/// and any nested `JUMP` / `GOTO` subchains (P0-1, P1-1, P1-3).
fn audit_default_accept_chain(
  table_name : String,
  table_opt : Table?,
  chain : Chain,
  diagnostics : Array[Diagnostic],
) -> Unit {
  let any_src = if chain.is_ipv6 {
    IpRange::any_v6()
  } else {
    IpRange::any_v4()
  }
  let any_cidr = if chain.is_ipv6 { "::/0" } else { "0.0.0.0/0" }
  let root_box : ProbeBox = {
    src_ip: any_src,
    dst_ip: any_src,
    src_port: PortSet::any(),
  }
  let confirmed_channels : Array[SensitiveChannelKey] = []
  let uncertain_channels : Array[SensitiveChannelKey] = []
  let mut uncertain_reasons : Array[String] = []
  let mut earliest_related_span : SourceSpan? = None
  for sp in sensitive_ports_catalog() {
    let protos : Array[Protocol] = if sp.tcp_only { [Tcp] } else { [Tcp, Udp] }
    for target_proto in protos {
      let key : SensitiveChannelKey = { port: sp.port, proto: target_proto, }
      let visited : Array[String] = [chain.name]
      let res = eval_chain_for_flow(
        table_opt,
        chain,
        [root_box],
        target_proto,
        sp.port,
        visited,
      )
      if reaches_broad_internet(res.ret_def, chain.is_ipv6) {
        push_unique_channel(confirmed_channels, key)
      } else if res.overflow_may_return ||
        reaches_broad_internet_union(res.ret_def, res.ret_may, chain.is_ipv6) {
        push_unique_channel(uncertain_channels, key)
        uncertain_reasons = merge_sorted_strings(
          uncertain_reasons,
          res.may_reasons,
        )
        if res.may_span is Some(rs) {
          earliest_related_span = pick_min_span(earliest_related_span, rs)
        }
      }
    }
  }
  if !confirmed_channels.is_empty() {
    let ports_str = format_channel_list(confirmed_channels)
    diagnostics.push({
      code: "FW007",
      severity: Warning,
      table: table_name,
      chain: chain.name,
      line: chain.span.line,
      span: chain.span,
      related_line: None,
      related_span: None,
      message: "default chain policy ACCEPT exposes sensitive port(s) [\{ports_str}] to worldwide traffic (\{any_cidr})",
    })
  }
  if !uncertain_channels.is_empty() {
    let ports_str = format_channel_list(uncertain_channels)
    let reasons_str = join_comma(uncertain_reasons)
    let related_line : Int32? = match earliest_related_span {
      Some(sp) => Some(sp.line)
      None => None
    }
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table_name,
      chain: chain.name,
      line: chain.span.line,
      span: chain.span,
      related_line,
      related_span: earliest_related_span,
      message: "default chain policy ACCEPT (\{any_cidr}) may be reached on sensitive port(s) [\{ports_str}] due to conditional/unverified control flow [\{reasons_str}]; manual review required",
    })
  }
}

///|
/// Creates an initial `ChainFlowState` with `incoming` boxes in `rem_def`.
fn new_chain_flow_state(incoming : Array[ProbeBox]) -> ChainFlowState {
  {
    rem_def: copy_probe_boxes(incoming),
    rem_may: [],
    rem_may_reasons: [],
    rem_may_span: None,
    ret_def: [],
    ret_may: [],
    ret_may_reasons: [],
    ret_may_span: None,
    overflow_may_return: false,
  }
}

///|
/// Unified rule-order control-flow evaluator shared by built-in entry chains and nested
/// `JUMP`/`GOTO` subchains:
/// - Exact modeled 5-tuple predicates losslessly partition remaining `ProbeBox` flows;
/// - Opaque predicates (unmodeled modules/flags or non-loopback interfaces) conservatively keep
///   both the taken and skipped branches in `ret_may` / `rem_may` with source-line provenance;
/// - `JUMP(target)` resumes evaluation in the current chain for boxes returning from `target`;
/// - `GOTO(target)` exits the current chain directly with `target`'s returning boxes.
fn eval_chain_for_flow(
  table_opt : Table?,
  chain : Chain,
  incoming : Array[ProbeBox],
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
) -> ChainFlowResult {
  let st = new_chain_flow_state(incoming)
  for rule in chain.rules {
    if st.rem_def.is_empty() && st.rem_may.is_empty() {
      break
    }
    step_chain_flow_by_rule(
      table_opt,
      chain.name,
      st,
      rule,
      target_proto,
      port,
      visited,
    )
  }
  // Any remaining flow falls off the end of the chain back to its caller / default policy.
  if !st.rem_def.is_empty() {
    let (next_ret_def, ov) = append_probe_boxes(st.ret_def, st.rem_def)
    st.ret_def = next_ret_def
    if ov {
      st.overflow_may_return = true
    }
  }
  if !st.rem_may.is_empty() {
    let (next_ret_may, ov) = append_probe_boxes(st.ret_may, st.rem_may)
    st.ret_may = next_ret_may
    if ov {
      st.overflow_may_return = true
    }
    st.ret_may_reasons = merge_sorted_strings(
      st.ret_may_reasons,
      st.rem_may_reasons,
    )
    st.ret_may_span = merge_min_opt_span(st.ret_may_span, st.rem_may_span)
  }
  {
    ret_def: st.ret_def,
    ret_may: st.ret_may,
    may_reasons: st.ret_may_reasons,
    may_span: st.ret_may_span,
    overflow_may_return: st.overflow_may_return,
  }
}

///|
/// Evaluates the chain prefix `chain.rules[0..<stop_idx]` for a single `(target_proto, port)`
/// channel starting from `incoming`, returning the surviving `ChainFlowState` reaching rule `stop_idx`.
fn eval_chain_prefix_for_channel(
  table_opt : Table?,
  chain : Chain,
  stop_idx : Int32,
  incoming : Array[ProbeBox],
  target_proto : Protocol,
  port : Int32,
) -> ChainFlowState {
  let st = new_chain_flow_state(incoming)
  let visited : Array[String] = [chain.name]
  for idx in 0..<stop_idx {
    if st.rem_def.is_empty() && st.rem_may.is_empty() {
      break
    }
    step_chain_flow_by_rule(
      table_opt,
      chain.name,
      st,
      chain.rules[idx],
      target_proto,
      port,
      visited,
    )
  }
  st
}

///|
/// Advances `st` by one ordered `rule` in `chain_name` for `(target_proto, port)`,
/// sharing the exact same interface classification (`classify_rule_iface_gate`),
/// 3-tuple partitioning (`split_probe_boxes`), and `JUMP`/`GOTO` semantics everywhere.
fn step_chain_flow_by_rule(
  table_opt : Table?,
  chain_name : String,
  st : ChainFlowState,
  rule : Rule,
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
) -> Unit {
  if st.rem_def.is_empty() && st.rem_may.is_empty() {
    return
  }
  if !rule_can_match_probe_l4(rule, target_proto, port) {
    return
  }
  match rule.action {
    Log | Count => return
    _ => ()
  }
  let has_iface_gate = match classify_rule_iface_gate(rule) {
    Conditional(_) => true
    _ => false
  }
  let is_opaque = rule.has_unmodeled_match || has_iface_gate
  let reason = describe_conditional_rule(chain_name, rule)
  let (m_def, u_def, ov_def) = split_probe_boxes(st.rem_def, rule)
  let (m_may, u_may, ov_may) = split_probe_boxes(st.rem_may, rule)
  if ov_def || ov_may {
    st.overflow_may_return = true
    st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [reason])
    st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
    st.rem_may_reasons = merge_sorted_strings(st.rem_may_reasons, [reason])
    st.rem_may_span = pick_min_span(st.rem_may_span, rule.span)
  }
  if m_def.is_empty() && m_may.is_empty() {
    return
  }
  if !is_opaque {
    match rule.action {
      Drop | Reject | Accept => {
        st.rem_def = u_def
        st.rem_may = u_may
        if st.rem_may.is_empty() {
          st.rem_may_reasons = []
          st.rem_may_span = None
        }
      }
      Return => {
        let (next_ret_def, ov1) = append_probe_boxes(st.ret_def, m_def)
        st.ret_def = next_ret_def
        if ov1 {
          st.overflow_may_return = true
          st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [reason])
          st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
        }
        if !m_may.is_empty() {
          let (next_ret_may, ov2) = append_probe_boxes(st.ret_may, m_may)
          st.ret_may = next_ret_may
          if ov2 {
            st.overflow_may_return = true
          }
          st.ret_may_reasons = merge_sorted_strings(
            st.ret_may_reasons,
            st.rem_may_reasons,
          )
          st.ret_may_span = merge_min_opt_span(st.ret_may_span, st.rem_may_span)
        }
        st.rem_def = u_def
        st.rem_may = u_may
        if st.rem_may.is_empty() {
          st.rem_may_reasons = []
          st.rem_may_span = None
        }
      }
      Goto(target) => {
        if !m_def.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def,
            target_proto,
            port,
            visited,
            rule.span,
          )
          let (next_ret_def, ov1) = append_probe_boxes(st.ret_def, sub.ret_def)
          st.ret_def = next_ret_def
          let (next_ret_may, ov2) = append_probe_boxes(st.ret_may, sub.ret_may)
          st.ret_may = next_ret_may
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
          }
          if !sub.ret_may.is_empty() || sub.overflow_may_return {
            st.ret_may_reasons = merge_sorted_strings(
              st.ret_may_reasons,
              sub.may_reasons,
            )
            st.ret_may_span = merge_min_opt_span(st.ret_may_span, sub.may_span)
          }
        }
        if !m_may.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_may,
            target_proto,
            port,
            visited,
            rule.span,
          )
          let (r1, ov1) = append_probe_boxes(st.ret_may, sub.ret_def)
          let (r2, ov2) = append_probe_boxes(r1, sub.ret_may)
          st.ret_may = r2
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
          }
          if !sub.ret_def.is_empty() ||
            !sub.ret_may.is_empty() ||
            sub.overflow_may_return {
            st.ret_may_reasons = merge_sorted_strings(
              st.ret_may_reasons,
              merge_sorted_strings(st.rem_may_reasons, sub.may_reasons),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(st.rem_may_span, sub.may_span),
            )
          }
        }
        st.rem_def = u_def
        st.rem_may = u_may
        if st.rem_may.is_empty() {
          st.rem_may_reasons = []
          st.rem_may_span = None
        }
      }
      Jump(target) => {
        let mut next_rem_def = u_def
        let mut next_rem_may = u_may
        let mut next_may_reasons = if u_may.is_empty() {
          []
        } else {
          st.rem_may_reasons
        }
        let mut next_may_span : SourceSpan? = if u_may.is_empty() {
          None
        } else {
          st.rem_may_span
        }
        if !m_def.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def,
            target_proto,
            port,
            visited,
            rule.span,
          )
          let (d1, ov1) = append_probe_boxes(next_rem_def, sub.ret_def)
          next_rem_def = d1
          let (m1, ov2) = append_probe_boxes(next_rem_may, sub.ret_may)
          next_rem_may = m1
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
            st.ret_may_reasons = merge_sorted_strings(
              st.ret_may_reasons,
              sub.may_reasons,
            )
            st.ret_may_span = merge_min_opt_span(st.ret_may_span, sub.may_span)
          }
          if !sub.ret_may.is_empty() || sub.overflow_may_return {
            next_may_reasons = merge_sorted_strings(
              next_may_reasons,
              sub.may_reasons,
            )
            next_may_span = merge_min_opt_span(next_may_span, sub.may_span)
          }
        }
        if !m_may.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_may,
            target_proto,
            port,
            visited,
            rule.span,
          )
          let (m1, ov1) = append_probe_boxes(next_rem_may, sub.ret_def)
          let (m2, ov2) = append_probe_boxes(m1, sub.ret_may)
          next_rem_may = m2
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
            st.ret_may_reasons = merge_sorted_strings(
              st.ret_may_reasons,
              merge_sorted_strings(st.rem_may_reasons, sub.may_reasons),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(st.rem_may_span, sub.may_span),
            )
          }
          if !sub.ret_def.is_empty() ||
            !sub.ret_may.is_empty() ||
            sub.overflow_may_return {
            next_may_reasons = merge_sorted_strings(
              next_may_reasons,
              merge_sorted_strings(st.rem_may_reasons, sub.may_reasons),
            )
            next_may_span = merge_min_opt_span(
              next_may_span,
              merge_min_opt_span(st.rem_may_span, sub.may_span),
            )
          }
        }
        st.rem_def = next_rem_def
        st.rem_may = next_rem_may
        st.rem_may_reasons = next_may_reasons
        st.rem_may_span = next_may_span
      }
      Log | Count => ()
    }
  } else {
    match rule.action {
      Drop | Reject | Accept =>
        if !m_def.is_empty() {
          let (next_may, ov) = append_probe_boxes(st.rem_may, m_def)
          st.rem_may = next_may
          if ov {
            st.overflow_may_return = true
            st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [
              reason,
            ])
            st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
          }
          st.rem_may_reasons = merge_sorted_strings(st.rem_may_reasons, [reason])
          st.rem_may_span = pick_min_span(st.rem_may_span, rule.span)
          st.rem_def = u_def
        } else if !m_may.is_empty() {
          st.rem_may_reasons = merge_sorted_strings(st.rem_may_reasons, [reason])
          st.rem_may_span = pick_min_span(st.rem_may_span, rule.span)
        }
      Return => {
        if !m_def.is_empty() {
          let (next_ret_may, ov1) = append_probe_boxes(st.ret_may, m_def)
          st.ret_may = next_ret_may
          st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [reason])
          st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
          let (next_rem_may, ov2) = append_probe_boxes(st.rem_may, m_def)
          st.rem_may = next_rem_may
          st.rem_may_reasons = merge_sorted_strings(st.rem_may_reasons, [reason])
          st.rem_may_span = pick_min_span(st.rem_may_span, rule.span)
          if ov1 || ov2 {
            st.overflow_may_return = true
          }
          st.rem_def = u_def
        }
        if !m_may.is_empty() {
          let (next_ret_may, ov) = append_probe_boxes(st.ret_may, m_may)
          st.ret_may = next_ret_may
          if ov {
            st.overflow_may_return = true
          }
          st.ret_may_reasons = merge_sorted_strings(
            st.ret_may_reasons,
            merge_sorted_strings(st.rem_may_reasons, [reason]),
          )
          st.ret_may_span = merge_min_opt_span(
            st.ret_may_span,
            pick_min_span(st.rem_may_span, rule.span),
          )
        }
      }
      Goto(target) => {
        if !m_def.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def,
            target_proto,
            port,
            visited,
            rule.span,
          )
          let (r1, ov1) = append_probe_boxes(st.ret_may, sub.ret_def)
          let (r2, ov2) = append_probe_boxes(r1, sub.ret_may)
          st.ret_may = r2
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
          }
          if !sub.ret_def.is_empty() ||
            !sub.ret_may.is_empty() ||
            sub.overflow_may_return {
            st.ret_may_reasons = merge_sorted_strings(
              st.ret_may_reasons,
              merge_sorted_strings([reason], sub.may_reasons),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(Some(rule.span), sub.may_span),
            )
          }
          // Packet might NOT satisfy the opaque GOTO condition and continue in current chain.
          let (next_rem_may, ov3) = append_probe_boxes(st.rem_may, m_def)
          st.rem_may = next_rem_may
          if ov3 {
            st.overflow_may_return = true
          }
          st.rem_may_reasons = merge_sorted_strings(st.rem_may_reasons, [reason])
          st.rem_may_span = pick_min_span(st.rem_may_span, rule.span)
          st.rem_def = u_def
        }
        if !m_may.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_may,
            target_proto,
            port,
            visited,
            rule.span,
          )
          let (r1, ov1) = append_probe_boxes(st.ret_may, sub.ret_def)
          let (r2, ov2) = append_probe_boxes(r1, sub.ret_may)
          st.ret_may = r2
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
          }
          if !sub.ret_def.is_empty() ||
            !sub.ret_may.is_empty() ||
            sub.overflow_may_return {
            st.ret_may_reasons = merge_sorted_strings(
              st.ret_may_reasons,
              merge_sorted_strings(
                st.rem_may_reasons,
                merge_sorted_strings([reason], sub.may_reasons),
              ),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(
                st.rem_may_span,
                merge_min_opt_span(Some(rule.span), sub.may_span),
              ),
            )
          }
        }
      }
      Jump(target) =>
        if !m_def.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def,
            target_proto,
            port,
            visited,
            rule.span,
          )
          let always_returns_all = sub.ret_def == m_def &&
            sub.ret_may.is_empty() &&
            !sub.overflow_may_return
          if !always_returns_all {
            let (next_rem_may, ov) = append_probe_boxes(st.rem_may, m_def)
            st.rem_may = next_rem_may
            if ov || sub.overflow_may_return {
              st.overflow_may_return = true
            }
            st.rem_may_reasons = merge_sorted_strings(
              st.rem_may_reasons,
              merge_sorted_strings([reason], sub.may_reasons),
            )
            st.rem_may_span = merge_min_opt_span(
              st.rem_may_span,
              merge_min_opt_span(Some(rule.span), sub.may_span),
            )
            st.rem_def = u_def
          }
        }
      Log | Count => ()
    }
  }
}

///|
/// Looks up `target` in `table_opt` and evaluates it recursively with cycle protection.
/// Missing tables, undefined targets, and jump/goto cycles degrade conservatively into `ret_may`.
fn eval_named_chain_for_flow(
  table_opt : Table?,
  target : String,
  incoming : Array[ProbeBox],
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
  call_span : SourceSpan,
) -> ChainFlowResult {
  if incoming.is_empty() {
    return {
      ret_def: [],
      ret_may: [],
      may_reasons: [],
      may_span: None,
      overflow_may_return: false,
    }
  }
  if contains_string(visited, target) {
    return {
      ret_def: [],
      ret_may: copy_probe_boxes(incoming),
      may_reasons: [target],
      may_span: Some(call_span),
      overflow_may_return: false,
    }
  }
  let table = match table_opt {
    Some(t) => t
    None =>
      return {
        ret_def: [],
        ret_may: copy_probe_boxes(incoming),
        may_reasons: [target],
        may_span: Some(call_span),
        overflow_may_return: false,
      }
  }
  let sub_chain = match table.find_chain(target) {
    Some(c) => c
    None =>
      return {
        ret_def: [],
        ret_may: copy_probe_boxes(incoming),
        may_reasons: [target],
        may_span: Some(call_span),
        overflow_may_return: false,
      }
  }
  let next_visited : Array[String] = []
  for seen in visited {
    next_visited.push(seen)
  }
  next_visited.push(target)
  eval_chain_for_flow(
    table_opt, sub_chain, incoming, target_proto, port, next_visited,
  )
}

///|
/// Returns `true` if `rule` can match an external `NEW` packet on `(target_proto, port)`.
fn rule_can_match_probe_l4(
  rule : Rule,
  target_proto : Protocol,
  port : Int32,
) -> Bool {
  if is_established_return_heuristic(rule) {
    return false
  }
  if classify_rule_iface_gate(rule) is LoopbackOnly {
    return false
  }
  if rule.negate_src_ip && rule.match_space.src_ip.is_any() {
    return false
  }
  if rule.negate_dst_ip && rule.match_space.dst_ip.is_any() {
    return false
  }
  if intersect_effective_protocol(
      target_proto,
      rule.match_space.proto,
      rule.negate_proto,
    )
    is None {
    return false
  }
  if !rule.has_unmodeled_match || rule.has_explicit_dst_port {
    match
      narrow_port_set(
        PortSet::any(),
        rule.match_space.dst_port,
        rule.negate_dst_port,
      ) {
      Some(ps) => if !ps.contains_port(port) { return false }
      None => return false
    }
  }
  true
}

///|
/// Losslessly partitions each `ProbeBox` in `boxes` into `(matched, unmatched)` along `rule`'s
/// exact `(src_ip, dst_ip, src_port)` predicates (including `!` negations), capping each output
/// bucket at `max_probe_boxes` and returning `overflow = true` if the budget is exceeded.
fn split_probe_boxes(
  boxes : Array[ProbeBox],
  rule : Rule,
) -> (Array[ProbeBox], Array[ProbeBox], Bool) {
  let matched : Array[ProbeBox] = []
  let unmatched : Array[ProbeBox] = []
  let mut overflow = false
  for b in boxes {
    let s_in = narrow_ip_range(
      b.src_ip,
      rule.match_space.src_ip,
      rule.negate_src_ip,
    )
    let s_out = narrow_ip_range(
      b.src_ip,
      rule.match_space.src_ip,
      !rule.negate_src_ip,
    )
    for so in s_out {
      if push_bounded_box(unmatched, {
          src_ip: so,
          dst_ip: b.dst_ip,
          src_port: b.src_port,
        }) {
        overflow = true
      }
    }
    for si in s_in {
      let d_in = narrow_ip_range(
        b.dst_ip,
        rule.match_space.dst_ip,
        rule.negate_dst_ip,
      )
      let d_out = narrow_ip_range(
        b.dst_ip,
        rule.match_space.dst_ip,
        !rule.negate_dst_ip,
      )
      for do_ip in d_out {
        if push_bounded_box(unmatched, {
            src_ip: si,
            dst_ip: do_ip,
            src_port: b.src_port,
          }) {
          overflow = true
        }
      }
      for di in d_in {
        let p_in = narrow_port_set(
          b.src_port,
          rule.match_space.src_port,
          rule.negate_src_port,
        )
        let p_out = narrow_port_set(
          b.src_port,
          rule.match_space.src_port,
          !rule.negate_src_port,
        )
        if p_out is Some(po) {
          if push_bounded_box(unmatched, {
              src_ip: si,
              dst_ip: di,
              src_port: po,
            }) {
            overflow = true
          }
        }
        if p_in is Some(pi) {
          if push_bounded_box(matched, { src_ip: si, dst_ip: di, src_port: pi, }) {
            overflow = true
          }
        }
      }
    }
  }
  (matched, unmatched, overflow)
}

///|
/// Appends `box` to `dst` if not already present and under `max_probe_boxes`.
/// Returns `true` on budget overflow.
fn push_bounded_box(dst : Array[ProbeBox], item : ProbeBox) -> Bool {
  for existing in dst {
    if existing == item {
      return false
    }
  }
  if dst.length() < max_probe_boxes {
    dst.push(item)
    false
  } else {
    true
  }
}

///|
/// Merges two `ProbeBox` arrays bounded by `max_probe_boxes`, returning `(merged, overflow)`.
fn append_probe_boxes(
  a : Array[ProbeBox],
  b : Array[ProbeBox],
) -> (Array[ProbeBox], Bool) {
  let out = copy_probe_boxes(a)
  let mut overflow = false
  for item in b {
    if push_bounded_box(out, item) {
      overflow = true
    }
  }
  (out, overflow)
}

///|
/// Shallow-copies an `Array[ProbeBox]`.
fn copy_probe_boxes(xs : Array[ProbeBox]) -> Array[ProbeBox] {
  let out : Array[ProbeBox] = []
  for x in xs {
    out.push(x)
  }
  out
}

///|
/// Losslessly evaluates whether the union `a ∪ b` covers at least half of the address space
/// without box-budget truncation or double-counting overlapping intervals (P1-1).
fn reaches_broad_internet_union(
  a : Array[ProbeBox],
  b : Array[ProbeBox],
  is_ipv6 : Bool,
) -> Bool {
  if a.is_empty() {
    return reaches_broad_internet(b, is_ipv6)
  }
  if b.is_empty() {
    return reaches_broad_internet(a, is_ipv6)
  }
  let combined : Array[ProbeBox] = []
  for x in a {
    combined.push(x)
  }
  for y in b {
    combined.push(y)
  }
  reaches_broad_internet(combined, is_ipv6)
}

///|
/// Returns `true` if the union of `src_ip` ranges across `boxes` covers at least half of the
/// address space (`>= 2^31` for IPv4 or `>= 2^127` for IPv6), distinguishing broad/worldwide
/// default-`ACCEPT` exposure (including `! -s 10.0.0.0/8` or unguarded chains) from narrow
/// source-allowlist `RETURN` rules (such as `-s 10.0.0.0/8 -j RETURN` before `-j DROP`).
fn reaches_broad_internet(boxes : Array[ProbeBox], is_ipv6 : Bool) -> Bool {
  if boxes.is_empty() {
    return false
  }
  if !is_ipv6 {
    let segs : Array[Ipv4Range] = []
    for b in boxes {
      match b.src_ip {
        V4(r) => segs.push(r)
        V6(_) => ()
      }
    }
    if segs.is_empty() {
      return false
    }
    segs.sort_by(fn(a, b) {
      if a.start < b.start {
        -1
      } else if a.start > b.start {
        1
      } else if a.end < b.end {
        -1
      } else if a.end > b.end {
        1
      } else {
        0
      }
    })
    let mut cur_s = segs[0].start
    let mut cur_e = segs[0].end
    let mut total : UInt64 = 0UL
    for i in 1..<segs.length() {
      let s = segs[i].start
      let e = segs[i].end
      if cur_e == 0xFFFF_FFFFU || s <= cur_e + 1U {
        if e > cur_e {
          cur_e = e
        }
      } else {
        total = total + (cur_e.to_uint64() - cur_s.to_uint64() + 1UL)
        cur_s = s
        cur_e = e
      }
    }
    total = total + (cur_e.to_uint64() - cur_s.to_uint64() + 1UL)
    total >= 0x8000_0000UL
  } else {
    let segs : Array[Ipv6Range] = []
    for b in boxes {
      match b.src_ip {
        V6(r) => segs.push(r)
        V4(_) => ()
      }
    }
    if segs.is_empty() {
      return false
    }
    segs.sort_by(fn(a, b) {
      if a.start < b.start {
        -1
      } else if a.start > b.start {
        1
      } else if a.end < b.end {
        -1
      } else if a.end > b.end {
        1
      } else {
        0
      }
    })
    let max_v6 = Ipv6Addr::new(0xFFFF_FFFF_FFFF_FFFFUL, 0xFFFF_FFFF_FFFF_FFFFUL)
    let mut cur_s = segs[0].start
    let mut cur_e = segs[0].end
    let mut sum_hi : UInt64 = 0UL
    let mut sum_lo : UInt64 = 0UL
    let merged : Array[Ipv6Range] = []
    for i in 1..<segs.length() {
      let s = segs[i].start
      let e = segs[i].end
      if cur_e == max_v6 || s <= ipv6_add_one(cur_e) {
        if e > cur_e {
          cur_e = e
        }
      } else {
        merged.push({ start: cur_s, end: cur_e, })
        cur_s = s
        cur_e = e
      }
    }
    merged.push({ start: cur_s, end: cur_e, })
    for seg in merged {
      let borrow : UInt64 = if seg.end.lo < seg.start.lo { 1UL } else { 0UL }
      let d_lo = seg.end.lo - seg.start.lo
      let d_hi = seg.end.hi - seg.start.hi - borrow
      let mut w_hi = d_hi
      let mut w_lo = d_lo
      if d_lo == 0xFFFF_FFFF_FFFF_FFFFUL {
        if d_hi == 0xFFFF_FFFF_FFFF_FFFFUL {
          return true
        }
        w_hi = d_hi + 1UL
        w_lo = 0UL
      } else {
        w_lo = d_lo + 1UL
      }
      let lo_carry : UInt64 = if sum_lo > 0xFFFF_FFFF_FFFF_FFFFUL - w_lo {
        1UL
      } else {
        0UL
      }
      sum_lo = sum_lo + w_lo
      if sum_hi > 0xFFFF_FFFF_FFFF_FFFFUL - w_hi {
        return true
      }
      sum_hi = sum_hi + w_hi
      if lo_carry == 1UL {
        if sum_hi == 0xFFFF_FFFF_FFFF_FFFFUL {
          return true
        }
        sum_hi = sum_hi + 1UL
      }
      if sum_hi >= 0x8000_0000_0000_0000UL {
        return true
      }
    }
    false
  }
}

///|
/// Formats a compact human-readable label for a conditional rule involved in uncertain default-policy flow.
fn describe_conditional_rule(chain_name : String, rule : Rule) -> String {
  "\{chain_name}:line \{rule.line} (\{rule.action.to_string()})"
}

///|
/// Computes the source CIDR classification once for a rule's `src_ip`.
fn cache_src_cidr(src_ip : IpRange) -> CachedSrcCidr {
  match src_ip {
    V4(r) =>
      match r.to_cidr() {
        Some(cidr) => V4Cidr(cidr)
        None => V4NonCidr
      }
    V6(r) =>
      match r.to_cidr() {
        Some(cidr) => V6Cidr(cidr)
        None => V6NonCidr
      }
  }
}

///|
/// Returns `true` for allow verdicts (`ACCEPT`) and `false` for deny verdicts (`DROP`/`REJECT`).
fn is_allow_action(action : PolicyAction) -> Bool {
  match action {
    Accept => true
    _ => false
  }
}

///|
/// Returns `true` if any of the 5-tuple match predicates on `rule` is negated with `!`.
fn has_tuple_negation(rule : Rule) -> Bool {
  rule.negate_src_ip ||
  rule.negate_dst_ip ||
  rule.negate_proto ||
  rule.negate_src_port ||
  rule.negate_dst_port
}

///|
/// Evaluates a live `ACCEPT` rule under all satisfiable `inbound_contexts` reaching its chain:
/// - Shares interface gate classification (`classify_rule_iface_gate`) with default-policy audit (P1-2);
/// - Consumes prior ordered rules and `JUMP` subchain summaries (`eval_chain_prefix_for_channel`) so
///   already-terminated channels are pruned and conditionally-terminated channels emit `FW008` (P1-3);
/// - Deduplicates confirmed `FW007` vs gated `FW008` strictly by `(port, proto)` channel key.
fn check_sensitive_port_exposure(
  table_name : String,
  table_opt : Table?,
  chain : Chain,
  rule_idx : Int32,
  rule : Rule,
  inbound_contexts : Array[InboundContext],
  diagnostics : Array[Diagnostic],
) -> Unit {
  if rule.action != Accept {
    return
  }
  if !rule.match_space.src_ip.is_any() ||
    rule.negate_src_ip ||
    is_established_return_heuristic(rule) {
    return
  }
  let rule_iface_constraints = match classify_rule_iface_gate(rule) {
    LoopbackOnly => return
    Unrestricted => []
    Conditional(cs) => cs
  }
  let is_ipv6 = rule.match_space.src_ip.is_v6()
  let any_cidr = if is_ipv6 { "::/0" } else { "0.0.0.0/0" }
  let rule_has_gate = rule.has_unmodeled_match ||
    !rule_iface_constraints.is_empty()
  let rule_conds = merge_sorted_strings(
    collect_unmodeled_condition_list(rule),
    format_iface_constraint_list(rule_iface_constraints),
  )
  let rule_unknown_dst = rule.has_unmodeled_match && !rule.has_explicit_dst_port
  let direct_channels : Array[SensitiveChannelKey] = []
  let gated_findings : Array[GatedChannelFinding] = []
  let mut unknown_scope = false
  let mut unknown_conds : Array[String] = []
  for ctx in inbound_contexts {
    if merge_iface_constraints(ctx.iface_constraints, rule_iface_constraints)
      is None {
      continue
    }
    let eff_dst_ips = narrow_ip_range(
      ctx.dst_ip,
      rule.match_space.dst_ip,
      rule.negate_dst_ip,
    )
    if eff_dst_ips.is_empty() {
      continue
    }
    let eff_proto = match
      intersect_effective_protocol(
        ctx.proto,
        rule.match_space.proto,
        rule.negate_proto,
      ) {
      Some(p) => p
      None => continue
    }
    let eff_src_port = match
      narrow_port_set(
        ctx.src_port,
        rule.match_space.src_port,
        rule.negate_src_port,
      ) {
      Some(ps) => ps
      None => continue
    }
    let combined_conds = merge_sorted_strings(ctx.caller_conditions, rule_conds)
    let eff_unknown_dst = rule_unknown_dst ||
      (ctx.dst_port_unknown && !rule.has_explicit_dst_port)
    for eff_dst_ip in eff_dst_ips {
      if eff_unknown_dst {
        let probe_ports = if ctx.dst_port_unknown {
          PortSet::any()
        } else {
          ctx.dst_port
        }
        let caller_allows_sensitive = has_unblocked_sensitive_in_portset(
          table_opt,
          chain,
          rule_idx,
          rule.match_space.src_ip,
          eff_dst_ip,
          eff_proto,
          eff_src_port,
          probe_ports,
          ctx,
          is_ipv6,
        )
        if caller_allows_sensitive {
          unknown_scope = true
          unknown_conds = merge_sorted_strings(unknown_conds, combined_conds)
        }
        continue
      }
      let eff_dst_port = match
        narrow_port_set(
          ctx.dst_port,
          rule.match_space.dst_port,
          rule.negate_dst_port,
        ) {
        Some(ps) => ps
        None => continue
      }
      let path_gated = ctx.has_unmodeled_gate || rule_has_gate
      for sp in sensitive_ports_catalog() {
        if !eff_dst_port.contains_port(sp.port) {
          continue
        }
        let target_protos = matching_transports_for_port(eff_proto, sp.tcp_only)
        for target_proto in target_protos {
          if is_port_blocked_in_ctx(ctx, target_proto, sp.port) {
            continue
          }
          let channel_box : ProbeBox = {
            src_ip: rule.match_space.src_ip,
            dst_ip: eff_dst_ip,
            src_port: eff_src_port,
          }
          let prefix = eval_chain_prefix_for_channel(
            table_opt,
            chain,
            rule_idx,
            [channel_box],
            target_proto,
            sp.port,
          )
          let key : SensitiveChannelKey = {
            port: sp.port,
            proto: target_proto,
          }
          if reaches_broad_internet(prefix.rem_def, is_ipv6) {
            match find_cond_block_in_ctx(ctx, target_proto, sp.port) {
              Some(ctx_cond_reasons) => {
                let conds = if path_gated {
                  combined_conds
                } else {
                  merge_sorted_strings(combined_conds, ctx_cond_reasons)
                }
                record_gated_channel_finding(gated_findings, key, conds)
              }
              None =>
                if path_gated {
                  record_gated_channel_finding(
                    gated_findings, key, combined_conds,
                  )
                } else {
                  push_unique_channel(direct_channels, key)
                }
            }
          } else if prefix.overflow_may_return ||
            reaches_broad_internet_union(
              prefix.rem_def,
              prefix.rem_may,
              is_ipv6,
            ) {
            let conds = if path_gated {
              combined_conds
            } else {
              merge_sorted_strings(combined_conds, prefix.rem_may_reasons)
            }
            record_gated_channel_finding(gated_findings, key, conds)
          }
        }
      }
    }
  }
  // Emit confirmed FW007 findings, plus any distinct `(port, proto)` gated or unknown-scope
  // FW008 findings without dropping another transport of the same service.
  if !direct_channels.is_empty() {
    let ports_str = format_channel_list(direct_channels)
    diagnostics.push({
      code: "FW007",
      severity: Warning,
      table: table_name,
      chain: chain.name,
      line: rule.line,
      span: rule.span,
      related_line: None,
      related_span: None,
      message: "worldwide exposure (\{any_cidr}) of sensitive port(s) [\{ports_str}]",
    })
  }
  let remaining_gated_channels : Array[SensitiveChannelKey] = []
  let mut remaining_gated_conds : Array[String] = []
  for gf in gated_findings {
    if !contains_channel(direct_channels, gf.key) {
      remaining_gated_channels.push(gf.key)
      remaining_gated_conds = merge_sorted_strings(
        remaining_gated_conds,
        gf.conditions,
      )
    }
  }
  if !remaining_gated_channels.is_empty() {
    let ports_str = format_channel_list(remaining_gated_channels)
    let conds_str = join_comma(remaining_gated_conds)
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table_name,
      chain: chain.name,
      line: rule.line,
      span: rule.span,
      related_line: None,
      related_span: None,
      message: "worldwide ACCEPT (\{any_cidr}) touching sensitive port(s) [\{ports_str}] is gated by unmodeled condition(s) [\{conds_str}]; manual review required to rule out bypass",
    })
  }
  if unknown_scope && direct_channels.length() < total_sensitive_channel_count {
    let conds_str = join_comma(unknown_conds)
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table_name,
      chain: chain.name,
      line: rule.line,
      span: rule.span,
      related_line: None,
      related_span: None,
      message: "worldwide ACCEPT (\{any_cidr}) with unmodeled condition(s) [\{conds_str}] has unknown effective destination port scope; manual review required to rule out sensitive-port exposure",
    })
  }
}

///|
/// Returns the list of sensitive transport protocols matched by `eff_proto` for a service.
fn matching_transports_for_port(
  eff_proto : Protocol,
  tcp_only : Bool,
) -> Array[Protocol] {
  match eff_proto {
    Tcp => [Tcp]
    Udp => if tcp_only { [] } else { [Udp] }
    Any => if tcp_only { [Tcp] } else { [Tcp, Udp] }
    _ => []
  }
}

///|
/// Formats a list of `(port, proto)` sensitive channels in canonical catalog order.
/// Dual-transport services (e.g. `3389/RDP`) print `"3389/RDP"` when both TCP and UDP are
/// present, or `"3389/RDP (tcp)"` / `"3389/RDP (udp)"` when only one transport is present.
fn format_channel_list(channels : Array[SensitiveChannelKey]) -> String {
  let labels : Array[String] = []
  for sp in sensitive_ports_catalog() {
    let has_tcp = contains_channel(channels, { port: sp.port, proto: Tcp, })
    let has_udp = contains_channel(channels, { port: sp.port, proto: Udp, })
    if sp.tcp_only {
      if has_tcp {
        labels.push("\{sp.port}/\{sp.service}")
      }
    } else if has_tcp && has_udp {
      labels.push("\{sp.port}/\{sp.service}")
    } else if has_tcp {
      labels.push("\{sp.port}/\{sp.service} (tcp)")
    } else if has_udp {
      labels.push("\{sp.port}/\{sp.service} (udp)")
    }
  }
  join_comma(labels)
}

///|
/// Records or merges a gated `(port, proto)` channel finding.
fn record_gated_channel_finding(
  findings : Array[GatedChannelFinding],
  key : SensitiveChannelKey,
  conditions : Array[String],
) -> Unit {
  for gf in findings {
    if gf.key == key {
      gf.conditions = merge_sorted_strings(gf.conditions, conditions)
      return
    }
  }
  findings.push({ key, conditions, })
}

///|
/// Returns `true` if `xs` contains `key`.
fn contains_channel(
  xs : Array[SensitiveChannelKey],
  key : SensitiveChannelKey,
) -> Bool {
  for x in xs {
    if x == key {
      return true
    }
  }
  false
}

///|
/// Appends `key` to `xs` only if absent.
fn push_unique_channel(
  xs : Array[SensitiveChannelKey],
  key : SensitiveChannelKey,
) -> Unit {
  if !contains_channel(xs, key) {
    xs.push(key)
  }
}

///|
/// Returns `true` if `dst_port` still overlaps at least one sensitive `(port, proto)` channel
/// not completely terminated along `ctx` or by earlier rules/`JUMP` subchains before `rule_idx`.
fn has_unblocked_sensitive_in_portset(
  table_opt : Table?,
  chain : Chain,
  rule_idx : Int32,
  src_ip : IpRange,
  dst_ip : IpRange,
  proto : Protocol,
  src_port : PortSet,
  dst_port : PortSet,
  ctx : InboundContext,
  is_ipv6 : Bool,
) -> Bool {
  for sp in sensitive_ports_catalog() {
    if !dst_port.contains_port(sp.port) {
      continue
    }
    for target_proto in matching_transports_for_port(proto, sp.tcp_only) {
      if is_port_blocked_in_ctx(ctx, target_proto, sp.port) {
        continue
      }
      let channel_box : ProbeBox = { src_ip, dst_ip, src_port, }
      let prefix = eval_chain_prefix_for_channel(
        table_opt,
        chain,
        rule_idx,
        [channel_box],
        target_proto,
        sp.port,
      )
      if prefix.overflow_may_return ||
        reaches_broad_internet_union(prefix.rem_def, prefix.rem_may, is_ipv6) {
        return true
      }
    }
  }
  false
}

///|
/// Static alert-suppression heuristic owned by the analyzer (not the parser):
/// returns `true` iff a rule's unmodeled filters consist strictly of non-negated
/// `conntrack`/`state` clauses matching only `ESTABLISHED` and/or `RELATED` state names.
fn is_established_return_heuristic(rule : Rule) -> Bool {
  if !rule.unmodeled_flags.is_empty() || rule.state_clauses.is_empty() {
    return false
  }
  for m in rule.unmodeled_modules {
    if m != "conntrack" && m != "state" {
      return false
    }
  }
  for clause in rule.state_clauses {
    if clause.negated || clause.states.is_empty() {
      return false
    }
    for st in clause.states {
      if st != "ESTABLISHED" && st != "RELATED" {
        return false
      }
    }
  }
  true
}

///|
/// Collects the complete, deduplicated, order-independent list of unmodeled modules,
/// connection-tracking state flags, and unmodeled option flags for a rule.
fn collect_unmodeled_condition_list(rule : Rule) -> Array[String] {
  let combined : Array[String] = []
  for m in rule.unmodeled_modules {
    combined.push(m)
  }
  let state_flags : Array[String] = []
  for clause in rule.state_clauses {
    push_unique_string(state_flags, clause.flag)
  }
  state_flags.sort()
  for sf in state_flags {
    combined.push(sf)
  }
  for f in rule.unmodeled_flags {
    combined.push(f)
  }
  combined
}

///|
/// Merges two condition arrays preserving module-before-flag canonical order without duplicates.
fn merge_sorted_strings(a : Array[String], b : Array[String]) -> Array[String] {
  let mods : Array[String] = []
  let flags : Array[String] = []
  for s in a {
    if s.has_prefix("-") || s.has_prefix("! -") {
      push_unique_string(flags, s)
    } else {
      push_unique_string(mods, s)
    }
  }
  for s in b {
    if s.has_prefix("-") || s.has_prefix("! -") {
      push_unique_string(flags, s)
    } else {
      push_unique_string(mods, s)
    }
  }
  mods.sort()
  flags.sort()
  let out : Array[String] = []
  for m in mods {
    out.push(m)
  }
  for f in flags {
    out.push(f)
  }
  out
}

///|
/// Joins an array of strings with `", "` for human-readable diagnostic lists.
fn join_comma(items : Array[String]) -> String {
  let sb = StringBuilder::StringBuilder()
  for i in 0..<items.length() {
    if i > 0 {
      sb.write_string(", ")
    }
    sb.write_string(items[i])
  }
  sb.to_string()
}

///|
/// Returns the earlier-line `SourceSpan` between an optional span and a concrete span.
fn pick_min_span(cur : SourceSpan?, candidate : SourceSpan) -> SourceSpan? {
  match cur {
    None => Some(candidate)
    Some(existing) =>
      if candidate.line < existing.line {
        Some(candidate)
      } else {
        Some(existing)
      }
  }
}

///|
/// Returns the earlier-line `SourceSpan` between two optional spans.
fn merge_min_opt_span(a : SourceSpan?, b : SourceSpan?) -> SourceSpan? {
  match (a, b) {
    (Some(x), Some(y)) => if x.line < y.line { Some(x) } else { Some(y) }
    (Some(x), None) => Some(x)
    (None, Some(y)) => Some(y)
    (None, None) => None
  }
}

///|
/// Returns `true` if `xs` contains `s`.
fn contains_string(xs : Array[String], s : String) -> Bool {
  for x in xs {
    if x == s {
      return true
    }
  }
  false
}

///|
/// Returns `true` if `xs` contains `v`.
fn contains_int(xs : Array[Int32], v : Int32) -> Bool {
  for x in xs {
    if x == v {
      return true
    }
  }
  false
}

///|
/// Appends `v` to `xs` only if absent.
fn push_unique_int(xs : Array[Int32], v : Int32) -> Unit {
  if !contains_int(xs, v) {
    xs.push(v)
  }
}

///|
/// Shallow-copies an `Array[Int32]`.
fn copy_int_array(xs : Array[Int32]) -> Array[Int32] {
  let out : Array[Int32] = []
  for x in xs {
    out.push(x)
  }
  out
}

///|
/// Collects candidate earlier live rule indices whose `src_ip` covers `src_cidr`.
fn collect_cover_candidates(
  src_cidr : CachedSrcCidr,
  v4_trie : Ipv4Trie[Int32],
  v6_trie : Ipv6Trie[Int32],
  v4_non_cidr : Array[Int32],
  v6_non_cidr : Array[Int32],
  v4_all_live : Array[Int32],
  v6_all_live : Array[Int32],
) -> Array[Int32] {
  match src_cidr {
    V4Cidr(cidr) => {
      let out = v4_trie.covering_prefixes(cidr)
      for idx in v4_non_cidr {
        out.push(idx)
      }
      out
    }
    V4NonCidr => v4_all_live
    V6Cidr(cidr) => {
      let out = v6_trie.covering_prefixes(cidr)
      for idx in v6_non_cidr {
        out.push(idx)
      }
      out
    }
    V6NonCidr => v6_all_live
  }
}

///|
/// Collects candidate earlier live rule indices whose `src_ip` overlaps `src_cidr`.
/// Because CIDR prefixes form dyadic binary intervals, two CIDRs overlap iff one covers the other.
fn collect_overlap_candidates(
  src_cidr : CachedSrcCidr,
  v4_trie : Ipv4Trie[Int32],
  v6_trie : Ipv6Trie[Int32],
  v4_non_cidr : Array[Int32],
  v6_non_cidr : Array[Int32],
  v4_all_live : Array[Int32],
  v6_all_live : Array[Int32],
) -> Array[Int32] {
  match src_cidr {
    V4Cidr(cidr) => {
      let out = v4_trie.covering_prefixes(cidr)
      let covered = v4_trie.covered_prefixes(cidr)
      for idx in covered {
        out.push(idx)
      }
      for idx in v4_non_cidr {
        out.push(idx)
      }
      out
    }
    V4NonCidr => copy_int_array(v4_all_live)
    V6Cidr(cidr) => {
      let out = v6_trie.covering_prefixes(cidr)
      let covered = v6_trie.covered_prefixes(cidr)
      for idx in covered {
        out.push(idx)
      }
      for idx in v6_non_cidr {
        out.push(idx)
      }
      out
    }
    V6NonCidr => copy_int_array(v6_all_live)
  }
}
