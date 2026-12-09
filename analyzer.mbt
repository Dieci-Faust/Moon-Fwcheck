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
/// explicit exposure checks, inbound call contexts, and control-flow evaluation (P1-2, P1-3).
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
/// Three-valued evaluation of a rule's interface constraints against known path interface constraints (P1-3):
/// - `IfaceAlwaysTrue`: rule's interface predicate is entailed by `path_ifaces` (use exact branch);
/// - `IfaceAlwaysFalse`: rule's interface predicate is impossible / contradictory on `path_ifaces` (skip rule);
/// - `IfaceUnknown`: cannot be statically decided on `path_ifaces` (retain both taken and skipped branches).
priv enum IfaceTriState {
  IfaceAlwaysTrue
  IfaceAlwaysFalse
  IfaceUnknown
}

///|
/// Exact 4-tuple abstract traffic box `(src_ip, dst_ip, src_port, ifaces)` for a fixed
/// `(target_proto, port)` probe during unified control-flow evaluation (P1-2, P1-3).
#derive(Eq)
priv struct ProbeBox {
  src_ip : IpRange
  dst_ip : IpRange
  src_port : PortSet
  ifaces : Array[IfaceConstraint]
}

///|
/// Per-channel bounded surviving traffic region carried across call edges in `InboundContext` (P1-2).
/// Present only when a sensitive `(port, proto)` channel has been narrowed below the context's
/// full `(any_src, dst_ip, src_port)` box (e.g. partial `-d`/`--sport` drop, full termination,
/// conditional drop, or budget overflow).
#derive(Eq)
priv struct ChannelFlowOverride {
  port : Int32
  proto : Protocol
  rem_def : Array[ProbeBox]
  rem_may : Array[ProbeBox]
  may_reasons : Array[String]
  overflow : Bool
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
  channel_overrides : Array[ChannelFlowOverride]
}

///|
/// Result and work-budget statistics of inbound call-context propagation.
priv struct InboundContextStats {
  contexts_per_chain : Array[Array[InboundContext]]
  truncated_chains : Array[Bool]
  expansions_per_chain : Array[Int32]
  processed_per_chain : Array[Array[InboundContext]]
  total_expansions : Int32
  max_total_expansions : Int32
}

///|
/// Mutable incremental control-flow state for stepping through a chain rule-by-rule on a
/// single `(target_proto, port)` channel (shared by default-`ACCEPT` audit, policy-wide
/// aggregate `ACCEPT` coverage, explicit exposure checks, and caller-context propagation).
priv struct ChainFlowState {
  mut rem_def : Array[ProbeBox]
  mut rem_may : Array[ProbeBox]
  mut rem_may_reasons : Array[String]
  mut rem_may_span : SourceSpan?
  mut ret_def : Array[ProbeBox]
  mut ret_may : Array[ProbeBox]
  mut ret_may_reasons : Array[String]
  mut ret_may_span : SourceSpan?
  mut acc_def : Array[ProbeBox]
  mut acc_may : Array[ProbeBox]
  acc_def_spans : Array[SourceSpan]
  acc_may_spans : Array[SourceSpan]
  mut acc_may_reasons : Array[String]
  mut acc_may_span : SourceSpan?
  mut overflow_may_return : Bool
  mut overflow_may_accept : Bool
  mut hit_cycle : Bool
}

///|
/// Unified control-flow outcome returned by `eval_chain_for_flow` for any chain
/// (built-in entry hook or nested `JUMP`/`GOTO` subchain).
priv struct ChainFlowResult {
  ret_def : Array[ProbeBox]
  ret_may : Array[ProbeBox]
  may_reasons : Array[String]
  may_span : SourceSpan?
  acc_def : Array[ProbeBox]
  acc_may : Array[ProbeBox]
  acc_def_spans : Array[SourceSpan]
  acc_may_spans : Array[SourceSpan]
  acc_may_reasons : Array[String]
  acc_may_span : SourceSpan?
  overflow_may_return : Bool
  overflow_may_accept : Bool
  hit_cycle : Bool
}

///|
/// Memoized pure subchain evaluation summary keyed by `(target, proto, port, incoming)` (P2-1).
/// Each `ProbeBox` in `incoming` already carries its exact `ifaces` constraints.
priv struct SubchainMemoEntry {
  target : String
  proto : Protocol
  port : Int32
  incoming : Array[ProbeBox]
  result : ChainFlowResult
}

///|
/// Shared work-budget and memoization context for recursive control-flow evaluation across a table (P2-1).
priv struct FlowEvalBudget {
  step_budget : Int32
  mut steps_used : Int32
  mut cache_hits : Int32
  mut budget_exhausted : Bool
  memo : Array[SubchainMemoEntry]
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
/// Records a rule-level exposure diagnostic already emitted on a specific `(line, port, proto)`
/// so policy-wide aggregate `ACCEPT` coverage never duplicates an already-reported rule (P1-1).
#derive(Eq)
priv struct ReportedRuleChannel {
  line : Int32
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
/// Maximum context expansions allowed per chain during fixed-point propagation.
let max_inbound_expansions_per_chain : Int32 = 64

///|
/// Minimum global expansion cap across a table (scales with `chains * max_inbound_expansions_per_chain`).
let max_total_inbound_expansions_floor : Int32 = 256

///|
/// Minimum shared recursive rule-step budget for control-flow evaluation across a table (P2-1).
let min_flow_step_budget : Int32 = 4096

///|
/// Maximum memoized subchain summaries retained per table analysis pass (P2-1).
let max_flow_memo_entries : Int32 = 512

///|
/// Maximum disjoint abstract probe boxes tracked per bucket during control-flow evaluation
/// before degrading conservatively to `FW008`.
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
/// Creates a fresh `FlowEvalBudget` capped at `step_budget` recursive rule steps.
fn new_flow_eval_budget(step_budget : Int32) -> FlowEvalBudget {
  {
    step_budget,
    steps_used: 0,
    cache_hits: 0,
    budget_exhausted: false,
    memo: [],
  }
}

///|
/// Computes the default shared control-flow step budget for `table`.
fn default_table_step_budget(table : Table) -> Int32 {
  let mut rule_count = 0
  for chain in table.chains {
    rule_count += chain.rules.length()
  }
  let scaled = rule_count * 32
  if scaled > min_flow_step_budget {
    scaled
  } else {
    min_flow_step_budget
  }
}

///|
/// Runs the full M3 static analysis pipeline (`FW001`–`FW008`) on a parsed `PolicyFile`:
/// 1. Chain jump/goto topology analysis (`FW004`–`FW006`)
/// 2. Sequential 5-tuple rule conflict, call-path-aware exposure, policy-wide aggregate `ACCEPT`
///    and default-`ACCEPT` audit, and unmodeled-extension review (`FW001`–`FW003`, `FW007`–`FW008`)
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
/// caller jump/goto constraints and per-channel surviving regions from `INPUT`/`FORWARD` hooks.
pub fn analyze_table_rules(table : Table) -> Array[Diagnostic] {
  let (diagnostics, _, _) = analyze_table_rules_with_budget(
    table,
    default_table_step_budget(table),
  )
  diagnostics
}

///|
/// Internal budget-parameterized entry point for `analyze_table_rules`, returning diagnostics
/// alongside `FlowEvalBudget` and `InboundContextStats` for deterministic whitebox verification (P2-1).
fn analyze_table_rules_with_budget(
  table : Table,
  step_budget : Int32,
) -> (Array[Diagnostic], FlowEvalBudget, InboundContextStats) {
  let diagnostics : Array[Diagnostic] = []
  let budget = new_flow_eval_budget(step_budget)
  let stats = compute_inbound_contexts_with_budget(table, budget)
  let reported_direct : Array[ReportedRuleChannel] = []
  let reported_gated : Array[ReportedRuleChannel] = []
  let entry_chains : Array[Chain] = []
  for i in 0..<table.chains.length() {
    let chain = table.chains[i]
    if is_inbound_entry_hook(table.name, chain) {
      entry_chains.push(chain)
    }
    let chain_diags = analyze_chain_rules_internal(
      table.name,
      Some(table),
      chain,
      stats.contexts_per_chain[i],
      budget,
      reported_direct,
      reported_gated,
      false,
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
  // Audit policy-wide aggregated ACCEPT exposure + default ACCEPT policy per inbound entry hook (P1-1).
  for entry_chain in entry_chains {
    audit_entry_hook_policy(
      table.name,
      Some(table),
      entry_chain,
      budget,
      reported_direct,
      reported_gated,
      diagnostics,
    )
  }
  // Guarantee an explicit FW008 notice if the shared flow evaluation step budget was hit (P2-1).
  if budget.budget_exhausted {
    let mut already_noted = false
    for d in diagnostics {
      if d.code == "FW008" && d.message.contains("flow evaluation step budget") {
        already_noted = true
        break
      }
    }
    if !already_noted && !table.chains.is_empty() {
      let anchor = if !entry_chains.is_empty() {
        entry_chains[0]
      } else {
        table.chains[0]
      }
      diagnostics.push({
        code: "FW008",
        severity: Info,
        table: table.name,
        chain: anchor.name,
        line: anchor.span.line,
        span: anchor.span,
        related_line: None,
        related_span: None,
        message: "flow evaluation step budget (\{budget.steps_used}/\{budget.step_budget} steps, cache_hits=\{budget.cache_hits}) exceeded in table '\{table.name}'; remaining control-flow paths were truncated and require manual review",
      })
    }
  }
  (diagnostics, budget, stats)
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
  let scaled = chain.rules.length() * 32
  let step_budget = if scaled > min_flow_step_budget {
    scaled
  } else {
    min_flow_step_budget
  }
  let budget = new_flow_eval_budget(step_budget)
  let reported_direct : Array[ReportedRuleChannel] = []
  let reported_gated : Array[ReportedRuleChannel] = []
  analyze_chain_rules_internal(
    table_name,
    None,
    chain,
    inbound_contexts,
    budget,
    reported_direct,
    reported_gated,
    true,
  )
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
    channel_overrides: [],
  }
}

///|
/// Propagates satisfiable worldwide inbound call contexts from `INPUT`/`FORWARD` hooks
/// along live (non-shadowed) `Jump`/`Goto` edges within `table`.
///
/// Key invariants (P1-2, P1-3, P2-1):
/// - Carries exact bounded per-channel surviving regions (`channel_overrides`) across call edges,
///   intersected with edge predicates before downstream evaluation.
/// - Evaluates prior rules against `ctx.iface_constraints` using 3-state interface logic.
/// - Separates pending queue entries from the compressed `processed` antichain, compacts consumed
///   queue prefixes, enforces per-chain/global expansion work caps, and shares `budget` + `memo`.
fn compute_inbound_contexts_with_budget(
  table : Table,
  budget : FlowEvalBudget,
) -> InboundContextStats {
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
      is_subsumed_by_any(processed[u_idx], ctx, table.is_ipv6) {
      continue
    }
    if expansions_per_chain[u_idx] >= max_inbound_expansions_per_chain ||
      total_expansions >= max_total_expansions {
      truncated[u_idx] = true
      continue
    }
    expansions_per_chain[u_idx] = expansions_per_chain[u_idx] + 1
    total_expansions += 1
    insert_compressed_antichain(processed[u_idx], ctx, table.is_ipv6)
    let u_chain = table.chains[u_idx]
    let prior_exact : Array[Rule] = []
    let ch_states = init_channel_states_from_ctx(ctx, channels, any_src)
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
              let next_contexts = narrow_context_by_rule(
                ctx, rule, channels, ch_states, any_src,
              )
              for next_ctx in next_contexts {
                admit_inbound_context(
                  v_idx,
                  next_ctx,
                  table.is_ipv6,
                  per_chain,
                  processed,
                  deferred,
                  deferred_overflow,
                  queue,
                  head,
                )
              }
            }
            None => ()
          }
        None => ()
      }
      // Advance every sensitive channel's surviving flow past `rule` using per-box interfaces.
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
          budget,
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
        if !is_subsumed_by_any(per_chain[i], dctx, table.is_ipv6) {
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
/// Initializes one `ChainFlowState` per sensitive channel from `ctx`'s per-channel overrides (P1-2).
fn init_channel_states_from_ctx(
  ctx : InboundContext,
  channels : Array[SensitiveChannelKey],
  any_src : IpRange,
) -> Array[ChainFlowState] {
  let base_box : ProbeBox = {
    src_ip: any_src,
    dst_ip: ctx.dst_ip,
    src_port: ctx.src_port,
    ifaces: ctx.iface_constraints,
  }
  let states : Array[ChainFlowState] = []
  for ch in channels {
    let st = match find_channel_override(ctx, ch.proto, ch.port) {
      Some(ov) => {
        let s = new_chain_flow_state(ov.rem_def)
        s.rem_may = copy_probe_boxes(ov.rem_may)
        s.rem_may_reasons = ov.may_reasons
        s.overflow_may_return = ov.overflow
        s
      }
      None => new_chain_flow_state([base_box])
    }
    states.push(st)
  }
  states
}

///|
/// Inserts `ctx` into a compressed non-dominated antichain `antichain` in place,
/// evicting any older entries subsumed by `ctx`.
fn insert_compressed_antichain(
  antichain : Array[InboundContext],
  ctx : InboundContext,
  is_ipv6 : Bool,
) -> Unit {
  if is_subsumed_by_any(antichain, ctx, is_ipv6) {
    return
  }
  let retained : Array[InboundContext] = []
  for old in antichain {
    if !context_subsumes(ctx, old, is_ipv6) {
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
  is_ipv6 : Bool,
) -> Bool {
  for k in head..<queue.length() {
    let (q_idx, q_ctx) = queue[k]
    if q_idx == v_idx && context_subsumes(q_ctx, candidate, is_ipv6) {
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
  is_ipv6 : Bool,
  per_chain : Array[Array[InboundContext]],
  processed : Array[Array[InboundContext]],
  deferred : Array[Array[InboundContext]],
  deferred_overflow : Array[Bool],
  queue : Array[(Int32, InboundContext)],
  head : Int32,
) -> Unit {
  if is_subsumed_by_any(per_chain[v_idx], candidate, is_ipv6) {
    return
  }
  // Reclaim slots occupied by any previously stored context strictly subsumed by `candidate`.
  let retained : Array[InboundContext] = []
  for old in per_chain[v_idx] {
    if !context_subsumes(candidate, old, is_ipv6) {
      retained.push(old)
    }
  }
  let freed_slots = retained.length() < per_chain[v_idx].length()
  per_chain[v_idx] = retained
  if per_chain[v_idx].length() < max_inbound_contexts_per_chain {
    per_chain[v_idx].push(candidate)
    if !is_subsumed_by_any(processed[v_idx], candidate, is_ipv6) &&
      !is_pending_subsumed(queue, head, v_idx, candidate, is_ipv6) {
      queue.push((v_idx, candidate))
    }
    if freed_slots && !deferred[v_idx].is_empty() {
      let pending = deferred[v_idx]
      deferred[v_idx] = []
      for dctx in pending {
        admit_inbound_context(
          v_idx, dctx, is_ipv6, per_chain, processed, deferred, deferred_overflow,
          queue, head,
        )
      }
    }
  } else if !is_subsumed_by_any(deferred[v_idx], candidate, is_ipv6) {
    let kept_deferred : Array[InboundContext] = []
    for old_def in deferred[v_idx] {
      if !context_subsumes(candidate, old_def, is_ipv6) {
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
  is_ipv6 : Bool,
) -> Bool {
  for broader in existing {
    if context_subsumes(broader, candidate, is_ipv6) {
      return true
    }
  }
  false
}

///|
/// Returns `true` if `broader` covers at least every exposure reachable under `narrower`
/// with equal or stronger diagnostic certainty (including per-channel surviving regions, P1-2).
fn context_subsumes(
  broader : InboundContext,
  narrower : InboundContext,
  is_ipv6 : Bool,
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
  channel_overrides_subsumed(broader, narrower, is_ipv6)
}

///|
/// Returns `true` if `broader`'s per-channel surviving regions cover `narrower`'s surviving
/// regions on every sensitive channel reachable under `narrower` (reflexive & transitive, P1-2).
fn channel_overrides_subsumed(
  broader : InboundContext,
  narrower : InboundContext,
  is_ipv6 : Bool,
) -> Bool {
  // Fast path: when `broader` has no narrowed channel overrides, its full `(dst_ip, src_port)`
  // already covers `narrower`'s `(dst_ip, src_port)` on every channel!
  if broader.channel_overrides.is_empty() {
    return true
  }
  let any_src = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  let narrower_full : ProbeBox = {
    src_ip: any_src,
    dst_ip: narrower.dst_ip,
    src_port: narrower.src_port,
    ifaces: narrower.iface_constraints,
  }
  for b_ov in broader.channel_overrides {
    if !narrower.proto.contains(b_ov.proto) {
      continue
    }
    if !narrower.dst_port_unknown && !narrower.dst_port.contains_port(b_ov.port) {
      continue
    }
    let (n_def, n_may, n_reasons, n_overflow) = match
      find_channel_override(narrower, b_ov.proto, b_ov.port) {
      Some(ov) => (ov.rem_def, ov.rem_may, ov.may_reasons, ov.overflow)
      None => ([narrower_full], [], [], false)
    }
    if n_overflow && !b_ov.overflow {
      return false
    }
    for nb in n_def {
      if !box_covered_by_any(nb, b_ov.rem_def) {
        return false
      }
    }
    for nb in n_may {
      let covered_def = box_covered_by_any(nb, b_ov.rem_def)
      let covered_may = box_covered_by_any(nb, b_ov.rem_may) &&
        b_ov.may_reasons == n_reasons
      if !covered_def && !covered_may {
        return false
      }
    }
  }
  true
}

///|
/// Returns `true` if `target` is completely contained inside at least one box in `coverers`
/// (including interface-constraint entailment: fewer/broader constraints on `c` cover `target`).
fn box_covered_by_any(target : ProbeBox, coverers : Array[ProbeBox]) -> Bool {
  for c in coverers {
    if c.src_ip.contains(target.src_ip) &&
      c.dst_ip.contains(target.dst_ip) &&
      c.src_port.contains(target.src_port) &&
      ifaces_entail_all(target.ifaces, c.ifaces) {
      return true
    }
  }
  false
}

///|
/// Returns `true` if `path_ifaces` entails every constraint in `required`.
fn ifaces_entail_all(
  path_ifaces : Array[IfaceConstraint],
  required : Array[IfaceConstraint],
) -> Bool {
  for r in required {
    if !path_entails_iface(path_ifaces, r) {
      return false
    }
  }
  true
}

///|
/// Looks up a narrowed `ChannelFlowOverride` for `(proto, port)` in `ctx`, if present.
fn find_channel_override(
  ctx : InboundContext,
  proto : Protocol,
  port : Int32,
) -> ChannelFlowOverride? {
  for ov in ctx.channel_overrides {
    if ov.proto == proto && ov.port == port {
      return Some(ov)
    }
  }
  None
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
/// explicit exposure checks, inbound call contexts, and control-flow evaluation (P1-2):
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
/// Evaluates `rule`'s interface predicates against known `path_ifaces` using exact 3-state
/// logic (entailed / contradictory / unknown) for prefix and subchain control flow (P1-3).
fn eval_rule_iface_against_path(
  rule : Rule,
  path_ifaces : Array[IfaceConstraint],
) -> IfaceTriState {
  match classify_rule_iface_gate(rule) {
    LoopbackOnly => IfaceAlwaysFalse
    Unrestricted => IfaceAlwaysTrue
    Conditional(rule_cs) => {
      if merge_iface_constraints(path_ifaces, rule_cs) is None {
        return IfaceAlwaysFalse
      }
      for c in rule_cs {
        if !path_entails_iface(path_ifaces, c) {
          return IfaceUnknown
        }
      }
      IfaceAlwaysTrue
    }
  }
}

///|
/// Returns `true` if `path_ifaces` logically entails `target` (supports exact match, `+` wildcard
/// prefix subsumption, and negated interface entailment, P1-3).
fn path_entails_iface(
  path_ifaces : Array[IfaceConstraint],
  target : IfaceConstraint,
) -> Bool {
  for p in path_ifaces {
    if p.is_out != target.is_out {
      continue
    }
    if !target.negated {
      // Positive target `-i pat` is entailed by positive path `-i p` when `pat` covers `p`.
      if !p.negated && iface_pattern_covers(target.name, p.name) {
        return true
      }
    } else {
      // Negated target `! -i pat` is entailed by:
      // 1. Negated path `! -i p` whose excluded pattern `p` covers `pat` (e.g. `!eth+` => `!eth0`), OR
      // 2. Positive path `-i p` disjoint from `pat` (e.g. `-i wg0` => `! -i eth0`).
      if p.negated && iface_pattern_covers(p.name, target.name) {
        return true
      }
      if !p.negated && !iface_patterns_overlap(p.name, target.name) {
        return true
      }
    }
  }
  false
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
    if path_entails_iface(out, c) {
      continue
    }
    // Remove weaker existing constraints now strictly entailed by `c` (keeps canonical minimal set).
    let tightened : Array[IfaceConstraint] = []
    for e in out {
      if !path_entails_iface([c], e) {
        tightened.push(e)
      }
    }
    out.clear()
    for kept in tightened {
      out.push(kept)
    }
    out.push(c)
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
/// Intersects `boxes` against a narrowed `(dst_ip, src_port, extra_ifaces)` target region,
/// returning `(intersected_boxes, overflow)` bounded by `max_probe_boxes` (P1-2, P1-3).
fn intersect_boxes_with_target(
  boxes : Array[ProbeBox],
  dst_ip : IpRange,
  src_port : PortSet,
  extra_ifaces : Array[IfaceConstraint],
) -> (Array[ProbeBox], Bool) {
  let out : Array[ProbeBox] = []
  let mut overflow = false
  for b in boxes {
    match merge_iface_constraints(b.ifaces, extra_ifaces) {
      None => ()
      Some(merged_ifaces) =>
        match b.dst_ip.intersect(dst_ip) {
          None => ()
          Some(di) =>
            match b.src_port.intersect(src_port) {
              None => ()
              Some(sp) =>
                if push_bounded_box(out, {
                    src_ip: b.src_ip,
                    dst_ip: di,
                    src_port: sp,
                    ifaces: merged_ifaces,
                  }) {
                  overflow = true
                }
            }
        }
    }
  }
  (out, overflow)
}

///|
/// Intersects `ctx` with a caller `Jump`/`Goto` `rule`, returning 0, 1, or 2 narrowed contexts
/// (2 when negated `! -d` splits `ctx.dst_ip` into exact left/right intervals).
/// Carries exact bounded per-channel surviving regions (`channel_overrides`) across the edge (P1-2)
/// and preserves merged interface constraints (P1-2, P1-3).
fn narrow_context_by_rule(
  ctx : InboundContext,
  rule : Rule,
  channels : Array[SensitiveChannelKey],
  ch_states : Array[ChainFlowState],
  any_src : IpRange,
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
  let out : Array[InboundContext] = []
  for dst_ip in next_dst_ips {
    let full_box : ProbeBox = {
      src_ip: any_src,
      dst_ip,
      src_port: next_src_port,
      ifaces: next_iface_constraints,
    }
    let next_overrides : Array[ChannelFlowOverride] = []
    for c_idx in 0..<channels.length() {
      let ch = channels[c_idx]
      if !next_proto.contains(ch.proto) {
        continue
      }
      if !next_dst_port_unknown && !next_dst_port.contains_port(ch.port) {
        continue
      }
      let st = ch_states[c_idx]
      let (next_def, ov1) = intersect_boxes_with_target(
        st.rem_def,
        dst_ip,
        next_src_port,
        next_iface_constraints,
      )
      let (next_may, ov2) = intersect_boxes_with_target(
        st.rem_may,
        dst_ip,
        next_src_port,
        next_iface_constraints,
      )
      let overflow = st.overflow_may_return || ov1 || ov2
      let is_full = next_def == [full_box] && next_may.is_empty() && !overflow
      if !is_full {
        next_overrides.push({
          port: ch.port,
          proto: ch.proto,
          rem_def: next_def,
          rem_may: next_may,
          may_reasons: if next_may.is_empty() && !overflow {
            []
          } else {
            st.rem_may_reasons
          },
          overflow,
        })
      }
    }
    out.push({
      dst_ip,
      proto: next_proto,
      src_port: next_src_port,
      dst_port: next_dst_port,
      dst_port_unknown: next_dst_port_unknown,
      has_unmodeled_gate: next_has_gate,
      iface_constraints: next_iface_constraints,
      caller_conditions: next_conds,
      channel_overrides: next_overrides,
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
/// Internal chain analyzer parameterized by optional parent `Table`, satisfiable inbound contexts,
/// shared `FlowEvalBudget` (P2-1), and per-rule exposure tracking for P1-1 deduplication.
///
/// Maintains incremental per-`(ctx, channel)` control-flow prefix states as it scans `chain.rules`
/// top-to-bottom so explicit `ACCEPT` checks reuse prefixes in `O(1)` rather than re-evaluating
/// `0..<j` from scratch (P2-1).
fn analyze_chain_rules_internal(
  table_name : String,
  table_opt : Table?,
  chain : Chain,
  inbound_contexts : Array[InboundContext],
  budget : FlowEvalBudget,
  reported_direct : Array[ReportedRuleChannel],
  reported_gated : Array[ReportedRuleChannel],
  audit_entry_inline : Bool,
) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  let rules = chain.rules
  let v4_trie : Ipv4Trie[Int32] = Ipv4Trie::new()
  let v6_trie : Ipv6Trie[Int32] = Ipv6Trie::new()
  let v4_non_cidr : Array[Int32] = []
  let v6_non_cidr : Array[Int32] = []
  let v4_all_live : Array[Int32] = []
  let v6_all_live : Array[Int32] = []
  // Incremental prefix flow state per `(ctx_idx, channel_idx)` (P1-2, P1-3, P2-1).
  let channels = sensitive_channels_catalog()
  let any_src = if chain.is_ipv6 {
    IpRange::any_v6()
  } else {
    IpRange::any_v4()
  }
  let prefix_states : Array[Array[ChainFlowState]] = []
  for ctx in inbound_contexts {
    prefix_states.push(init_channel_states_from_ctx(ctx, channels, any_src))
  }
  let visited : Array[String] = [chain.name]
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
    // 3. Check worldwide exposure of unblocked sensitive ports reusing incremental prefix states (O(1), P2-1).
    if !inbound_contexts.is_empty() {
      check_sensitive_port_exposure(
        table_name,
        chain.name,
        cur,
        inbound_contexts,
        channels,
        prefix_states,
        reported_direct,
        reported_gated,
        diagnostics,
      )
      // Advance incremental per-`(ctx, channel)` states past live rule `cur` once (O(1) reuse, P2-1).
      for ctx_idx in 0..<inbound_contexts.length() {
        for c_idx in 0..<channels.length() {
          let ch = channels[c_idx]
          step_chain_flow_by_rule(
            table_opt,
            chain.name,
            prefix_states[ctx_idx][c_idx],
            cur,
            ch.proto,
            ch.port,
            visited,
            budget,
          )
        }
      }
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
  // 5. In standalone `analyze_chain_rules`, run entry-hook default-policy + aggregate audit inline.
  if audit_entry_inline && is_inbound_entry_hook(table_name, chain) {
    audit_entry_hook_policy(
      table_name, table_opt, chain, budget, reported_direct, reported_gated, diagnostics,
    )
  }
  diagnostics
}

///|
/// Unified per-entry-hook policy audit covering BOTH:
/// 1. Default `ACCEPT` policy reachability (`ret_def` -> `FW007`, `ret_def ∪ ret_may` -> `FW008`);
/// 2. Policy-wide aggregated explicit `ACCEPT` coverage across partitioned/multi-rule paths
///    (`acc_def` -> `FW007`, `acc_def ∪ acc_may` -> `FW008`) without duplicating per-rule alerts
///    and without ever merging `DROP`/`REJECT` or unreachable branches (P1-1).
fn audit_entry_hook_policy(
  table_name : String,
  table_opt : Table?,
  chain : Chain,
  budget : FlowEvalBudget,
  reported_direct : Array[ReportedRuleChannel],
  reported_gated : Array[ReportedRuleChannel],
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
    ifaces: [],
  }
  let is_def_accept = chain.default_policy == ChainPolicy::Accept
  let def_confirmed_channels : Array[SensitiveChannelKey] = []
  let def_uncertain_channels : Array[SensitiveChannelKey] = []
  let mut def_uncertain_reasons : Array[String] = []
  let mut def_earliest_span : SourceSpan? = None
  let agg_confirmed_channels : Array[SensitiveChannelKey] = []
  let agg_confirmed_spans : Array[SourceSpan] = []
  let agg_uncertain_channels : Array[SensitiveChannelKey] = []
  let agg_uncertain_spans : Array[SourceSpan] = []
  let mut agg_uncertain_reasons : Array[String] = []
  for ch in sensitive_channels_catalog() {
    let visited : Array[String] = [chain.name]
    let res = eval_chain_for_flow(
      table_opt,
      chain,
      [root_box],
      ch.proto,
      ch.port,
      visited,
      budget,
    )
    let mut def_confirmed = false
    let mut def_uncertain = false
    if is_def_accept {
      if reaches_broad_internet(res.ret_def, chain.is_ipv6) {
        push_unique_channel(def_confirmed_channels, ch)
        def_confirmed = true
      } else if res.overflow_may_return ||
        reaches_broad_internet_union(res.ret_def, res.ret_may, chain.is_ipv6) {
        push_unique_channel(def_uncertain_channels, ch)
        def_uncertain = true
        def_uncertain_reasons = merge_sorted_strings(
          def_uncertain_reasons,
          res.may_reasons,
        )
        if res.may_span is Some(rs) {
          def_earliest_span = pick_min_span(def_earliest_span, rs)
        }
      }
    }
    // Aggregate accepted coverage across all contributing ACCEPT rules (plus default ACCEPT returns
    // when the entry hook's default policy is ACCEPT, P1-1).
    let eff_acc_def = if is_def_accept {
      concat_probe_boxes_unbounded(res.acc_def, res.ret_def)
    } else {
      res.acc_def
    }
    let eff_acc_may = if is_def_accept {
      concat_probe_boxes_unbounded(res.acc_may, res.ret_may)
    } else {
      res.acc_may
    }
    let already_direct = def_confirmed ||
      any_span_reported(res.acc_def_spans, ch, reported_direct)
    if !already_direct && reaches_broad_internet(eff_acc_def, chain.is_ipv6) {
      push_unique_channel(agg_confirmed_channels, ch)
      for sp in res.acc_def_spans {
        push_unique_span(agg_confirmed_spans, sp)
      }
      if is_def_accept && !res.ret_def.is_empty() {
        push_unique_span(agg_confirmed_spans, chain.span)
      }
    } else if !already_direct {
      let all_spans = copy_spans(res.acc_def_spans)
      for sp in res.acc_may_spans {
        push_unique_span(all_spans, sp)
      }
      let already_gated = def_uncertain ||
        any_span_reported(all_spans, ch, reported_gated)
      let may_reaches = res.overflow_may_accept ||
        (is_def_accept && res.overflow_may_return) ||
        reaches_broad_internet_union(eff_acc_def, eff_acc_may, chain.is_ipv6)
      if !already_gated && may_reaches {
        push_unique_channel(agg_uncertain_channels, ch)
        for sp in all_spans {
          push_unique_span(agg_uncertain_spans, sp)
        }
        if is_def_accept && (!res.ret_def.is_empty() || !res.ret_may.is_empty()) {
          push_unique_span(agg_uncertain_spans, chain.span)
        }
        agg_uncertain_reasons = merge_sorted_strings(
          agg_uncertain_reasons,
          res.acc_may_reasons,
        )
        if is_def_accept {
          agg_uncertain_reasons = merge_sorted_strings(
            agg_uncertain_reasons,
            res.may_reasons,
          )
        }
      }
    }
  }
  if !def_confirmed_channels.is_empty() {
    let ports_str = format_channel_list(def_confirmed_channels)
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
  if !def_uncertain_channels.is_empty() {
    let ports_str = format_channel_list(def_uncertain_channels)
    let reasons_str = join_comma(def_uncertain_reasons)
    let related_line : Int32? = match def_earliest_span {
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
      related_span: def_earliest_span,
      message: "default chain policy ACCEPT (\{any_cidr}) may be reached on sensitive port(s) [\{ports_str}] due to conditional/unverified control flow [\{reasons_str}]; manual review required",
    })
  }
  if !agg_confirmed_channels.is_empty() {
    sort_spans_by_line(agg_confirmed_spans)
    let primary_span = if !agg_confirmed_spans.is_empty() {
      agg_confirmed_spans[0]
    } else {
      chain.span
    }
    let related_span : SourceSpan? = if agg_confirmed_spans.length() >= 2 {
      Some(agg_confirmed_spans[1])
    } else {
      None
    }
    let related_line : Int32? = match related_span {
      Some(sp) => Some(sp.line)
      None => None
    }
    let ports_str = format_channel_list(agg_confirmed_channels)
    let lines_str = format_span_lines(agg_confirmed_spans)
    diagnostics.push({
      code: "FW007",
      severity: Warning,
      table: table_name,
      chain: chain.name,
      line: primary_span.line,
      span: primary_span,
      related_line,
      related_span,
      message: "combined ACCEPT rules at lines [\{lines_str}] expose sensitive port(s) [\{ports_str}] to broad worldwide traffic (\{any_cidr})",
    })
  }
  if !agg_uncertain_channels.is_empty() {
    sort_spans_by_line(agg_uncertain_spans)
    let primary_span = if !agg_uncertain_spans.is_empty() {
      agg_uncertain_spans[0]
    } else {
      chain.span
    }
    let related_span : SourceSpan? = if agg_uncertain_spans.length() >= 2 {
      Some(agg_uncertain_spans[1])
    } else {
      None
    }
    let related_line : Int32? = match related_span {
      Some(sp) => Some(sp.line)
      None => None
    }
    let ports_str = format_channel_list(agg_uncertain_channels)
    let lines_str = format_span_lines(agg_uncertain_spans)
    let reasons_str = join_comma(agg_uncertain_reasons)
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table_name,
      chain: chain.name,
      line: primary_span.line,
      span: primary_span,
      related_line,
      related_span,
      message: "combined ACCEPT rules at lines [\{lines_str}] may expose sensitive port(s) [\{ports_str}] to broad worldwide traffic (\{any_cidr}) under condition(s) [\{reasons_str}]; manual review required",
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
    acc_def: [],
    acc_may: [],
    acc_def_spans: [],
    acc_may_spans: [],
    acc_may_reasons: [],
    acc_may_span: None,
    overflow_may_return: false,
    overflow_may_accept: false,
    hit_cycle: false,
  }
}

///|
/// Unified rule-order control-flow evaluator shared by built-in entry chains and nested
/// `JUMP`/`GOTO` subchains (P1-1, P1-2, P1-3, P2-1).
fn eval_chain_for_flow(
  table_opt : Table?,
  chain : Chain,
  incoming : Array[ProbeBox],
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
  budget : FlowEvalBudget,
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
      budget,
    )
    if budget.budget_exhausted {
      break
    }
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
    acc_def: st.acc_def,
    acc_may: st.acc_may,
    acc_def_spans: st.acc_def_spans,
    acc_may_spans: st.acc_may_spans,
    acc_may_reasons: st.acc_may_reasons,
    acc_may_span: st.acc_may_span,
    overflow_may_return: st.overflow_may_return,
    overflow_may_accept: st.overflow_may_accept,
    hit_cycle: st.hit_cycle,
  }
}

///|
/// Advances `st` by one ordered `rule` in `chain_name` for `(target_proto, port)` using exact
/// per-box 3-state interface partitioning (P1-3), charging the shared `budget` (P2-1) and
/// tracking both returning and accepted flows (P1-1).
fn step_chain_flow_by_rule(
  table_opt : Table?,
  chain_name : String,
  st : ChainFlowState,
  rule : Rule,
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
  budget : FlowEvalBudget,
) -> Unit {
  if st.rem_def.is_empty() && st.rem_may.is_empty() {
    return
  }
  if budget.steps_used >= budget.step_budget {
    budget.budget_exhausted = true
    st.overflow_may_return = true
    st.overflow_may_accept = true
    let budget_reason = "flow evaluation step budget exceeded"
    st.rem_may_reasons = merge_sorted_strings(st.rem_may_reasons, [
      budget_reason,
    ])
    st.rem_may_span = pick_min_span(st.rem_may_span, rule.span)
    st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [
      budget_reason,
    ])
    st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
    st.acc_may_reasons = merge_sorted_strings(st.acc_may_reasons, [
      budget_reason,
    ])
    st.acc_may_span = pick_min_span(st.acc_may_span, rule.span)
    return
  }
  budget.steps_used += 1
  if !rule_can_match_probe_l4(rule, target_proto, port) {
    return
  }
  match rule.action {
    Log | Count => return
    _ => ()
  }
  let known_dst_scope = !rule.has_unmodeled_match || rule.has_explicit_dst_port
  let reason = describe_conditional_rule(chain_name, rule)
  let (m_def_ex, m_def_sp, u_def_ex, u_def_sp, ov_def) = split_probe_boxes_full(
    st.rem_def,
    rule,
  )
  let (m_may_ex, m_may_sp, u_may_ex, u_may_sp, ov_may) = split_probe_boxes_full(
    st.rem_may,
    rule,
  )
  if ov_def || ov_may {
    st.overflow_may_return = true
    st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [reason])
    st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
    st.rem_may_reasons = merge_sorted_strings(st.rem_may_reasons, [reason])
    st.rem_may_span = pick_min_span(st.rem_may_span, rule.span)
    if rule.action == Accept {
      st.overflow_may_accept = true
      st.acc_may_reasons = merge_sorted_strings(st.acc_may_reasons, [reason])
      st.acc_may_span = pick_min_span(st.acc_may_span, rule.span)
    }
  }
  if m_def_ex.is_empty() &&
    m_def_sp.is_empty() &&
    m_may_ex.is_empty() &&
    m_may_sp.is_empty() {
    return
  }
  // Prepare base surviving `rem_may` from unmatched boxes (u_def_sp, u_may_ex, u_may_sp).
  let (um1, ovu1) = append_probe_boxes(u_may_ex, u_may_sp)
  let (base_u_may, ovu2) = append_probe_boxes(um1, u_def_sp)
  let has_split_unmatched = !u_def_sp.is_empty() || !u_may_sp.is_empty()
  let mut base_u_may_reasons : Array[String] = if base_u_may.is_empty() {
    []
  } else if !u_may_ex.is_empty() || !u_may_sp.is_empty() {
    st.rem_may_reasons
  } else {
    []
  }
  let mut base_u_may_span : SourceSpan? = if base_u_may.is_empty() {
    None
  } else if !u_may_ex.is_empty() || !u_may_sp.is_empty() {
    st.rem_may_span
  } else {
    None
  }
  if has_split_unmatched {
    base_u_may_reasons = merge_sorted_strings(base_u_may_reasons, [reason])
    base_u_may_span = pick_min_span(base_u_may_span, rule.span)
  }
  if ovu1 || ovu2 {
    st.overflow_may_return = true
    st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [reason])
    st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
  }
  if !rule.has_unmodeled_match {
    // Pure 5-tuple + interface rule: boxes in `m_*` satisfy EVERY predicate on `rule`!
    // Boxes in `m_def_ex` with empty `ifaces` are definite; boxes in `m_def_sp` or carrying
    // non-empty `ifaces` are interface-conditional (`*_may` for Accept/Return).
    let (m_may_all, ovm) = append_probe_boxes(m_may_ex, m_may_sp)
    if ovm {
      st.overflow_may_return = true
    }
    match rule.action {
      Drop | Reject => {
        st.rem_def = u_def_ex
        st.rem_may = base_u_may
        st.rem_may_reasons = base_u_may_reasons
        st.rem_may_span = base_u_may_span
      }
      Accept => {
        // Split `m_def_ex` into interface-free (confirmed `acc_def`) vs interface-scoped (`acc_may`).
        let def_acc : Array[ProbeBox] = []
        let iface_acc : Array[ProbeBox] = []
        for b in m_def_ex {
          if b.ifaces.is_empty() {
            def_acc.push(b)
          } else {
            iface_acc.push(b)
          }
        }
        if !def_acc.is_empty() {
          let (next_acc_def, ov1) = append_probe_boxes(st.acc_def, def_acc)
          st.acc_def = next_acc_def
          push_unique_span(st.acc_def_spans, rule.span)
          if ov1 {
            st.overflow_may_accept = true
          }
        }
        let (ia1, ovi1) = append_probe_boxes(iface_acc, m_def_sp)
        if !ia1.is_empty() {
          let (next_acc_may, ovi2) = append_probe_boxes(st.acc_may, ia1)
          st.acc_may = next_acc_may
          push_unique_span(st.acc_may_spans, rule.span)
          if ovi1 || ovi2 {
            st.overflow_may_accept = true
          }
          st.acc_may_reasons = merge_sorted_strings(st.acc_may_reasons, [reason])
          st.acc_may_span = pick_min_span(st.acc_may_span, rule.span)
        }
        if !m_may_all.is_empty() {
          let (next_acc_may, ov2) = append_probe_boxes(st.acc_may, m_may_all)
          st.acc_may = next_acc_may
          push_unique_span(st.acc_may_spans, rule.span)
          if ov2 {
            st.overflow_may_accept = true
          }
          let may_rs = if !m_may_sp.is_empty() {
            merge_sorted_strings(st.rem_may_reasons, [reason])
          } else {
            st.rem_may_reasons
          }
          st.acc_may_reasons = merge_sorted_strings(st.acc_may_reasons, may_rs)
          st.acc_may_span = merge_min_opt_span(
            st.acc_may_span,
            if !m_may_sp.is_empty() {
              pick_min_span(st.rem_may_span, rule.span)
            } else {
              st.rem_may_span
            },
          )
        }
        st.rem_def = u_def_ex
        st.rem_may = base_u_may
        st.rem_may_reasons = base_u_may_reasons
        st.rem_may_span = base_u_may_span
      }
      Return => {
        let def_ret : Array[ProbeBox] = []
        let iface_ret : Array[ProbeBox] = []
        for b in m_def_ex {
          if b.ifaces.is_empty() {
            def_ret.push(b)
          } else {
            iface_ret.push(b)
          }
        }
        if !def_ret.is_empty() {
          let (next_ret_def, ov1) = append_probe_boxes(st.ret_def, def_ret)
          st.ret_def = next_ret_def
          if ov1 {
            st.overflow_may_return = true
            st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [
              reason,
            ])
            st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
          }
        }
        let (ir1, ovr1) = append_probe_boxes(iface_ret, m_def_sp)
        if !ir1.is_empty() {
          let (next_ret_may, ovr2) = append_probe_boxes(st.ret_may, ir1)
          st.ret_may = next_ret_may
          if ovr1 || ovr2 {
            st.overflow_may_return = true
          }
          st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [reason])
          st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
        }
        if !m_may_all.is_empty() {
          let (next_ret_may, ov2) = append_probe_boxes(st.ret_may, m_may_all)
          st.ret_may = next_ret_may
          if ov2 {
            st.overflow_may_return = true
          }
          let may_rs = if !m_may_sp.is_empty() {
            merge_sorted_strings(st.rem_may_reasons, [reason])
          } else {
            st.rem_may_reasons
          }
          st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, may_rs)
          st.ret_may_span = merge_min_opt_span(
            st.ret_may_span,
            if !m_may_sp.is_empty() {
              pick_min_span(st.rem_may_span, rule.span)
            } else {
              st.rem_may_span
            },
          )
        }
        st.rem_def = u_def_ex
        st.rem_may = base_u_may
        st.rem_may_reasons = base_u_may_reasons
        st.rem_may_span = base_u_may_span
      }
      Goto(target) => {
        if !m_def_ex.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def_ex,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          merge_sub_accept_exact(st, sub)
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
        if !m_def_sp.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def_sp,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          merge_sub_accept_may(st, sub, [reason], Some(rule.span))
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
        }
        if !m_may_all.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_may_all,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          let extra_rs = if !m_may_sp.is_empty() {
            merge_sorted_strings(st.rem_may_reasons, [reason])
          } else {
            st.rem_may_reasons
          }
          let extra_sp = if !m_may_sp.is_empty() {
            pick_min_span(st.rem_may_span, rule.span)
          } else {
            st.rem_may_span
          }
          merge_sub_accept_may(st, sub, extra_rs, extra_sp)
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
              merge_sorted_strings(extra_rs, sub.may_reasons),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(extra_sp, sub.may_span),
            )
          }
        }
        st.rem_def = u_def_ex
        st.rem_may = base_u_may
        st.rem_may_reasons = base_u_may_reasons
        st.rem_may_span = base_u_may_span
      }
      Jump(target) => {
        let mut next_rem_def = u_def_ex
        let mut next_rem_may = base_u_may
        let mut next_may_reasons = base_u_may_reasons
        let mut next_may_span = base_u_may_span
        if !m_def_ex.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def_ex,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          merge_sub_accept_exact(st, sub)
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
        if !m_def_sp.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def_sp,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          merge_sub_accept_may(st, sub, [reason], Some(rule.span))
          let (m1, ov1) = append_probe_boxes(next_rem_may, sub.ret_def)
          let (m2, ov2) = append_probe_boxes(m1, sub.ret_may)
          next_rem_may = m2
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
          }
          if !sub.ret_def.is_empty() ||
            !sub.ret_may.is_empty() ||
            sub.overflow_may_return {
            next_may_reasons = merge_sorted_strings(
              next_may_reasons,
              merge_sorted_strings([reason], sub.may_reasons),
            )
            next_may_span = merge_min_opt_span(
              next_may_span,
              merge_min_opt_span(Some(rule.span), sub.may_span),
            )
          }
        }
        if !m_may_all.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_may_all,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          let extra_rs = if !m_may_sp.is_empty() {
            merge_sorted_strings(st.rem_may_reasons, [reason])
          } else {
            st.rem_may_reasons
          }
          let extra_sp = if !m_may_sp.is_empty() {
            pick_min_span(st.rem_may_span, rule.span)
          } else {
            st.rem_may_span
          }
          merge_sub_accept_may(st, sub, extra_rs, extra_sp)
          let (m1, ov1) = append_probe_boxes(next_rem_may, sub.ret_def)
          let (m2, ov2) = append_probe_boxes(m1, sub.ret_may)
          next_rem_may = m2
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
            st.ret_may_reasons = merge_sorted_strings(
              st.ret_may_reasons,
              merge_sorted_strings(extra_rs, sub.may_reasons),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(extra_sp, sub.may_span),
            )
          }
          if !sub.ret_def.is_empty() ||
            !sub.ret_may.is_empty() ||
            sub.overflow_may_return {
            next_may_reasons = merge_sorted_strings(
              next_may_reasons,
              merge_sorted_strings(extra_rs, sub.may_reasons),
            )
            next_may_span = merge_min_opt_span(
              next_may_span,
              merge_min_opt_span(extra_sp, sub.may_span),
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
    // Rule has unmodeled match extensions (e.g. `-m limit`, `-m set`, `-m bpf`):
    // matched boxes MIGHT satisfy the unmodeled extension OR skip it and continue in `rem_may`.
    let (m_def_all, ovd) = append_probe_boxes(m_def_ex, m_def_sp)
    let (m_may_all, ovm) = append_probe_boxes(m_may_ex, m_may_sp)
    if ovd || ovm {
      st.overflow_may_return = true
    }
    let (rm1, ovr1) = append_probe_boxes(base_u_may, m_def_all)
    let (rm_all, ovr2) = append_probe_boxes(rm1, m_may_all)
    if ovr1 || ovr2 {
      st.overflow_may_return = true
    }
    let rm_all_reasons = if !m_def_all.is_empty() || !m_may_all.is_empty() {
      merge_sorted_strings(
        merge_sorted_strings(base_u_may_reasons, st.rem_may_reasons),
        [reason],
      )
    } else {
      base_u_may_reasons
    }
    let rm_all_span = if !m_def_all.is_empty() || !m_may_all.is_empty() {
      merge_min_opt_span(
        merge_min_opt_span(base_u_may_span, st.rem_may_span),
        Some(rule.span),
      )
    } else {
      base_u_may_span
    }
    match rule.action {
      Drop | Reject => {
        st.rem_def = u_def_ex
        st.rem_may = rm_all
        st.rem_may_reasons = rm_all_reasons
        st.rem_may_span = rm_all_span
      }
      Accept => {
        if known_dst_scope {
          if !m_def_all.is_empty() {
            let (next_acc_may, ov1) = append_probe_boxes(st.acc_may, m_def_all)
            st.acc_may = next_acc_may
            push_unique_span(st.acc_may_spans, rule.span)
            if ov1 {
              st.overflow_may_accept = true
            }
            st.acc_may_reasons = merge_sorted_strings(st.acc_may_reasons, [
              reason,
            ])
            st.acc_may_span = pick_min_span(st.acc_may_span, rule.span)
          }
          if !m_may_all.is_empty() {
            let (next_acc_may, ov2) = append_probe_boxes(st.acc_may, m_may_all)
            st.acc_may = next_acc_may
            push_unique_span(st.acc_may_spans, rule.span)
            if ov2 {
              st.overflow_may_accept = true
            }
            st.acc_may_reasons = merge_sorted_strings(
              st.acc_may_reasons,
              merge_sorted_strings(st.rem_may_reasons, [reason]),
            )
            st.acc_may_span = merge_min_opt_span(
              st.acc_may_span,
              pick_min_span(st.rem_may_span, rule.span),
            )
          }
        }
        st.rem_def = u_def_ex
        st.rem_may = rm_all
        st.rem_may_reasons = rm_all_reasons
        st.rem_may_span = rm_all_span
      }
      Return => {
        if !m_def_all.is_empty() {
          let (next_ret_may, ov1) = append_probe_boxes(st.ret_may, m_def_all)
          st.ret_may = next_ret_may
          st.ret_may_reasons = merge_sorted_strings(st.ret_may_reasons, [reason])
          st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
          if ov1 {
            st.overflow_may_return = true
          }
        }
        if !m_may_all.is_empty() {
          let (next_ret_may, ov2) = append_probe_boxes(st.ret_may, m_may_all)
          st.ret_may = next_ret_may
          if ov2 {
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
        st.rem_def = u_def_ex
        st.rem_may = rm_all
        st.rem_may_reasons = rm_all_reasons
        st.rem_may_span = rm_all_span
      }
      Goto(target) => {
        if !m_def_all.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def_all,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          if known_dst_scope {
            merge_sub_accept_may(st, sub, [reason], Some(rule.span))
          }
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
        }
        if !m_may_all.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_may_all,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          if known_dst_scope {
            merge_sub_accept_may(
              st,
              sub,
              merge_sorted_strings(st.rem_may_reasons, [reason]),
              pick_min_span(st.rem_may_span, rule.span),
            )
          }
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
        st.rem_def = u_def_ex
        st.rem_may = rm_all
        st.rem_may_reasons = rm_all_reasons
        st.rem_may_span = rm_all_span
      }
      Jump(target) => {
        let mut next_rem_def = u_def_ex
        let mut next_rem_may = base_u_may
        let mut next_may_reasons = base_u_may_reasons
        let mut next_may_span = base_u_may_span
        if !m_def_all.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_def_all,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          if known_dst_scope {
            merge_sub_accept_may(st, sub, [reason], Some(rule.span))
          }
          let always_returns_all = m_def_sp.is_empty() &&
            sub.ret_def == m_def_all &&
            sub.ret_may.is_empty() &&
            !sub.overflow_may_return
          if always_returns_all {
            let (d1, ov1) = append_probe_boxes(next_rem_def, m_def_all)
            next_rem_def = d1
            if ov1 {
              st.overflow_may_return = true
            }
          } else {
            let (m1, ov) = append_probe_boxes(next_rem_may, m_def_all)
            next_rem_may = m1
            if ov || sub.overflow_may_return {
              st.overflow_may_return = true
            }
            next_may_reasons = merge_sorted_strings(
              next_may_reasons,
              merge_sorted_strings([reason], sub.may_reasons),
            )
            next_may_span = merge_min_opt_span(
              next_may_span,
              merge_min_opt_span(Some(rule.span), sub.may_span),
            )
          }
        }
        if !m_may_all.is_empty() {
          let sub = eval_named_chain_for_flow(
            table_opt,
            target,
            m_may_all,
            target_proto,
            port,
            visited,
            rule.span,
            budget,
          )
          if sub.hit_cycle {
            st.hit_cycle = true
          }
          if known_dst_scope {
            merge_sub_accept_may(
              st,
              sub,
              merge_sorted_strings(st.rem_may_reasons, [reason]),
              pick_min_span(st.rem_may_span, rule.span),
            )
          }
          let (m1, ov) = append_probe_boxes(next_rem_may, m_may_all)
          next_rem_may = m1
          if ov || sub.overflow_may_return {
            st.overflow_may_return = true
          }
          next_may_reasons = merge_sorted_strings(
            next_may_reasons,
            merge_sorted_strings(
              st.rem_may_reasons,
              merge_sorted_strings([reason], sub.may_reasons),
            ),
          )
          next_may_span = merge_min_opt_span(
            next_may_span,
            merge_min_opt_span(
              st.rem_may_span,
              merge_min_opt_span(Some(rule.span), sub.may_span),
            ),
          )
        }
        st.rem_def = next_rem_def
        st.rem_may = next_rem_may
        st.rem_may_reasons = next_may_reasons
        st.rem_may_span = next_may_span
      }
      Log | Count => ()
    }
  }
}

///|
/// Merges accepted flows from an unconditionally taken `Jump`/`Goto` subchain into `st`.
fn merge_sub_accept_exact(st : ChainFlowState, sub : ChainFlowResult) -> Unit {
  if !sub.acc_def.is_empty() {
    let (next_acc_def, ov) = append_probe_boxes(st.acc_def, sub.acc_def)
    st.acc_def = next_acc_def
    for sp in sub.acc_def_spans {
      push_unique_span(st.acc_def_spans, sp)
    }
    if ov {
      st.overflow_may_accept = true
    }
  }
  if !sub.acc_may.is_empty() || sub.overflow_may_accept {
    let (next_acc_may, ov) = append_probe_boxes(st.acc_may, sub.acc_may)
    st.acc_may = next_acc_may
    for sp in sub.acc_may_spans {
      push_unique_span(st.acc_may_spans, sp)
    }
    if ov || sub.overflow_may_accept {
      st.overflow_may_accept = true
    }
    st.acc_may_reasons = merge_sorted_strings(
      st.acc_may_reasons,
      sub.acc_may_reasons,
    )
    st.acc_may_span = merge_min_opt_span(st.acc_may_span, sub.acc_may_span)
  }
}

///|
/// Merges accepted flows from a conditionally taken `Jump`/`Goto` subchain into `st.acc_may`.
fn merge_sub_accept_may(
  st : ChainFlowState,
  sub : ChainFlowResult,
  extra_reasons : Array[String],
  extra_span : SourceSpan?,
) -> Unit {
  if !sub.acc_def.is_empty() ||
    !sub.acc_may.is_empty() ||
    sub.overflow_may_accept {
    let (a1, ov1) = append_probe_boxes(st.acc_may, sub.acc_def)
    let (a2, ov2) = append_probe_boxes(a1, sub.acc_may)
    st.acc_may = a2
    for sp in sub.acc_def_spans {
      push_unique_span(st.acc_may_spans, sp)
    }
    for sp in sub.acc_may_spans {
      push_unique_span(st.acc_may_spans, sp)
    }
    if ov1 || ov2 || sub.overflow_may_accept {
      st.overflow_may_accept = true
    }
    st.acc_may_reasons = merge_sorted_strings(
      st.acc_may_reasons,
      merge_sorted_strings(extra_reasons, sub.acc_may_reasons),
    )
    st.acc_may_span = merge_min_opt_span(
      st.acc_may_span,
      merge_min_opt_span(extra_span, sub.acc_may_span),
    )
  }
}

///|
/// Looks up `target` in `table_opt` and evaluates it recursively with memoization (P2-1),
/// cycle protection, and shared step budget.
fn eval_named_chain_for_flow(
  table_opt : Table?,
  target : String,
  incoming : Array[ProbeBox],
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
  call_span : SourceSpan,
  budget : FlowEvalBudget,
) -> ChainFlowResult {
  if incoming.is_empty() {
    return empty_chain_flow_result()
  }
  if contains_string(visited, target) {
    return {
      ret_def: [],
      ret_may: copy_probe_boxes(incoming),
      may_reasons: [target],
      may_span: Some(call_span),
      acc_def: [],
      acc_may: [],
      acc_def_spans: [],
      acc_may_spans: [],
      acc_may_reasons: [],
      acc_may_span: None,
      overflow_may_return: false,
      overflow_may_accept: false,
      hit_cycle: true,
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
        acc_def: [],
        acc_may: [],
        acc_def_spans: [],
        acc_may_spans: [],
        acc_may_reasons: [],
        acc_may_span: None,
        overflow_may_return: false,
        overflow_may_accept: false,
        hit_cycle: false,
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
        acc_def: [],
        acc_may: [],
        acc_def_spans: [],
        acc_may_spans: [],
        acc_may_reasons: [],
        acc_may_span: None,
        overflow_may_return: false,
        overflow_may_accept: false,
        hit_cycle: false,
      }
  }
  // Check memoized pure subchain summary before recursing (P2-1).
  for entry in budget.memo {
    if entry.target == target &&
      entry.proto == target_proto &&
      entry.port == port &&
      entry.incoming == incoming {
      budget.cache_hits += 1
      return entry.result
    }
  }
  let next_visited : Array[String] = []
  for seen in visited {
    next_visited.push(seen)
  }
  next_visited.push(target)
  let res = eval_chain_for_flow(
    table_opt, sub_chain, incoming, target_proto, port, next_visited, budget,
  )
  // Cache pure (acyclic, non-budget-exhausted) subchain summaries up to `max_flow_memo_entries`.
  if !res.hit_cycle &&
    !budget.budget_exhausted &&
    budget.memo.length() < max_flow_memo_entries {
    budget.memo.push({
      target,
      proto: target_proto,
      port,
      incoming: copy_probe_boxes(incoming),
      result: res,
    })
  }
  res
}

///|
/// Constructs an empty `ChainFlowResult`.
fn empty_chain_flow_result() -> ChainFlowResult {
  {
    ret_def: [],
    ret_may: [],
    may_reasons: [],
    may_span: None,
    acc_def: [],
    acc_may: [],
    acc_def_spans: [],
    acc_may_spans: [],
    acc_may_reasons: [],
    acc_may_span: None,
    overflow_may_return: false,
    overflow_may_accept: false,
    hit_cycle: false,
  }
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
/// Partitions a single `ProbeBox` along a rule's `Conditional(rule_cs)` interface predicates
/// into `(matched_boxes, skipped_boxes)` using exact De Morgan complement splitting (P1-3).
fn split_box_by_ifaces(
  box : ProbeBox,
  rule_cs : Array[IfaceConstraint],
) -> (Array[ProbeBox], Array[ProbeBox]) {
  let mut cur_matched : Array[ProbeBox] = [box]
  let skipped : Array[ProbeBox] = []
  for c in rule_cs {
    let neg_c : IfaceConstraint = {
      is_out: c.is_out,
      name: c.name,
      negated: !c.negated,
    }
    let next_matched : Array[ProbeBox] = []
    for mb in cur_matched {
      if merge_iface_constraints(mb.ifaces, [neg_c]) is Some(s_ifaces) {
        skipped.push({
          src_ip: mb.src_ip,
          dst_ip: mb.dst_ip,
          src_port: mb.src_port,
          ifaces: s_ifaces,
        })
      }
      if merge_iface_constraints(mb.ifaces, [c]) is Some(m_ifaces) {
        next_matched.push({
          src_ip: mb.src_ip,
          dst_ip: mb.dst_ip,
          src_port: mb.src_port,
          ifaces: m_ifaces,
        })
      }
    }
    cur_matched = next_matched
  }
  (cur_matched, skipped)
}

///|
/// Losslessly partitions each `ProbeBox` in `boxes` along BOTH its 3-state interface relation
/// against `rule` (P1-3) and `rule`'s exact `(src_ip, dst_ip, src_port)` predicates (including `!`),
/// returning `(matched_exact, matched_split, unmatched_exact, unmatched_split, overflow)`.
fn split_probe_boxes_full(
  boxes : Array[ProbeBox],
  rule : Rule,
) -> (Array[ProbeBox], Array[ProbeBox], Array[ProbeBox], Array[ProbeBox], Bool) {
  let m_exact : Array[ProbeBox] = []
  let m_split : Array[ProbeBox] = []
  let u_exact : Array[ProbeBox] = []
  let u_split : Array[ProbeBox] = []
  let mut overflow = false
  let rule_iface_gate = classify_rule_iface_gate(rule)
  for b in boxes {
    let iface_state = eval_rule_iface_against_path(rule, b.ifaces)
    if iface_state is IfaceAlwaysFalse {
      if push_bounded_box(u_exact, b) {
        overflow = true
      }
      continue
    }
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
      if push_bounded_box(u_exact, {
          src_ip: so,
          dst_ip: b.dst_ip,
          src_port: b.src_port,
          ifaces: b.ifaces,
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
        if push_bounded_box(u_exact, {
            src_ip: si,
            dst_ip: do_ip,
            src_port: b.src_port,
            ifaces: b.ifaces,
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
          if push_bounded_box(u_exact, {
              src_ip: si,
              dst_ip: di,
              src_port: po,
              ifaces: b.ifaces,
            }) {
            overflow = true
          }
        }
        if p_in is Some(pi) {
          let mb : ProbeBox = {
            src_ip: si,
            dst_ip: di,
            src_port: pi,
            ifaces: b.ifaces,
          }
          match iface_state {
            IfaceAlwaysTrue =>
              if push_bounded_box(m_exact, mb) {
                overflow = true
              }
            IfaceUnknown =>
              match rule_iface_gate {
                Conditional(rule_cs) => {
                  let (im, iu) = split_box_by_ifaces(mb, rule_cs)
                  for x in im {
                    if push_bounded_box(m_split, x) {
                      overflow = true
                    }
                  }
                  for y in iu {
                    if push_bounded_box(u_split, y) {
                      overflow = true
                    }
                  }
                }
                _ => if push_bounded_box(m_exact, mb) { overflow = true }
              }
            IfaceAlwaysFalse => ()
          }
        }
      }
    }
  }
  (m_exact, m_split, u_exact, u_split, overflow)
}

///|
/// Appends `item` to `dst` if not already present and under `max_probe_boxes`.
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
/// Concatenates two `ProbeBox` arrays without truncation for lossless union coverage checks.
fn concat_probe_boxes_unbounded(
  a : Array[ProbeBox],
  b : Array[ProbeBox],
) -> Array[ProbeBox] {
  let out = copy_probe_boxes(a)
  for y in b {
    out.push(y)
  }
  out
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
/// without box-budget truncation or double-counting overlapping intervals.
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
  reaches_broad_internet(concat_probe_boxes_unbounded(a, b), is_ipv6)
}

///|
/// Returns `true` if the union of `src_ip` ranges across `boxes` covers at least half of the
/// address space (`>= 2^31` for IPv4 or `>= 2^127` for IPv6), distinguishing broad/worldwide
/// exposure (including `! -s 10.0.0.0/8` or combined partitions) from narrow allowlists.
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
/// Formats a compact human-readable label for a conditional rule involved in uncertain control flow.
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
/// - Reuses incremental per-`(ctx, channel)` surviving prefix states strictly in `O(1)` (P1-2, P2-1);
/// - Intersects surviving regions with `rule`'s `(dst_ip, src_port, eff_ifaces)` BEFORE coverage checks (P1-2, P1-3);
/// - Records emitted `(line, port, proto)` alerts so policy-wide aggregation avoids duplicates (P1-1).
fn check_sensitive_port_exposure(
  table_name : String,
  chain_name : String,
  rule : Rule,
  inbound_contexts : Array[InboundContext],
  channels : Array[SensitiveChannelKey],
  prefix_states : Array[Array[ChainFlowState]],
  reported_direct : Array[ReportedRuleChannel],
  reported_gated : Array[ReportedRuleChannel],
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
  for ctx_idx in 0..<inbound_contexts.length() {
    let ctx = inbound_contexts[ctx_idx]
    let eff_ifaces = match
      merge_iface_constraints(ctx.iface_constraints, rule_iface_constraints) {
      Some(cs) => cs
      None => continue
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
          eff_dst_ip,
          eff_proto,
          eff_src_port,
          probe_ports,
          channels,
          prefix_states[ctx_idx],
          eff_ifaces,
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
      for c_idx in 0..<channels.length() {
        let ch = channels[c_idx]
        if !eff_proto.contains(ch.proto) || !eff_dst_port.contains_port(ch.port) {
          continue
        }
        let (surv_def, surv_may, surv_reasons, surv_overflow) = surviving_flow_at_rule(
          eff_dst_ip,
          eff_src_port,
          eff_ifaces,
          prefix_states[ctx_idx][c_idx],
        )
        if reaches_broad_internet(surv_def, is_ipv6) {
          if path_gated {
            record_gated_channel_finding(gated_findings, ch, combined_conds)
          } else {
            push_unique_channel(direct_channels, ch)
          }
        } else if surv_overflow ||
          reaches_broad_internet_union(surv_def, surv_may, is_ipv6) {
          let conds = if path_gated {
            combined_conds
          } else {
            merge_sorted_strings(combined_conds, surv_reasons)
          }
          record_gated_channel_finding(gated_findings, ch, conds)
        }
      }
    }
  }
  // Emit confirmed FW007 findings, plus any distinct `(port, proto)` gated or unknown-scope
  // FW008 findings without dropping another transport of the same service.
  if !direct_channels.is_empty() {
    for ch in direct_channels {
      push_unique_reported(reported_direct, {
        line: rule.line,
        port: ch.port,
        proto: ch.proto,
      })
    }
    let ports_str = format_channel_list(direct_channels)
    diagnostics.push({
      code: "FW007",
      severity: Warning,
      table: table_name,
      chain: chain_name,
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
    for ch in remaining_gated_channels {
      push_unique_reported(reported_gated, {
        line: rule.line,
        port: ch.port,
        proto: ch.proto,
      })
    }
    let ports_str = format_channel_list(remaining_gated_channels)
    let conds_str = join_comma(remaining_gated_conds)
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table_name,
      chain: chain_name,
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
      chain: chain_name,
      line: rule.line,
      span: rule.span,
      related_line: None,
      related_span: None,
      message: "worldwide ACCEPT (\{any_cidr}) with unmodeled condition(s) [\{conds_str}] has unknown effective destination port scope; manual review required to rule out sensitive-port exposure",
    })
  }
}

///|
/// Computes the surviving `(rem_def, rem_may, reasons, overflow)` reaching the current rule in `O(1)`
/// by intersecting the incremental `prefix_state` with `(eff_dst_ip, eff_src_port, eff_ifaces)`.
fn surviving_flow_at_rule(
  eff_dst_ip : IpRange,
  eff_src_port : PortSet,
  eff_ifaces : Array[IfaceConstraint],
  prefix_state : ChainFlowState,
) -> (Array[ProbeBox], Array[ProbeBox], Array[String], Bool) {
  let (d, ov1) = intersect_boxes_with_target(
    prefix_state.rem_def,
    eff_dst_ip,
    eff_src_port,
    eff_ifaces,
  )
  let (m, ov2) = intersect_boxes_with_target(
    prefix_state.rem_may,
    eff_dst_ip,
    eff_src_port,
    eff_ifaces,
  )
  (
    d,
    m,
    prefix_state.rem_may_reasons,
    prefix_state.overflow_may_return || ov1 || ov2,
  )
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
/// Appends `entry` to `xs` only if absent.
fn push_unique_reported(
  xs : Array[ReportedRuleChannel],
  entry : ReportedRuleChannel,
) -> Unit {
  for x in xs {
    if x == entry {
      return
    }
  }
  xs.push(entry)
}

///|
/// Returns `true` if any span in `spans` already emitted a rule-level alert for channel `ch`.
fn any_span_reported(
  spans : Array[SourceSpan],
  ch : SensitiveChannelKey,
  reported : Array[ReportedRuleChannel],
) -> Bool {
  for sp in spans {
    for r in reported {
      if r.line == sp.line && r.port == ch.port && r.proto == ch.proto {
        return true
      }
    }
  }
  false
}

///|
/// Appends `sp` to `xs` only if no span with the same line number is already present.
fn push_unique_span(xs : Array[SourceSpan], sp : SourceSpan) -> Unit {
  for x in xs {
    if x.line == sp.line {
      return
    }
  }
  xs.push(sp)
}

///|
/// Shallow-copies an `Array[SourceSpan]`.
fn copy_spans(xs : Array[SourceSpan]) -> Array[SourceSpan] {
  let out : Array[SourceSpan] = []
  for x in xs {
    out.push(x)
  }
  out
}

///|
/// Sorts `spans` in ascending source-line order.
fn sort_spans_by_line(spans : Array[SourceSpan]) -> Unit {
  spans.sort_by(fn(a, b) {
    if a.line < b.line {
      -1
    } else if a.line > b.line {
      1
    } else {
      0
    }
  })
}

///|
/// Formats sorted span line numbers as a comma-separated list (e.g. `"3, 4"`).
fn format_span_lines(spans : Array[SourceSpan]) -> String {
  let parts : Array[String] = []
  for sp in spans {
    parts.push("\{sp.line}")
  }
  join_comma(parts)
}

///|
/// Returns `true` if `dst_port` still overlaps at least one sensitive `(port, proto)` channel
/// not completely terminated along `ctx` or by earlier rules/`JUMP` subchains before the current rule.
fn has_unblocked_sensitive_in_portset(
  dst_ip : IpRange,
  proto : Protocol,
  src_port : PortSet,
  dst_port : PortSet,
  channels : Array[SensitiveChannelKey],
  prefix_row : Array[ChainFlowState],
  eff_ifaces : Array[IfaceConstraint],
  is_ipv6 : Bool,
) -> Bool {
  for c_idx in 0..<channels.length() {
    let ch = channels[c_idx]
    if !proto.contains(ch.proto) || !dst_port.contains_port(ch.port) {
      continue
    }
    let (surv_def, surv_may, _, surv_overflow) = surviving_flow_at_rule(
      dst_ip,
      src_port,
      eff_ifaces,
      prefix_row[c_idx],
    )
    if surv_overflow ||
      reaches_broad_internet_union(surv_def, surv_may, is_ipv6) {
      return true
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
