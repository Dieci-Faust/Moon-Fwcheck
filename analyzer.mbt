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
/// Exact or conditional accepted traffic box carrying its own explicit destination-port
/// provenance (P1-1) and contributing rule spans (P1-2) so opaque call edges preserve
/// explicitly port-scoped subchain accepts without fabricating unverified services.
priv struct AcceptedBox {
  box : ProbeBox
  explicit_dst : Bool
  spans : Array[SourceSpan]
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
  iface_reasons : Array[String]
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
  entry_chain : String
  dst_ip : IpRange
  proto : Protocol
  src_port : PortSet
  dst_port : PortSet
  explicit_dst : Bool
  has_unmodeled_match : Bool
  iface_constraints : Array[IfaceConstraint]
  caller_conditions : Array[String]
  channel_overrides : Array[ChannelFlowOverride]
}

///|
/// Result and work-budget statistics of inbound call-context propagation.
priv struct InboundContextStats {
  contexts_per_chain : Array[Array[InboundContext]]
  occlusion_per_chain : Array[Array[Int32?]]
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
///
/// Exact interface-partitioned boxes remain in `*_def` (distinct from unmodeled `*_may`)
/// so complementary interface branches on the same L3/L4 region can collapse to unconditional
/// certainty while unmodeled extensions stay strictly in `*_may` (P1-2).
priv struct ChainFlowState {
  mut rem_def : Array[ProbeBox]
  mut rem_iface_reasons : Array[String]
  mut rem_iface_span : SourceSpan?
  mut rem_may : Array[ProbeBox]
  mut rem_may_reasons : Array[String]
  mut rem_may_span : SourceSpan?
  mut ret_def : Array[ProbeBox]
  mut ret_iface_reasons : Array[String]
  mut ret_iface_span : SourceSpan?
  mut ret_may : Array[ProbeBox]
  mut ret_may_reasons : Array[String]
  mut ret_may_span : SourceSpan?
  mut acc_def : Array[AcceptedBox]
  mut acc_iface_reasons : Array[String]
  mut acc_iface_span : SourceSpan?
  mut acc_may : Array[AcceptedBox]
  mut acc_may_reasons : Array[String]
  mut acc_may_span : SourceSpan?
  mut acc_unk : Array[AcceptedBox]
  mut acc_unk_reasons : Array[String]
  mut overflow_may_return : Bool
  mut overflow_may_accept_explicit : Bool
  mut overflow_may_accept_any : Bool
  mut overflow_may_accept_unk : Bool
  mut aborted_by_budget : Bool
  mut hit_cycle : Bool
}

///|
/// Unified control-flow outcome returned by `eval_chain_for_flow` for any chain
/// (built-in entry hook or nested `JUMP`/`GOTO` subchain).
priv struct ChainFlowResult {
  ret_def : Array[ProbeBox]
  ret_iface_reasons : Array[String]
  ret_iface_span : SourceSpan?
  ret_may : Array[ProbeBox]
  may_reasons : Array[String]
  may_span : SourceSpan?
  acc_def : Array[AcceptedBox]
  acc_iface_reasons : Array[String]
  acc_iface_span : SourceSpan?
  acc_may : Array[AcceptedBox]
  acc_may_reasons : Array[String]
  acc_may_span : SourceSpan?
  acc_unk : Array[AcceptedBox]
  acc_unk_reasons : Array[String]
  overflow_may_return : Bool
  overflow_may_accept_explicit : Bool
  overflow_may_accept_any : Bool
  overflow_may_accept_unk : Bool
  aborted_by_budget : Bool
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
/// Shared work-budget, memoization, and candidate-comparison metrics for table analysis (P2-1).
priv struct FlowEvalBudget {
  adaptive : Bool
  mut switched_axes : Bool
  step_budget : Int32
  mut steps_used : Int32
  mut cache_hits : Int32
  mut occlusion_candidate_visits : Int32
  mut occlusion_comparisons : Int32
  mut overlap_comparisons : Int32
  mut overlap_reports : Int32
  mut overlap_truncated : Bool
  mut depth_limit_span : SourceSpan?
  mut budget_exhausted : Bool
  mut target_indices : Map[String, Int32]?
  memo : Array[SubchainMemoEntry]
}

///|
/// Family- and IP-dimension-indexed bucket of live exact chain-terminating rules.
/// Rules with `src_ip.is_any() && !dst_ip.is_any()` are indexed by `dst_ip` trie instead of
/// crowding the root `0.0.0.0/0` / `::/0` node of the `src_ip` trie (P2-1).
priv struct ExactRuleIndex {
  src_v4_trie : Ipv4Trie[Int32]
  src_v6_trie : Ipv6Trie[Int32]
  src_v4_non_cidr : Array[Int32]
  src_v6_non_cidr : Array[Int32]
  src_v4_all : Array[Int32]
  src_v6_all : Array[Int32]
  dst_v4_trie : Ipv4Trie[Int32]
  dst_v6_trie : Ipv6Trie[Int32]
  dst_v4_non_cidr : Array[Int32]
  dst_v6_non_cidr : Array[Int32]
  dst_v4_all : Array[Int32]
  dst_v6_all : Array[Int32]
}

///|
/// Sparse port tree. Each rule is stored under disjoint segments
/// fully covered by its port set, with an IP index at each occupied segment.
priv struct PortCandidateIndex {
  start : Int32
  end : Int32
  mut rules : ExactRuleIndex?
  mut left : PortCandidateIndex?
  mut right : PortCandidateIndex?
}

///|
/// The same port axis must be used for every insertion and query in an index.
priv struct CandidateAxes {
  source_ports : Bool
  destination_ip : Bool
}

///|
let default_axes : CandidateAxes = {
  source_ports: false,
  destination_ip: false,
}

///|
/// Protocol, port, and IP candidate index for occlusion and overlap.
priv struct RuleCandidateIndex {
  axes : CandidateAxes
  by_proto : Map[Int32, PortCandidateIndex]
}

///|
/// `FW003` only compares allow against deny, so overlap candidates are indexed
/// by verdict polarity and each query reads only the opposite side.
priv struct OverlapRuleIndex {
  allow : RuleCandidateIndex
  deny : RuleCandidateIndex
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
/// Deduplicate findings by (entry hook, source line). A shared leaf can be
/// fully exposed on INPUT yet contribute only one fragment on FORWARD.
priv struct ReportedFindings {
  direct : Map[(String, Int32), Array[SensitiveChannelKey]]
  gated : Map[(String, Int32), Array[SensitiveChannelKey]]
  unknown : Map[(String, Int32), Unit]
}

///|
fn ReportedFindings::new() -> ReportedFindings {
  { direct: Map([]), gated: Map([]), unknown: Map([]), }
}

///|
/// Conditional exposure on one entry path and sensitive channel.
priv struct GatedChannelFinding {
  key : SensitiveChannelKey
  entry_chain : String
  conditions : Array[String]
  boxes : Array[ProbeBox]
  overflow : Bool
}

///|
/// Certain acceptance on an entry path, with the rule spans that proved each region.
priv struct ConfirmedExposure {
  key : SensitiveChannelKey
  entry_chain : String
  entries : Array[AcceptedBox]
}

///|
/// Tracks an emitted per-rule gated `FW008` diagnostic so policy-wide confirmed `FW007`
/// promotion (e.g. complementary interface ACCEPTs) can cleanly trim or supersede it in place.
priv struct EmittedGatedDiag {
  diag_index : Int32
  any_cidr : String
  findings : Array[GatedChannelFinding]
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
/// Pairwise partial overlaps can produce quadratic output. Bound FW003
/// independently from flow evaluation so the rest of the audit can finish.
let max_overlap_reports : Int32 = 4096

///|
/// A linear step budget alone cannot bound the call stack of a long chain.
let max_flow_depth : Int32 = 64

///|
/// Per-path explanation budget. Each opaque rule contributes a distinct
/// source line even when all of its options are identical.
let max_flow_reasons : Int32 = 64

///|
let omitted_flow_reasons : String = "... additional flow reasons omitted"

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
/// Adds a non-negative delta to a diagnostic budget counter, saturating at
/// `Int32` max instead of wrapping on very large rule sets.
fn saturating_add_counter(current : Int32, delta : Int32) -> Int32 {
  if delta <= 0 {
    current
  } else if current > 2147483647 - delta {
    2147483647
  } else {
    current + delta
  }
}

///|
/// Creates a fresh `FlowEvalBudget` capped at `step_budget` recursive rule steps.
fn new_flow_eval_budget(
  step_budget : Int32,
  adaptive~ : Bool = true,
) -> FlowEvalBudget {
  {
    adaptive,
    switched_axes: false,
    step_budget,
    steps_used: 0,
    cache_hits: 0,
    occlusion_candidate_visits: 0,
    occlusion_comparisons: 0,
    overlap_comparisons: 0,
    overlap_reports: 0,
    overlap_truncated: false,
    depth_limit_span: None,
    budget_exhausted: false,
    target_indices: None,
    memo: [],
  }
}

///|
/// Multiply a non-negative count by a positive scaling factor without wrapping.
fn scaled_budget(count : Int32, scale : Int32, floor : Int32) -> Int32 {
  if count > 2147483647 / scale {
    return 2147483647
  }
  let scaled = count * scale
  if scaled > floor {
    scaled
  } else {
    floor
  }
}

///|
/// Computes the default shared control-flow step budget for `table`.
fn default_table_step_budget(table : Table) -> Int32 {
  let mut rule_count = 0
  for chain in table.chains {
    rule_count = saturating_add_counter(rule_count, chain.rules.length())
  }
  scaled_budget(rule_count, 32, min_flow_step_budget)
}

///|
/// Returns why `table` may be missing rules or chain declarations, or `None` if complete.
fn table_incomplete_reason(table : Table) -> String? {
  if !table.committed && table.has_parse_errors {
    Some("missing COMMIT and rejected parse lines")
  } else if !table.committed {
    Some("missing COMMIT")
  } else if table.has_parse_errors {
    Some("rejected parse lines")
  } else {
    None
  }
}

///|
/// Returns `true` when `table` may be missing rules or chain declarations.
fn table_is_incomplete(table : Table) -> Bool {
  table_incomplete_reason(table) is Some(_)
}

///|
/// Builds a table-level FW008 review notice for an incomplete table. Its chain
/// field is always empty to represent table-wide scope.
fn incomplete_table_notice(table : Table) -> Diagnostic? {
  let reason = match table_incomplete_reason(table) {
    Some(reason) => reason
    None => return None
  }
  Some(
    Diagnostic::new(
      "FW008",
      Info,
      table.name,
      "",
      table.span.line,
      table.span,
      None,
      None,
      "table '*\{table.name}' is incomplete (\{reason}); static analysis uses a partial AST, so rule-order and exposure findings require manual review on the complete policy",
    ),
  )
}

///|
/// Appends the table-level incomplete-policy review notice, if applicable.
fn append_incomplete_table_notice(
  table : Table,
  diagnostics : Array[Diagnostic],
) -> Unit {
  match incomplete_table_notice(table) {
    Some(notice) => diagnostics.push(notice)
    None => ()
  }
}

///|
/// Downgrades confirmed exposure findings on an incomplete table to Info-level
/// FW008 review findings, preserving the original exposure description.
fn downgrade_incomplete_table_exposures(
  table : Table,
  diagnostics : Array[Diagnostic],
) -> Unit {
  for i in 0..<diagnostics.length() {
    let d = diagnostics[i]
    if d.table == table.name && d.code == "FW007" {
      diagnostics[i] = Diagnostic::new(
        "FW008",
        Info,
        d.table,
        d.chain,
        d.line,
        d.span,
        d.related_line,
        d.related_span,
        "table '*\{table.name}' is incomplete; exposure finding downgraded to manual review: \{d.message}",
      )
    }
  }
}

///|
/// Runs the full M3 static analysis pipeline (`FW001`–`FW008`) on a parsed `PolicyFile`:
/// 1. Chain jump/goto topology analysis (`FW004`–`FW006`)
/// 2. Sequential 5-tuple rule conflict, call-path-aware exposure, policy-wide aggregate `ACCEPT`
///    and default-`ACCEPT` audit, and unmodeled-extension review (`FW001`–`FW003`, `FW007`–`FW008`).
/// Incomplete tables keep local findings, but confirmed `FW007` exposure is downgraded to Info
/// `FW008` and a table-level review notice is appended.
pub fn analyze_policy(policy : PolicyFile) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  for table in policy.tables {
    let topology_diags = analyze_table_topology_diagnostics(table)
    for d in topology_diags {
      diagnostics.push(d)
    }
  }
  let rule_diags = analyze_rules(policy)
  for d in rule_diags {
    diagnostics.push(d)
  }
  diagnostics
}

///|
/// Runs sequential 5-tuple rule analysis (`FW001`–`FW003`, `FW007`–`FW008`) across all tables and chains.
/// Incomplete tables downgrade confirmed `FW007` exposure to Info `FW008` and append a table-level notice.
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
/// Incomplete tables downgrade confirmed `FW007` exposure to Info `FW008` and append a table-level notice.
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
  adaptive~ : Bool = true,
) -> (Array[Diagnostic], FlowEvalBudget, InboundContextStats) {
  let diagnostics : Array[Diagnostic] = []
  let budget = new_flow_eval_budget(step_budget, adaptive~)
  // Precompute context-independent static rule occlusion ONCE per chain and reuse across
  // both context propagation and chain rule analysis (P2-1).
  let stats = compute_inbound_contexts_with_budget(table, budget)
  let reported = ReportedFindings::new()
  let emitted_gated : Array[EmittedGatedDiag] = []
  let promoted_direct : Array[ConfirmedExposure] = []
  let entry_chains : Array[Chain] = []
  for i in 0..<table.chains.length() {
    let chain = table.chains[i]
    if is_inbound_entry_hook(table.name, chain) {
      entry_chains.push(chain)
    }
    analyze_chain_rules_internal(
      table.name,
      Some(table),
      chain,
      stats.occlusion_per_chain[i],
      stats.contexts_per_chain[i],
      budget,
      reported,
      emitted_gated,
      promoted_direct,
      false,
      diagnostics,
    )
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
  // Audit policy-wide aggregated ACCEPT exposure + default ACCEPT policy per inbound entry hook (P1-1, P1-2).
  for entry_chain in entry_chains {
    audit_entry_hook_policy(
      table.name,
      Some(table),
      entry_chain,
      budget,
      reported,
      promoted_direct,
      diagnostics,
    )
  }
  // Trim or supersede any per-rule gated FW008 now promoted to confirmed FW007 (e.g. complementary interfaces).
  if !promoted_direct.is_empty() {
    reconcile_promoted_gated_diags(diagnostics, emitted_gated, promoted_direct)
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
      // This fallback alone prints index-dependent counters in FW008. Replay
      // once with the original axes so even its public message stays identical.
      // The replay cannot select alternate axes or recurse again.
      if budget.switched_axes {
        return analyze_table_rules_with_budget(
          table,
          step_budget,
          adaptive=false,
        )
      }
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
        message: "flow evaluation step budget (\{budget.steps_used}/\{budget.step_budget} steps, cache_hits=\{budget.cache_hits}, candidate_visits=\{budget.occlusion_candidate_visits}, occlusion_cmp=\{budget.occlusion_comparisons}, overlap_cmp=\{budget.overlap_comparisons}) exceeded in table '\{table.name}'; remaining control-flow paths were truncated and require manual review",
      })
    }
  }
  if budget.depth_limit_span is Some(span) {
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table.name,
      chain: "",
      line: span.line,
      span,
      related_line: None,
      related_span: None,
      message: "flow evaluation depth limit (\{max_flow_depth} active chains) exceeded in table '\{table.name}'. Review truncated call paths manually.",
    })
  }
  if table_is_incomplete(table) {
    downgrade_incomplete_table_exposures(table, diagnostics)
    append_incomplete_table_notice(table, diagnostics)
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
/// caller context via `analyze_table_rules`/`analyze_rules`. Because this API receives only a
/// `Chain`, it cannot inspect `Table.committed` or `has_parse_errors`; prefer table-level entries
/// when analyzing parsed tables so incomplete-policy downgrade applies.
pub fn analyze_chain_rules(
  table_name : String,
  chain : Chain,
) -> Array[Diagnostic] {
  let inbound_contexts : Array[InboundContext] = if is_inbound_entry_hook(
      table_name, chain,
    ) {
    [root_inbound_context(chain.name, chain.is_ipv6)]
  } else {
    []
  }
  let step_budget = scaled_budget(
    chain.rules.length(),
    32,
    min_flow_step_budget,
  )
  let budget = new_flow_eval_budget(step_budget)
  let chain_occlusion = compute_chain_occlusion(chain, budget)
  let reported = ReportedFindings::new()
  let emitted_gated : Array[EmittedGatedDiag] = []
  let promoted_direct : Array[ConfirmedExposure] = []
  let diagnostics : Array[Diagnostic] = []
  analyze_chain_rules_internal(
    table_name,
    None,
    chain,
    chain_occlusion,
    inbound_contexts,
    budget,
    reported,
    emitted_gated,
    promoted_direct,
    true,
    diagnostics,
  )
  if !promoted_direct.is_empty() {
    reconcile_promoted_gated_diags(diagnostics, emitted_gated, promoted_direct)
  }
  diagnostics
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
fn root_inbound_context(entry_chain : String, is_ipv6 : Bool) -> InboundContext {
  let any_ip = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  {
    entry_chain,
    dst_ip: any_ip,
    proto: Any,
    src_port: PortSet::any(),
    dst_port: PortSet::any(),
    explicit_dst: false,
    has_unmodeled_match: false,
    iface_constraints: [],
    caller_conditions: [],
    channel_overrides: [],
  }
}

///|
/// Propagates satisfiable worldwide inbound call contexts from `INPUT`/`FORWARD` hooks
/// along live (non-shadowed) `Jump`/`Goto` edges within `table`.
///
/// Precomputes context-independent per-chain rule occlusion once via `compute_table_occlusion`
/// so context expansions never repeat occlusion scans (P2-1).
fn compute_inbound_contexts_with_budget(
  table : Table,
  budget : FlowEvalBudget,
) -> InboundContextStats {
  let table_occlusion = compute_table_occlusion(table, budget)
  compute_inbound_contexts_with_occlusion(table, table_occlusion, budget)
}

///|
/// Build the callable chain index once for this table. Excluding built-in
/// targets here keeps propagation, downstream truncation and recursive flow
/// evaluation consistent with topology and packet tracing.
fn FlowEvalBudget::call_targets(
  self : FlowEvalBudget,
  table : Table,
) -> Map[String, Int32] {
  if self.target_indices is Some(index) {
    return index
  }
  let index : Map[String, Int32] = Map([])
  for i, chain in table.chains {
    if !is_builtin_chain_in_table(table.name, chain.name) {
      index[chain.name] = i
    }
  }
  self.target_indices = Some(index)
  index
}

///|
/// Context-propagation core reusing precomputed context-independent per-chain occlusion
/// (`table_occlusion[chain_idx][rule_idx]`, P2-1).
fn compute_inbound_contexts_with_occlusion(
  table : Table,
  table_occlusion : Array[Array[Int32?]],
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
      occlusion_per_chain: table_occlusion,
      truncated_chains: truncated,
      expansions_per_chain,
      processed_per_chain: processed,
      total_expansions: 0,
      max_total_expansions: max_total_inbound_expansions_floor,
    }
  }
  let chain_index = budget.call_targets(table)
  // Precompute the index of the last live in-table Jump/Goto rule per chain so expansions
  // never step flow states past trailing rules with no downstream edges.
  let last_edge_per_chain : Array[Int32] = []
  for i in 0..<n {
    let mut last_idx = -1
    let rules = table.chains[i].rules
    let occ = table_occlusion[i]
    for r_idx in 0..<rules.length() {
      if occ[r_idx] is None &&
        rules[r_idx].action.target_chain() is Some(target) &&
        chain_index.contains(target) {
        last_idx = r_idx
      }
    }
    last_edge_per_chain.push(last_idx)
  }
  let mut queue : Array[(Int32, InboundContext)] = []
  for i in 0..<n {
    if is_inbound_entry_hook(table.name, table.chains[i]) {
      let root = root_inbound_context(table.chains[i].name, table.is_ipv6)
      per_chain[i].push(root)
      queue.push((i, root))
    }
  }
  let max_total_expansions = scaled_budget(
    n, max_inbound_expansions_per_chain, max_total_inbound_expansions_floor,
  )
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
    let last_edge = last_edge_per_chain[u_idx]
    if last_edge < 0 {
      continue
    }
    let u_chain = table.chains[u_idx]
    let u_occ = table_occlusion[u_idx]
    let ch_states = init_channel_states_from_ctx(ctx, channels, any_src)
    let visited : Array[String] = [u_chain.name]
    for r_idx in 0..<=last_edge {
      // O(1) lookup of precomputed context-independent occlusion (P2-1).
      if u_occ[r_idx] is Some(_) {
        continue
      }
      let rule = u_chain.rules[r_idx]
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
      if r_idx == last_edge {
        break
      }
      // Advance every sensitive channel's surviving flow past `rule` using per-box interfaces.
      for c_idx in 0..<channels.length() {
        let ch = channels[c_idx]
        let _ = step_chain_flow_by_rule(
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
    occlusion_per_chain: table_occlusion,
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
        s.rem_iface_reasons = ov.iface_reasons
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
  let gate_ok = (
      !broader.has_unmodeled_match && broader.iface_constraints.is_empty()
    ) ||
    (
      broader.has_unmodeled_match == narrower.has_unmodeled_match &&
      broader.caller_conditions == narrower.caller_conditions &&
      broader.iface_constraints == narrower.iface_constraints
    )
  let unknown_dst = narrower.has_unmodeled_match && !narrower.explicit_dst
  broader.entry_chain == narrower.entry_chain &&
  broader.dst_ip.contains(narrower.dst_ip) &&
  broader.proto.contains(narrower.proto) &&
  broader.src_port.contains(narrower.src_port) &&
  broader.dst_port.contains(narrower.dst_port) &&
  gate_ok &&
  (!unknown_dst || (broader.has_unmodeled_match && !broader.explicit_dst)) &&
  (
    broader.explicit_dst ||
    !narrower.explicit_dst ||
    !context_includes_sensitive_port(narrower)
  ) &&
  channel_overrides_subsumed(broader, narrower, is_ipv6)
}

///|
/// A narrower context's explicit port provenance matters only on probed channels.
fn context_includes_sensitive_port(ctx : InboundContext) -> Bool {
  for ch in sensitive_channels_catalog() {
    if ctx.proto.contains(ch.proto) && ctx.dst_port.contains_port(ch.port) {
      return true
    }
  }
  false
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
    if !narrower.dst_port.contains_port(b_ov.port) {
      continue
    }
    let (n_def, n_iface_reasons, n_may, n_reasons, n_overflow) = match
      find_channel_override(narrower, b_ov.proto, b_ov.port) {
      Some(ov) =>
        (ov.rem_def, ov.iface_reasons, ov.rem_may, ov.may_reasons, ov.overflow)
      None => ([narrower_full], [], [], [], false)
    }
    if n_overflow && !b_ov.overflow {
      return false
    }
    for nb in n_def {
      let covered_uncond = box_covered_by_unconditional_any(nb, b_ov.rem_def)
      let covered_def = box_covered_by_any(nb, b_ov.rem_def) &&
        (covered_uncond || b_ov.iface_reasons == n_iface_reasons)
      if !covered_def {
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
/// Returns `true` if `target` is completely contained inside an interface-free box in `coverers`.
fn box_covered_by_unconditional_any(
  target : ProbeBox,
  coverers : Array[ProbeBox],
) -> Bool {
  for c in coverers {
    if c.ifaces.is_empty() &&
      c.src_ip.contains(target.src_ip) &&
      c.dst_ip.contains(target.dst_ip) &&
      c.src_port.contains(target.src_port) {
      return true
    }
  }
  false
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
/// Keeps the caller's port bound when a rule's own destination-port match is opaque.
fn narrow_modeled_dst_ports(base : PortSet, rule : Rule) -> PortSet? {
  if rule.has_unmodeled_match && !rule.has_explicit_dst_port {
    Some(base)
  } else {
    narrow_port_set(base, rule.match_space.dst_port, rule.negate_dst_port)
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
/// Intersects the surviving boxes with a target region. Subtract a caller's
/// negated source CIDR here so excluded addresses stay excluded in child chains.
fn intersect_boxes_with_target(
  boxes : Array[ProbeBox],
  dst_ip : IpRange,
  src_port : PortSet,
  extra_ifaces : Array[IfaceConstraint],
  exclude_src? : IpRange,
) -> (Array[ProbeBox], Bool) {
  let out : Array[ProbeBox] = []
  let mut overflow = false
  for b in boxes {
    guard merge_iface_constraints(b.ifaces, extra_ifaces) is Some(ifaces) else {
      continue
    }
    guard b.dst_ip.intersect(dst_ip) is Some(di) else { continue }
    guard b.src_port.intersect(src_port) is Some(sp) else { continue }
    let sources = match exclude_src {
      Some(excluded) => subtract_ip_range(b.src_ip, excluded)
      None => [b.src_ip]
    }
    for src_ip in sources {
      if push_bounded_box(out, { src_ip, dst_ip: di, src_port: sp, ifaces, }) {
        overflow = true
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
  let exclude_src = if rule.negate_src_ip {
    if rule.match_space.src_ip.is_any() {
      return []
    }
    Some(rule.match_space.src_ip)
  } else if !rule.match_space.src_ip.is_any() {
    return []
  } else {
    None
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
  let next_dst_port = match narrow_modeled_dst_ports(ctx.dst_port, rule) {
    Some(ps) => ps
    None => return []
  }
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
      if !next_dst_port.contains_port(ch.port) {
        continue
      }
      let st = ch_states[c_idx]
      let (next_def, ov1) = intersect_boxes_with_target(
        st.rem_def,
        dst_ip,
        next_src_port,
        next_iface_constraints,
        exclude_src?,
      )
      let (next_may, ov2) = intersect_boxes_with_target(
        st.rem_may,
        dst_ip,
        next_src_port,
        next_iface_constraints,
        exclude_src?,
      )
      let overflow = st.overflow_may_return || ov1 || ov2
      let is_full = next_def == [full_box] && next_may.is_empty() && !overflow
      if !is_full {
        let next_iface_reasons = if has_conditional_iface_boxes(next_def) {
          st.rem_iface_reasons
        } else {
          []
        }
        next_overrides.push({
          port: ch.port,
          proto: ch.proto,
          rem_def: next_def,
          iface_reasons: next_iface_reasons,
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
      entry_chain: ctx.entry_chain,
      dst_ip,
      proto: next_proto,
      src_port: next_src_port,
      dst_port: next_dst_port,
      explicit_dst: ctx.explicit_dst || rule.has_explicit_dst_port,
      has_unmodeled_match: ctx.has_unmodeled_match || rule.has_unmodeled_match,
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
/// A specific IPv4-mapped prefix merits a dual-stack review. A broader IPv6
/// range (including the implicit wildcard) is not evidence of such intent.
let mapped_v6_block : IpRange = V6(
  Ipv6Cidr::parse("::ffff:0:0/96").unwrap().to_range(),
)

///|
/// Internal chain analyzer parameterized by optional parent `Table`, precomputed chain occlusion
/// (`chain_occlusion[j]`, P2-1), satisfiable inbound contexts, shared `FlowEvalBudget`, and
/// exposure deduplication/promotion tables.
///
/// Maintains incremental per-`(ctx, channel)` control-flow prefix states as it scans `chain.rules`
/// top-to-bottom so explicit `ACCEPT` checks reuse prefixes in `O(1)` rather than re-evaluating
/// `0..<j` from scratch (P2-1).
fn analyze_chain_rules_internal(
  table_name : String,
  table_opt : Table?,
  chain : Chain,
  chain_occlusion : Array[Int32?],
  inbound_contexts : Array[InboundContext],
  budget : FlowEvalBudget,
  reported : ReportedFindings,
  emitted_gated : Array[EmittedGatedDiag],
  promoted_direct : Array[ConfirmedExposure],
  audit_entry_inline : Bool,
  diagnostics : Array[Diagnostic],
) -> Unit {
  let rules = chain.rules
  let overlap_index = new_overlap_rule_index(budget.candidate_axes(rules))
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
    if chain.is_ipv6 &&
      (
        mapped_v6_block.contains(cur.match_space.src_ip) ||
        mapped_v6_block.contains(cur.match_space.dst_ip)
      ) {
      diagnostics.push({
        code: "FW008",
        severity: Info,
        table: table_name,
        chain: chain.name,
        line: cur.line,
        span: cur.span,
        related_line: None,
        related_span: None,
        message: "IPv4-mapped IPv6 selector within ::ffff:0:0/96. This rule only models IPv6. Review the corresponding IPv4 policy separately.",
      })
    }
    // 1. Reuse precomputed context-independent occlusion (FW001 / FW002, P2-1).
    if chain_occlusion[j] is Some(i) {
      let prev = rules[i]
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
      continue
    }
    // 2. Check partial conflicting overlap (FW003) between two live exact allow/deny verdict rules.
    if !budget.overlap_truncated &&
      cur.action.is_terminal_verdict() &&
      cur.is_exact_match_space() {
      let opposite_index = if is_allow_action(cur.action) {
        overlap_index.deny
      } else {
        overlap_index.allow
      }
      let overlap_candidates = collect_overlap_candidates_from_index(
        opposite_index, cur,
      )
      overlap_candidates.sort()
      for i in overlap_candidates {
        let prev = rules[i]
        budget.overlap_comparisons = saturating_add_counter(
          budget.overlap_comparisons,
          1,
        )
        if prev.action.is_terminal_verdict() &&
          is_allow_action(prev.action) != is_allow_action(cur.action) &&
          prev.overlaps_match(cur) &&
          !prev.covers_match(cur) &&
          !cur.covers_match(prev) {
          if budget.overlap_reports >= max_overlap_reports {
            budget.overlap_truncated = true
            diagnostics.push({
              code: "FW008",
              severity: Info,
              table: table_name,
              chain: chain.name,
              line: cur.line,
              span: cur.span,
              related_line: Some(prev.line),
              related_span: Some(prev.span),
              message: "FW003 report limit (\{max_overlap_reports}) reached. Further conflicting pairs in this analysis were omitted. Review remaining rules manually.",
            })
            break
          }
          budget.overlap_reports += 1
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
        reported,
        emitted_gated,
        diagnostics,
      )
      // Advance incremental per-`(ctx, channel)` states past live rule `cur` once (O(1) reuse, P2-1).
      for ctx_idx in 0..<inbound_contexts.length() {
        for c_idx in 0..<channels.length() {
          let ch = channels[c_idx]
          let _ = step_chain_flow_by_rule(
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
    // 4. Index live exact terminal-verdict rules into the protocol/port/IP overlap index once.
    if !budget.overlap_truncated &&
      cur.action.is_terminal_verdict() &&
      cur.is_exact_match_space() {
      let same_polarity_index = if is_allow_action(cur.action) {
        overlap_index.allow
      } else {
        overlap_index.deny
      }
      insert_rule_into_candidate_index(same_polarity_index, cur, j)
    }
  }
  // 5. In standalone `analyze_chain_rules`, run entry-hook default-policy + aggregate audit inline.
  if audit_entry_inline && is_inbound_entry_hook(table_name, chain) {
    audit_entry_hook_policy(
      table_name, table_opt, chain, budget, reported, promoted_direct, diagnostics,
    )
  }
}

///|
/// Unified per-entry-hook policy audit covering:
/// 1. Default `ACCEPT` policy reachability (`uncond(ret_def)` -> `FW007`, conditional/uncertain -> `FW008`);
/// 2. Policy-wide aggregated explicit `ACCEPT` coverage across partitioned/multi-rule paths
///    including complementary interface exhaustion (`P1-2`) and opaque call edges with
///    explicitly port-scoped subchain accepts (`P1-1`), while preserving proven findings and
///    never fabricating `FW007` from budget-aborted unscanned flow (`P0-1`).
fn audit_entry_hook_policy(
  table_name : String,
  table_opt : Table?,
  chain : Chain,
  budget : FlowEvalBudget,
  reported : ReportedFindings,
  promoted_direct : Array[ConfirmedExposure],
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
  let budget_truncated_channels : Array[SensitiveChannelKey] = []
  let mut budget_truncated_span : SourceSpan? = None
  let region_truncated_channels : Array[SensitiveChannelKey] = []
  let mut region_truncated_span : SourceSpan? = None
  let agg_unk_spans : Array[SourceSpan] = []
  let mut agg_unk_reasons : Array[String] = []
  let mut has_agg_unk = false
  let mut confirmed_channel_count : Int32 = 0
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
    // A dropped region may contain the only traffic reaching a later ACCEPT.
    // Report truncation even for default DROP and no retained ACCEPT spans.
    if !res.aborted_by_budget &&
      (
        res.overflow_may_return ||
        res.overflow_may_accept_explicit ||
        res.overflow_may_accept_any ||
        res.overflow_may_accept_unk
      ) {
      region_truncated_channels.push(ch)
      region_truncated_span = merge_min_opt_span(
        region_truncated_span,
        merge_min_opt_span(res.may_span, res.acc_may_span),
      )
    }
    let collapsed_ret_def = collapse_complementary_iface_boxes(res.ret_def)
    let uncond_ret_def = filter_unconditional_boxes(collapsed_ret_def)
    let iface_ret_def = filter_conditional_boxes(collapsed_ret_def)
    let mut def_confirmed = false
    let mut def_uncertain = false
    if is_def_accept {
      if reaches_broad_internet(uncond_ret_def, chain.is_ipv6) {
        push_unique_channel(def_confirmed_channels, ch)
        def_confirmed = true
      } else if res.overflow_may_return ||
        reaches_broad_internet_union(
          collapsed_ret_def,
          res.ret_may,
          chain.is_ipv6,
        ) {
        push_unique_channel(def_uncertain_channels, ch)
        def_uncertain = true
        if !res.ret_may.is_empty() || res.overflow_may_return {
          def_uncertain_reasons = merge_sorted_strings(
            def_uncertain_reasons,
            res.may_reasons,
          )
          def_earliest_span = merge_min_opt_span(
            def_earliest_span,
            res.may_span,
          )
        }
        if !iface_ret_def.is_empty() {
          let irs = if !res.ret_iface_reasons.is_empty() {
            res.ret_iface_reasons
          } else {
            collect_box_iface_labels(iface_ret_def)
          }
          def_uncertain_reasons = merge_sorted_strings(
            def_uncertain_reasons, irs,
          )
          def_earliest_span = merge_min_opt_span(
            def_earliest_span,
            res.ret_iface_span,
          )
        }
      }
    }
    // Aggregate accepted coverage across all contributing ACCEPT rules (plus default ACCEPT returns
    // when the entry hook's default policy is ACCEPT, collapsing complementary interfaces, P1-1/P1-2).
    let eff_acc_def_entries = copy_accepted_boxes(res.acc_def)
    if is_def_accept {
      for rb in res.ret_def {
        eff_acc_def_entries.push({
          box: rb,
          explicit_dst: true,
          spans: [chain.span],
        })
      }
    }
    let collapsed_acc_def = collapse_accepted_boxes(eff_acc_def_entries)
    let uncond_acc_def_entries = filter_unconditional_accepted(
      collapsed_acc_def,
    )
    let uncond_acc_def_boxes = accepted_to_boxes(uncond_acc_def_entries)
    let collapsed_acc_def_boxes = accepted_to_boxes(collapsed_acc_def)
    let iface_acc_def_boxes = filter_conditional_boxes(collapsed_acc_def_boxes)
    let acc_def_all_spans = collect_accepted_spans(res.acc_def)
    let eff_acc_may_boxes = if is_def_accept {
      concat_probe_boxes_unbounded(accepted_to_boxes(res.acc_may), res.ret_may)
    } else {
      accepted_to_boxes(res.acc_may)
    }
    let already_direct = def_confirmed ||
      any_span_reported(chain.name, acc_def_all_spans, ch, reported.direct)
    let mut agg_confirmed = false
    if !already_direct &&
      reaches_broad_internet(uncond_acc_def_boxes, chain.is_ipv6) {
      agg_confirmed = true
      push_unique_channel(agg_confirmed_channels, ch)
      let uncond_spans = collect_accepted_spans(uncond_acc_def_entries)
      for sp in uncond_spans {
        push_unique_span(agg_confirmed_spans, sp)
      }
      promoted_direct.push({
        key: ch,
        entry_chain: chain.name,
        entries: uncond_acc_def_entries,
      })
    } else if !already_direct {
      let all_spans = copy_spans(acc_def_all_spans)
      for sp in collect_accepted_spans(res.acc_may) {
        push_unique_span(all_spans, sp)
      }
      let already_gated = def_uncertain ||
        any_span_reported(chain.name, all_spans, ch, reported.gated)
      let accept_overflow = res.overflow_may_accept_explicit ||
        res.overflow_may_accept_any
      let has_concrete_accept = !all_spans.is_empty() ||
        (is_def_accept && (!res.ret_def.is_empty() || !res.ret_may.is_empty()))
      let may_reaches = accept_overflow ||
        (is_def_accept && res.overflow_may_return) ||
        reaches_broad_internet_union(
          collapsed_acc_def_boxes,
          eff_acc_may_boxes,
          chain.is_ipv6,
        )
      if !already_gated && may_reaches && has_concrete_accept {
        push_unique_channel(agg_uncertain_channels, ch)
        for sp in all_spans {
          push_unique_span(agg_uncertain_spans, sp)
        }
        if is_def_accept && (!res.ret_def.is_empty() || !res.ret_may.is_empty()) {
          push_unique_span(agg_uncertain_spans, chain.span)
        }
        if !res.acc_may.is_empty() || accept_overflow {
          agg_uncertain_reasons = merge_sorted_strings(
            agg_uncertain_reasons,
            res.acc_may_reasons,
          )
        }
        if !iface_acc_def_boxes.is_empty() {
          let irs = if !res.acc_iface_reasons.is_empty() {
            res.acc_iface_reasons
          } else {
            collect_box_iface_labels(iface_acc_def_boxes)
          }
          agg_uncertain_reasons = merge_sorted_strings(
            agg_uncertain_reasons, irs,
          )
        }
        if is_def_accept {
          if !res.ret_may.is_empty() || res.overflow_may_return {
            agg_uncertain_reasons = merge_sorted_strings(
              agg_uncertain_reasons,
              res.may_reasons,
            )
          }
          if !iface_ret_def.is_empty() {
            let rrs = if !res.ret_iface_reasons.is_empty() {
              res.ret_iface_reasons
            } else {
              collect_box_iface_labels(iface_ret_def)
            }
            agg_uncertain_reasons = merge_sorted_strings(
              agg_uncertain_reasons, rrs,
            )
          }
        }
      } else if !already_gated &&
        res.aborted_by_budget &&
        budget.budget_exhausted {
        push_unique_channel(budget_truncated_channels, ch)
        budget_truncated_span = merge_min_opt_span(
          budget_truncated_span,
          merge_min_opt_span(res.acc_may_span, res.may_span),
        )
      }
    }
    if already_direct || agg_confirmed {
      confirmed_channel_count += 1
    } else if !res.acc_unk.is_empty() || res.overflow_may_accept_unk {
      let unk_boxes = accepted_to_boxes(res.acc_unk)
      let unk_spans = collect_accepted_spans(res.acc_unk)
      if !unk_spans.any(sp => reported.unknown.contains((chain.name, sp.line))) &&
        (
          res.overflow_may_accept_unk ||
          reaches_broad_internet(unk_boxes, chain.is_ipv6)
        ) {
        has_agg_unk = true
        for sp in unk_spans {
          push_unique_span(agg_unk_spans, sp)
        }
        agg_unk_reasons = merge_sorted_strings(
          agg_unk_reasons,
          res.acc_unk_reasons,
        )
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
  if has_agg_unk && confirmed_channel_count < total_sensitive_channel_count {
    sort_spans_by_line(agg_unk_spans)
    let primary_span = if !agg_unk_spans.is_empty() {
      agg_unk_spans[0]
    } else {
      chain.span
    }
    let related_span : SourceSpan? = if agg_unk_spans.length() >= 2 {
      Some(agg_unk_spans[1])
    } else {
      None
    }
    let related_line : Int32? = match related_span {
      Some(sp) => Some(sp.line)
      None => None
    }
    let lines_str = format_span_lines(agg_unk_spans)
    let reasons_str = join_comma(agg_unk_reasons)
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table_name,
      chain: chain.name,
      line: primary_span.line,
      span: primary_span,
      related_line,
      related_span,
      message: "combined ACCEPT rules at lines [\{lines_str}] with unmodeled condition(s) [\{reasons_str}] have unknown effective destination port scope; manual review required to rule out sensitive-port exposure",
    })
  }
  if !region_truncated_channels.is_empty() {
    let ports_str = format_channel_list(region_truncated_channels)
    diagnostics.push({
      code: "FW008",
      severity: Info,
      table: table_name,
      chain: chain.name,
      line: chain.span.line,
      span: chain.span,
      related_line: region_truncated_span.map(span => span.line),
      related_span: region_truncated_span,
      message: "flow region limit (\{max_probe_boxes} per bucket) exceeded while auditing chain '\{chain.name}' on sensitive port(s) [\{ports_str}]. Review truncated paths manually.",
    })
  }
  if !budget_truncated_channels.is_empty() {
    let ports_str = format_channel_list(budget_truncated_channels)
    let related_line : Int32? = match budget_truncated_span {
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
      related_span: budget_truncated_span,
      message: "flow evaluation step budget exceeded while auditing chain '\{chain.name}' on sensitive port(s) [\{ports_str}]; remaining control-flow paths were truncated and require manual review",
    })
  }
}

///|
/// Trims gated findings covered by confirmed acceptance from the same entry hook.
fn reconcile_promoted_gated_diags(
  diagnostics : Array[Diagnostic],
  emitted_gated : Array[EmittedGatedDiag],
  promoted_direct : Array[ConfirmedExposure],
) -> Unit {
  let remove_indices : Array[Int32] = []
  for eg in emitted_gated {
    let kept_channels : Array[SensitiveChannelKey] = []
    let mut kept_conds : Array[String] = []
    let mut removed_any = false
    let span = diagnostics[eg.diag_index].span
    for gf in eg.findings {
      if gated_finding_is_covered(gf, span, promoted_direct) {
        removed_any = true
      } else {
        push_unique_channel(kept_channels, gf.key)
        kept_conds = merge_sorted_strings(kept_conds, gf.conditions)
      }
    }
    if removed_any {
      if kept_channels.is_empty() {
        remove_indices.push(eg.diag_index)
      } else {
        let orig = diagnostics[eg.diag_index]
        let ports_str = format_channel_list(kept_channels)
        let conds_str = join_comma(kept_conds)
        diagnostics[eg.diag_index] = {
          code: orig.code,
          severity: orig.severity,
          table: orig.table,
          chain: orig.chain,
          line: orig.line,
          span: orig.span,
          related_line: orig.related_line,
          related_span: orig.related_span,
          message: "worldwide ACCEPT (\{eg.any_cidr}) touching sensitive port(s) [\{ports_str}] is gated by unmodeled condition(s) [\{conds_str}]; manual review required to rule out bypass",
        }
      }
    }
  }
  if !remove_indices.is_empty() {
    let compacted : Array[Diagnostic] = []
    for idx in 0..<diagnostics.length() {
      let mut drop_it = false
      for r in remove_indices {
        if r == idx {
          drop_it = true
          break
        }
      }
      if !drop_it {
        compacted.push(diagnostics[idx])
      }
    }
    diagnostics.clear()
    for d in compacted {
      diagnostics.push(d)
    }
  }
}

///|
fn gated_finding_is_covered(
  finding : GatedChannelFinding,
  span : SourceSpan,
  confirmed : Array[ConfirmedExposure],
) -> Bool {
  if finding.overflow || finding.boxes.is_empty() {
    return false
  }
  let coverers : Array[ProbeBox] = []
  for proof in confirmed {
    if proof.key == finding.key && proof.entry_chain == finding.entry_chain {
      for entry in proof.entries {
        if entry.spans.contains(span) {
          coverers.push(entry.box)
        }
      }
    }
  }
  for box in finding.boxes {
    if !box_covered_by_unconditional_any(box, coverers) {
      return false
    }
  }
  true
}

///|
/// Creates an initial `ChainFlowState` with `incoming` boxes in `rem_def`.
fn new_chain_flow_state(incoming : Array[ProbeBox]) -> ChainFlowState {
  {
    rem_def: copy_probe_boxes(incoming),
    rem_iface_reasons: [],
    rem_iface_span: None,
    rem_may: [],
    rem_may_reasons: [],
    rem_may_span: None,
    ret_def: [],
    ret_iface_reasons: [],
    ret_iface_span: None,
    ret_may: [],
    ret_may_reasons: [],
    ret_may_span: None,
    acc_def: [],
    acc_iface_reasons: [],
    acc_iface_span: None,
    acc_may: [],
    acc_may_reasons: [],
    acc_may_span: None,
    acc_unk: [],
    acc_unk_reasons: [],
    overflow_may_return: false,
    overflow_may_accept_explicit: false,
    overflow_may_accept_any: false,
    overflow_may_accept_unk: false,
    aborted_by_budget: false,
    hit_cycle: false,
  }
}

///|
/// Unified rule-order control-flow evaluator shared by built-in entry chains and nested
/// `JUMP`/`GOTO` subchains (P0-1, P1-1, P1-2, P1-3, P2-1).
///
/// Explicitly distinguishes natural end-of-chain fall-through, explicit `RETURN`/`GOTO`,
/// and early step-budget abortion so unscanned flow is never promoted into `ret_def`.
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
    let executed = step_chain_flow_by_rule(
      table_opt,
      chain.name,
      st,
      rule,
      target_proto,
      port,
      visited,
      budget,
    )
    if !executed {
      // Early step-budget abort: `step_chain_flow_by_rule` already demoted unscanned `rem_def`
      // into `rem_may`; break immediately without letting unscanned flow enter `ret_def`.
      break
    }
  }
  // Remaining `rem_def` only exists when all rules completed naturally without aborting.
  if !st.rem_def.is_empty() {
    let (next_ret_def, ov) = append_probe_boxes(st.ret_def, st.rem_def)
    st.ret_def = next_ret_def
    if ov {
      st.overflow_may_return = true
    }
    if has_conditional_iface_boxes(st.rem_def) {
      st.ret_iface_reasons = merge_flow_reasons(
        st.ret_iface_reasons,
        st.rem_iface_reasons,
      )
      st.ret_iface_span = merge_min_opt_span(
        st.ret_iface_span,
        st.rem_iface_span,
      )
    }
  }
  if !st.rem_may.is_empty() {
    let (next_ret_may, ov) = append_probe_boxes(st.ret_may, st.rem_may)
    st.ret_may = next_ret_may
    if ov {
      st.overflow_may_return = true
    }
    st.ret_may_reasons = merge_flow_reasons(
      st.ret_may_reasons,
      st.rem_may_reasons,
    )
    st.ret_may_span = merge_min_opt_span(st.ret_may_span, st.rem_may_span)
  }
  {
    ret_def: st.ret_def,
    ret_iface_reasons: st.ret_iface_reasons,
    ret_iface_span: st.ret_iface_span,
    ret_may: st.ret_may,
    may_reasons: st.ret_may_reasons,
    may_span: st.ret_may_span,
    acc_def: st.acc_def,
    acc_iface_reasons: st.acc_iface_reasons,
    acc_iface_span: st.acc_iface_span,
    acc_may: st.acc_may,
    acc_may_reasons: st.acc_may_reasons,
    acc_may_span: st.acc_may_span,
    acc_unk: st.acc_unk,
    acc_unk_reasons: st.acc_unk_reasons,
    overflow_may_return: st.overflow_may_return,
    overflow_may_accept_explicit: st.overflow_may_accept_explicit,
    overflow_may_accept_any: st.overflow_may_accept_any,
    overflow_may_accept_unk: st.overflow_may_accept_unk,
    aborted_by_budget: st.aborted_by_budget,
    hit_cycle: st.hit_cycle,
  }
}

///|
/// Demotes all unscanned `st.rem_def` flow into `st.rem_may` when the shared step budget is
/// exhausted before evaluating a rule, preserving already-proven `st.acc_def`/`st.ret_def` (P0-1).
fn demote_remaining_on_budget_exhaustion(
  st : ChainFlowState,
  span : SourceSpan,
) -> Unit {
  let budget_reason = "flow evaluation step budget exceeded"
  st.aborted_by_budget = true
  st.overflow_may_return = true
  if !st.rem_def.is_empty() {
    let (moved, _) = append_probe_boxes(st.rem_may, st.rem_def)
    st.rem_may = moved
    st.rem_def = []
    st.rem_iface_reasons = []
    st.rem_iface_span = None
  }
  st.rem_may_reasons = merge_flow_reasons(st.rem_may_reasons, [budget_reason])
  st.rem_may_span = pick_min_span(st.rem_may_span, span)
  st.ret_may_reasons = merge_flow_reasons(st.ret_may_reasons, [budget_reason])
  st.ret_may_span = pick_min_span(st.ret_may_span, span)
  st.acc_may_reasons = merge_flow_reasons(st.acc_may_reasons, [budget_reason])
  st.acc_may_span = pick_min_span(st.acc_may_span, span)
}

///|
/// Advances `st` by one ordered `rule` in `chain_name` for `(target_proto, port)` using exact
/// per-box 3-state interface partitioning (P1-2, P1-3), charging the shared `budget` (P0-1, P2-1),
/// and preserving explicit destination-port provenance across opaque call edges (P1-1).
/// Returns `false` iff the step was aborted due to step-budget exhaustion before evaluating `rule`.
fn step_chain_flow_by_rule(
  table_opt : Table?,
  chain_name : String,
  st : ChainFlowState,
  rule : Rule,
  target_proto : Protocol,
  port : Int32,
  visited : Array[String],
  budget : FlowEvalBudget,
) -> Bool {
  if st.rem_def.is_empty() && st.rem_may.is_empty() {
    return true
  }
  if budget.steps_used >= budget.step_budget {
    budget.budget_exhausted = true
    demote_remaining_on_budget_exhaustion(st, rule.span)
    return false
  }
  budget.steps_used += 1
  if !rule_can_match_probe_l4(rule, target_proto, port) {
    return true
  }
  match rule.action {
    Log | Count => return true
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
    st.ret_may_reasons = merge_flow_reasons(st.ret_may_reasons, [reason])
    st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
    st.rem_may_reasons = merge_flow_reasons(st.rem_may_reasons, [reason])
    st.rem_may_span = pick_min_span(st.rem_may_span, rule.span)
    if rule.action == Accept {
      if !known_dst_scope {
        st.overflow_may_accept_unk = true
        st.acc_unk_reasons = merge_flow_reasons(st.acc_unk_reasons, [reason])
      } else if rule.has_explicit_dst_port {
        st.overflow_may_accept_explicit = true
        st.acc_may_reasons = merge_flow_reasons(st.acc_may_reasons, [reason])
        st.acc_may_span = pick_min_span(st.acc_may_span, rule.span)
      } else {
        st.overflow_may_accept_any = true
        st.acc_may_reasons = merge_flow_reasons(st.acc_may_reasons, [reason])
        st.acc_may_span = pick_min_span(st.acc_may_span, rule.span)
      }
    }
  }
  if m_def_ex.is_empty() &&
    m_def_sp.is_empty() &&
    m_may_ex.is_empty() &&
    m_may_sp.is_empty() {
    return true
  }
  // Exact (zero unmodeled extensions) matched & unmatched boxes (interface-scoped boxes stay exact!).
  let (m_def_all, ov_md) = append_probe_boxes(m_def_ex, m_def_sp)
  let (u_def_all, ov_ud) = append_probe_boxes(u_def_ex, u_def_sp)
  let (m_may_all, ov_mm) = append_probe_boxes(m_may_ex, m_may_sp)
  let (u_may_all, ov_um) = append_probe_boxes(u_may_ex, u_may_sp)
  if ov_md || ov_ud || ov_mm || ov_um {
    st.overflow_may_return = true
    st.ret_may_reasons = merge_flow_reasons(st.ret_may_reasons, [reason])
    st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
  }
  let mut m_def_iface_reasons : Array[String] = if has_conditional_iface_boxes(
      m_def_ex,
    ) {
    st.rem_iface_reasons
  } else {
    []
  }
  let mut m_def_iface_span : SourceSpan? = if has_conditional_iface_boxes(
      m_def_ex,
    ) {
    st.rem_iface_span
  } else {
    None
  }
  if !m_def_sp.is_empty() {
    m_def_iface_reasons = merge_flow_reasons(m_def_iface_reasons, [reason])
    m_def_iface_span = pick_min_span(m_def_iface_span, rule.span)
  }
  let mut u_def_iface_reasons : Array[String] = if has_conditional_iface_boxes(
      u_def_ex,
    ) {
    st.rem_iface_reasons
  } else {
    []
  }
  let mut u_def_iface_span : SourceSpan? = if has_conditional_iface_boxes(
      u_def_ex,
    ) {
    st.rem_iface_span
  } else {
    None
  }
  if !u_def_sp.is_empty() {
    u_def_iface_reasons = merge_flow_reasons(u_def_iface_reasons, [reason])
    u_def_iface_span = pick_min_span(u_def_iface_span, rule.span)
  }
  let u_may_reasons = if u_may_all.is_empty() {
    []
  } else if !u_may_sp.is_empty() {
    merge_flow_reasons(st.rem_may_reasons, [reason])
  } else {
    st.rem_may_reasons
  }
  let u_may_span : SourceSpan? = if u_may_all.is_empty() {
    None
  } else if !u_may_sp.is_empty() {
    pick_min_span(st.rem_may_span, rule.span)
  } else {
    st.rem_may_span
  }
  let m_may_reasons = if m_may_all.is_empty() {
    []
  } else if !m_may_sp.is_empty() {
    merge_flow_reasons(st.rem_may_reasons, [reason])
  } else {
    st.rem_may_reasons
  }
  let m_may_span : SourceSpan? = if m_may_all.is_empty() {
    None
  } else if !m_may_sp.is_empty() {
    pick_min_span(st.rem_may_span, rule.span)
  } else {
    st.rem_may_span
  }
  if !rule.has_unmodeled_match {
    // Pure 5-tuple + interface rule: every box in `m_def_all` / `u_def_all` is exact
    // (carrying its exact `ifaces` constraints, separate from unmodeled `*_may`, P1-2).
    match rule.action {
      Drop | Reject => {
        st.rem_def = u_def_all
        st.rem_iface_reasons = u_def_iface_reasons
        st.rem_iface_span = u_def_iface_span
        st.rem_may = u_may_all
        st.rem_may_reasons = u_may_reasons
        st.rem_may_span = u_may_span
      }
      Accept => {
        if !m_def_all.is_empty() {
          let entries = make_accepted_boxes(
            m_def_all,
            rule.has_explicit_dst_port,
            rule.span,
          )
          let (next_acc_def, ov1) = append_accepted_boxes(st.acc_def, entries)
          st.acc_def = next_acc_def
          if ov1 {
            if rule.has_explicit_dst_port {
              st.overflow_may_accept_explicit = true
            } else {
              st.overflow_may_accept_any = true
            }
          }
          if has_conditional_iface_boxes(m_def_all) {
            st.acc_iface_reasons = merge_flow_reasons(
              st.acc_iface_reasons,
              m_def_iface_reasons,
            )
            st.acc_iface_span = merge_min_opt_span(
              st.acc_iface_span,
              m_def_iface_span,
            )
          }
        }
        if !m_may_all.is_empty() {
          let entries = make_accepted_boxes(
            m_may_all,
            rule.has_explicit_dst_port,
            rule.span,
          )
          let (next_acc_may, ov2) = append_accepted_boxes(st.acc_may, entries)
          st.acc_may = next_acc_may
          if ov2 {
            if rule.has_explicit_dst_port {
              st.overflow_may_accept_explicit = true
            } else {
              st.overflow_may_accept_any = true
            }
          }
          st.acc_may_reasons = merge_flow_reasons(
            st.acc_may_reasons,
            m_may_reasons,
          )
          st.acc_may_span = merge_min_opt_span(st.acc_may_span, m_may_span)
        }
        st.rem_def = u_def_all
        st.rem_iface_reasons = u_def_iface_reasons
        st.rem_iface_span = u_def_iface_span
        st.rem_may = u_may_all
        st.rem_may_reasons = u_may_reasons
        st.rem_may_span = u_may_span
      }
      Return => {
        if !m_def_all.is_empty() {
          let (next_ret_def, ov1) = append_probe_boxes(st.ret_def, m_def_all)
          st.ret_def = next_ret_def
          if ov1 {
            st.overflow_may_return = true
            st.ret_may_reasons = merge_flow_reasons(st.ret_may_reasons, [reason])
            st.ret_may_span = pick_min_span(st.ret_may_span, rule.span)
          }
          if has_conditional_iface_boxes(m_def_all) {
            st.ret_iface_reasons = merge_flow_reasons(
              st.ret_iface_reasons,
              m_def_iface_reasons,
            )
            st.ret_iface_span = merge_min_opt_span(
              st.ret_iface_span,
              m_def_iface_span,
            )
          }
        }
        if !m_may_all.is_empty() {
          let (next_ret_may, ov2) = append_probe_boxes(st.ret_may, m_may_all)
          st.ret_may = next_ret_may
          if ov2 {
            st.overflow_may_return = true
          }
          st.ret_may_reasons = merge_flow_reasons(
            st.ret_may_reasons,
            m_may_reasons,
          )
          st.ret_may_span = merge_min_opt_span(st.ret_may_span, m_may_span)
        }
        st.rem_def = u_def_all
        st.rem_iface_reasons = u_def_iface_reasons
        st.rem_iface_span = u_def_iface_span
        st.rem_may = u_may_all
        st.rem_may_reasons = u_may_reasons
        st.rem_may_span = u_may_span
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
          if sub.aborted_by_budget {
            st.aborted_by_budget = true
          }
          merge_sub_accept_exact(
            st,
            sub,
            rule.has_explicit_dst_port,
            m_def_iface_reasons,
            m_def_iface_span,
          )
          let (next_ret_def, ov1) = append_probe_boxes(st.ret_def, sub.ret_def)
          st.ret_def = next_ret_def
          if has_conditional_iface_boxes(sub.ret_def) {
            st.ret_iface_reasons = merge_flow_reasons(
              st.ret_iface_reasons,
              merge_flow_reasons(m_def_iface_reasons, sub.ret_iface_reasons),
            )
            st.ret_iface_span = merge_min_opt_span(
              st.ret_iface_span,
              merge_min_opt_span(m_def_iface_span, sub.ret_iface_span),
            )
          }
          let (next_ret_may, ov2) = append_probe_boxes(st.ret_may, sub.ret_may)
          st.ret_may = next_ret_may
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
          }
          if !sub.ret_may.is_empty() || sub.overflow_may_return {
            st.ret_may_reasons = merge_flow_reasons(
              st.ret_may_reasons,
              sub.may_reasons,
            )
            st.ret_may_span = merge_min_opt_span(st.ret_may_span, sub.may_span)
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
          if sub.aborted_by_budget {
            st.aborted_by_budget = true
          }
          merge_sub_accept_may(
            st,
            sub,
            m_may_reasons,
            m_may_span,
            rule.has_explicit_dst_port,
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
            let sub_rs = merge_flow_reasons(
              sub.may_reasons,
              sub.ret_iface_reasons,
            )
            let sub_sp = merge_min_opt_span(sub.may_span, sub.ret_iface_span)
            st.ret_may_reasons = merge_flow_reasons(
              st.ret_may_reasons,
              merge_flow_reasons(m_may_reasons, sub_rs),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(m_may_span, sub_sp),
            )
          }
        }
        st.rem_def = u_def_all
        st.rem_iface_reasons = u_def_iface_reasons
        st.rem_iface_span = u_def_iface_span
        st.rem_may = u_may_all
        st.rem_may_reasons = u_may_reasons
        st.rem_may_span = u_may_span
      }
      Jump(target) => {
        let mut next_rem_def = u_def_all
        let mut next_iface_reasons = u_def_iface_reasons
        let mut next_iface_span = u_def_iface_span
        let mut next_rem_may = u_may_all
        let mut next_may_reasons = u_may_reasons
        let mut next_may_span = u_may_span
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
          if sub.aborted_by_budget {
            st.aborted_by_budget = true
          }
          merge_sub_accept_exact(
            st,
            sub,
            rule.has_explicit_dst_port,
            m_def_iface_reasons,
            m_def_iface_span,
          )
          let (d1, ov1) = append_probe_boxes(next_rem_def, sub.ret_def)
          next_rem_def = collapse_complementary_iface_boxes(d1)
          if has_conditional_iface_boxes(next_rem_def) {
            if has_conditional_iface_boxes(sub.ret_def) {
              next_iface_reasons = merge_flow_reasons(
                next_iface_reasons,
                merge_flow_reasons(m_def_iface_reasons, sub.ret_iface_reasons),
              )
              next_iface_span = merge_min_opt_span(
                next_iface_span,
                merge_min_opt_span(m_def_iface_span, sub.ret_iface_span),
              )
            }
          } else {
            next_iface_reasons = []
            next_iface_span = None
          }
          let (m1, ov2) = append_probe_boxes(next_rem_may, sub.ret_may)
          next_rem_may = m1
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
            st.ret_may_reasons = merge_flow_reasons(
              st.ret_may_reasons,
              sub.may_reasons,
            )
            st.ret_may_span = merge_min_opt_span(st.ret_may_span, sub.may_span)
          }
          if !sub.ret_may.is_empty() || sub.overflow_may_return {
            next_may_reasons = merge_flow_reasons(
              next_may_reasons,
              sub.may_reasons,
            )
            next_may_span = merge_min_opt_span(next_may_span, sub.may_span)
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
          if sub.aborted_by_budget {
            st.aborted_by_budget = true
          }
          merge_sub_accept_may(
            st,
            sub,
            m_may_reasons,
            m_may_span,
            rule.has_explicit_dst_port,
          )
          let (m1, ov1) = append_probe_boxes(next_rem_may, sub.ret_def)
          let (m2, ov2) = append_probe_boxes(m1, sub.ret_may)
          next_rem_may = m2
          if ov1 || ov2 || sub.overflow_may_return {
            st.overflow_may_return = true
            let sub_rs = merge_flow_reasons(
              sub.may_reasons,
              sub.ret_iface_reasons,
            )
            let sub_sp = merge_min_opt_span(sub.may_span, sub.ret_iface_span)
            st.ret_may_reasons = merge_flow_reasons(
              st.ret_may_reasons,
              merge_flow_reasons(m_may_reasons, sub_rs),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(m_may_span, sub_sp),
            )
          }
          if !sub.ret_def.is_empty() ||
            !sub.ret_may.is_empty() ||
            sub.overflow_may_return {
            let sub_rs = merge_flow_reasons(
              sub.may_reasons,
              sub.ret_iface_reasons,
            )
            let sub_sp = merge_min_opt_span(sub.may_span, sub.ret_iface_span)
            next_may_reasons = merge_flow_reasons(
              next_may_reasons,
              merge_flow_reasons(m_may_reasons, sub_rs),
            )
            next_may_span = merge_min_opt_span(
              next_may_span,
              merge_min_opt_span(m_may_span, sub_sp),
            )
          }
        }
        st.rem_def = next_rem_def
        st.rem_iface_reasons = next_iface_reasons
        st.rem_iface_span = next_iface_span
        st.rem_may = next_rem_may
        st.rem_may_reasons = next_may_reasons
        st.rem_may_span = next_may_span
      }
      Log | Count => ()
    }
  } else {
    // Rule has unmodeled match extensions (e.g. `-m limit`, `-m set`, `-m bpf`):
    // matched boxes MIGHT satisfy the unmodeled extension OR skip it and continue in `rem_may`.
    // Unmatched boxes (`u_def_all`) definitely skipped the rule and remain exact in `rem_def`.
    let (rm1, ovr1) = append_probe_boxes(u_may_all, m_def_all)
    let (rm_all, ovr2) = append_probe_boxes(rm1, m_may_all)
    if ovr1 || ovr2 {
      st.overflow_may_return = true
    }
    let rm_all_reasons = if !m_def_all.is_empty() || !m_may_all.is_empty() {
      merge_flow_reasons(
        merge_flow_reasons(u_may_reasons, st.rem_may_reasons),
        [reason],
      )
    } else {
      u_may_reasons
    }
    let rm_all_span = if !m_def_all.is_empty() || !m_may_all.is_empty() {
      merge_min_opt_span(
        merge_min_opt_span(u_may_span, st.rem_may_span),
        Some(rule.span),
      )
    } else {
      u_may_span
    }
    match rule.action {
      Drop | Reject => {
        st.rem_def = u_def_all
        st.rem_iface_reasons = u_def_iface_reasons
        st.rem_iface_span = u_def_iface_span
        st.rem_may = rm_all
        st.rem_may_reasons = rm_all_reasons
        st.rem_may_span = rm_all_span
      }
      Accept => {
        if known_dst_scope {
          if !m_def_all.is_empty() {
            let entries = make_accepted_boxes(m_def_all, true, rule.span)
            let (next_acc_may, ov1) = append_accepted_boxes(st.acc_may, entries)
            st.acc_may = next_acc_may
            if ov1 {
              st.overflow_may_accept_explicit = true
            }
            st.acc_may_reasons = merge_flow_reasons(
              st.acc_may_reasons,
              merge_flow_reasons(m_def_iface_reasons, [reason]),
            )
            st.acc_may_span = pick_min_span(st.acc_may_span, rule.span)
          }
          if !m_may_all.is_empty() {
            let entries = make_accepted_boxes(m_may_all, true, rule.span)
            let (next_acc_may, ov2) = append_accepted_boxes(st.acc_may, entries)
            st.acc_may = next_acc_may
            if ov2 {
              st.overflow_may_accept_explicit = true
            }
            st.acc_may_reasons = merge_flow_reasons(
              st.acc_may_reasons,
              merge_flow_reasons(m_may_reasons, [reason]),
            )
            st.acc_may_span = merge_min_opt_span(
              st.acc_may_span,
              pick_min_span(m_may_span, rule.span),
            )
          }
        } else {
          // Unmodeled ACCEPT without explicit destination port: record strictly in `acc_unk`
          // so concrete sensitive services are never fabricated (P1-1).
          let (all_m, ov_m) = append_probe_boxes(m_def_all, m_may_all)
          let entries = make_accepted_boxes(all_m, false, rule.span)
          let (next_unk, ov_u) = append_accepted_boxes(st.acc_unk, entries)
          st.acc_unk = next_unk
          if ov_m || ov_u {
            st.overflow_may_accept_unk = true
          }
          st.acc_unk_reasons = merge_flow_reasons(
            st.acc_unk_reasons,
            merge_flow_reasons(
              [reason],
              merge_flow_reasons(m_def_iface_reasons, m_may_reasons),
            ),
          )
        }
        st.rem_def = u_def_all
        st.rem_iface_reasons = u_def_iface_reasons
        st.rem_iface_span = u_def_iface_span
        st.rem_may = rm_all
        st.rem_may_reasons = rm_all_reasons
        st.rem_may_span = rm_all_span
      }
      Return => {
        if !m_def_all.is_empty() {
          let (next_ret_may, ov1) = append_probe_boxes(st.ret_may, m_def_all)
          st.ret_may = next_ret_may
          st.ret_may_reasons = merge_flow_reasons(
            st.ret_may_reasons,
            merge_flow_reasons(m_def_iface_reasons, [reason]),
          )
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
          st.ret_may_reasons = merge_flow_reasons(
            st.ret_may_reasons,
            merge_flow_reasons(m_may_reasons, [reason]),
          )
          st.ret_may_span = merge_min_opt_span(
            st.ret_may_span,
            pick_min_span(m_may_span, rule.span),
          )
        }
        st.rem_def = u_def_all
        st.rem_iface_reasons = u_def_iface_reasons
        st.rem_iface_span = u_def_iface_span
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
          if sub.aborted_by_budget {
            st.aborted_by_budget = true
          }
          let edge_rs = merge_flow_reasons(m_def_iface_reasons, [reason])
          if known_dst_scope {
            merge_sub_accept_may(st, sub, edge_rs, Some(rule.span), true)
          } else {
            merge_sub_accept_opaque_unknown_dst(
              st,
              sub,
              edge_rs,
              Some(rule.span),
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
            let sub_rs = merge_flow_reasons(
              sub.may_reasons,
              sub.ret_iface_reasons,
            )
            let sub_sp = merge_min_opt_span(sub.may_span, sub.ret_iface_span)
            st.ret_may_reasons = merge_flow_reasons(
              st.ret_may_reasons,
              merge_flow_reasons(edge_rs, sub_rs),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(Some(rule.span), sub_sp),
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
          if sub.aborted_by_budget {
            st.aborted_by_budget = true
          }
          let edge_rs = merge_flow_reasons(m_may_reasons, [reason])
          let edge_sp = pick_min_span(m_may_span, rule.span)
          if known_dst_scope {
            merge_sub_accept_may(st, sub, edge_rs, edge_sp, true)
          } else {
            merge_sub_accept_opaque_unknown_dst(st, sub, edge_rs, edge_sp)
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
            let sub_rs = merge_flow_reasons(
              sub.may_reasons,
              sub.ret_iface_reasons,
            )
            let sub_sp = merge_min_opt_span(sub.may_span, sub.ret_iface_span)
            st.ret_may_reasons = merge_flow_reasons(
              st.ret_may_reasons,
              merge_flow_reasons(edge_rs, sub_rs),
            )
            st.ret_may_span = merge_min_opt_span(
              st.ret_may_span,
              merge_min_opt_span(edge_sp, sub_sp),
            )
          }
        }
        st.rem_def = u_def_all
        st.rem_iface_reasons = u_def_iface_reasons
        st.rem_iface_span = u_def_iface_span
        st.rem_may = rm_all
        st.rem_may_reasons = rm_all_reasons
        st.rem_may_span = rm_all_span
      }
      Jump(target) => {
        let mut next_rem_def = u_def_all
        let mut next_iface_reasons = u_def_iface_reasons
        let mut next_iface_span = u_def_iface_span
        let mut next_rem_may = u_may_all
        let mut next_may_reasons = u_may_reasons
        let mut next_may_span = u_may_span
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
          if sub.aborted_by_budget {
            st.aborted_by_budget = true
          }
          let edge_rs = merge_flow_reasons(m_def_iface_reasons, [reason])
          if known_dst_scope {
            merge_sub_accept_may(st, sub, edge_rs, Some(rule.span), true)
          } else {
            merge_sub_accept_opaque_unknown_dst(
              st,
              sub,
              edge_rs,
              Some(rule.span),
            )
          }
          let always_returns_all = m_def_sp.is_empty() &&
            !sub.aborted_by_budget &&
            sub.ret_def == m_def_all &&
            sub.ret_may.is_empty() &&
            !sub.overflow_may_return
          if always_returns_all {
            let (d1, ov1) = append_probe_boxes(next_rem_def, m_def_all)
            next_rem_def = collapse_complementary_iface_boxes(d1)
            if has_conditional_iface_boxes(next_rem_def) {
              if has_conditional_iface_boxes(m_def_all) {
                next_iface_reasons = merge_flow_reasons(
                  next_iface_reasons, m_def_iface_reasons,
                )
                next_iface_span = merge_min_opt_span(
                  next_iface_span, m_def_iface_span,
                )
              }
            } else {
              next_iface_reasons = []
              next_iface_span = None
            }
            if ov1 {
              st.overflow_may_return = true
            }
          } else {
            let (m1, ov) = append_probe_boxes(next_rem_may, m_def_all)
            next_rem_may = m1
            if ov || sub.overflow_may_return {
              st.overflow_may_return = true
            }
            next_may_reasons = merge_flow_reasons(
              next_may_reasons,
              merge_flow_reasons(edge_rs, sub.may_reasons),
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
          if sub.aborted_by_budget {
            st.aborted_by_budget = true
          }
          let edge_rs = merge_flow_reasons(m_may_reasons, [reason])
          let edge_sp = pick_min_span(m_may_span, rule.span)
          if known_dst_scope {
            merge_sub_accept_may(st, sub, edge_rs, edge_sp, true)
          } else {
            merge_sub_accept_opaque_unknown_dst(st, sub, edge_rs, edge_sp)
          }
          let (m1, ov) = append_probe_boxes(next_rem_may, m_may_all)
          next_rem_may = m1
          if ov || sub.overflow_may_return {
            st.overflow_may_return = true
          }
          next_may_reasons = merge_flow_reasons(
            next_may_reasons,
            merge_flow_reasons(edge_rs, sub.may_reasons),
          )
          next_may_span = merge_min_opt_span(
            next_may_span,
            merge_min_opt_span(edge_sp, sub.may_span),
          )
        }
        st.rem_def = next_rem_def
        st.rem_iface_reasons = next_iface_reasons
        st.rem_iface_span = next_iface_span
        st.rem_may = next_rem_may
        st.rem_may_reasons = next_may_reasons
        st.rem_may_span = next_may_span
      }
      Log | Count => ()
    }
  }
  true
}

///|
/// Merges accepted flows from a pure (non-unmodeled) `Jump`/`Goto` subchain into `st`,
/// promoting `explicit_dst` to `true` when the call edge itself constrains destination ports.
fn merge_sub_accept_exact(
  st : ChainFlowState,
  sub : ChainFlowResult,
  promote_explicit : Bool,
  edge_iface_reasons : Array[String],
  edge_iface_span : SourceSpan?,
) -> Unit {
  if !sub.acc_def.is_empty() {
    let entries = if promote_explicit {
      mark_accepted_explicit(sub.acc_def)
    } else {
      sub.acc_def
    }
    let (next_acc_def, ov) = append_accepted_boxes(st.acc_def, entries)
    st.acc_def = next_acc_def
    if ov {
      if promote_explicit || has_explicit_accepted(entries) {
        st.overflow_may_accept_explicit = true
      } else {
        st.overflow_may_accept_any = true
      }
    }
    if has_conditional_iface_accepted(entries) {
      st.acc_iface_reasons = merge_flow_reasons(
        st.acc_iface_reasons,
        merge_flow_reasons(edge_iface_reasons, sub.acc_iface_reasons),
      )
      st.acc_iface_span = merge_min_opt_span(
        st.acc_iface_span,
        merge_min_opt_span(edge_iface_span, sub.acc_iface_span),
      )
    }
  }
  let sub_acc_ov = sub.overflow_may_accept_explicit ||
    sub.overflow_may_accept_any
  if !sub.acc_may.is_empty() || sub_acc_ov {
    let entries = if promote_explicit {
      mark_accepted_explicit(sub.acc_may)
    } else {
      sub.acc_may
    }
    let (next_acc_may, ov) = append_accepted_boxes(st.acc_may, entries)
    st.acc_may = next_acc_may
    if sub.overflow_may_accept_explicit ||
      (promote_explicit && sub.overflow_may_accept_any) ||
      (ov && (promote_explicit || has_explicit_accepted(entries))) {
      st.overflow_may_accept_explicit = true
    }
    if (!promote_explicit && sub.overflow_may_accept_any) ||
      (ov && !promote_explicit && !has_explicit_accepted(entries)) {
      st.overflow_may_accept_any = true
    }
    st.acc_may_reasons = merge_flow_reasons(
      st.acc_may_reasons,
      sub.acc_may_reasons,
    )
    st.acc_may_span = merge_min_opt_span(st.acc_may_span, sub.acc_may_span)
  }
  merge_sub_accept_unknown(
    st, sub, promote_explicit, edge_iface_reasons, edge_iface_span,
  )
}

///|
/// Merges accepted flows from a conditionally taken `Jump`/`Goto` subchain (with known destination
/// port scope on the call edge) into `st.acc_may`.
fn merge_sub_accept_may(
  st : ChainFlowState,
  sub : ChainFlowResult,
  extra_reasons : Array[String],
  extra_span : SourceSpan?,
  promote_explicit : Bool,
) -> Unit {
  let sub_acc_ov = sub.overflow_may_accept_explicit ||
    sub.overflow_may_accept_any
  if !sub.acc_def.is_empty() || !sub.acc_may.is_empty() || sub_acc_ov {
    let def_entries = if promote_explicit {
      mark_accepted_explicit(sub.acc_def)
    } else {
      sub.acc_def
    }
    let may_entries = if promote_explicit {
      mark_accepted_explicit(sub.acc_may)
    } else {
      sub.acc_may
    }
    let (a1, ov1) = append_accepted_boxes(st.acc_may, def_entries)
    let (a2, ov2) = append_accepted_boxes(a1, may_entries)
    st.acc_may = a2
    if ov1 ||
      ov2 ||
      sub.overflow_may_accept_explicit ||
      (promote_explicit && sub_acc_ov) {
      st.overflow_may_accept_explicit = true
    }
    if !promote_explicit && sub.overflow_may_accept_any {
      st.overflow_may_accept_any = true
    }
    let sub_rs = merge_flow_reasons(sub.acc_may_reasons, sub.acc_iface_reasons)
    let sub_sp = merge_min_opt_span(sub.acc_may_span, sub.acc_iface_span)
    st.acc_may_reasons = merge_flow_reasons(
      st.acc_may_reasons,
      merge_flow_reasons(extra_reasons, sub_rs),
    )
    st.acc_may_span = merge_min_opt_span(
      st.acc_may_span,
      merge_min_opt_span(extra_span, sub_sp),
    )
  }
  merge_sub_accept_unknown(st, sub, promote_explicit, extra_reasons, extra_span)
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
) -> Unit {
  if sub.acc_unk.is_empty() && !sub.overflow_may_accept_unk {
    return
  }
  let reasons = merge_flow_reasons(edge_reasons, sub.acc_unk_reasons)
  if explicit_dst {
    let entries = mark_accepted_explicit(sub.acc_unk)
    let (next, overflow) = append_accepted_boxes(st.acc_may, entries)
    st.acc_may = next
    st.overflow_may_accept_explicit = st.overflow_may_accept_explicit ||
      overflow ||
      sub.overflow_may_accept_unk
    st.acc_may_reasons = merge_flow_reasons(st.acc_may_reasons, reasons)
    st.acc_may_span = merge_min_opt_span(st.acc_may_span, edge_span)
  } else {
    let (next, overflow) = append_accepted_boxes(st.acc_unk, sub.acc_unk)
    st.acc_unk = next
    st.overflow_may_accept_unk = st.overflow_may_accept_unk ||
      overflow ||
      sub.overflow_may_accept_unk
    st.acc_unk_reasons = merge_flow_reasons(st.acc_unk_reasons, reasons)
  }
}

///|
/// Merges accepted flows from a subchain reached via an opaque call edge that does NOT explicitly
/// constrain destination ports (`rule.has_unmodeled_match && !rule.has_explicit_dst_port`, P1-1):
/// - Subchain accepts WITH `explicit_dst == true` are preserved into `st.acc_may` (never `acc_def`)
///   with the call edge's conditions merged in;
/// - Subchain accepts WITHOUT `explicit_dst` are routed strictly to `st.acc_unk` so unverified
///   concrete services are never fabricated.
fn merge_sub_accept_opaque_unknown_dst(
  st : ChainFlowState,
  sub : ChainFlowResult,
  extra_reasons : Array[String],
  extra_span : SourceSpan?,
) -> Unit {
  let explicit_entries : Array[AcceptedBox] = []
  let unknown_entries : Array[AcceptedBox] = []
  for e in sub.acc_def {
    if e.explicit_dst {
      explicit_entries.push(e)
    } else {
      unknown_entries.push(e)
    }
  }
  for e in sub.acc_may {
    if e.explicit_dst {
      explicit_entries.push(e)
    } else {
      unknown_entries.push(e)
    }
  }
  if !explicit_entries.is_empty() || sub.overflow_may_accept_explicit {
    let (next_may, ov) = append_accepted_boxes(st.acc_may, explicit_entries)
    st.acc_may = next_may
    if ov || sub.overflow_may_accept_explicit {
      st.overflow_may_accept_explicit = true
    }
    let sub_rs = merge_flow_reasons(sub.acc_may_reasons, sub.acc_iface_reasons)
    let sub_sp = merge_min_opt_span(sub.acc_may_span, sub.acc_iface_span)
    st.acc_may_reasons = merge_flow_reasons(
      st.acc_may_reasons,
      merge_flow_reasons(extra_reasons, sub_rs),
    )
    st.acc_may_span = merge_min_opt_span(
      st.acc_may_span,
      merge_min_opt_span(extra_span, sub_sp),
    )
  }
  let (u1, ovu1) = append_accepted_boxes(st.acc_unk, unknown_entries)
  let (u2, ovu2) = append_accepted_boxes(u1, sub.acc_unk)
  if !unknown_entries.is_empty() ||
    !sub.acc_unk.is_empty() ||
    sub.overflow_may_accept_any ||
    sub.overflow_may_accept_unk {
    st.acc_unk = u2
    if ovu1 ||
      ovu2 ||
      sub.overflow_may_accept_any ||
      sub.overflow_may_accept_unk {
      st.overflow_may_accept_unk = true
    }
    st.acc_unk_reasons = merge_flow_reasons(
      st.acc_unk_reasons,
      merge_flow_reasons(
        extra_reasons,
        merge_flow_reasons(
          sub.acc_unk_reasons,
          merge_flow_reasons(sub.acc_iface_reasons, sub.acc_may_reasons),
        ),
      ),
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
  guard table_opt is Some(table) else {
    return uncertain_target_flow(incoming, call_span, target)
  }
  if is_builtin_chain_in_table(table.name, target) {
    return uncertain_target_flow(
      incoming,
      call_span,
      "invalid target '\{target}' (built-in chain)",
    )
  }
  if contains_string(visited, target) {
    return {
      ..uncertain_target_flow(incoming, call_span, target),
      hit_cycle: true,
    }
  }
  guard budget.call_targets(table).get(target) is Some(idx) else {
    return uncertain_target_flow(incoming, call_span, target)
  }
  let sub_chain = table.chains[idx]
  // Check memoized pure subchain summary before recursing (P2-1).
  for entry in budget.memo {
    if entry.target == target &&
      entry.proto == target_proto &&
      entry.port == port &&
      entry.incoming == incoming {
      budget.cache_hits = saturating_add_counter(budget.cache_hits, 1)
      return entry.result
    }
  }
  // A cached summary costs no stack. Never cache a truncated traversal.
  if visited.length() >= max_flow_depth {
    if budget.depth_limit_span is None {
      budget.depth_limit_span = Some(call_span)
    }
    return {
      ..uncertain_target_flow(
        incoming, call_span, "flow evaluation depth limit",
      ),
      aborted_by_budget: true,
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
    !res.aborted_by_budget &&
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
    ret_iface_reasons: [],
    ret_iface_span: None,
    ret_may: [],
    may_reasons: [],
    may_span: None,
    acc_def: [],
    acc_iface_reasons: [],
    acc_iface_span: None,
    acc_may: [],
    acc_may_reasons: [],
    acc_may_span: None,
    acc_unk: [],
    acc_unk_reasons: [],
    overflow_may_return: false,
    overflow_may_accept_explicit: false,
    overflow_may_accept_any: false,
    overflow_may_accept_unk: false,
    aborted_by_budget: false,
    hit_cycle: false,
  }
}

///|
/// An unresolved target cannot prove acceptance, denial or certain return.
fn uncertain_target_flow(
  incoming : Array[ProbeBox],
  call_span : SourceSpan,
  reason : String,
) -> ChainFlowResult {
  {
    ..empty_chain_flow_result(),
    ret_may: copy_probe_boxes(incoming),
    may_reasons: [reason],
    may_span: Some(call_span),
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
  match narrow_modeled_dst_ports(PortSet::any(), rule) {
    Some(ps) => ps.contains_port(port)
    None => false
  }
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
/// - Collapses complementary interface partitions before separating unconditional (`FW007`) from conditional (`FW008`);
/// - Records emitted alerts per entry hook so policy-wide aggregation avoids duplicates.
fn check_sensitive_port_exposure(
  table_name : String,
  chain_name : String,
  rule : Rule,
  inbound_contexts : Array[InboundContext],
  channels : Array[SensitiveChannelKey],
  prefix_states : Array[Array[ChainFlowState]],
  reported : ReportedFindings,
  emitted_gated : Array[EmittedGatedDiag],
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
  let rule_conds = merge_sorted_strings(
    collect_unmodeled_condition_list(rule),
    format_iface_constraint_list(rule_iface_constraints),
  )
  let direct_channels : Array[SensitiveChannelKey] = []
  let direct_coverage : Array[ConfirmedExposure] = []
  let gated_findings : Array[GatedChannelFinding] = []
  let unknown_entries : Map[String, Array[String]] = Map([])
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
    let has_unmodeled_match = ctx.has_unmodeled_match ||
      rule.has_unmodeled_match
    let explicit_dst = ctx.explicit_dst || rule.has_explicit_dst_port
    let eff_dst_port = match narrow_modeled_dst_ports(ctx.dst_port, rule) {
      Some(ps) => ps
      None => continue
    }
    let path_gated = has_unmodeled_match || !eff_ifaces.is_empty()
    for eff_dst_ip in eff_dst_ips {
      if has_unmodeled_match && !explicit_dst {
        let caller_allows_sensitive = has_unblocked_sensitive_in_portset(
          eff_dst_ip,
          eff_proto,
          eff_src_port,
          eff_dst_port,
          channels,
          prefix_states[ctx_idx],
          eff_ifaces,
          is_ipv6,
        )
        if caller_allows_sensitive {
          let prior = unknown_entries.get(ctx.entry_chain).unwrap_or([])
          unknown_entries[ctx.entry_chain] = merge_sorted_strings(
            prior, combined_conds,
          )
        }
        continue
      }
      for c_idx in 0..<channels.length() {
        let ch = channels[c_idx]
        if !eff_proto.contains(ch.proto) || !eff_dst_port.contains_port(ch.port) {
          continue
        }
        let (surv_def, surv_may, surv_reasons, surv_iface_reasons, surv_overflow
        ) = surviving_flow_at_rule(
          eff_dst_ip,
          eff_src_port,
          eff_ifaces,
          prefix_states[ctx_idx][c_idx],
        )
        let collapsed_def = collapse_complementary_iface_boxes(surv_def)
        let uncond_def = filter_unconditional_boxes(collapsed_def)
        if !path_gated && reaches_broad_internet(uncond_def, is_ipv6) {
          push_unique_channel(direct_channels, ch)
          direct_coverage.push({
            key: ch,
            entry_chain: ctx.entry_chain,
            entries: make_accepted_boxes(uncond_def, explicit_dst, rule.span),
          })
        } else if surv_overflow ||
          reaches_broad_internet_union(collapsed_def, surv_may, is_ipv6) {
          let mut conds = combined_conds
          if !path_gated {
            if !surv_may.is_empty() || surv_overflow {
              conds = merge_sorted_strings(conds, surv_reasons)
            }
            let iface_def = filter_conditional_boxes(collapsed_def)
            if !iface_def.is_empty() {
              let irs = if !surv_iface_reasons.is_empty() {
                surv_iface_reasons
              } else {
                collect_box_iface_labels(iface_def)
              }
              conds = merge_sorted_strings(conds, irs)
            }
          }
          gated_findings.push({
            key: ch,
            entry_chain: ctx.entry_chain,
            conditions: conds,
            boxes: concat_probe_boxes_unbounded(collapsed_def, surv_may),
            overflow: surv_overflow,
          })
        }
      }
    }
  }
  // Emit confirmed FW007 findings, plus any distinct `(port, proto)` gated or unknown-scope
  // FW008 findings without dropping another transport of the same service.
  if !direct_channels.is_empty() {
    for proof in direct_coverage {
      mark_reported(reported.direct, proof.entry_chain, rule.line, proof.key)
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
  let remaining_gated_findings : Array[GatedChannelFinding] = []
  let mut remaining_gated_conds : Array[String] = []
  for gf in gated_findings {
    if !gated_finding_is_covered(gf, rule.span, direct_coverage) {
      push_unique_channel(remaining_gated_channels, gf.key)
      remaining_gated_findings.push(gf)
      remaining_gated_conds = merge_sorted_strings(
        remaining_gated_conds,
        gf.conditions,
      )
    }
  }
  if !remaining_gated_channels.is_empty() {
    for gf in remaining_gated_findings {
      mark_reported(reported.gated, gf.entry_chain, rule.line, gf.key)
    }
    let ports_str = format_channel_list(remaining_gated_channels)
    let conds_str = join_comma(remaining_gated_conds)
    emitted_gated.push({
      diag_index: diagnostics.length(),
      any_cidr,
      findings: remaining_gated_findings,
    })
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
  let mut unknown_scope = false
  let mut unknown_conds : Array[String] = []
  for entry_chain, conditions in unknown_entries {
    let key = (entry_chain, rule.line)
    if reported.direct.get(key).unwrap_or([]).length() <
      total_sensitive_channel_count {
      reported.unknown[key] = ()
      unknown_scope = true
      unknown_conds = merge_sorted_strings(unknown_conds, conditions)
    }
  }
  if unknown_scope {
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
/// Computes the surviving `(rem_def, rem_may, may_reasons, iface_reasons, overflow)` reaching
/// the current rule in `O(1)` by intersecting `prefix_state` with `(eff_dst_ip, eff_src_port, eff_ifaces)`.
fn surviving_flow_at_rule(
  eff_dst_ip : IpRange,
  eff_src_port : PortSet,
  eff_ifaces : Array[IfaceConstraint],
  prefix_state : ChainFlowState,
) -> (Array[ProbeBox], Array[ProbeBox], Array[String], Array[String], Bool) {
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
    prefix_state.rem_iface_reasons,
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
/// Records each channel at most once per hook and line.
fn mark_reported(
  reported : Map[(String, Int32), Array[SensitiveChannelKey]],
  entry_chain : String,
  line : Int32,
  channel : SensitiveChannelKey,
) -> Unit {
  let key = (entry_chain, line)
  match reported.get(key) {
    Some(channels) => push_unique_channel(channels, channel)
    None => reported[key] = [channel]
  }
}

///|
/// Returns `true` if any span in `spans` already emitted a rule-level alert for channel `ch`.
fn any_span_reported(
  entry_chain : String,
  spans : Array[SourceSpan],
  ch : SensitiveChannelKey,
  reported : Map[(String, Int32), Array[SensitiveChannelKey]],
) -> Bool {
  for sp in spans {
    if reported.get((entry_chain, sp.line)) is Some(channels) &&
      channels.contains(ch) {
      return true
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
    let (surv_def, surv_may, _, _, surv_overflow) = surviving_flow_at_rule(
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
/// Bound only the display labels carried by a flow. Never truncate its
/// packet regions, module names, flags, or source locations here. Summaries
/// are shared with the memo table, so only modify a newly built array.
fn merge_flow_reasons(a : Array[String], b : Array[String]) -> Array[String] {
  if a.length() == max_flow_reasons + 1 &&
    a[max_flow_reasons] == omitted_flow_reasons {
    return a
  }
  if b.length() == max_flow_reasons + 1 &&
    b[max_flow_reasons] == omitted_flow_reasons {
    return b
  }
  if a.is_empty() && b.length() <= max_flow_reasons {
    return b
  }
  if b.is_empty() && a.length() <= max_flow_reasons {
    return a
  }
  let out = merge_sorted_strings(a, b)
  let marker = out.search_by(s => s == omitted_flow_reasons)
  if marker is Some(i) {
    let _ = out.remove(i)
  }
  if out.length() > max_flow_reasons || marker is Some(_) {
    out.truncate(max_flow_reasons)
    out.push(omitted_flow_reasons)
  }
  out
}

///|
/// Merges two condition arrays preserving module-before-flag canonical order without duplicates.
fn merge_sorted_strings(a : Array[String], b : Array[String]) -> Array[String] {
  let seen : Map[String, Unit] = Map([])
  let mods : Array[String] = []
  let flags : Array[String] = []
  for items in [a, b] {
    for s in items {
      if seen.contains(s) {
        continue
      }
      seen[s] = ()
      if s.has_prefix("-") || s.has_prefix("! -") {
        flags.push(s)
      } else {
        mods.push(s)
      }
    }
  }
  mods.sort()
  flags.sort()
  for f in flags {
    mods.push(f)
  }
  mods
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
/// Wraps `boxes` into `AcceptedBox` entries tagged with `explicit_dst` and `[span]`.
fn make_accepted_boxes(
  boxes : Array[ProbeBox],
  explicit_dst : Bool,
  span : SourceSpan,
) -> Array[AcceptedBox] {
  let out : Array[AcceptedBox] = []
  for b in boxes {
    out.push({ box: b, explicit_dst, spans: [span], })
  }
  out
}

///|
/// Shallow-copies an `Array[AcceptedBox]` (copying each entry's span list).
fn copy_accepted_boxes(xs : Array[AcceptedBox]) -> Array[AcceptedBox] {
  let out : Array[AcceptedBox] = []
  for x in xs {
    out.push({
      box: x.box,
      explicit_dst: x.explicit_dst,
      spans: copy_spans(x.spans),
    })
  }
  out
}

///|
/// Appends `item` into `dst` bounded by `max_probe_boxes`, merging spans on identical
/// `(box, explicit_dst)` pairs. Returns `true` on budget overflow.
fn push_bounded_accepted(dst : Array[AcceptedBox], item : AcceptedBox) -> Bool {
  for existing in dst {
    if existing.box == item.box && existing.explicit_dst == item.explicit_dst {
      for sp in item.spans {
        push_unique_span(existing.spans, sp)
      }
      return false
    }
  }
  if dst.length() < max_probe_boxes {
    dst.push({
      box: item.box,
      explicit_dst: item.explicit_dst,
      spans: copy_spans(item.spans),
    })
    false
  } else {
    true
  }
}

///|
/// Merges two `AcceptedBox` arrays bounded by `max_probe_boxes`, returning `(merged, overflow)`.
fn append_accepted_boxes(
  a : Array[AcceptedBox],
  b : Array[AcceptedBox],
) -> (Array[AcceptedBox], Bool) {
  let out = copy_accepted_boxes(a)
  let mut overflow = false
  for item in b {
    if push_bounded_accepted(out, item) {
      overflow = true
    }
  }
  (out, overflow)
}

///|
/// Returns a copy of `entries` with `explicit_dst` promoted to `true`.
fn mark_accepted_explicit(entries : Array[AcceptedBox]) -> Array[AcceptedBox] {
  let out : Array[AcceptedBox] = []
  for e in entries {
    out.push({ box: e.box, explicit_dst: true, spans: copy_spans(e.spans), })
  }
  out
}

///|
/// Returns `true` if any `AcceptedBox` in `entries` has `explicit_dst == true`.
fn has_explicit_accepted(entries : Array[AcceptedBox]) -> Bool {
  for e in entries {
    if e.explicit_dst {
      return true
    }
  }
  false
}

///|
/// Returns `true` if any `ProbeBox` in `boxes` carries non-empty interface constraints.
fn has_conditional_iface_boxes(boxes : Array[ProbeBox]) -> Bool {
  for b in boxes {
    if !b.ifaces.is_empty() {
      return true
    }
  }
  false
}

///|
/// Returns `true` if any `AcceptedBox` in `entries` carries non-empty interface constraints.
fn has_conditional_iface_accepted(entries : Array[AcceptedBox]) -> Bool {
  for e in entries {
    if !e.box.ifaces.is_empty() {
      return true
    }
  }
  false
}

///|
/// Extracts the underlying `ProbeBox` array from `entries`.
fn accepted_to_boxes(entries : Array[AcceptedBox]) -> Array[ProbeBox] {
  let out : Array[ProbeBox] = []
  for e in entries {
    out.push(e.box)
  }
  out
}

///|
/// Collects all unique source spans referenced across `entries`.
fn collect_accepted_spans(entries : Array[AcceptedBox]) -> Array[SourceSpan] {
  let out : Array[SourceSpan] = []
  for e in entries {
    for sp in e.spans {
      push_unique_span(out, sp)
    }
  }
  out
}

///|
/// Filters `boxes` to only interface-free (`ifaces.is_empty()`) unconditional boxes.
fn filter_unconditional_boxes(boxes : Array[ProbeBox]) -> Array[ProbeBox] {
  let out : Array[ProbeBox] = []
  for b in boxes {
    if b.ifaces.is_empty() {
      out.push(b)
    }
  }
  out
}

///|
/// Filters `boxes` to only interface-constrained (`!ifaces.is_empty()`) boxes.
fn filter_conditional_boxes(boxes : Array[ProbeBox]) -> Array[ProbeBox] {
  let out : Array[ProbeBox] = []
  for b in boxes {
    if !b.ifaces.is_empty() {
      out.push(b)
    }
  }
  out
}

///|
/// Filters `entries` to only interface-free (`box.ifaces.is_empty()`) unconditional entries.
fn filter_unconditional_accepted(
  entries : Array[AcceptedBox],
) -> Array[AcceptedBox] {
  let out : Array[AcceptedBox] = []
  for e in entries {
    if e.box.ifaces.is_empty() {
      out.push(e)
    }
  }
  out
}

///|
/// Formats all distinct interface constraints appearing across `boxes`.
fn collect_box_iface_labels(boxes : Array[ProbeBox]) -> Array[String] {
  let mut out : Array[String] = []
  for b in boxes {
    out = merge_sorted_strings(out, format_iface_constraint_list(b.ifaces))
  }
  out
}

///|
/// Intersects the L3/L4 coordinates `(src_ip, dst_ip, src_port)` of two `ProbeBox`es.
fn intersect_probe_box_l3l4(
  a : ProbeBox,
  b : ProbeBox,
) -> (IpRange, IpRange, PortSet)? {
  match a.src_ip.intersect(b.src_ip) {
    None => None
    Some(si) =>
      match a.dst_ip.intersect(b.dst_ip) {
        None => None
        Some(di) =>
          match a.src_port.intersect(b.src_port) {
            None => None
            Some(sp) => Some((si, di, sp))
          }
      }
  }
}

///|
/// Performs one sound DNF consensus/resolution step on two canonical interface conjunctions
/// `a` and `b` (P1-2): when `a` has positive `pat1` and `b` has negated `!pat2` (or vice versa)
/// on the same direction with `iface_pattern_covers(pat1, pat2)` — proving `pat1 ∨ !pat2 = true`
/// — returns `merge_iface_constraints(a \ {ca}, b \ {cb})`.
/// Narrow non-exhaustive pairs like `-i eth0` vs `! -i eth+` fail `iface_pattern_covers` and
/// return `None`.
fn resolve_iface_constraints(
  a : Array[IfaceConstraint],
  b : Array[IfaceConstraint],
) -> Array[IfaceConstraint]? {
  for i in 0..<a.length() {
    let ca = a[i]
    for j in 0..<b.length() {
      let cb = b[j]
      if ca.is_out != cb.is_out || ca.negated == cb.negated {
        continue
      }
      let pos = if !ca.negated { ca } else { cb }
      let neg = if ca.negated { ca } else { cb }
      if !iface_pattern_covers(pos.name, neg.name) {
        continue
      }
      let a_rest : Array[IfaceConstraint] = []
      for k in 0..<a.length() {
        if k != i {
          a_rest.push(a[k])
        }
      }
      let b_rest : Array[IfaceConstraint] = []
      for k in 0..<b.length() {
        if k != j {
          b_rest.push(b[k])
        }
      }
      if merge_iface_constraints(a_rest, b_rest) is Some(resolvent) {
        return Some(resolvent)
      }
    }
  }
  None
}

///|
/// Collapses complementary exact interface-constrained `ProbeBox`es on overlapping L3/L4 regions
/// using sound DNF interface resolution (P1-2). Strictly bounded in iterations and box count.
fn collapse_complementary_iface_boxes(
  boxes : Array[ProbeBox],
) -> Array[ProbeBox] {
  if boxes.length() <= 1 {
    return copy_probe_boxes(boxes)
  }
  let mut work = copy_probe_boxes(boxes)
  let max_iters = 64
  let max_work = max_probe_boxes * 2
  for _ in 0..<max_iters {
    let mut changed = false
    let n = work.length()
    for i in 0..<n {
      if work[i].ifaces.is_empty() {
        continue
      }
      for j in (i + 1)..<n {
        if work[j].ifaces.is_empty() {
          continue
        }
        if intersect_probe_box_l3l4(work[i], work[j]) is Some((si, di, sp)) {
          if resolve_iface_constraints(work[i].ifaces, work[j].ifaces)
            is Some(res_ifaces) {
            let resolved : ProbeBox = {
              src_ip: si,
              dst_ip: di,
              src_port: sp,
              ifaces: res_ifaces,
            }
            if !box_covered_by_any(resolved, work) {
              let next : Array[ProbeBox] = []
              for w in work {
                if !box_covered_by_any(w, [resolved]) {
                  next.push(w)
                }
              }
              if next.length() < max_work {
                next.push(resolved)
                work = next
                changed = true
                break
              }
            }
          }
        }
      }
      if changed {
        break
      }
    }
    if !changed {
      break
    }
  }
  work
}

///|
/// Returns `true` if `target` is covered by an `AcceptedBox` in `coverers` with equal or
/// stronger `explicit_dst` provenance.
fn accepted_covered_by_any(
  target : AcceptedBox,
  coverers : Array[AcceptedBox],
) -> Bool {
  for c in coverers {
    if (!target.explicit_dst || c.explicit_dst) &&
      c.box.src_ip.contains(target.box.src_ip) &&
      c.box.dst_ip.contains(target.box.dst_ip) &&
      c.box.src_port.contains(target.box.src_port) &&
      ifaces_entail_all(target.box.ifaces, c.box.ifaces) {
      return true
    }
  }
  false
}

///|
/// Collapses complementary exact interface-constrained `AcceptedBox`es on overlapping L3/L4
/// regions, merging contributing rule spans and preserving `explicit_dst` conservatively (P1-2).
fn collapse_accepted_boxes(entries : Array[AcceptedBox]) -> Array[AcceptedBox] {
  if entries.length() <= 1 {
    return copy_accepted_boxes(entries)
  }
  let mut work = copy_accepted_boxes(entries)
  let max_iters = 64
  let max_work = max_probe_boxes * 2
  for _ in 0..<max_iters {
    let mut changed = false
    let n = work.length()
    for i in 0..<n {
      if work[i].box.ifaces.is_empty() {
        continue
      }
      for j in (i + 1)..<n {
        if work[j].box.ifaces.is_empty() {
          continue
        }
        if intersect_probe_box_l3l4(work[i].box, work[j].box)
          is Some((si, di, sp)) {
          if resolve_iface_constraints(work[i].box.ifaces, work[j].box.ifaces)
            is Some(res_ifaces) {
            let merged_spans = copy_spans(work[i].spans)
            for sp_item in work[j].spans {
              push_unique_span(merged_spans, sp_item)
            }
            let resolved : AcceptedBox = {
              box: { src_ip: si, dst_ip: di, src_port: sp, ifaces: res_ifaces, },
              explicit_dst: work[i].explicit_dst && work[j].explicit_dst,
              spans: merged_spans,
            }
            if !accepted_covered_by_any(resolved, work) {
              let next : Array[AcceptedBox] = []
              for w in work {
                if !accepted_covered_by_any(w, [resolved]) {
                  next.push(w)
                }
              }
              if next.length() < max_work {
                next.push(resolved)
                work = next
                changed = true
                break
              }
            }
          }
        }
      }
      if changed {
        break
      }
    }
    if !changed {
      break
    }
  }
  work
}

///|
/// Creates an empty IP-dimension-indexed `ExactRuleIndex` (P2-1).
fn new_exact_rule_index() -> ExactRuleIndex {
  {
    src_v4_trie: Ipv4Trie::new(),
    src_v6_trie: Ipv6Trie::new(),
    src_v4_non_cidr: [],
    src_v6_non_cidr: [],
    src_v4_all: [],
    src_v6_all: [],
    dst_v4_trie: Ipv4Trie::new(),
    dst_v6_trie: Ipv6Trie::new(),
    dst_v4_non_cidr: [],
    dst_v6_non_cidr: [],
    dst_v4_all: [],
    dst_v6_all: [],
  }
}

///|
/// Keep the existing indexes for small or heterogeneous chains. If a primary
/// key is constant (apart from wildcards), count disjoint neighbours on the
/// other axis. This is a cost heuristic only: queries still use exact sets.
fn FlowEvalBudget::candidate_axes(
  self : FlowEvalBudget,
  rules : Array[Rule],
) -> CandidateAxes {
  if !self.adaptive || rules.length() < 64 {
    return default_axes
  }
  let mut common_ports : PortSet? = None
  let mut common_src : IpRange? = None
  let mut consider_ports = true
  let mut consider_ip = true
  let mut port_splits = 0
  let mut ip_splits = 0
  for i, rule in rules {
    let m = rule.match_space
    if consider_ports {
      if !m.dst_port.is_any() {
        if common_ports is Some(ports) {
          if ports != m.dst_port {
            consider_ports = false
          }
        } else {
          common_ports = Some(m.dst_port)
        }
      }
      if i > 0 {
        let prev = rules[i - 1].match_space
        // Credit a source-port split only when the original IP index groups
        // this pair together. Wide ranges can replicate an IP trie many times.
        if m.src_ip == prev.src_ip &&
          (!m.src_ip.is_any() || m.dst_ip == prev.dst_ip) &&
          !m.src_port.overlaps(prev.src_port) {
          port_splits += 1
        }
      }
    }
    if consider_ip && !m.src_ip.is_any() {
      if common_src is Some(src) {
        if src != m.src_ip {
          consider_ip = false
        }
      } else {
        common_src = Some(m.src_ip)
      }
      if i > 0 && !m.dst_ip.overlaps(rules[i - 1].match_space.dst_ip) {
        ip_splits += 1
      }
    }
    if !consider_ports && !consider_ip {
      return default_axes
    }
  }
  let source_ports = consider_ports && port_splits > rules.length() / 2
  let destination_ip = consider_ip && ip_splits > rules.length() / 2
  if source_ports || destination_ip {
    self.switched_axes = true
  }
  { source_ports, destination_ip, }
}

///|
/// Read the canonical ranges in place. Never mutate or expose the backing array.
fn RuleCandidateIndex::ports(self : RuleCandidateIndex, rule : Rule) -> PortSet {
  if self.axes.source_ports {
    rule.match_space.src_port
  } else {
    rule.match_space.dst_port
  }
}

///|
/// Creates an empty candidate index.
fn new_rule_candidate_index(
  axes~ : CandidateAxes = default_axes,
) -> RuleCandidateIndex {
  { axes, by_proto: Map([]), }
}

///|
/// Creates an empty pair of polarity-separated overlap indexes.
fn new_overlap_rule_index(axes : CandidateAxes) -> OverlapRuleIndex {
  {
    allow: new_rule_candidate_index(axes~),
    deny: new_rule_candidate_index(axes~),
  }
}

///|
/// Maps `Protocol` to a compact deterministic integer bucket tag (`0` for `Any`).
fn proto_bucket_tag(proto : Protocol) -> Int32 {
  match proto {
    Any => 0
    Tcp => 1
    Udp => 2
    Icmp => 3
    Icmpv6 => 4
    Other(n) => 100 + n
  }
}

///|
fn new_port_candidate_index(start : Int32, end : Int32) -> PortCandidateIndex {
  { start, end, rules: None, left: None, right: None, }
}

///|
/// Queries search both IP tries. Only index constrained destinations in the
/// destination trie, since a wildcard destination query skips it for coverage.
fn insert_into_exact_index(
  idx : ExactRuleIndex,
  rule : Rule,
  rule_idx : Int32,
  prefer_dst : Bool,
) -> Unit {
  if (prefer_dst || rule.match_space.src_ip.is_any()) &&
    !rule.match_space.dst_ip.is_any() {
    match cache_src_cidr(rule.match_space.dst_ip) {
      V4Cidr(cidr) => {
        idx.dst_v4_all.push(rule_idx)
        idx.dst_v4_trie.insert(cidr, rule_idx)
      }
      V4NonCidr => {
        idx.dst_v4_all.push(rule_idx)
        idx.dst_v4_non_cidr.push(rule_idx)
      }
      V6Cidr(cidr) => {
        idx.dst_v6_all.push(rule_idx)
        idx.dst_v6_trie.insert(cidr, rule_idx)
      }
      V6NonCidr => {
        idx.dst_v6_all.push(rule_idx)
        idx.dst_v6_non_cidr.push(rule_idx)
      }
    }
  } else {
    match cache_src_cidr(rule.match_space.src_ip) {
      V4Cidr(cidr) => {
        idx.src_v4_all.push(rule_idx)
        idx.src_v4_trie.insert(cidr, rule_idx)
      }
      V4NonCidr => {
        idx.src_v4_all.push(rule_idx)
        idx.src_v4_non_cidr.push(rule_idx)
      }
      V6Cidr(cidr) => {
        idx.src_v6_all.push(rule_idx)
        idx.src_v6_trie.insert(cidr, rule_idx)
      }
      V6NonCidr => {
        idx.src_v6_all.push(rule_idx)
        idx.src_v6_non_cidr.push(rule_idx)
      }
    }
  }
}

///|
/// Inserts a live exact rule into the segments covered by its port set.
fn insert_rule_into_candidate_index(
  index : RuleCandidateIndex,
  rule : Rule,
  rule_idx : Int32,
) -> Unit {
  let tag = proto_bucket_tag(rule.match_space.proto)
  let root = match index.by_proto.get(tag) {
    Some(root) => root
    None => {
      let all_ports = PortRange::any()
      let root = new_port_candidate_index(all_ports.start, all_ports.end)
      index.by_proto[tag] = root
      root
    }
  }
  for range in index.ports(rule).ranges {
    insert_port_range(root, range, rule, rule_idx, index.axes.destination_ip)
  }
}

///|
fn insert_port_range(
  node : PortCandidateIndex,
  range : PortRange,
  rule : Rule,
  rule_idx : Int32,
  prefer_dst : Bool,
) -> Unit {
  if range.start <= node.start && range.end >= node.end {
    let rules = match node.rules {
      Some(rules) => rules
      None => {
        let rules = new_exact_rule_index()
        node.rules = Some(rules)
        rules
      }
    }
    insert_into_exact_index(rules, rule, rule_idx, prefer_dst)
    return
  }
  let mid = (node.start + node.end) / 2
  if range.start <= mid {
    let child = match node.left {
      Some(child) => child
      None => {
        let child = new_port_candidate_index(node.start, mid)
        node.left = Some(child)
        child
      }
    }
    insert_port_range(child, range, rule, rule_idx, prefer_dst)
  }
  if range.end > mid {
    let child = match node.right {
      Some(child) => child
      None => {
        let child = new_port_candidate_index(mid + 1, node.end)
        node.right = Some(child)
        child
      }
    }
    insert_port_range(child, range, rule, rule_idx, prefer_dst)
  }
}

///|
fn visit_overlapping_port_buckets(
  node : PortCandidateIndex,
  query : PortRange,
  visit : (ExactRuleIndex) -> Unit,
) -> Unit {
  if query.end < node.start || query.start > node.end {
    return
  }
  if node.rules is Some(rules) {
    visit(rules)
  }
  if node.left is Some(left) {
    visit_overlapping_port_buckets(left, query, visit)
  }
  if node.right is Some(right) {
    visit_overlapping_port_buckets(right, query, visit)
  }
}

///|
/// Appends all covering candidate rule indices from `idx` for `(src_cidr, dst_cidr)` into `out`.
fn collect_cover_from_exact_index(
  idx : ExactRuleIndex,
  src_cidr : CachedSrcCidr,
  dst_cidr : CachedSrcCidr,
  dst_is_any : Bool,
  out : Array[Int32],
) -> Unit {
  match src_cidr {
    V4Cidr(cidr) => {
      for r in idx.src_v4_trie.covering_prefixes(cidr) {
        out.push(r)
      }
      for r in idx.src_v4_non_cidr {
        out.push(r)
      }
    }
    V4NonCidr =>
      for r in idx.src_v4_all {
        out.push(r)
      }
    V6Cidr(cidr) => {
      for r in idx.src_v6_trie.covering_prefixes(cidr) {
        out.push(r)
      }
      for r in idx.src_v6_non_cidr {
        out.push(r)
      }
    }
    V6NonCidr =>
      for r in idx.src_v6_all {
        out.push(r)
      }
  }
  // Rules stored in `dst_*` have `!prev.dst_ip.is_any()`, so they can never cover `dst_is_any`.
  if !dst_is_any {
    match dst_cidr {
      V4Cidr(cidr) => {
        for r in idx.dst_v4_trie.covering_prefixes(cidr) {
          out.push(r)
        }
        for r in idx.dst_v4_non_cidr {
          out.push(r)
        }
      }
      V4NonCidr =>
        for r in idx.dst_v4_all {
          out.push(r)
        }
      V6Cidr(cidr) => {
        for r in idx.dst_v6_trie.covering_prefixes(cidr) {
          out.push(r)
        }
        for r in idx.dst_v6_non_cidr {
          out.push(r)
        }
      }
      V6NonCidr =>
        for r in idx.dst_v6_all {
          out.push(r)
        }
    }
  }
}

///|
/// Adds overlapping IP candidates, counting each rule once across port segments.
fn collect_overlap_from_exact_index(
  idx : ExactRuleIndex,
  src_cidr : CachedSrcCidr,
  dst_cidr : CachedSrcCidr,
  out : Map[Int32, Unit],
) -> Unit {
  match src_cidr {
    V4Cidr(cidr) => {
      for r in idx.src_v4_trie.covering_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.src_v4_trie.covered_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.src_v4_non_cidr {
        out[r] = ()
      }
    }
    V4NonCidr =>
      for r in idx.src_v4_all {
        out[r] = ()
      }
    V6Cidr(cidr) => {
      for r in idx.src_v6_trie.covering_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.src_v6_trie.covered_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.src_v6_non_cidr {
        out[r] = ()
      }
    }
    V6NonCidr =>
      for r in idx.src_v6_all {
        out[r] = ()
      }
  }
  match dst_cidr {
    V4Cidr(cidr) => {
      for r in idx.dst_v4_trie.covering_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.dst_v4_trie.covered_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.dst_v4_non_cidr {
        out[r] = ()
      }
    }
    V4NonCidr =>
      for r in idx.dst_v4_all {
        out[r] = ()
      }
    V6Cidr(cidr) => {
      for r in idx.dst_v6_trie.covering_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.dst_v6_trie.covered_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.dst_v6_non_cidr {
        out[r] = ()
      }
    }
    V6NonCidr =>
      for r in idx.dst_v6_all {
        out[r] = ()
      }
  }
}

///|
/// Collect on one port axis, then check the other before full containment.
fn collect_cover_candidates_from_index(
  index : RuleCandidateIndex,
  cur : Rule,
  rules : Array[Rule],
  budget : FlowEvalBudget,
) -> Array[Int32] {
  let raw : Array[Int32] = []
  let src_cidr = cache_src_cidr(cur.match_space.src_ip)
  let dst_cidr = cache_src_cidr(cur.match_space.dst_ip)
  let dst_is_any = cur.match_space.dst_ip.is_any()
  let cur_tag = proto_bucket_tag(cur.match_space.proto)
  // A candidate that covers the complete port set must contain its first port.
  let first = index.ports(cur).ranges[0].start
  let query : PortRange = { start: first, end: first, }
  let collect = fn(bucket) {
    collect_cover_from_exact_index(bucket, src_cidr, dst_cidr, dst_is_any, raw)
  }
  if index.by_proto.get(0) is Some(root) {
    visit_overlapping_port_buckets(root, query, collect)
  }
  if cur_tag != 0 && index.by_proto.get(cur_tag) is Some(root) {
    visit_overlapping_port_buckets(root, query, collect)
  }
  budget.occlusion_candidate_visits = saturating_add_counter(
    budget.occlusion_candidate_visits,
    raw.length(),
  )
  let out : Array[Int32] = []
  for i in raw {
    if rules[i].match_space.src_port.contains(cur.match_space.src_port) &&
      (
        !index.axes.source_ports ||
        rules[i].match_space.dst_port.contains(cur.match_space.dst_port)
      ) {
      out.push(i)
    }
  }
  out
}

///|
/// Collects only protocol-, destination-port-, and IP-compatible earlier terminal verdict rules
/// that could possibly overlap `cur` for `FW003` (P2-1). `index` holds only the opposite
/// verdict polarity, so a chain of same-action rules performs no candidate traversal.
fn collect_overlap_candidates_from_index(
  index : RuleCandidateIndex,
  cur : Rule,
) -> Array[Int32] {
  let out : Map[Int32, Unit] = Map([])
  let src_cidr = cache_src_cidr(cur.match_space.src_ip)
  let dst_cidr = cache_src_cidr(cur.match_space.dst_ip)
  let cur_tag = proto_bucket_tag(cur.match_space.proto)
  let ranges = index.ports(cur).ranges
  let collect = fn(bucket) {
    collect_overlap_from_exact_index(bucket, src_cidr, dst_cidr, out)
  }
  let visit = fn(root) {
    for range in ranges {
      visit_overlapping_port_buckets(root, range, collect)
    }
  }
  if cur_tag == 0 {
    for _, root in index.by_proto {
      visit(root)
    }
  } else {
    if index.by_proto.get(0) is Some(root) {
      visit(root)
    }
    if index.by_proto.get(cur_tag) is Some(root) {
      visit(root)
    }
  }
  out.keys().collect()
}

///|
/// Precomputes context-independent static rule occlusion (`earliest_cover[j]`) ONCE for `chain`
/// using the protocol/port/IP candidate index; records raw candidate visits and exact
/// comparisons in `budget` (P2-1).
fn compute_chain_occlusion(
  chain : Chain,
  budget : FlowEvalBudget,
) -> Array[Int32?] {
  let rules = chain.rules
  let result : Array[Int32?] = []
  let index = new_rule_candidate_index(axes=budget.candidate_axes(rules))
  for j in 0..<rules.length() {
    let cur = rules[j]
    let mut earliest_cover : Int32? = None
    if !has_tuple_negation(cur) {
      let candidates = collect_cover_candidates_from_index(
        index, cur, rules, budget,
      )
      for i in candidates {
        budget.occlusion_comparisons = saturating_add_counter(
          budget.occlusion_comparisons,
          1,
        )
        if rules[i].covers_match(cur) {
          match earliest_cover {
            None => earliest_cover = Some(i)
            Some(best) => if i < best { earliest_cover = Some(i) }
          }
        }
      }
    }
    result.push(earliest_cover)
    if earliest_cover is None &&
      cur.action.terminates_current_chain() &&
      cur.is_exact_match_space() {
      insert_rule_into_candidate_index(index, cur, j)
    }
  }
  result
}

///|
/// Precomputes context-independent rule occlusion once for every chain in `table` (P2-1).
fn compute_table_occlusion(
  table : Table,
  budget : FlowEvalBudget,
) -> Array[Array[Int32?]] {
  let out : Array[Array[Int32?]] = []
  for chain in table.chains {
    out.push(compute_chain_occlusion(chain, budget))
  }
  out
}
