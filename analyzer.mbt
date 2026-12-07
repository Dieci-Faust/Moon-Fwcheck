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
  caller_conditions : Array[String]
  blocked_tcp_ports : Array[Int32]
  blocked_udp_ports : Array[Int32]
}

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
  let contexts_per_chain = compute_inbound_contexts(table)
  for i in 0..<table.chains.length() {
    let chain = table.chains[i]
    let chain_diags = analyze_chain_rules_internal(
      table.name,
      table.is_ipv6,
      chain,
      contexts_per_chain[i],
    )
    for d in chain_diags {
      diagnostics.push(d)
    }
  }
  diagnostics
}

///|
/// Analyzes a single chain's ordered rules top-to-bottom using path-compressed Radix Tries
/// (`Ipv4Trie` / `Ipv6Trie`) to accelerate source-CIDR covering/overlapping candidate lookup.
///
/// Consistency guarantee: when called standalone without a parent `Table`, only active
/// built-in inbound entry hooks (`INPUT`/`FORWARD` in `filter`/`security`) receive a root
/// worldwide inbound context (giving identical results to `analyze_table_rules`/`analyze_rules`);
/// custom chains require table-level caller context via `analyze_table_rules`/`analyze_rules`.
pub fn analyze_chain_rules(
  table_name : String,
  chain : Chain,
) -> Array[Diagnostic] {
  let is_ipv6 = if chain.rules.is_empty() {
    false
  } else {
    chain.rules[0].match_space.src_ip.is_v6()
  }
  let inbound_contexts : Array[InboundContext] = if is_inbound_entry_hook(
      table_name, chain,
    ) {
    [root_inbound_context(is_ipv6)]
  } else {
    []
  }
  analyze_chain_rules_internal(table_name, is_ipv6, chain, inbound_contexts)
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
    caller_conditions: [],
    blocked_tcp_ports: [],
    blocked_udp_ports: [],
  }
}

///|
/// Propagates satisfiable worldwide inbound call contexts from `INPUT`/`FORWARD` hooks
/// along live (non-shadowed) `Jump`/`Goto` edges within `table`.
fn compute_inbound_contexts(table : Table) -> Array[Array[InboundContext]] {
  let n = table.chains.length()
  let per_chain : Array[Array[InboundContext]] = []
  for _ in 0..<n {
    per_chain.push([])
  }
  if table.name != "filter" && table.name != "security" {
    return per_chain
  }
  let chain_index : Map[String, Int32] = Map([])
  for i in 0..<n {
    chain_index[table.chains[i].name] = i
  }
  let queue : Array[(Int32, InboundContext)] = []
  let root = root_inbound_context(table.is_ipv6)
  for i in 0..<n {
    if is_inbound_entry_hook(table.name, table.chains[i]) {
      per_chain[i].push(root)
      queue.push((i, root))
    }
  }
  let max_contexts_per_chain = 32
  let mut head = 0
  while head < queue.length() {
    let (u_idx, ctx) = queue[head]
    head += 1
    let u_chain = table.chains[u_idx]
    let prior_exact : Array[Rule] = []
    let cur_blocked_tcp = copy_int_array(ctx.blocked_tcp_ports)
    let cur_blocked_udp = copy_int_array(ctx.blocked_udp_ports)
    for rule in u_chain.rules {
      // Skip shadowed/dead rules (including shadowed Jump/Goto edges).
      if is_rule_occluded_by_prior(rule, prior_exact) {
        continue
      }
      match rule.action.target_chain() {
        Some(target) =>
          match chain_index.get(target) {
            Some(v_idx) =>
              match
                narrow_context_by_rule(
                  ctx, rule, cur_blocked_tcp, cur_blocked_udp,
                ) {
                Some(next_ctx) =>
                  if per_chain[v_idx].length() < max_contexts_per_chain &&
                    !contains_context(per_chain[v_idx], next_ctx) {
                    per_chain[v_idx].push(next_ctx)
                    queue.push((v_idx, next_ctx))
                  }
                None => ()
              }
            None => ()
          }
        None => ()
      }
      if rule.action.terminates_current_chain() && rule.is_exact_match_space() {
        prior_exact.push(rule)
        record_blocked_sensitive_ports(
          rule, ctx, cur_blocked_tcp, cur_blocked_udp,
        )
      }
    }
  }
  per_chain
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
/// Records sensitive ports completely intercepted for worldwide traffic by an exact
/// chain-terminating `rule` before downstream jumps in the same chain.
fn record_blocked_sensitive_ports(
  rule : Rule,
  ctx : InboundContext,
  blocked_tcp : Array[Int32],
  blocked_udp : Array[Int32],
) -> Unit {
  if !rule.match_space.src_ip.is_any() ||
    !rule.match_space.dst_ip.contains(ctx.dst_ip) ||
    !rule.match_space.src_port.contains(ctx.src_port) {
    return
  }
  for sp in sensitive_ports_catalog() {
    if rule.match_space.dst_port.contains_port(sp.port) {
      if rule.match_space.proto.contains(Tcp) {
        push_unique_int(blocked_tcp, sp.port)
      }
      if !sp.tcp_only && rule.match_space.proto.contains(Udp) {
        push_unique_int(blocked_udp, sp.port)
      }
    }
  }
}

///|
/// Intersects `ctx` with a caller `Jump`/`Goto` `rule`, returning `None` if the edge
/// cannot carry worldwide (`0.0.0.0/0` / `::/0`) non-loopback port-bearing traffic.
fn narrow_context_by_rule(
  ctx : InboundContext,
  rule : Rule,
  blocked_tcp : Array[Int32],
  blocked_udp : Array[Int32],
) -> InboundContext? {
  if is_loopback_input(rule) || is_established_return_heuristic(rule) {
    return None
  }
  // Source IP must remain worldwide: restricted `-s 10.0.0.0/8` or empty `! -s 0.0.0.0/0`
  // cannot deliver arbitrary public internet traffic into the target chain.
  if rule.negate_src_ip {
    if rule.match_space.src_ip.is_any() {
      return None
    }
  } else if !rule.match_space.src_ip.is_any() {
    return None
  }
  let next_dst_ip = if rule.negate_dst_ip {
    if rule.match_space.dst_ip.is_any() {
      return None
    }
    ctx.dst_ip
  } else {
    match ctx.dst_ip.intersect(rule.match_space.dst_ip) {
      Some(ip) => ip
      None => return None
    }
  }
  let next_proto = if rule.negate_proto {
    if rule.match_space.proto == Any {
      return None
    }
    if ctx.proto == rule.match_space.proto {
      return None
    }
    ctx.proto
  } else {
    match ctx.proto.intersect(rule.match_space.proto) {
      Some(p) => p
      None => return None
    }
  }
  if !next_proto.supports_ports() {
    return None
  }
  let next_src_port = if rule.negate_src_port {
    match subtract_port_set(ctx.src_port, rule.match_space.src_port) {
      Some(ps) => ps
      None => return None
    }
  } else {
    match ctx.src_port.intersect(rule.match_space.src_port) {
      Some(ps) => ps
      None => return None
    }
  }
  let mut next_dst_port = ctx.dst_port
  let mut next_dst_port_unknown = ctx.dst_port_unknown
  if rule.has_unmodeled_match && !rule.has_explicit_dst_port {
    next_dst_port_unknown = true
  } else if rule.negate_dst_port {
    match subtract_port_set(ctx.dst_port, rule.match_space.dst_port) {
      Some(ps) => next_dst_port = ps
      None => return None
    }
  } else {
    match ctx.dst_port.intersect(rule.match_space.dst_port) {
      Some(ps) => next_dst_port = ps
      None => return None
    }
  }
  let next_has_gate = ctx.has_unmodeled_gate || rule.has_unmodeled_match
  let next_conds = merge_sorted_strings(
    ctx.caller_conditions,
    collect_unmodeled_condition_list(rule),
  )
  let next_btcp = copy_int_array(blocked_tcp)
  let next_budp = copy_int_array(blocked_udp)
  next_btcp.sort()
  next_budp.sort()
  Some({
    dst_ip: next_dst_ip,
    proto: next_proto,
    src_port: next_src_port,
    dst_port: next_dst_port,
    dst_port_unknown: next_dst_port_unknown,
    has_unmodeled_gate: next_has_gate,
    caller_conditions: next_conds,
    blocked_tcp_ports: next_btcp,
    blocked_udp_ports: next_budp,
  })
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
/// Internal chain analyzer parameterized by address family and satisfiable inbound call contexts.
fn analyze_chain_rules_internal(
  table_name : String,
  is_ipv6 : Bool,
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
    if !has_tuple_negation(cur) {
      cover_candidates = collect_cover_candidates(
        src_cidr, v4_trie, v6_trie, v4_non_cidr, v6_non_cidr, v4_all_live, v6_all_live,
      )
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
        table_name,
        chain.name,
        cur,
        rules,
        cover_candidates,
        inbound_contexts,
        diagnostics,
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
  // 5. Audit default `ACCEPT` policy on inbound/forwarded entry hooks (P2 #5).
  if is_inbound_entry_hook(table_name, chain) &&
    chain.default_policy == ChainPolicy::Accept {
    let any_src = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
    let any_cidr = if is_ipv6 { "::/0" } else { "0.0.0.0/0" }
    let default_cover = collect_cover_candidates(
      cache_src_cidr(any_src),
      v4_trie,
      v6_trie,
      v4_non_cidr,
      v6_non_cidr,
      v4_all_live,
      v6_all_live,
    )
    let default_exposed : Array[String] = []
    for sp in sensitive_ports_catalog() {
      let tcp_covered = is_subspace_covered_by_rules(
        any_src,
        any_src,
        Tcp,
        PortSet::any(),
        sp.port,
        rules,
        default_cover,
      )
      let fully_covered = if sp.tcp_only {
        tcp_covered
      } else {
        tcp_covered &&
        is_subspace_covered_by_rules(
          any_src,
          any_src,
          Udp,
          PortSet::any(),
          sp.port,
          rules,
          default_cover,
        )
      }
      if !fully_covered {
        default_exposed.push("\{sp.port}/\{sp.service}")
      }
    }
    if !default_exposed.is_empty() {
      let ports_str = join_comma(default_exposed)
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
  }
  diagnostics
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
/// Returns `true` if the rule is scoped strictly to the host loopback interface (`-i lo`).
fn is_loopback_input(rule : Rule) -> Bool {
  rule.in_iface == Some("lo") && !rule.negate_in_iface
}

///|
/// Evaluates a live `ACCEPT` rule under all satisfiable `inbound_contexts` reaching its chain.
/// Emits at most one diagnostic (`FW007` Warning or `FW008` Info) guaranteed to correspond
/// to an actual inbound call path whose caller conditions and unblocked port set permit exposure.
fn check_sensitive_port_exposure(
  table_name : String,
  chain_name : String,
  rule : Rule,
  rules : Array[Rule],
  cover_candidates : Array[Int32],
  inbound_contexts : Array[InboundContext],
  diagnostics : Array[Diagnostic],
) -> Unit {
  if rule.action != Accept {
    return
  }
  if !rule.match_space.src_ip.is_any() ||
    rule.negate_src_ip ||
    rule.negate_proto ||
    rule.negate_dst_port ||
    is_established_return_heuristic(rule) ||
    is_loopback_input(rule) ||
    !rule.match_space.proto.supports_ports() {
    return
  }
  let any_cidr = if rule.match_space.src_ip.is_v6() {
    "::/0"
  } else {
    "0.0.0.0/0"
  }
  let rule_conds = collect_unmodeled_condition_list(rule)
  let can_check_prior = !has_tuple_negation(rule)
  let rule_unknown_dst = rule.has_unmodeled_match && !rule.has_explicit_dst_port
  let direct_ports : Array[String] = []
  let gated_ports : Array[String] = []
  let mut gated_conds : Array[String] = []
  let mut unknown_scope = false
  let mut unknown_conds : Array[String] = []
  for ctx in inbound_contexts {
    let eff_dst_ip = if rule.negate_dst_ip {
      if rule.match_space.dst_ip.is_any() {
        continue
      }
      ctx.dst_ip
    } else {
      match ctx.dst_ip.intersect(rule.match_space.dst_ip) {
        Some(ip) => ip
        None => continue
      }
    }
    let eff_proto = match ctx.proto.intersect(rule.match_space.proto) {
      Some(p) => p
      None => continue
    }
    if !eff_proto.supports_ports() {
      continue
    }
    let eff_src_port = if rule.negate_src_port {
      match subtract_port_set(ctx.src_port, rule.match_space.src_port) {
        Some(ps) => ps
        None => continue
      }
    } else {
      match ctx.src_port.intersect(rule.match_space.src_port) {
        Some(ps) => ps
        None => continue
      }
    }
    let combined_conds = merge_sorted_strings(ctx.caller_conditions, rule_conds)
    if rule_unknown_dst {
      // Only flag unknown destination-port scope if the caller path itself still permits
      // at least one unblocked sensitive port (or also has unknown port scope).
      let caller_allows_sensitive = ctx.dst_port_unknown ||
        has_unblocked_sensitive_in_portset(
          rule.match_space.src_ip,
          eff_dst_ip,
          eff_proto,
          eff_src_port,
          ctx.dst_port,
          ctx,
          can_check_prior,
          rules,
          cover_candidates,
        )
      if caller_allows_sensitive {
        unknown_scope = true
        unknown_conds = merge_sorted_strings(unknown_conds, combined_conds)
      }
      continue
    }
    let eff_dst_port = match ctx.dst_port.intersect(rule.match_space.dst_port) {
      Some(ps) => ps
      None => continue
    }
    let path_gated = ctx.has_unmodeled_gate || rule.has_unmodeled_match
    for sp in sensitive_ports_catalog() {
      let proto_matches = !sp.tcp_only || eff_proto == Tcp || eff_proto == Any
      if !proto_matches || !eff_dst_port.contains_port(sp.port) {
        continue
      }
      let occluded = is_sensitive_port_occluded_on_path(
        rule.match_space.src_ip,
        eff_dst_ip,
        eff_proto,
        eff_src_port,
        sp,
        ctx,
        can_check_prior,
        rules,
        cover_candidates,
      )
      if !occluded {
        let label = "\{sp.port}/\{sp.service}"
        if path_gated {
          push_unique_string(gated_ports, label)
          gated_conds = merge_sorted_strings(gated_conds, combined_conds)
        } else {
          push_unique_string(direct_ports, label)
        }
      }
    }
  }
  if !direct_ports.is_empty() {
    let ports_str = join_comma(direct_ports)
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
  } else if !gated_ports.is_empty() {
    let ports_str = join_comma(gated_ports)
    let conds_str = join_comma(gated_conds)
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
  } else if unknown_scope {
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
/// Returns `true` if `dst_port` still overlaps at least one sensitive port not already
/// occluded along `ctx` or by earlier live exact chain-terminating rules.
fn has_unblocked_sensitive_in_portset(
  src_ip : IpRange,
  dst_ip : IpRange,
  proto : Protocol,
  src_port : PortSet,
  dst_port : PortSet,
  ctx : InboundContext,
  can_check_prior : Bool,
  rules : Array[Rule],
  cover_candidates : Array[Int32],
) -> Bool {
  for sp in sensitive_ports_catalog() {
    let proto_matches = !sp.tcp_only || proto == Tcp || proto == Any
    if proto_matches &&
      dst_port.contains_port(sp.port) &&
      !is_sensitive_port_occluded_on_path(
        src_ip, dst_ip, proto, src_port, sp, ctx, can_check_prior, rules, cover_candidates,
      ) {
      return true
    }
  }
  false
}

///|
/// Returns `true` if `sp` is completely occluded either by caller-chain prior blocks in `ctx`
/// or by earlier live exact chain-terminating rules in the current chain.
fn is_sensitive_port_occluded_on_path(
  src_ip : IpRange,
  dst_ip : IpRange,
  eff_proto : Protocol,
  src_port : PortSet,
  sp : SensitivePort,
  ctx : InboundContext,
  can_check_prior : Bool,
  rules : Array[Rule],
  cover_candidates : Array[Int32],
) -> Bool {
  let tcp_blocked = contains_int(ctx.blocked_tcp_ports, sp.port) ||
    (
      can_check_prior &&
      is_subspace_covered_by_rules(
        src_ip,
        dst_ip,
        Tcp,
        src_port,
        sp.port,
        rules,
        cover_candidates,
      )
    )
  let udp_blocked = contains_int(ctx.blocked_udp_ports, sp.port) ||
    (
      can_check_prior &&
      is_subspace_covered_by_rules(
        src_ip,
        dst_ip,
        Udp,
        src_port,
        sp.port,
        rules,
        cover_candidates,
      )
    )
  match eff_proto {
    Tcp => tcp_blocked
    Udp => udp_blocked
    Any => if sp.tcp_only { tcp_blocked } else { tcp_blocked && udp_blocked }
    _ => true
  }
}

///|
/// Returns `true` if any earlier live exact chain-terminating rule in `cover_candidates`
/// completely covers `(src_ip, dst_ip, target_proto, src_port, port)`.
fn is_subspace_covered_by_rules(
  src_ip : IpRange,
  dst_ip : IpRange,
  target_proto : Protocol,
  src_port : PortSet,
  port : Int32,
  rules : Array[Rule],
  cover_candidates : Array[Int32],
) -> Bool {
  for i in cover_candidates {
    let prev = rules[i]
    if prev.match_space.src_ip.contains(src_ip) &&
      prev.match_space.dst_ip.contains(dst_ip) &&
      prev.match_space.proto.contains(target_proto) &&
      prev.match_space.src_port.contains(src_port) &&
      prev.match_space.dst_port.contains_port(port) {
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
    if s.has_prefix("-") {
      push_unique_string(flags, s)
    } else {
      push_unique_string(mods, s)
    }
  }
  for s in b {
    if s.has_prefix("-") {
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
