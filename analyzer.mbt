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
/// Runs the full M3 static analysis pipeline (`FW001`–`FW008`) on a parsed `PolicyFile`:
/// 1. Chain jump/goto topology analysis (`FW004`–`FW006`)
/// 2. Sequential 5-tuple rule conflict, exposure, and unmodeled-extension audit (`FW001`–`FW003`, `FW007`–`FW008`)
pub fn analyze_policy(policy : PolicyFile) -> Array[Diagnostic] {
  let diagnostics = analyze_topology(policy)
  let rule_diags = analyze_rules(policy)
  for d in rule_diags {
    diagnostics.push(d)
  }
  diagnostics
}

///|
/// Runs sequential 5-tuple rule analysis (`FW001`–`FW003`, `FW007`–`FW008`) across all tables and chains,
/// sharing topology-level inbound reachability so orphan chains and `OUTPUT`-only helper chains
/// never trigger false-positive inbound exposure warnings.
pub fn analyze_rules(policy : PolicyFile) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  for table in policy.tables {
    let inbound_reachable = inbound_reachable_chains(table)
    for chain in table.chains {
      let check_exposure = inbound_reachable.contains(chain.name)
      let chain_diags = analyze_chain_rules_internal(
        table.name,
        chain,
        check_exposure,
      )
      for d in chain_diags {
        diagnostics.push(d)
      }
    }
  }
  diagnostics
}

///|
/// Analyzes a single chain's ordered rules top-to-bottom using path-compressed Radix Tries
/// (`Ipv4Trie` / `Ipv6Trie`) to accelerate source-CIDR covering/overlapping candidate lookup.
///
/// Diagnostics emitted:
/// - `FW001` (Error): Shadowed rule completely occluded by an earlier exact chain-terminating rule
///   (`ACCEPT`, `DROP`, `REJECT`, `RETURN`, or `GOTO`) with a different action.
/// - `FW002` (Warning): Redundant rule completely covered by an earlier exact chain-terminating rule
///   with the same action.
/// - `FW003` (Warning): Conflicting partial overlap between two exact allow/deny verdict rules.
/// - `FW007` (Warning): Worldwide (`0.0.0.0/0` or `::/0`) `ACCEPT` exposure of unblocked sensitive ports.
/// - `FW008` (Info): Worldwide `ACCEPT` touching unblocked sensitive ports (or with unknown effective
///   destination port scope) gated by unmodeled extensions.
pub fn analyze_chain_rules(
  table_name : String,
  chain : Chain,
) -> Array[Diagnostic] {
  let check_exposure = is_standalone_inbound_exposure_chain(
    table_name,
    chain.name,
  )
  analyze_chain_rules_internal(table_name, chain, check_exposure)
}

///|
/// Internal chain analyzer parameterized by whether `chain` is reachable from inbound/forwarded hooks.
fn analyze_chain_rules_internal(
  table_name : String,
  chain : Chain,
  check_exposure : Bool,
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
    // Any earlier exact `ACCEPT`/`DROP`/`REJECT`/`RETURN`/`GOTO` permanently exits this chain,
    // occluding any subsequent rule (including `ACCEPT`/`DROP`/`RETURN`/`GOTO`/`JUMP`/`LOG`/`COUNT`)
    // whose positive match model is contained and has no 5-tuple negations.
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
    // 3. Check worldwide exposure of unblocked high-risk sensitive ports (FW007 / FW008).
    if check_exposure {
      check_sensitive_port_exposure(
        table_name,
        chain.name,
        cur,
        rules,
        cover_candidates,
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
/// Fallback inbound-exposure chain predicate when `analyze_chain_rules` is called standalone
/// without a parent `Table`. Table-aware calls (`analyze_rules`/`analyze_policy`) use
/// `inbound_reachable_chains(table)` instead.
fn is_standalone_inbound_exposure_chain(
  table_name : String,
  chain_name : String,
) -> Bool {
  let table_ok = table_name == "filter" || table_name == "security"
  let chain_ok = chain_name != "OUTPUT" && chain_name != "POSTROUTING"
  table_ok && chain_ok
}

///|
/// Returns `true` if the rule is scoped strictly to the host loopback interface (`-i lo`).
fn is_loopback_input(rule : Rule) -> Bool {
  rule.in_iface == Some("lo") && !rule.negate_in_iface
}

///|
/// Checks a single live inbound-reachable `ACCEPT` rule for worldwide (`0.0.0.0/0` or `::/0`)
/// exposure of high-risk management/database ports (`FW007` Warning), filtering out any port
/// already completely intercepted by earlier live exact chain-terminating rules, and emits
/// `FW008` (Info) when unmodeled extensions gate exposure or leave effective port scope unknown.
fn check_sensitive_port_exposure(
  table_name : String,
  chain_name : String,
  rule : Rule,
  rules : Array[Rule],
  cover_candidates : Array[Int32],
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
  if rule.has_unmodeled_match && !rule.has_explicit_dst_port {
    let conds_str = format_unmodeled_conditions(rule)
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
    return
  }
  let exposed = collect_unblocked_sensitive_ports(rule, rules, cover_candidates)
  if exposed.is_empty() {
    return
  }
  let ports_str = join_comma(exposed)
  if rule.has_unmodeled_match {
    let conds_str = format_unmodeled_conditions(rule)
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
  } else {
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
}

///|
/// Intersects high-risk sensitive ports against `rule.dst_ports` (`PortSet`) and filters out
/// ports already completely occluded by earlier live exact chain-terminating rules.
fn collect_unblocked_sensitive_ports(
  rule : Rule,
  rules : Array[Rule],
  cover_candidates : Array[Int32],
) -> Array[String] {
  let sensitive_ports : Array[SensitivePort] = [
    { port: 22, service: "SSH", tcp_only: true, },
    { port: 2375, service: "Docker", tcp_only: true, },
    { port: 3306, service: "MySQL", tcp_only: true, },
    { port: 3389, service: "RDP", tcp_only: false, },
    { port: 5432, service: "PostgreSQL", tcp_only: true, },
    { port: 6379, service: "Redis", tcp_only: true, },
    { port: 27017, service: "MongoDB", tcp_only: true, },
  ]
  let exposed : Array[String] = []
  let proto = rule.match_space.proto
  let can_check_prior = !has_tuple_negation(rule)
  for sp in sensitive_ports {
    let proto_matches = !sp.tcp_only || proto == Tcp || proto == Any
    if !proto_matches || !rule.match_space.dst_port.contains_port(sp.port) {
      continue
    }
    let already_occluded = if !can_check_prior {
      false
    } else {
      match proto {
        Tcp =>
          is_port_subspace_covered(rule, Tcp, sp.port, rules, cover_candidates)
        Udp =>
          is_port_subspace_covered(rule, Udp, sp.port, rules, cover_candidates)
        Any =>
          if sp.tcp_only {
            is_port_subspace_covered(
              rule,
              Tcp,
              sp.port,
              rules,
              cover_candidates,
            )
          } else {
            is_port_subspace_covered(
              rule,
              Tcp,
              sp.port,
              rules,
              cover_candidates,
            ) &&
            is_port_subspace_covered(
              rule,
              Udp,
              sp.port,
              rules,
              cover_candidates,
            )
          }
        _ => false
      }
    }
    if !already_occluded {
      exposed.push("\{sp.port}/\{sp.service}")
    }
  }
  exposed
}

///|
/// Returns `true` if an earlier live exact chain-terminating rule in `cover_candidates`
/// completely covers `(rule.src_ip, rule.dst_ip, target_proto, rule.src_ports, port)`,
/// meaning `rule` can never accept any packet targeting that sensitive port on `target_proto`.
fn is_port_subspace_covered(
  rule : Rule,
  target_proto : Protocol,
  port : Int32,
  rules : Array[Rule],
  cover_candidates : Array[Int32],
) -> Bool {
  for i in cover_candidates {
    let prev = rules[i]
    if prev.match_space.src_ip.contains(rule.match_space.src_ip) &&
      prev.match_space.dst_ip.contains(rule.match_space.dst_ip) &&
      prev.match_space.proto.contains(target_proto) &&
      prev.match_space.src_port.contains(rule.match_space.src_port) &&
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
/// Formats the complete, deduplicated, order-independent list of unmodeled modules,
/// connection-tracking state flags, and unmodeled option flags for `FW008` review.
fn format_unmodeled_conditions(rule : Rule) -> String {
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
  join_comma(combined)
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
    V4NonCidr => copy_indices(v4_all_live)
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
    V6NonCidr => copy_indices(v6_all_live)
  }
}

///|
/// Copies an `Array[Int32]` so in-place sorting never mutates `v4_all_live`/`v6_all_live`.
fn copy_indices(xs : Array[Int32]) -> Array[Int32] {
  let out : Array[Int32] = []
  for x in xs {
    out.push(x)
  }
  out
}
