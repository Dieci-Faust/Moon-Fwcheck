///|
/// High-risk sensitive service port entry used by `FW007` worldwide exposure detection.
priv struct SensitivePort {
  port : Int32
  service : String
  tcp_only : Bool
}

///|
/// Runs the full M3 static analysis pipeline (`FW001`–`FW008`) on a parsed `PolicyFile`:
/// 1. Chain jump topology analysis (`FW004`–`FW006`)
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
/// Runs sequential 5-tuple rule analysis (`FW001`–`FW003`, `FW007`–`FW008`) across all tables and chains.
pub fn analyze_rules(policy : PolicyFile) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  for table in policy.tables {
    for chain in table.chains {
      let chain_diags = analyze_chain_rules(table.name, chain)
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
/// - `FW001` (Error): Shadowed rule completely occluded by an earlier exact rule with a different terminal action.
/// - `FW002` (Warning): Redundant rule completely covered by an earlier exact rule with the same terminal action.
/// - `FW003` (Warning): Conflicting partial overlap between two exact rules with opposite allow/deny verdicts.
/// - `FW007` (Warning): Worldwide (`0.0.0.0/0` or `::/0`) `ACCEPT` exposure of high-risk sensitive ports.
/// - `FW008` (Info): Worldwide `ACCEPT` touching high-risk ports gated by unmodeled extensions (manual review for bypass).
pub fn analyze_chain_rules(
  table_name : String,
  chain : Chain,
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
    if !is_terminal_verdict(cur.action) {
      continue
    }
    // 1. Check full containment by an earlier live exact rule (FW001 shadowing / FW002 redundancy).
    // Soundness: if `prev` is exact (P(prev) == M(prev)) and `cur` has no 5-tuple negations
    // (P(cur) <= M(cur)), then M(prev) >= M(cur) mathematically proves P(prev) >= P(cur).
    let mut is_dead = false
    if !has_tuple_negation(cur) {
      let cover_candidates = collect_cover_candidates(
        cur.match_space.src_ip,
        v4_trie,
        v6_trie,
        v4_non_cidr,
        v6_non_cidr,
        v4_all_live,
        v6_all_live,
      )
      let mut earliest_cover : Int32? = None
      for i in cover_candidates {
        if rules[i].match_space.contains(cur.match_space) {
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
    // 2. Check partial conflicting overlap (FW003) between two live exact rules with opposite verdicts.
    // Both rules must be exact so unmodeled predicates (e.g. -i eth0 vs -i eth1) never cause false positives.
    if cur.is_exact_match_space() {
      let overlap_candidates = collect_overlap_candidates(
        cur.match_space.src_ip,
        v4_trie,
        v6_trie,
        v4_non_cidr,
        v6_non_cidr,
        v4_all_live,
        v6_all_live,
      )
      overlap_candidates.sort()
      let mut last_seen = -1
      for i in overlap_candidates {
        if i == last_seen {
          continue
        }
        last_seen = i
        let prev = rules[i]
        if is_allow_action(prev.action) != is_allow_action(cur.action) &&
          prev.match_space.overlaps(cur.match_space) &&
          !prev.match_space.contains(cur.match_space) &&
          !cur.match_space.contains(prev.match_space) {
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
    // 3. Check worldwide exposure of high-risk sensitive ports (FW007).
    check_sensitive_port_exposure(table_name, chain.name, cur, diagnostics)
    // 4. Index live exact terminal rules into the family-specific Radix Trie for subsequent rules.
    if cur.is_exact_match_space() {
      match cur.match_space.src_ip {
        V4(r) => {
          v4_all_live.push(j)
          match ipv4_range_to_cidr(r) {
            Some(cidr) => v4_trie.insert(cidr, j)
            None => v4_non_cidr.push(j)
          }
        }
        V6(r) => {
          v6_all_live.push(j)
          match ipv6_range_to_cidr(r) {
            Some(cidr) => v6_trie.insert(cidr, j)
            None => v6_non_cidr.push(j)
          }
        }
      }
    }
  }
  diagnostics
}

///|
/// Returns `true` for packet-terminating firewall verdicts (`ACCEPT`, `DROP`, `REJECT`).
/// Non-terminating / control-flow actions (`LOG`, `JUMP`, `RETURN`) are excluded from shadowing.
fn is_terminal_verdict(action : PolicyAction) -> Bool {
  match action {
    Accept | Drop | Reject => true
    Return | Log | Jump(_) => false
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
/// Returns `true` if rules in `(table_name, chain_name)` guard inbound/forwarded traffic
/// where `ACCEPT` from `0.0.0.0/0` or `::/0` exposes server ports to the internet.
fn is_inbound_exposure_chain(table_name : String, chain_name : String) -> Bool {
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
/// Checks a single live `ACCEPT` rule for worldwide (`0.0.0.0/0` or `::/0`) exposure
/// of high-risk management/database ports (`FW007` Warning), and emits an audit notice
/// (`FW008` Info) when unmodeled extensions gate a worldwide sensitive-port `ACCEPT` or
/// leave its effective destination-port scope unknown.
///
/// Three-way destination-port precision:
/// 1. Unmodeled extensions without an explicit destination-port constraint (`--dport` or
///    non-negated `--dports`) -> `FW008` with "unknown effective destination port scope"
///    (never fabricates concrete sensitive ports from the default `[0, 65535]` fallback).
/// 2. Explicit `--dports` list -> intersects sensitive ports against the discrete `PortRange`
///    list (never a `[min, max]` bounding box); emits `FW007` if no other unmodeled gate exists,
///    or `FW008` if also gated by other unmodeled conditions.
/// 3. Explicit `--dport` or provably unrestricted rule -> intersects `match_space.dst_port`
///    and emits `FW007` (exact) or `FW008` (with complete, order-independent unmodeled conditions).
fn check_sensitive_port_exposure(
  table_name : String,
  chain_name : String,
  rule : Rule,
  diagnostics : Array[Diagnostic],
) -> Unit {
  if rule.action != Accept {
    return
  }
  if !is_inbound_exposure_chain(table_name, chain_name) {
    return
  }
  if !rule.match_space.src_ip.is_any() ||
    rule.negate_src_ip ||
    rule.negate_proto ||
    rule.negate_dst_port ||
    rule.is_established_return ||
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
  let exposed = collect_exposed_sensitive_ports(rule)
  if exposed.is_empty() {
    return
  }
  let ports_str = join_comma(exposed)
  if has_unmodeled_exposure_gate(rule) {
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
/// Intersects high-risk sensitive ports against either the discrete `multiport_dst_ports`
/// list or the rule's single `match_space.dst_port` interval.
fn collect_exposed_sensitive_ports(rule : Rule) -> Array[String] {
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
  let use_multiport = !rule.multiport_dst_ports.is_empty()
  for sp in sensitive_ports {
    let proto_matches = !sp.tcp_only || proto == Tcp || proto == Any
    if !proto_matches {
      continue
    }
    let port_matches = if use_multiport {
      port_in_ranges(sp.port, rule.multiport_dst_ports)
    } else {
      rule.match_space.dst_port.contains_port(sp.port)
    }
    if port_matches {
      exposed.push("\{sp.port}/\{sp.service}")
    }
  }
  exposed
}

///|
/// Returns `true` if `port` belongs to any discrete `PortRange` in `ranges`.
fn port_in_ranges(port : Int32, ranges : Array[PortRange]) -> Bool {
  for pr in ranges {
    if pr.contains_port(port) {
      return true
    }
  }
  false
}

///|
/// Returns `true` if `rule` carries unmodeled constraints beyond a cleanly modeled
/// discrete `multiport --dports` destination-port list.
fn has_unmodeled_exposure_gate(rule : Rule) -> Bool {
  if !rule.has_unmodeled_match {
    return false
  }
  if rule.multiport_dst_ports.is_empty() {
    return true
  }
  if !rule.unmodeled_flags.is_empty() || !rule.state_match_flags.is_empty() {
    return true
  }
  for m in rule.unmodeled_modules {
    if m != "multiport" {
      return true
    }
  }
  false
}

///|
/// Formats the complete, deduplicated, order-independent list of unmodeled modules,
/// connection-tracking state flags, and unmodeled option flags for `FW008` review.
fn format_unmodeled_conditions(rule : Rule) -> String {
  let combined : Array[String] = []
  for m in rule.unmodeled_modules {
    combined.push(m)
  }
  for sf in rule.state_match_flags {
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
/// Collects candidate earlier live rule indices whose `src_ip` covers `src_ip`.
fn collect_cover_candidates(
  src_ip : IpRange,
  v4_trie : Ipv4Trie[Int32],
  v6_trie : Ipv6Trie[Int32],
  v4_non_cidr : Array[Int32],
  v6_non_cidr : Array[Int32],
  v4_all_live : Array[Int32],
  v6_all_live : Array[Int32],
) -> Array[Int32] {
  match src_ip {
    V4(r) =>
      match ipv4_range_to_cidr(r) {
        Some(cidr) => {
          let out = v4_trie.covering_prefixes(cidr)
          for idx in v4_non_cidr {
            out.push(idx)
          }
          out
        }
        None => v4_all_live
      }
    V6(r) =>
      match ipv6_range_to_cidr(r) {
        Some(cidr) => {
          let out = v6_trie.covering_prefixes(cidr)
          for idx in v6_non_cidr {
            out.push(idx)
          }
          out
        }
        None => v6_all_live
      }
  }
}

///|
/// Collects candidate earlier live rule indices whose `src_ip` overlaps `src_ip`.
/// Because CIDR prefixes form dyadic binary intervals, two CIDRs overlap iff one covers the other.
fn collect_overlap_candidates(
  src_ip : IpRange,
  v4_trie : Ipv4Trie[Int32],
  v6_trie : Ipv6Trie[Int32],
  v4_non_cidr : Array[Int32],
  v6_non_cidr : Array[Int32],
  v4_all_live : Array[Int32],
  v6_all_live : Array[Int32],
) -> Array[Int32] {
  match src_ip {
    V4(r) =>
      match ipv4_range_to_cidr(r) {
        Some(cidr) => {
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
        None => copy_indices(v4_all_live)
      }
    V6(r) =>
      match ipv6_range_to_cidr(r) {
        Some(cidr) => {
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
        None => copy_indices(v6_all_live)
      }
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

///|
/// Converts a closed `Ipv4Range` back to an exact `Ipv4Cidr` if it is CIDR-aligned, or `None`.
fn ipv4_range_to_cidr(r : Ipv4Range) -> Ipv4Cidr? {
  if r.start == 0U && r.end == 0xFFFFFFFFU {
    return Some({ addr: { value: 0U, }, prefix_len: 0, })
  }
  if r.start == r.end {
    return Some({ addr: { value: r.start, }, prefix_len: 32, })
  }
  let diff = r.start ^ r.end
  let prefix_len = diff.clz()
  if prefix_len <= 0 || prefix_len >= 32 {
    return None
  }
  let mask = 0xFFFFFFFFU << (32 - prefix_len)
  let host_mask = 0xFFFFFFFFU ^ mask
  if (r.start & host_mask) == 0U &&
    (r.end & host_mask) == host_mask &&
    (r.start & mask) == (r.end & mask) {
    Some({ addr: { value: r.start, }, prefix_len, })
  } else {
    None
  }
}

///|
/// Converts a closed `Ipv6Range` back to an exact `Ipv6Cidr` if it is CIDR-aligned, or `None`.
fn ipv6_range_to_cidr(r : Ipv6Range) -> Ipv6Cidr? {
  let all_ones = 0xFFFF_FFFF_FFFF_FFFFUL
  if r.start.hi == 0UL &&
    r.start.lo == 0UL &&
    r.end.hi == all_ones &&
    r.end.lo == all_ones {
    return Some({ addr: { hi: 0UL, lo: 0UL, }, prefix_len: 0, })
  }
  if r.start == r.end {
    return Some({ addr: r.start, prefix_len: 128, })
  }
  let diff_hi = r.start.hi ^ r.end.hi
  let prefix_len = if diff_hi != 0UL {
    diff_hi.clz()
  } else {
    64 + (r.start.lo ^ r.end.lo).clz()
  }
  if prefix_len <= 0 || prefix_len >= 128 {
    return None
  }
  if prefix_len == 64 {
    if r.start.hi == r.end.hi && r.start.lo == 0UL && r.end.lo == all_ones {
      Some({ addr: { hi: r.start.hi, lo: 0UL, }, prefix_len: 64, })
    } else {
      None
    }
  } else if prefix_len < 64 {
    let mask_hi = all_ones << (64 - prefix_len)
    let host_hi = all_ones ^ mask_hi
    if (r.start.hi & host_hi) == 0UL &&
      r.start.lo == 0UL &&
      (r.end.hi & host_hi) == host_hi &&
      r.end.lo == all_ones &&
      (r.start.hi & mask_hi) == (r.end.hi & mask_hi) {
      Some({ addr: { hi: r.start.hi, lo: 0UL, }, prefix_len, })
    } else {
      None
    }
  } else {
    let mask_lo = all_ones << (128 - prefix_len)
    let host_lo = all_ones ^ mask_lo
    if r.start.hi == r.end.hi &&
      (r.start.lo & host_lo) == 0UL &&
      (r.end.lo & host_lo) == host_lo &&
      (r.start.lo & mask_lo) == (r.end.lo & mask_lo) {
      Some({ addr: r.start, prefix_len, })
    } else {
      None
    }
  }
}
