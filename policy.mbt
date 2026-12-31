///|
/// Terminal, control-flow, or counter-only action of an `iptables` rule (`-j` / `-g` / omitted).
#derive(Eq, Debug)
pub(all) enum PolicyAction {
  Accept
  Drop
  Reject
  Return
  Log
  Count
  Jump(String)
  Goto(String)
}

///|
/// Default chain policy declared in `:CHAIN POLICY [pkts:bytes]`.
#derive(Eq, Debug)
pub(all) enum ChainPolicy {
  Accept
  Drop
  None
}

///|
/// Raw connection-tracking state filter clause (`--ctstate` / `--state`) stored as a pure syntax fact.
/// Alert-suppression heuristics live in the analyzer, not in the parser.
#derive(Eq, Debug)
pub struct StateMatchClause {
  flag : String
  states : Array[String]
  negated : Bool
  // The normalized module list alone loses ordering and duplicates.
  priv bound_to_conntrack : Bool
}

///|
/// Parsed L3/L4 firewall rule AST node storing objective match facts and source coordinates.
/// `match_space` is the single source of truth for L3/L4 matching (including discrete `PortSet`).
#derive(Eq, Debug)
pub struct Rule {
  line : Int32
  span : SourceSpan
  chain : String
  match_space : MatchSpace
  has_explicit_dst_port : Bool
  negate_src_ip : Bool
  negate_dst_ip : Bool
  negate_proto : Bool
  negate_src_port : Bool
  negate_dst_port : Bool
  in_iface : String?
  out_iface : String?
  negate_in_iface : Bool
  negate_out_iface : Bool
  comment : String?
  action : PolicyAction
  has_unmodeled_match : Bool
  state_clauses : Array[StateMatchClause]
  unmodeled_modules : Array[String]
  unmodeled_flags : Array[String]
}

///|
/// A firewall chain within a table (built-in or user-defined) and its ordered rule list.
#derive(Eq, Debug)
pub struct Chain {
  name : String
  is_ipv6 : Bool
  default_policy : ChainPolicy
  span : SourceSpan
  rules : Array[Rule]
}

///|
/// An `iptables` table (e.g. `filter`, `nat`, `mangle`) containing chains and commit status.
#derive(Eq, Debug)
pub struct Table {
  name : String
  is_ipv6 : Bool
  span : SourceSpan
  chains : Array[Chain]
  committed : Bool
  /// `true` when a line was rejected or the table name is ambiguous.
  /// The table cannot then support a definitive packet trace.
  has_parse_errors : Bool
}

///|
/// Root AST of a parsed `iptables-save` or `ip6tables-save` policy file.
#derive(Eq, Debug)
pub struct PolicyFile {
  is_ipv6 : Bool
  tables : Array[Table]
}

///|
/// Formats a `PolicyAction` into canonical `iptables` target syntax.
pub fn PolicyAction::to_string(self : PolicyAction) -> String {
  match self {
    Accept => "ACCEPT"
    Drop => "DROP"
    Reject => "REJECT"
    Return => "RETURN"
    Log => "LOG"
    Count => "COUNT"
    Jump(target) => target
    Goto(target) => "goto:\{target}"
  }
}

///|
/// Returns the target chain name for `Jump(target)` or `Goto(target)`, or `None`.
pub fn PolicyAction::target_chain(self : PolicyAction) -> String? {
  match self {
    Jump(target) | Goto(target) => Some(target)
    _ => None
  }
}

///|
/// Returns `true` if matching this action permanently terminates evaluation of the current chain
/// (`ACCEPT`, `DROP`, `REJECT`, `RETURN`, or `-g/--goto`).
pub fn PolicyAction::terminates_current_chain(self : PolicyAction) -> Bool {
  match self {
    Accept | Drop | Reject | Return | Goto(_) => true
    Log | Count | Jump(_) => false
  }
}

///|
/// Returns `true` for packet-terminating allow/deny verdicts (`ACCEPT`, `DROP`, `REJECT`).
pub fn PolicyAction::is_terminal_verdict(self : PolicyAction) -> Bool {
  match self {
    Accept | Drop | Reject => true
    _ => false
  }
}

///|
/// Formats a `ChainPolicy` into canonical `iptables-save` syntax (`ACCEPT`, `DROP`, `-`).
pub fn ChainPolicy::to_string(self : ChainPolicy) -> String {
  match self {
    Accept => "ACCEPT"
    Drop => "DROP"
    None => "-"
  }
}

///|
/// Returns `true` if `chain_name` is a standard Linux `netfilter` built-in hook chain
/// for `table_name` per `iptables(8)` / `ip6tables(8)`.
pub fn is_builtin_chain_in_table(
  table_name : String,
  chain_name : String,
) -> Bool {
  match table_name {
    "filter" | "security" =>
      chain_name == "INPUT" || chain_name == "FORWARD" || chain_name == "OUTPUT"
    "nat" =>
      chain_name == "PREROUTING" ||
      chain_name == "INPUT" ||
      chain_name == "OUTPUT" ||
      chain_name == "POSTROUTING"
    "mangle" =>
      chain_name == "PREROUTING" ||
      chain_name == "INPUT" ||
      chain_name == "FORWARD" ||
      chain_name == "OUTPUT" ||
      chain_name == "POSTROUTING"
    "raw" => chain_name == "PREROUTING" || chain_name == "OUTPUT"
    _ => false
  }
}

///|
/// Returns `true` if `self` is an active built-in entry hook in `table_name`
/// (valid built-in hook name for that table and not declared as a `-` user-defined chain).
pub fn Chain::is_builtin_entry(self : Chain, table_name : String) -> Bool {
  is_builtin_chain_in_table(table_name, self.name) &&
  self.default_policy != ChainPolicy::None
}

///|
/// Returns `true` when this rule's packet set is captured **exactly** by its modeled
/// 5-tuple (`src_ip × dst_ip × proto × src_ports × dst_ports`, including discrete `multiport`
/// `--sports`/`--dports`), with no `!` negations, no interface constraints, and no unmodeled modules.
pub fn Rule::is_exact_match_space(self : Rule) -> Bool {
  !self.has_unmodeled_match &&
  !self.negate_src_ip &&
  !self.negate_dst_ip &&
  !self.negate_proto &&
  !self.negate_src_port &&
  !self.negate_dst_port &&
  (
    self.in_iface is None ||
    (self.in_iface == Some("+") && !self.negate_in_iface)
  ) &&
  (
    self.out_iface is None ||
    (self.out_iface == Some("+") && !self.negate_out_iface)
  )
}

///|
/// Returns `true` if every 5-tuple packet in `other`'s positive match model is covered by `self`.
pub fn Rule::covers_match(self : Rule, other : Rule) -> Bool {
  self.match_space.contains(other.match_space)
}

///|
/// Returns `true` if `self` and `other`'s positive 5-tuple match models share at least one packet.
pub fn Rule::overlaps_match(self : Rule, other : Rule) -> Bool {
  self.match_space.overlaps(other.match_space)
}

///|
/// Evaluates `self`'s modeled L3/L4 predicates (including `!` negations and `PortSet`)
/// against a concrete IPv4 5-tuple packet. Guaranteed identical to `self.match_space.matches_v4`
/// whenever `self.is_exact_match_space()` holds.
pub fn Rule::matches_v4(
  self : Rule,
  src : Ipv4Addr,
  dst : Ipv4Addr,
  proto : Protocol,
  src_port : Int32,
  dst_port : Int32,
) -> Bool {
  if self.match_space.src_ip.is_v6() {
    return false
  }
  let src_raw = self.match_space.src_ip.contains(
    V4({ start: src.value, end: src.value, }),
  )
  let src_ok = if self.negate_src_ip { !src_raw } else { src_raw }
  let dst_raw = self.match_space.dst_ip.contains(
    V4({ start: dst.value, end: dst.value, }),
  )
  let dst_ok = if self.negate_dst_ip { !dst_raw } else { dst_raw }
  let proto_raw = self.match_space.proto.contains(proto)
  let proto_ok = if self.negate_proto { !proto_raw } else { proto_raw }
  let sport_ok = match_port_set(
    self.match_space.src_port,
    self.negate_src_port,
    proto,
    src_port,
  )
  let dport_ok = match_port_set(
    self.match_space.dst_port,
    self.negate_dst_port,
    proto,
    dst_port,
  )
  src_ok && dst_ok && proto_ok && sport_ok && dport_ok
}

///|
/// Evaluates `self`'s modeled L3/L4 predicates (including `!` negations and `PortSet`)
/// against a concrete IPv6 5-tuple packet. Guaranteed identical to `self.match_space.matches_v6`
/// whenever `self.is_exact_match_space()` holds.
pub fn Rule::matches_v6(
  self : Rule,
  src : Ipv6Addr,
  dst : Ipv6Addr,
  proto : Protocol,
  src_port : Int32,
  dst_port : Int32,
) -> Bool {
  if !self.match_space.src_ip.is_v6() {
    return false
  }
  let src_raw = self.match_space.src_ip.contains(V6({ start: src, end: src, }))
  let src_ok = if self.negate_src_ip { !src_raw } else { src_raw }
  let dst_raw = self.match_space.dst_ip.contains(V6({ start: dst, end: dst, }))
  let dst_ok = if self.negate_dst_ip { !dst_raw } else { dst_raw }
  let proto_raw = self.match_space.proto.contains(proto)
  let proto_ok = if self.negate_proto { !proto_raw } else { proto_raw }
  let sport_ok = match_port_set(
    self.match_space.src_port,
    self.negate_src_port,
    proto,
    src_port,
  )
  let dport_ok = match_port_set(
    self.match_space.dst_port,
    self.negate_dst_port,
    proto,
    dst_port,
  )
  src_ok && dst_ok && proto_ok && sport_ok && dport_ok
}

///|
/// Helper matching a `PortSet` (with optional `!` negation) against a packet port and protocol.
fn match_port_set(
  ports : PortSet,
  negated : Bool,
  proto : Protocol,
  port : Int32,
) -> Bool {
  if !proto.supports_ports() {
    return ports.is_any() && !negated
  }
  PortRange::any().contains_port(port) && ports.contains_port(port) != negated
}

///|
/// Looks up a table by name inside a `PolicyFile`.
pub fn PolicyFile::find_table(self : PolicyFile, name : String) -> Table? {
  for t in self.tables {
    if t.name == name {
      return Some(t)
    }
  }
  None
}

///|
/// Looks up a chain by name inside a `Table`.
pub fn Table::find_chain(self : Table, name : String) -> Chain? {
  for c in self.chains {
    if c.name == name {
      return Some(c)
    }
  }
  None
}
