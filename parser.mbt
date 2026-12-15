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
  /// `true` when a line for this table was rejected during parsing, so `chains`
  /// may omit rules and the table cannot support a definitive packet trace.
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
/// Syntax or semantic diagnostic emitted during lexing/parsing with exact `SourceSpan`.
#derive(Eq, Debug)
pub struct ParseDiagnostic {
  code : String
  message : String
  span : SourceSpan
}

///|
/// Output of `parse_iptables_v4` / `parse_iptables_v6` with error recovery.
#derive(Eq, Debug)
pub struct ParseResult {
  policy : PolicyFile
  diagnostics : Array[ParseDiagnostic]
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
  self.in_iface is None &&
  self.out_iface is None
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
  if ports.is_any() && !negated {
    return true
  }
  if !proto.supports_ports() {
    return false
  }
  let raw = ports.contains_port(port)
  if negated {
    !raw
  } else {
    raw
  }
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

///|
/// Parses an IPv4 `iptables-save` file (or bare `-A` ACL snippet) into an AST + diagnostics.
pub fn parse_iptables_v4(input : String) -> ParseResult {
  parse_iptables_internal(input, false)
}

///|
/// Parses an IPv6 `ip6tables-save` file (or bare `-A` ACL snippet) into an AST + diagnostics.
pub fn parse_iptables_v6(input : String) -> ParseResult {
  parse_iptables_internal(input, true)
}

///|
/// Internal mutable table builder used while streaming logical lines.
priv struct TableBuilder {
  name : String
  is_ipv6 : Bool
  span : SourceSpan
  chains : Array[Chain]
  explicit : Bool
  mut committed : Bool
  mut has_parse_errors : Bool
}

///|
/// Marks the table active at a lexical error line as incomplete.
fn mark_table_incomplete(current : TableBuilder?) -> Unit {
  match current {
    Some(tb) => tb.has_parse_errors = true
    None => ()
  }
}

///|
/// Returns true when a malformed leading counter still prefixes an append/insert
/// rule line, so a following implicit table must inherit that rejected line.
fn counter_prefixed_rule_line(tokens : Array[Token]) -> Bool {
  if tokens.length() < 2 {
    return false
  }
  match tokens[0].kind {
    Counter(_) =>
      match tokens[1].kind {
        Flag("-A") | Flag("--append") | Flag("-I") | Flag("--insert") => true
        _ => false
      }
    _ => false
  }
}

///|
/// Creates the implicit `filter` table used by bare `-A` / `:CHAIN` fragments.
/// Lex errors preceding the fragment's first valid declaration belong to it;
/// errors before an explicit `*table` are left unattributed.
fn new_implicit_table(
  first : Token,
  is_ipv6 : Bool,
  error_lines : Array[Int32],
  mark_prior_lex_errors : Bool,
) -> TableBuilder {
  let implicit : TableBuilder = {
    name: "filter",
    is_ipv6,
    span: first.span,
    chains: [],
    explicit: false,
    committed: true,
    has_parse_errors: false,
  }
  if mark_prior_lex_errors &&
    error_lines.length() > 0 &&
    error_lines[0] < first.span.line {
    implicit.has_parse_errors = true
  }
  implicit
}

///|
/// Shared parser core parameterized by address family (`is_ipv6`).
fn parse_iptables_internal(input : String, is_ipv6 : Bool) -> ParseResult {
  let lex = lex_iptables(input)
  let diagnostics : Array[ParseDiagnostic] = []
  let lex_error_lines : Map[Int32, Bool] = Map([])
  for err in lex.errors {
    diagnostics.push({ code: "PARSE001", message: err.message, span: err.span, })
    lex_error_lines[err.span.line] = true
  }
  let lines = split_token_lines(lex.tokens)
  let tables : Array[Table] = []
  let mut current : TableBuilder? = None
  let error_lines : Array[Int32] = lex_error_lines.keys().collect()
  error_lines.sort()
  let mut next_error_line = 0
  // A rejected counter-prefixed rule seen before the first implicit table is still
  // part of that bare fragment, so the implicit table must inherit it.
  let mut pending_bare_rule_error = false
  for line_tokens in lines {
    if line_tokens.is_empty() {
      continue
    }
    let line_no = line_tokens[0].span.line
    // Token-less physical lines (a lone broken counter or quote) never reach
    // `lines`; flush their errors before this line, while the owning table is active.
    while next_error_line < error_lines.length() &&
          error_lines[next_error_line] <= line_no {
      if error_lines[next_error_line] < line_no {
        mark_table_incomplete(current)
      }
      next_error_line += 1
    }
    // Fail-closed: never turn lexically corrupted/truncated lines into AST rules or declarations.
    if lex_error_lines.contains(line_no) {
      mark_table_incomplete(current)
      continue
    }
    // Support `iptables-save -c` per-rule leading `[pkts:bytes]` counters before `-A`/`-I`.
    let effective_tokens = strip_leading_rule_counter(line_tokens)
    let first = effective_tokens[0]
    match first.kind {
      TableHeader(tname) => {
        if effective_tokens.length() > 1 {
          diagnostics.push({
            code: "PARSE002",
            message: "unexpected trailing token after '*\{tname}'",
            span: effective_tokens[1].span,
          })
          if current is Some(tb) {
            tb.has_parse_errors = true
          }
          continue
        }
        if current is Some(prev) {
          if prev.explicit && !prev.committed {
            diagnostics.push({
              code: "PARSE002",
              message: "table '*\{prev.name}' missing 'COMMIT' before '*\{tname}'",
              span: prev.span,
            })
          }
          tables.push(finalize_table(prev))
        }
        current = Some({
          name: tname,
          is_ipv6,
          span: first.span,
          chains: [],
          explicit: true,
          committed: false,
          has_parse_errors: false,
        })
        // A pre-table error belongs to no explicit table; do not leak it into
        // a later bare fragment.
        pending_bare_rule_error = false
      }
      ChainDecl(cname) => {
        let tb = match current {
          Some(t) => t
          None => {
            let implicit = new_implicit_table(
              first,
              is_ipv6,
              error_lines,
              tables.is_empty(),
            )
            if tables.is_empty() && pending_bare_rule_error {
              implicit.has_parse_errors = true
            }
            pending_bare_rule_error = false
            current = Some(implicit)
            implicit
          }
        }
        let before = diagnostics.length()
        parse_chain_decl(tb, cname, effective_tokens, diagnostics)
        if diagnostics.length() > before {
          tb.has_parse_errors = true
        }
      }
      Word("COMMIT") =>
        if effective_tokens.length() > 1 {
          diagnostics.push({
            code: "PARSE002",
            message: "unexpected trailing token after 'COMMIT'",
            span: effective_tokens[1].span,
          })
          if current is Some(tb) {
            tb.has_parse_errors = true
            tables.push(finalize_table(tb))
            current = None
          }
        } else {
          match current {
            Some(tb) => {
              tb.committed = true
              tables.push(finalize_table(tb))
              current = None
            }
            None =>
              diagnostics.push({
                code: "PARSE002",
                message: "'COMMIT' without an active '*table' declaration",
                span: first.span,
              })
          }
        }
      Flag("-A") | Flag("--append") | Flag("-I") | Flag("--insert") => {
        let tb = match current {
          Some(t) => t
          None => {
            let implicit = new_implicit_table(
              first,
              is_ipv6,
              error_lines,
              tables.is_empty(),
            )
            if tables.is_empty() && pending_bare_rule_error {
              implicit.has_parse_errors = true
            }
            pending_bare_rule_error = false
            current = Some(implicit)
            implicit
          }
        }
        let is_insert = match first.kind {
          Flag("-I") | Flag("--insert") => true
          _ => false
        }
        let before = diagnostics.length()
        parse_rule_line(tb, effective_tokens, is_ipv6, is_insert, diagnostics)
        if diagnostics.length() > before {
          tb.has_parse_errors = true
        }
      }
      _ => {
        diagnostics.push({
          code: "PARSE002",
          message: "unexpected directive at start of line",
          span: first.span,
        })
        if current is Some(tb) {
          tb.has_parse_errors = true
        } else if tables.is_empty() &&
          counter_prefixed_rule_line(effective_tokens) {
          pending_bare_rule_error = true
        }
      }
    }
  }
  // Errors after the last token line have no following line to trigger a flush.
  while next_error_line < error_lines.length() {
    mark_table_incomplete(current)
    next_error_line += 1
  }
  if current is Some(rem) {
    if rem.explicit && !rem.committed {
      diagnostics.push({
        code: "PARSE002",
        message: "table '*\{rem.name}' reached end of file without 'COMMIT'",
        span: rem.span,
      })
    }
    tables.push(finalize_table(rem))
  }
  { policy: { is_ipv6, tables, }, diagnostics, }
}

///|
/// Splits flat token stream into non-empty logical lines delimited by `Newline`.
fn split_token_lines(tokens : Array[Token]) -> Array[Array[Token]] {
  let lines : Array[Array[Token]] = []
  let mut cur : Array[Token] = []
  for tok in tokens {
    match tok.kind {
      Newline =>
        if !cur.is_empty() {
          lines.push(cur)
          cur = []
        }
      _ => cur.push(tok)
    }
  }
  if !cur.is_empty() {
    lines.push(cur)
  }
  lines
}

///|
/// Converts a `TableBuilder` into an immutable `Table` AST node.
fn finalize_table(tb : TableBuilder) -> Table {
  {
    name: tb.name,
    is_ipv6: tb.is_ipv6,
    span: tb.span,
    chains: tb.chains,
    committed: tb.committed,
    has_parse_errors: tb.has_parse_errors,
  }
}

///|
/// Parses `:CHAIN POLICY [pkts:bytes]` and registers or updates the chain in `tb`.
fn parse_chain_decl(
  tb : TableBuilder,
  cname : String,
  line_tokens : Array[Token],
  diagnostics : Array[ParseDiagnostic],
) -> Unit {
  let span = line_tokens[0].span
  if line_tokens.length() < 2 {
    diagnostics.push({
      code: "PARSE003",
      message: "chain ':\{cname}' missing default policy (expected ACCEPT, DROP, or -)",
      span,
    })
    return
  }
  let policy = match line_tokens[1].kind {
    Word("ACCEPT") => ChainPolicy::Accept
    Word("DROP") => ChainPolicy::Drop
    Word("-") => ChainPolicy::None
    _ => {
      diagnostics.push({
        code: "PARSE003",
        message: "invalid default policy for chain ':\{cname}' (expected ACCEPT, DROP, or -)",
        span: line_tokens[1].span,
      })
      return
    }
  }
  upsert_chain(tb, cname, policy, span)
}

///|
/// Registers a chain if absent, or keeps existing rules while updating its policy.
fn upsert_chain(
  tb : TableBuilder,
  name : String,
  policy : ChainPolicy,
  span : SourceSpan,
) -> Unit {
  for i in 0..<tb.chains.length() {
    if tb.chains[i].name == name {
      tb.chains[i] = {
        name,
        is_ipv6: tb.is_ipv6,
        default_policy: policy,
        span,
        rules: tb.chains[i].rules,
      }
      return
    }
  }
  tb.chains.push({
    name,
    is_ipv6: tb.is_ipv6,
    default_policy: policy,
    span,
    rules: [],
  })
}

///|
/// Resolves a target chain index for attaching a rule.
/// - In bare ACL snippets (`!tb.explicit`), auto-creates chains on demand.
/// - In explicit `*table` files (`tb.explicit`), allows built-in hooks of that table (which always
///   exist in the kernel) and declared `:CHAIN` entries, but fails closed with `PARSE003` on
///   undeclared custom chains (matching `iptables-restore`).
fn resolve_rule_chain_index(
  tb : TableBuilder,
  name : String,
  span : SourceSpan,
  diagnostics : Array[ParseDiagnostic],
) -> Int32? {
  for i in 0..<tb.chains.length() {
    if tb.chains[i].name == name {
      return Some(i)
    }
  }
  let is_builtin = is_builtin_chain_in_table(tb.name, name)
  if tb.explicit && !is_builtin {
    diagnostics.push({
      code: "PARSE003",
      message: "rule references undeclared custom chain '\{name}' in table '*\{tb.name}' (missing ':\{name} - [0:0]' declaration)",
      span,
    })
    return None
  }
  let default_policy = if is_builtin {
    ChainPolicy::Accept
  } else {
    ChainPolicy::None
  }
  let idx = tb.chains.length()
  tb.chains.push({ name, is_ipv6: tb.is_ipv6, default_policy, span, rules: [], })
  Some(idx)
}

///|
/// Parses a single `-A` / `-I` firewall rule line into a validated `Rule` AST node.
fn parse_rule_line(
  tb : TableBuilder,
  tokens : Array[Token],
  is_ipv6 : Bool,
  is_insert : Bool,
  diagnostics : Array[ParseDiagnostic],
) -> Unit {
  let line_span = tokens[0].span
  if tokens.length() < 2 {
    diagnostics.push({
      code: "PARSE004",
      message: "rule missing chain name after '-A'/'-I'",
      span: line_span,
    })
    return
  }
  let chain_name = match tokens[1].kind {
    Word(name) => name
    _ => {
      diagnostics.push({
        code: "PARSE004",
        message: "expected chain name after '-A'/'-I'",
        span: tokens[1].span,
      })
      return
    }
  }
  let mut idx = 2
  let mut insert_pos : Int32? = None
  let mut insert_pos_span : SourceSpan? = None
  if is_insert && idx < tokens.length() {
    match tokens[idx].kind {
      Word(num_str) =>
        match parse_positive_int(num_str) {
          Some(pos) => {
            insert_pos = Some(pos)
            insert_pos_span = Some(tokens[idx].span)
            idx += 1
          }
          None => {
            diagnostics.push({
              code: "PARSE004",
              message: "invalid insert index '\{num_str}' (expected positive integer within Int32 range)",
              span: tokens[idx].span,
            })
            return
          }
        }
      _ => ()
    }
  }
  let mut src_ip = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  let mut dst_ip = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  let mut proto = Protocol::Any
  let mut src_ports = PortSet::any()
  let mut dst_ports = PortSet::any()
  let mut has_src_ip = false
  let mut has_dst_ip = false
  let mut has_proto = false
  let mut has_src_port = false
  let mut has_dst_port = false
  let mut has_single_sport = false
  let mut has_single_dport = false
  let mut has_multiport_sports = false
  let mut has_multiport_dports = false
  let mut has_ambiguous_src_port = false
  let mut has_ambiguous_dst_port = false
  let mut saw_multiport_module = false
  let mut used_modeled_multiport = false
  let mut multiport_had_unmodeled = false
  let mut negate_src_ip = false
  let mut negate_dst_ip = false
  let mut negate_proto = false
  let mut negate_src_port = false
  let mut negate_dst_port = false
  let mut in_iface : String? = None
  let mut out_iface : String? = None
  let mut negate_in_iface = false
  let mut negate_out_iface = false
  let mut comment : String? = None
  let mut action : PolicyAction? = None
  let mut has_unmodeled_match = false
  let unmodeled_modules : Array[String] = []
  let unmodeled_flags : Array[String] = []
  let state_clauses : Array[StateMatchClause] = []
  let mut has_error = false
  let mut pending_neg = false
  while idx < tokens.length() {
    let tok = tokens[idx]
    match tok.kind {
      Bang => {
        if pending_neg {
          diagnostics.push({
            code: "PARSE004",
            message: "duplicate negation '!' in rule",
            span: tok.span,
          })
          has_error = true
        }
        pending_neg = true
        idx += 1
      }
      Flag(flag) => {
        idx += 1
        // Allow legacy post-flag negation syntax: `-s ! 10.0.0.0/8`
        if idx < tokens.length() && tokens[idx].kind == Bang {
          if pending_neg {
            diagnostics.push({
              code: "PARSE004",
              message: "double negation around flag '\{flag}'",
              span: tokens[idx].span,
            })
            has_error = true
          }
          pending_neg = true
          idx += 1
        }
        let neg = pending_neg
        pending_neg = false
        match flag {
          "-s" | "--source" | "--src" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, val_span, next_idx)) => {
                idx = next_idx
                match parse_family_cidr(val, is_ipv6) {
                  Some(r) => {
                    if has_src_ip {
                      has_unmodeled_match = true
                      push_unique_string(unmodeled_flags, flag)
                    }
                    src_ip = r
                    has_src_ip = true
                    negate_src_ip = negate_src_ip || neg
                  }
                  None => {
                    diagnostics.push({
                      code: "PARSE005",
                      message: "invalid \{family_label(is_ipv6)} source CIDR '\{val}'",
                      span: val_span,
                    })
                    has_error = true
                  }
                }
              }
              None => has_error = true
            }
          "-d" | "--destination" | "--dst" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, val_span, next_idx)) => {
                idx = next_idx
                match parse_family_cidr(val, is_ipv6) {
                  Some(r) => {
                    if has_dst_ip {
                      has_unmodeled_match = true
                      push_unique_string(unmodeled_flags, flag)
                    }
                    dst_ip = r
                    has_dst_ip = true
                    negate_dst_ip = negate_dst_ip || neg
                  }
                  None => {
                    diagnostics.push({
                      code: "PARSE005",
                      message: "invalid \{family_label(is_ipv6)} destination CIDR '\{val}'",
                      span: val_span,
                    })
                    has_error = true
                  }
                }
              }
              None => has_error = true
            }
          "-p" | "--protocol" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, val_span, next_idx)) => {
                idx = next_idx
                match Protocol::parse(val) {
                  Some(p) => {
                    if has_proto {
                      has_unmodeled_match = true
                      push_unique_string(unmodeled_flags, flag)
                    }
                    proto = p
                    has_proto = true
                    negate_proto = negate_proto || neg
                  }
                  None => {
                    diagnostics.push({
                      code: "PARSE006",
                      message: "invalid protocol '\{val}'",
                      span: val_span,
                    })
                    has_error = true
                  }
                }
              }
              None => has_error = true
            }
          "--sport" | "--source-port" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, val_span, next_idx)) => {
                idx = next_idx
                match PortRange::parse(val) {
                  Some(pr) => {
                    if has_single_sport || has_multiport_sports {
                      has_ambiguous_src_port = true
                      has_unmodeled_match = true
                      push_unique_string(unmodeled_flags, flag)
                    }
                    src_ports = PortSet::from_range(pr)
                    has_src_port = true
                    has_single_sport = true
                    negate_src_port = negate_src_port || neg
                  }
                  None => {
                    diagnostics.push({
                      code: "PARSE006",
                      message: "invalid source port range '\{val}'",
                      span: val_span,
                    })
                    has_error = true
                  }
                }
              }
              None => has_error = true
            }
          "--sports" | "--source-ports" =>
            // Enforce `iptables-extensions(8)` 15-port slot limit before merging intervals,
            // and preserve both the discrete `PortSet` and `negate_src_port` on `! --sports`.
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, val_span, next_idx)) => {
                idx = next_idx
                has_src_port = true
                match parse_iptables_multiport_list(val) {
                  Ok(ps) =>
                    if has_single_sport || has_multiport_sports {
                      has_ambiguous_src_port = true
                      has_unmodeled_match = true
                      multiport_had_unmodeled = true
                      push_unique_string(unmodeled_flags, flag)
                      negate_src_port = negate_src_port || neg
                    } else {
                      src_ports = ps
                      has_multiport_sports = true
                      used_modeled_multiport = true
                      negate_src_port = negate_src_port || neg
                    }
                  Err(reason) => {
                    diagnostics.push({
                      code: "PARSE006",
                      message: "invalid multiport source port list '\{val}': \{reason}",
                      span: val_span,
                    })
                    has_error = true
                  }
                }
              }
              None => has_error = true
            }
          "--dport" | "--destination-port" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, val_span, next_idx)) => {
                idx = next_idx
                match PortRange::parse(val) {
                  Some(pr) => {
                    if has_single_dport || has_multiport_dports {
                      has_ambiguous_dst_port = true
                      has_unmodeled_match = true
                      push_unique_string(unmodeled_flags, flag)
                    }
                    dst_ports = PortSet::from_range(pr)
                    has_dst_port = true
                    has_single_dport = true
                    negate_dst_port = negate_dst_port || neg
                  }
                  None => {
                    diagnostics.push({
                      code: "PARSE006",
                      message: "invalid destination port range '\{val}'",
                      span: val_span,
                    })
                    has_error = true
                  }
                }
              }
              None => has_error = true
            }
          "--dports" | "--destination-ports" =>
            // Parse `-m multiport --dports` directly into `MatchSpace.dst_port` (`PortSet`),
            // enforcing `iptables-extensions(8)` 15-port slot limit before coalescing and
            // preserving both the discrete `PortSet` and `negate_dst_port` on `! --dports`.
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, val_span, next_idx)) => {
                idx = next_idx
                has_dst_port = true
                match parse_iptables_multiport_list(val) {
                  Ok(ps) =>
                    if has_single_dport || has_multiport_dports {
                      has_ambiguous_dst_port = true
                      has_unmodeled_match = true
                      multiport_had_unmodeled = true
                      push_unique_string(unmodeled_flags, flag)
                      negate_dst_port = negate_dst_port || neg
                    } else {
                      dst_ports = ps
                      has_multiport_dports = true
                      used_modeled_multiport = true
                      negate_dst_port = negate_dst_port || neg
                    }
                  Err(reason) => {
                    diagnostics.push({
                      code: "PARSE006",
                      message: "invalid multiport destination port list '\{val}': \{reason}",
                      span: val_span,
                    })
                    has_error = true
                  }
                }
              }
              None => has_error = true
            }
          "-i" | "--in-interface" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, _, next_idx)) => {
                idx = next_idx
                in_iface = Some(val)
                negate_in_iface = negate_in_iface || neg
              }
              None => has_error = true
            }
          "-o" | "--out-interface" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, _, next_idx)) => {
                idx = next_idx
                out_iface = Some(val)
                negate_out_iface = negate_out_iface || neg
              }
              None => has_error = true
            }
          "-m" | "--match" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((mod_name, _, next_idx)) => {
                idx = next_idx
                let lower = mod_name.to_lower()
                match lower {
                  "tcp" | "udp" | "comment" => ()
                  "multiport" => saw_multiport_module = true
                  _ => {
                    has_unmodeled_match = true
                    push_unique_string(unmodeled_modules, lower)
                  }
                }
              }
              None => has_error = true
            }
          "--ctstate" | "--state" =>
            // Record raw connection-tracking state facts without embedding analyzer heuristics.
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, _, next_idx)) => {
                idx = next_idx
                has_unmodeled_match = true
                let states : Array[String] = []
                for part in val.split(",") {
                  let st = part.to_owned().to_upper()
                  if st.length() > 0 {
                    states.push(st)
                  }
                }
                state_clauses.push({ flag, states, negated: neg, })
              }
              None => has_error = true
            }
          "--comment" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, _, next_idx)) => {
                idx = next_idx
                comment = Some(val)
              }
              None => has_error = true
            }
          "-j" | "--jump" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((target, target_span, next_idx)) => {
                idx = next_idx
                if action is Some(_) {
                  diagnostics.push({
                    code: "PARSE004",
                    message: "duplicate '-j'/'-g' action in rule",
                    span: target_span,
                  })
                  has_error = true
                } else {
                  action = Some(parse_action(target))
                }
              }
              None => has_error = true
            }
          "-g" | "--goto" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((target, target_span, next_idx)) => {
                idx = next_idx
                if action is Some(_) {
                  diagnostics.push({
                    code: "PARSE004",
                    message: "duplicate '-j'/'-g' action in rule",
                    span: target_span,
                  })
                  has_error = true
                } else if is_builtin_verdict_target(target) ||
                  is_builtin_chain_in_table(tb.name, target) {
                  diagnostics.push({
                    code: "PARSE004",
                    message: "'-g'/'--goto' requires a user-defined chain target, not built-in target '\{target}'",
                    span: target_span,
                  })
                  has_error = true
                } else {
                  action = Some(Goto(target))
                }
              }
              None => has_error = true
            }
          "--reject-with" | "--log-prefix" | "--log-level" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((_, _, next_idx)) => idx = next_idx
              None => has_error = true
            }
          _ => {
            // Gracefully preserve all unknown module flags (e.g. --limit, --match-set, --syn,
            // --tcp-flags, --ports) without dropping subsequent flags.
            has_unmodeled_match = true
            if flag == "--ports" {
              multiport_had_unmodeled = true
            }
            push_unique_string(unmodeled_flags, flag)
            while idx < tokens.length() && !is_flag_or_bang(tokens[idx].kind) {
              idx += 1
            }
          }
        }
      }
      _ => {
        diagnostics.push({
          code: "PARSE004",
          message: "unexpected token in rule",
          span: tok.span,
        })
        has_error = true
        idx += 1
      }
    }
  }
  if pending_neg {
    diagnostics.push({
      code: "PARSE004",
      message: "dangling negation '!' at end of rule",
      span: line_span,
    })
    has_error = true
  }
  if (has_src_port || has_dst_port) && !(proto == Tcp || proto == Udp) {
    diagnostics.push({
      code: "PARSE006",
      message: "port match (--sport/--dport) requires explicit '-p tcp' or '-p udp'",
      span: line_span,
    })
    has_error = true
  }
  // Per `iptables(8)`, omitting `-j` and `-g` is a valid counter-only rule.
  let resolved_action = match action {
    Some(a) => a
    None => Count
  }
  if has_error {
    return
  }
  if saw_multiport_module &&
    (!used_modeled_multiport || multiport_had_unmodeled) {
    has_unmodeled_match = true
    push_unique_string(unmodeled_modules, "multiport")
  }
  let effective_src_ports = if has_ambiguous_src_port {
    PortSet::any()
  } else {
    src_ports
  }
  let effective_dst_ports = if has_ambiguous_dst_port {
    PortSet::any()
  } else {
    dst_ports
  }
  let match_space = match
    MatchSpace::from_port_sets(
      src_ip, dst_ip, proto, effective_src_ports, effective_dst_ports,
    ) {
    Some(ms) => ms
    None => {
      diagnostics.push({
        code: "PARSE006",
        message: "invalid 5-tuple match space combination in rule",
        span: line_span,
      })
      return
    }
  }
  unmodeled_modules.sort()
  unmodeled_flags.sort()
  let has_explicit_dst_port = !has_ambiguous_dst_port &&
    (has_single_dport || has_multiport_dports)
  let rule : Rule = {
    line: line_span.line,
    span: line_span,
    chain: chain_name,
    match_space,
    has_explicit_dst_port,
    negate_src_ip,
    negate_dst_ip,
    negate_proto,
    negate_src_port,
    negate_dst_port,
    in_iface,
    out_iface,
    negate_in_iface,
    negate_out_iface,
    comment,
    action: resolved_action,
    has_unmodeled_match,
    state_clauses,
    unmodeled_modules,
    unmodeled_flags,
  }
  let chain_idx = match
    resolve_rule_chain_index(tb, chain_name, line_span, diagnostics) {
    Some(i) => i
    None => return
  }
  let rules = tb.chains[chain_idx].rules
  if is_insert {
    let pos_1based = match insert_pos {
      Some(p) => p
      None => 1
    }
    // Per `libiptc` (`iptc_insert_entry`), valid 1-based insertion indices are `1..=len + 1`.
    // Out-of-bounds indices fail closed with `PARSE004` rather than silently appending.
    if pos_1based > rules.length() + 1 {
      let err_span = match insert_pos_span {
        Some(s) => s
        None => line_span
      }
      diagnostics.push({
        code: "PARSE004",
        message: "insert index \{pos_1based} out of bounds for chain '\{chain_name}' (valid range: 1..\{rules.length() + 1})",
        span: err_span,
      })
      return
    }
    rules.insert(pos_1based - 1, rule)
  } else {
    rules.push(rule)
  }
}

///|
/// Consumes one `Word` or `Quoted` argument token following a flag.
fn consume_text_arg(
  tokens : Array[Token],
  idx : Int32,
  flag : String,
  flag_span : SourceSpan,
  diagnostics : Array[ParseDiagnostic],
) -> (String, SourceSpan, Int32)? {
  if idx >= tokens.length() {
    diagnostics.push({
      code: "PARSE004",
      message: "missing argument after '\{flag}'",
      span: flag_span,
    })
    return None
  }
  let tok = tokens[idx]
  match tok.kind {
    Word(s) | Quoted(s) => Some((s, tok.span, idx + 1))
    _ => {
      diagnostics.push({
        code: "PARSE004",
        message: "expected value argument after '\{flag}'",
        span: tok.span,
      })
      None
    }
  }
}

///|
/// Parses a CIDR strictly within the expected IP family (prevents IPv4/IPv6 mixups).
fn parse_family_cidr(s : String, is_ipv6 : Bool) -> IpRange? {
  if is_ipv6 {
    match Ipv6Cidr::parse(s) {
      Some(c) => Some(V6(c.to_range()))
      None => None
    }
  } else {
    match Ipv4Cidr::parse(s) {
      Some(c) => Some(V4(c.to_range()))
      None => None
    }
  }
}

///|
/// Human-readable IP family name for diagnostics.
fn family_label(is_ipv6 : Bool) -> String {
  if is_ipv6 {
    "IPv6"
  } else {
    "IPv4"
  }
}

///|
/// Maps an `iptables` `-j` target name to a `PolicyAction`.
fn parse_action(target : String) -> PolicyAction {
  match target {
    "ACCEPT" => Accept
    "DROP" => Drop
    "REJECT" => Reject
    "RETURN" => Return
    "LOG" => Log
    _ => Jump(target)
  }
}

///|
/// Returns `true` if `target` is a built-in verdict/non-chain target forbidden after `-g`/`--goto`.
fn is_builtin_verdict_target(target : String) -> Bool {
  match target {
    "ACCEPT" | "DROP" | "REJECT" | "RETURN" | "LOG" => true
    _ => false
  }
}

///|
/// Returns `true` if `kind` begins a new flag or negation clause.
fn is_flag_or_bang(kind : TokenKind) -> Bool {
  match kind {
    Flag(_) | Bang => true
    _ => false
  }
}

///|
/// Parses a 1-based positive integer rule index (used by `-I <CHAIN> <num>`).
/// Rejects decimal inputs that would overflow `Int32` before each multiply-add.
fn parse_positive_int(s : String) -> Int32? {
  if s.length() == 0 {
    return None
  }
  let mut n = 0
  for c in s {
    if c < '0' || c > '9' {
      return None
    }
    let digit = c.to_int() - '0'.to_int()
    if n > 214748364 || (n == 214748364 && digit > 7) {
      return None
    }
    n = n * 10 + digit
  }
  if n >= 1 {
    Some(n)
  } else {
    None
  }
}

///|
/// Strips an optional `iptables-save -c` leading `[pkts:bytes]` counter token before `-A`/`-I`.
/// Fails closed (returns original tokens unchanged) if the counter format is malformed or not
/// followed by a rule directive.
fn strip_leading_rule_counter(line_tokens : Array[Token]) -> Array[Token] {
  if line_tokens.length() < 2 {
    return line_tokens
  }
  match (line_tokens[0].kind, line_tokens[1].kind) {
    (Counter(raw), Flag("-A") | Flag("--append") | Flag("-I") | Flag("--insert")
    ) =>
      if is_valid_counter_text(raw) {
        let out : Array[Token] = []
        for k in 1..<line_tokens.length() {
          out.push(line_tokens[k])
        }
        out
      } else {
        line_tokens
      }
    _ => line_tokens
  }
}

///|
/// Returns `true` if `raw` matches strict `<digits>:<digits>` packet/byte counter syntax.
fn is_valid_counter_text(raw : String) -> Bool {
  let parts = raw.split(":").collect()
  if parts.length() != 2 {
    return false
  }
  is_nonempty_digits(parts[0]) && is_nonempty_digits(parts[1])
}

///|
/// Returns `true` if `part` is a non-empty ASCII decimal digit sequence.
fn is_nonempty_digits(part : StringView) -> Bool {
  if part.length() == 0 {
    return false
  }
  for c in part {
    if c < '0' || c > '9' {
      return false
    }
  }
  true
}

///|
/// Appends `value` to `arr` only if not already present (preserves deterministic order).
fn push_unique_string(arr : Array[String], value : String) -> Unit {
  for existing in arr {
    if existing == value {
      return
    }
  }
  arr.push(value)
}

///|
/// Parses an `iptables` `multiport` comma-separated port/range list while enforcing the
/// `xt_multiport` kernel limit of at most 15 port slots **before** interval coalescing
/// (each single port consumes 1 slot; each `start:end` range consumes 2 slots).
fn parse_iptables_multiport_list(raw : String) -> Result[PortSet, String] {
  let parts = raw.split(",").collect()
  if parts.is_empty() {
    return Err("empty port list")
  }
  let ranges : Array[PortRange] = []
  let mut slots = 0
  for part in parts {
    let item = part.to_owned()
    if item.length() == 0 {
      return Err("empty entry in port list")
    }
    match PortRange::parse(item) {
      Some(pr) => {
        slots += if pr.start == pr.end { 1 } else { 2 }
        ranges.push(pr)
      }
      None => return Err("malformed port or range '\{item}'")
    }
  }
  if slots > 15 {
    return Err("exceeds iptables multiport 15-port slot limit (\{slots} slots)")
  }
  match PortSet::from_ranges(ranges) {
    Some(ps) => Ok(ps)
    None => Err("empty port list")
  }
}
