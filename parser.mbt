///|
/// Terminal or jump target action of an `iptables` rule (`-j`).
#derive(Eq, Debug)
pub(all) enum PolicyAction {
  Accept
  Drop
  Reject
  Return
  Log
  Jump(String)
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
/// Parsed L3/L4 firewall rule AST node with exact source location and match semantics.
#derive(Eq, Debug)
pub struct Rule {
  line : Int32
  span : SourceSpan
  chain : String
  match_space : MatchSpace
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
  has_explicit_dst_port : Bool
  multiport_dst_ports : Array[PortRange]
  unmodeled_modules : Array[String]
  state_match_flags : Array[String]
  unmodeled_flags : Array[String]
  is_established_return : Bool
}

///|
/// A firewall chain within a table (built-in or user-defined) and its ordered rule list.
#derive(Eq, Debug)
pub struct Chain {
  name : String
  default_policy : ChainPolicy
  span : SourceSpan
  rules : Array[Rule]
}

///|
/// An `iptables` table (e.g. `filter`, `nat`, `mangle`) containing chains and commit status.
#derive(Eq, Debug)
pub struct Table {
  name : String
  span : SourceSpan
  chains : Array[Chain]
  committed : Bool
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
    Jump(target) => target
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
/// Returns `true` when this rule's packet set is captured **exactly** by `self.match_space`
/// (no `!` negations, no interface constraints, and no unmodeled stateful `-m` modules).
/// Used by M3 static analysis to guarantee zero false positives on shadowing/redundancy.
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
  span : SourceSpan
  chains : Array[Chain]
  explicit : Bool
  mut committed : Bool
}

///|
/// Shared parser core parameterized by address family (`is_ipv6`).
fn parse_iptables_internal(input : String, is_ipv6 : Bool) -> ParseResult {
  let lex = lex_iptables(input)
  let diagnostics : Array[ParseDiagnostic] = []
  for err in lex.errors {
    diagnostics.push({ code: "PARSE001", message: err.message, span: err.span, })
  }
  let lines = split_token_lines(lex.tokens)
  let tables : Array[Table] = []
  let mut current : TableBuilder? = None
  for line_tokens in lines {
    if line_tokens.is_empty() {
      continue
    }
    // Support `iptables-save -c` per-rule leading `[pkts:bytes]` counters before `-A`/`-I`.
    let effective_tokens = strip_leading_rule_counter(line_tokens)
    let first = effective_tokens[0]
    match first.kind {
      TableHeader(tname) => {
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
          span: first.span,
          chains: [],
          explicit: true,
          committed: false,
        })
      }
      ChainDecl(cname) => {
        let tb = match current {
          Some(t) => t
          None => {
            let implicit : TableBuilder = {
              name: "filter",
              span: first.span,
              chains: [],
              explicit: false,
              committed: true,
            }
            current = Some(implicit)
            implicit
          }
        }
        parse_chain_decl(tb, cname, effective_tokens, diagnostics)
      }
      Word("COMMIT") =>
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
      Flag("-A") | Flag("--append") | Flag("-I") | Flag("--insert") => {
        let tb = match current {
          Some(t) => t
          None => {
            let implicit : TableBuilder = {
              name: "filter",
              span: first.span,
              chains: [],
              explicit: false,
              committed: true,
            }
            current = Some(implicit)
            implicit
          }
        }
        let is_insert = match first.kind {
          Flag("-I") | Flag("--insert") => true
          _ => false
        }
        parse_rule_line(tb, effective_tokens, is_ipv6, is_insert, diagnostics)
      }
      _ =>
        diagnostics.push({
          code: "PARSE002",
          message: "unexpected directive at start of line",
          span: first.span,
        })
    }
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
  { name: tb.name, span: tb.span, chains: tb.chains, committed: tb.committed, }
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
        default_policy: policy,
        span,
        rules: tb.chains[i].rules,
      }
      return
    }
  }
  tb.chains.push({ name, default_policy: policy, span, rules: [], })
}

///|
/// Ensures a chain exists before attaching a rule, returning its index in `tb.chains`.
fn ensure_chain_index(
  tb : TableBuilder,
  name : String,
  span : SourceSpan,
) -> Int32 {
  for i in 0..<tb.chains.length() {
    if tb.chains[i].name == name {
      return i
    }
  }
  let default_policy = match name {
    "INPUT" | "FORWARD" | "OUTPUT" | "PREROUTING" | "POSTROUTING" =>
      ChainPolicy::Accept
    _ => ChainPolicy::None
  }
  let idx = tb.chains.length()
  tb.chains.push({ name, default_policy, span, rules: [], })
  idx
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
  if is_insert && idx < tokens.length() {
    match tokens[idx].kind {
      Word(num_str) =>
        match parse_positive_int(num_str) {
          Some(pos) => {
            insert_pos = Some(pos)
            idx += 1
          }
          None => ()
        }
      _ => ()
    }
  }
  let mut src_ip = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  let mut dst_ip = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  let mut proto = Protocol::Any
  let mut src_port = PortRange::any()
  let mut dst_port = PortRange::any()
  let mut has_src_port = false
  let mut has_dst_port = false
  let mut has_single_dport = false
  let mut has_multiport_dports = false
  let mut has_ambiguous_dst_port = false
  let multiport_dst_ports : Array[PortRange] = []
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
  let state_match_flags : Array[String] = []
  let unmodeled_flags : Array[String] = []
  let ctstate_clauses : Array[(String, Bool)] = []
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
                    src_ip = r
                    negate_src_ip = neg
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
                    dst_ip = r
                    negate_dst_ip = neg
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
                    proto = p
                    negate_proto = neg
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
                    src_port = pr
                    has_src_port = true
                    negate_src_port = neg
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
                    dst_port = pr
                    has_dst_port = true
                    has_single_dport = true
                    negate_dst_port = neg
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
            // Parse `-m multiport --dports` as a discrete set of `PortRange` intervals
            // (never a `[min, max]` bounding box). Note: `--ports` matches `src OR dst` and
            // therefore remains an unmodeled flag instead of narrowing `dst_port`.
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, val_span, next_idx)) => {
                idx = next_idx
                has_unmodeled_match = true
                push_unique_string(unmodeled_modules, "multiport")
                has_dst_port = true
                match parse_port_range_list(val) {
                  Some(ranges) =>
                    if neg || has_single_dport || has_multiport_dports {
                      has_ambiguous_dst_port = true
                      push_unique_string(unmodeled_flags, flag)
                    } else {
                      has_multiport_dports = true
                      for pr in ranges {
                        multiport_dst_ports.push(pr)
                      }
                    }
                  None => {
                    diagnostics.push({
                      code: "PARSE006",
                      message: "invalid multiport destination port list '\{val}'",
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
                negate_in_iface = neg
              }
              None => has_error = true
            }
          "-o" | "--out-interface" =>
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, _, next_idx)) => {
                idx = next_idx
                out_iface = Some(val)
                negate_out_iface = neg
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
                  _ => {
                    has_unmodeled_match = true
                    push_unique_string(unmodeled_modules, lower)
                  }
                }
              }
              None => has_error = true
            }
          "--ctstate" | "--state" =>
            // Capture connection-tracking state clauses and their exact flag source explicitly
            // so M3 reports complete, order-independent review details and applies the static
            // `ESTABLISHED,RELATED` suppression heuristic conservatively.
            match consume_text_arg(tokens, idx, flag, tok.span, diagnostics) {
              Some((val, _, next_idx)) => {
                idx = next_idx
                has_unmodeled_match = true
                push_unique_string(state_match_flags, flag)
                ctstate_clauses.push((val, neg))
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
              Some((target, _, next_idx)) => {
                idx = next_idx
                action = Some(parse_action(target))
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
            // --tcp-flags, --ports, --sports) without dropping subsequent flags.
            has_unmodeled_match = true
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
  let resolved_action = match action {
    Some(a) => a
    None => {
      diagnostics.push({
        code: "PARSE004",
        message: "rule in chain '\{chain_name}' missing '-j <TARGET>' action",
        span: line_span,
      })
      return
    }
  }
  if has_error {
    return
  }
  let match_space = match
    MatchSpace::new(src_ip, dst_ip, proto, src_port, dst_port) {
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
  state_match_flags.sort()
  unmodeled_flags.sort()
  let effective_multiport_dst_ports = if has_ambiguous_dst_port {
    []
  } else {
    multiport_dst_ports
  }
  let has_explicit_dst_port = !has_ambiguous_dst_port &&
    (has_single_dport || has_multiport_dports)
  let is_established_return = is_pure_established_return(
    unmodeled_modules, unmodeled_flags, effective_multiport_dst_ports, ctstate_clauses,
  )
  let rule : Rule = {
    line: line_span.line,
    span: line_span,
    chain: chain_name,
    match_space,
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
    has_explicit_dst_port,
    multiport_dst_ports: effective_multiport_dst_ports,
    unmodeled_modules,
    state_match_flags,
    unmodeled_flags,
    is_established_return,
  }
  let chain_idx = ensure_chain_index(tb, chain_name, line_span)
  let rules = tb.chains[chain_idx].rules
  if is_insert {
    let raw_pos = match insert_pos {
      Some(p) => p - 1
      None => 0
    }
    let clamped = if raw_pos < 0 {
      0
    } else if raw_pos > rules.length() {
      rules.length()
    } else {
      raw_pos
    }
    rules.insert(clamped, rule)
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
/// Returns `true` if `kind` begins a new flag or negation clause.
fn is_flag_or_bang(kind : TokenKind) -> Bool {
  match kind {
    Flag(_) | Bang => true
    _ => false
  }
}

///|
/// Parses a 1-based positive integer rule index (used by `-I <CHAIN> <num>`).
fn parse_positive_int(s : String) -> Int32? {
  if s.length() == 0 {
    return None
  }
  let mut n = 0
  for c in s {
    if c < '0' || c > '9' {
      return None
    }
    n = n * 10 + (c.to_int() - '0'.to_int())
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
/// Parses a comma-separated `multiport` port/range list (e.g. `"80,443,8000:8010"`)
/// into a discrete `Array[PortRange]` without merging into a `[min, max]` bounding box.
fn parse_port_range_list(raw : String) -> Array[PortRange]? {
  let parts = raw.split(",").collect()
  if parts.is_empty() {
    return None
  }
  let out : Array[PortRange] = []
  for part in parts {
    let item = part.to_owned()
    if item.length() == 0 {
      return None
    }
    match PortRange::parse(item) {
      Some(pr) => out.push(pr)
      None => return None
    }
  }
  Some(out)
}

///|
/// Static alert-suppression heuristic: returns `true` iff a rule's unmodeled filters consist
/// strictly of non-negated `conntrack`/`state` clauses matching only `ESTABLISHED` and/or
/// `RELATED` state names, with no extra unknown flags or multiport clauses.
/// Note: this is a conservative syntactic heuristic to avoid alert fatigue on standard
/// return-traffic rules, not a dynamic connection-direction proof.
fn is_pure_established_return(
  unmodeled_modules : Array[String],
  unmodeled_flags : Array[String],
  multiport_dst_ports : Array[PortRange],
  ctstate_clauses : Array[(String, Bool)],
) -> Bool {
  if !unmodeled_flags.is_empty() || ctstate_clauses.is_empty() {
    return false
  }
  let allow_multiport = !multiport_dst_ports.is_empty()
  for m in unmodeled_modules {
    if m != "conntrack" &&
      m != "state" &&
      !(allow_multiport && m == "multiport") {
      return false
    }
  }
  for clause in ctstate_clauses {
    let (raw_states, negated) = clause
    if negated {
      return false
    }
    let parts = raw_states.split(",").collect()
    if parts.is_empty() {
      return false
    }
    for part in parts {
      let state = part.to_owned().to_upper()
      if state != "ESTABLISHED" && state != "RELATED" {
        return false
      }
    }
  }
  true
}
