///|
/// The table parser already advanced past this line. Stop at the first error
/// and report it there, with the span chosen by the failing read or check.
priv suberror RuleParseError {
  InvalidRule(ParseDiagnostic)
}

///|
fn rule_error(
  code : String,
  span : SourceSpan,
  message : String,
) -> RuleParseError {
  InvalidRule({ code, span, message, })
}

///|
/// The first token is the directive, even on counter-prefixed lines.
priv struct RuleCursor {
  tokens : ArrayView[Token]
  mut idx : Int32
}

///|
fn parse_rule_line(
  tb : TableBuilder,
  tokens : ArrayView[Token],
  diagnostics : Array[ParseDiagnostic],
) -> Unit {
  try {
    let cursor : RuleCursor = { tokens, idx: 0, }
    let (chain, insert_at) = cursor.read_header(tb)
    let draft = RuleDraft::new()
    while cursor.idx < tokens.length() {
      cursor.read_option(draft, tb.name, tb.is_ipv6)
    }
    let rule = draft.finish(chain, tokens[0].span, tb.is_ipv6)
    tb.write_rule(rule, insert_at)
  } catch {
    InvalidRule(diagnostic) => diagnostics.push(diagnostic)
  }
}

///|
/// Consume the directive, chain name and optional 1-based insert position.
/// Return a zero-based offset for inserts and None for appends. Looking up
/// the chain's length must never create a chain for a rejected bare rule.
fn RuleCursor::read_header(
  self : RuleCursor,
  tb : TableBuilder,
) -> (String, Int32?) raise RuleParseError {
  let tokens = self.tokens
  if tokens.length() < 2 {
    raise rule_error(
      "PARSE004",
      tokens[0].span,
      "rule missing chain name after '-A'/'-I'",
    )
  }
  let chain = match tokens[1].kind {
    Word(name) => name
    _ =>
      raise rule_error(
        "PARSE004",
        tokens[1].span,
        "expected chain name after '-A'/'-I'",
      )
  }
  self.idx = 2
  if !(tokens[0].kind is (Flag("-I") | Flag("--insert"))) {
    return (chain, None)
  }
  if tokens.length() == 2 {
    return (chain, Some(0))
  }
  let tok = tokens[2]
  let raw = match tok.kind {
    // Negative indices lex as flags. Never treat '-1' as an extension.
    Flag(s) if is_nonempty_digits(s[1:]) => s
    Word(s) => s
    _ => return (chain, Some(0))
  }
  let position = match parse_positive_int(raw) {
    Some(n) => n
    None =>
      raise rule_error(
        "PARSE004",
        tok.span,
        "invalid insert index '\{raw}' (expected positive integer within Int32 range)",
      )
  }
  let limit = match tb.chain_index.get(chain) {
    Some((i, _)) => tb.chains[i].rules.length() + 1
    None => 1
  }
  if position > limit {
    raise rule_error(
      "PARSE004",
      tok.span,
      "insert index \{position} out of bounds for chain '\{chain}' (valid range: 1..\{limit})",
    )
  }
  self.idx += 1
  (chain, Some(position - 1))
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
/// Only this step mutates the table. An explicit table may reference an
/// undeclared built-in hook, but requires a declaration for a custom chain.
fn TableBuilder::write_rule(
  self : TableBuilder,
  rule : Rule,
  insert_at : Int32?,
) -> Unit raise RuleParseError {
  let name = rule.chain
  let rules = match self.chain_index.get(name) {
    Some((i, _)) => self.chains[i].rules
    None => {
      let is_builtin = is_builtin_chain_in_table(self.name, name)
      if is_builtin_verdict_target(name) {
        raise rule_error(
          "PARSE003",
          rule.span,
          "chain name '\{name}' conflicts with a built-in action",
        )
      }
      if self.explicit && !is_builtin {
        raise rule_error(
          "PARSE003",
          rule.span,
          "rule references undeclared custom chain '\{name}' in table '*\{self.name}' (missing ':\{name} - [0:0]' declaration)",
        )
      }
      let rules = []
      self.chain_index[name] = (self.chains.length(), false)
      self.chains.push({
        name,
        is_ipv6: self.is_ipv6,
        default_policy: if is_builtin {
          Accept
        } else {
          None
        },
        span: rule.span,
        rules,
      })
      rules
    }
  }
  match insert_at {
    Some(offset) => rules.insert(offset, rule)
    None => rules.push(rule)
  }
}

///|
/// A draft belongs to one physical rule. Protocol agreement for -m tcp/udp
/// is checked before repeated selectors are widened for the public Rule.
priv struct RuleDraft {
  mut src_ip : RuleSelector[IpRange]
  mut dst_ip : RuleSelector[IpRange]
  mut src_port : RuleSelector[PortSet]
  mut dst_port : RuleSelector[PortSet]
  mut proto : Protocol?
  mut repeated_proto : Bool
  mut non_transport_proto : Bool
  mut negate_proto : Bool
  mut in_iface : String?
  mut out_iface : String?
  mut negate_in_iface : Bool
  mut negate_out_iface : Bool
  mut tcp_module : Bool
  mut udp_module : Bool
  mut conntrack_modules : Int32
  mut multiport_module : Bool
  mut modeled_multiport : Bool
  mut opaque_multiport : Bool
  mut comment : String?
  mut action : PolicyAction?
  mut requires_reject : Bool
  mut requires_log : Bool
  unmodeled_modules : Array[String]
  unmodeled_flags : Array[String]
  state_clauses : Array[StateMatchClause]
}

///|
fn RuleDraft::new() -> RuleDraft {
  {
    src_ip: Unset,
    dst_ip: Unset,
    src_port: Unset,
    dst_port: Unset,
    proto: None,
    repeated_proto: false,
    non_transport_proto: false,
    negate_proto: false,
    in_iface: None,
    out_iface: None,
    negate_in_iface: false,
    negate_out_iface: false,
    tcp_module: false,
    udp_module: false,
    conntrack_modules: 0,
    multiport_module: false,
    modeled_multiport: false,
    opaque_multiport: false,
    comment: None,
    action: None,
    requires_reject: false,
    requires_log: false,
    unmodeled_modules: [],
    unmodeled_flags: [],
    state_clauses: [],
  }
}

///|
/// Validate option combinations only after all selectors and modules are known.
fn RuleDraft::finish(
  self : RuleDraft,
  chain : String,
  span : SourceSpan,
  is_ipv6 : Bool,
) -> Rule raise RuleParseError {
  let has_ports = !(self.src_port is Unset) ||
    !(self.dst_port is Unset) ||
    self.opaque_multiport
  if has_ports &&
    (self.negate_proto || self.proto is None || self.non_transport_proto) {
    raise rule_error(
      "PARSE006", span, "port match requires explicit '-p tcp' or '-p udp'",
    )
  }
  if (self.tcp_module && (self.negate_proto || self.proto != Some(Tcp))) ||
    (self.udp_module && (self.negate_proto || self.proto != Some(Udp))) {
    raise rule_error(
      "PARSE006", span, "tcp/udp match module requires a matching positive protocol selector",
    )
  }
  // Omitting -j and -g is a valid counter-only rule.
  let action = self.action.unwrap_or(Count)
  if (self.requires_reject && action != Reject) ||
    (self.requires_log && action != Log) {
    raise rule_error(
      "PARSE004", span, "target-specific option requires its corresponding REJECT or LOG action",
    )
  }
  if self.multiport_module && (!self.modeled_multiport || self.opaque_multiport) {
    push_unique_string(self.unmodeled_modules, "multiport")
  }
  let proto = if self.repeated_proto {
    Protocol::Any
  } else {
    self.proto.unwrap_or(Any)
  }
  let any_ip = if is_ipv6 { IpRange::any_v6() } else { IpRange::any_v4() }
  let match_space = match
    MatchSpace::from_port_sets(
      self.src_ip.value_or(any_ip),
      self.dst_ip.value_or(any_ip),
      proto,
      self.src_port.value_or(PortSet::any()),
      self.dst_port.value_or(PortSet::any()),
    ) {
    Some(ms) => ms
    None =>
      raise rule_error(
        "PARSE006", span, "invalid 5-tuple match space combination in rule",
      )
  }
  self.unmodeled_modules.sort()
  self.unmodeled_flags.sort()
  // A second module after the clause is just as ambiguous as one before it.
  if self.conntrack_modules > 1 && self.state_clauses is [clause] {
    self.state_clauses[0] = { ..clause, bound_to_conntrack: false, }
  }
  {
    line: span.line,
    span,
    chain,
    match_space,
    has_explicit_dst_port: self.dst_port is Selected(_, _),
    negate_src_ip: self.src_ip.negated(),
    negate_dst_ip: self.dst_ip.negated(),
    negate_proto: !self.repeated_proto && self.negate_proto,
    negate_src_port: self.src_port.negated(),
    negate_dst_port: self.dst_port.negated(),
    in_iface: self.in_iface,
    out_iface: self.out_iface,
    negate_in_iface: self.negate_in_iface,
    negate_out_iface: self.negate_out_iface,
    comment: self.comment,
    action,
    has_unmodeled_match: !self.unmodeled_modules.is_empty() ||
    !self.unmodeled_flags.is_empty() ||
    !self.state_clauses.is_empty(),
    state_clauses: self.state_clauses,
    unmodeled_modules: self.unmodeled_modules,
    unmodeled_flags: self.unmodeled_flags,
  }
}
