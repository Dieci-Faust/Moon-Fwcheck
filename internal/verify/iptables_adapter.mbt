///|
/// Parse diagnostics retain the original code, message and character span.
/// There is no invented table or coordinate for a missing input.
pub struct PolicyDiagnostic {
  side : PolicySide
  source_uri : String
  table_index : Int32?
  span : @lib.SourceSpan?
  code : String
  message : String
}

///|
/// Only Ready provides evaluable policies. Unsupported covers the whole domain.
pub enum ComparisonPreparation {
  Ready(PreparedComparison)
  InvalidPolicies(ReadOnlyArray[PolicyDiagnostic])
  UnsupportedPolicies(ReadOnlyArray[PolicyDiagnostic])
}

///|
/// Validate the domain before consulting either policy. IPv4 TCP filter/INPUT
/// is fixed by this entry point. A port singleton is represented by (p, p).
pub fn prepare_comparison(
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
  src~ : String,
  dst~ : String,
  sport~ : (Int32, Int32),
  dport~ : (Int32, Int32),
  max_regions~ : Int32,
  max_total_steps~ : Int32,
  max_steps~ : Int32 = 10000,
) -> ComparisonPreparation raise VerifyError {
  guard 0 <= max_regions &&
    max_regions <= 256 &&
    0 <= max_total_steps &&
    max_total_steps <= 50000 &&
    1 <= max_steps &&
    max_steps <= 100000 else {
    raise Invalid("invalid comparison budgets")
  }
  guard @lib.Ipv4Cidr::parse(src) is Some(s) &&
    @lib.Ipv4Cidr::parse(dst) is Some(d) else {
    raise Invalid("expected IPv4 addresses or CIDRs")
  }
  guard @lib.PortRange::new(sport.0, sport.1) is Some(sp) &&
    @lib.PortRange::new(dport.0, dport.1) is Some(dp) else {
    raise Invalid("expected inclusive port ranges in 0..65535")
  }
  let region : Region = {
    src: V4(s.to_range()),
    dst: V4(d.to_range()),
    sport: sp,
    dport: dp,
  }
  let invalid = []
  let unsupported = []
  // Inspect both sides before applying precedence, including with zero fuel.
  let a = adapt_input(Left, left_uri, left, invalid, unsupported)
  let b = adapt_input(Right, right_uri, right, invalid, unsupported)
  if !invalid.is_empty() {
    InvalidPolicies(ReadOnlyArray::from_array(invalid))
  } else if !unsupported.is_empty() {
    UnsupportedPolicies(ReadOnlyArray::from_array(unsupported))
  } else {
    guard a is Some(l) && b is Some(r) else {
      raise Invalid("missing policy after successful preflight")
    }
    Ready({
      left: l,
      right: r,
      region,
      max_regions,
      max_total_steps,
      max_steps,
    })
  }
}

///|
/// Diagnostics are not sorted (e.g. lexer errors precede parser diagnostics).
/// Attribute lines to the parser's actual tables, stopping at a leading
/// COMMIT. A stray token after COMMIT must not inherit the preceding table.
fn diagnostic_tables(
  parsed : @lib.ParseResult,
  lex : @lib.LexResult,
) -> Map[Int32, Int32] {
  let mut last_diagnostic = 0
  for diag in parsed.diagnostics {
    last_diagnostic = last_diagnostic.max(diag.span.line)
  }
  let ends = Map([])
  let mut last_line = 0
  for token in lex.tokens {
    if token.span.line > last_diagnostic {
      break
    }
    if token.span.line != last_line && token.kind is Word("COMMIT") {
      ends[token.span.line] = true
    }
    last_line = token.span.line
  }
  // The parser skips directives on lexically invalid lines.
  for error in lex.errors {
    ends.remove(error.span.line)
  }
  let owners = Map([])
  for i, table in parsed.policy.tables {
    if table.span.line > last_diagnostic {
      break
    }
    let limit = match parsed.policy.tables.get(i + 1) {
      Some(next) => next.span.line.min(last_diagnostic + 1)
      None => last_diagnostic + 1
    }
    for line in table.span.line..<limit {
      owners[line] = i
      if ends.contains(line) {
        break
      }
    }
  }
  owners
}

///|
/// Every selector here must be fully captured by a positive MatchSpace.
/// In particular, an interface wildcard can pass is_exact_match_space().
fn unsupported_input_rule(rule : @lib.Rule) -> (String, String)? {
  if rule.in_iface is Some(_) ||
    rule.out_iface is Some(_) ||
    rule.negate_in_iface ||
    rule.negate_out_iface {
    return Some(("interface", "interface conditions are unsupported"))
  }
  if !rule.state_clauses.is_empty() {
    return Some(("state", "state conditions are unsupported"))
  }
  if rule.has_unmodeled_match ||
    !rule.unmodeled_modules.is_empty() ||
    !rule.unmodeled_flags.is_empty() {
    return Some(("unmodeled", "rule contains an unmodeled condition"))
  }
  if !rule.is_exact_match_space() {
    return Some(("negation", "negated selectors are unsupported"))
  }
  if !(rule.match_space.proto is (Tcp | Any)) {
    return Some(("protocol", "expected TCP or a wildcard protocol"))
  }
  None
}

///|
fn adapt_input(
  side : PolicySide,
  source_uri : String,
  bytes : Bytes,
  invalid : Array[PolicyDiagnostic],
  unsupported : Array[PolicyDiagnostic],
) -> PreparedInput? {
  fn issue(
    code : String,
    message : String,
    table_index : Int32?,
    span : @lib.SourceSpan?,
  ) -> PolicyDiagnostic {
    { side, source_uri, table_index, span, code, message, }
  }
  if bytes.length() > 4 * 1024 * 1024 {
    invalid.push(issue("size", "policy exceeds 4 MiB", None, None))
    return None
  }
  let text = @utf8.decode(bytes, ignore_bom=true) catch {
    _ => {
      invalid.push(issue("encoding", "expected a UTF-8 policy", None, None))
      return None
    }
  }
  if @terminal.check_input(bytes, max_lines=20000) is Some(error) {
    let message = match error {
      TooManyLines => "policy exceeds 20000 lines"
      LineTooLong => "policy line exceeds 10238 UTF-8 bytes"
      BareCr => "policy contains a bare CR"
      ContainsNul => "policy contains NUL"
    }
    invalid.push(issue("input", message, None, None))
    return None
  }
  // parse_iptables_v4 includes lexer diagnostics. Use the same decoded text
  // for the token evidence since the public AST omits TableBuilder.explicit.
  let parsed = @lib.parse_iptables_v4(text)
  let lex = @lib.lex_iptables(text)
  let tokens = lex.tokens
  let tables = parsed.policy.tables
  if !parsed.diagnostics.is_empty() {
    let indices = diagnostic_tables(parsed, lex)
    for diag in parsed.diagnostics {
      invalid.push(
        issue(
          diag.code,
          diag.message,
          indices.get(diag.span.line),
          Some(diag.span),
        ),
      )
    }
    return None
  }
  for i, table in tables {
    if !table.committed || table.has_parse_errors {
      invalid.push(
        issue("incomplete", "incomplete policy", Some(i), Some(table.span)),
      )
      return None
    }
  }
  guard tables.search_by(t => t.name == "filter") is Some(index) else {
    invalid.push(issue("missingFilter", "missing *filter table", None, None))
    return None
  }
  let table = tables[index]
  guard tokens.any(t => t.span == table.span && t.kind is TableHeader("filter")) else {
    invalid.push(
      issue(
        "implicitFilter",
        "expected an explicit *filter header",
        Some(index),
        Some(table.span),
      ),
    )
    return None
  }
  guard table.find_chain("INPUT") is Some(chain) else {
    invalid.push(
      issue("missingInput", "missing INPUT declaration", Some(index), None),
    )
    return None
  }
  guard tokens.any(t => t.span == chain.span && t.kind is ChainDecl("INPUT")) &&
    chain.default_policy is (Accept | Drop) else {
    invalid.push(
      issue(
        "missingDefault",
        "expected an explicit INPUT default",
        Some(index),
        Some(chain.span),
      ),
    )
    return None
  }
  // Point at the displaced filter, or the first extra table if filter is first.
  if tables.length() > 1 {
    let at = if index == 0 { 1 } else { index }
    unsupported.push(
      issue(
        "table",
        "expected a single filter table",
        Some(at),
        Some(tables[at].span),
      ),
    )
    return None
  }
  let rules = []
  let before = unsupported.length()
  for other in table.chains {
    if other.name == "INPUT" {
      continue
    }
    if (other.name == "FORWARD" || other.name == "OUTPUT") &&
      other.rules.is_empty() {
      continue
    }
    unsupported.push(
      issue(
        "chain",
        "unsupported chain '\{other.name}'",
        Some(index),
        Some(other.span),
      ),
    )
  }
  for rule in chain.rules {
    if unsupported_input_rule(rule) is Some((code, message)) {
      unsupported.push(issue(code, message, Some(index), Some(rule.span)))
      continue
    }
    let action : InputAction = match rule.action {
      Accept => Accept
      Drop => Drop
      _ => {
        unsupported.push(
          issue(
            "action",
            "unsupported action '\{rule.action.to_string()}'",
            Some(index),
            Some(rule.span),
          ),
        )
        continue
      }
    }
    rules.push({ space: rule.match_space, action, span: rule.span, })
  }
  guard unsupported.length() == before else { return None }
  guard @compare.select_table(parsed.policy, table.name, Some(index))
    is Some(original) else {
    invalid.push(
      issue(
        "selection",
        "invalid table selection",
        Some(index),
        Some(table.span),
      ),
    )
    return None
  }
  let origin : PolicyOrigin = {
    side,
    source_uri,
    table_index: index,
    table: table.name,
    table_span: table.span,
    chain: chain.name,
    chain_span: chain.span,
  }
  Some({
    origin,
    text,
    original,
    rules: ReadOnlyArray::from_array(rules),
    fallback: if chain.default_policy is Accept {
      Accept
    } else {
      Drop
    },
  })
}
