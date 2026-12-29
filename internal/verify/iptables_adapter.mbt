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
/// Validate the filter/INPUT domain before consulting either policy.
/// Existing callers default to IPv4 TCP. A port singleton is (p, p).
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
  ipv6~ : Bool = false,
  proto~ : @lib.Protocol = Tcp,
  in_iface? : String,
) -> ComparisonPreparation raise VerifyError {
  let query = comparison_query(
    src,
    dst,
    sport,
    dport,
    max_regions,
    max_total_steps,
    max_steps,
    ipv6~,
    proto~,
    in_iface?,
  )
  query.preflight(left, right, left_uri~, right_uri~)
}

///|
/// Package-local callers can construct a query without the JSON parser.
fn ComparisonQuery::preflight(
  self : ComparisonQuery,
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
) -> ComparisonPreparation raise VerifyError {
  validate_comparison_options(
    self.max_regions,
    self.max_total_steps,
    self.max_steps,
    self.proto,
    self.in_iface,
  )
  guard self.region.matches_family(self.ipv6) else {
    raise Invalid("comparison bounds do not match the selected address family")
  }
  let invalid = []
  let unsupported = []
  // Inspect both sides before applying precedence, including with zero fuel.
  let a = self.adapt_input(Left, left_uri, left, invalid, unsupported)
  let b = self.adapt_input(Right, right_uri, right, invalid, unsupported)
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
      region: self.region,
      proto: self.proto,
      in_iface: self.in_iface,
      max_regions: self.max_regions,
      max_total_steps: self.max_total_steps,
      max_steps: self.max_steps,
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
/// A fixed inbound name is checked separately from the tuple selectors.
/// Keep the existing conservative admission for requests without a name.
fn unsupported_input_rule(
  rule : @lib.Rule,
  in_iface : String?,
) -> (String, String)? {
  if rule.out_iface is Some(_) || rule.negate_in_iface || rule.negate_out_iface {
    return Some(
      ("interface", "outbound or negated interface conditions are unsupported"),
    )
  }
  if rule.in_iface is Some(_) && in_iface is None {
    return Some(
      ("interface", "supply inIface for inbound interface conditions"),
    )
  }
  if !rule.state_clauses.is_empty() {
    return Some(("state", "state conditions are unsupported"))
  }
  if rule.has_unmodeled_match ||
    !rule.unmodeled_modules.is_empty() ||
    !rule.unmodeled_flags.is_empty() {
    return Some(("unmodeled", "rule contains an unmodeled condition"))
  }
  if rule.negate_proto {
    return Some(("negation", "negated protocols are unsupported"))
  }
  // A rule for the other transport is a counted skip in the original trace.
  if !(rule.match_space.proto is (Tcp | Udp | Any)) {
    return Some(("protocol", "expected TCP, UDP or a wildcard protocol"))
  }
  None
}

///|
fn ComparisonQuery::adapt_input(
  self : ComparisonQuery,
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
  // Policies without address conditions still inherit the query's family.
  let parsed = if self.ipv6 {
    @lib.parse_iptables_v6(text)
  } else {
    @lib.parse_iptables_v4(text)
  }
  // The parser includes lexer diagnostics. Use the same decoded text for
  // token evidence since the public AST omits TableBuilder.explicit.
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
  // Match the CLI's validate_symbols on the whole file, including chains
  // outside INPUT. The AST retains a rule's directive span, not the argument
  // span. Never interpolate the rejected name into a new diagnostic.
  let prior_errors = invalid.length()
  for i, table in tables {
    if !table.committed || table.has_parse_errors {
      invalid.push(
        issue("incomplete", "incomplete policy", Some(i), Some(table.span)),
      )
      return None
    }
    fn check_symbol(name : String, span : @lib.SourceSpan) -> Unit {
      let (code, message) = match @terminal.check_name(name) {
        Some(NameTooLong) => ("nameTooLong", "name exceeds 128 characters")
        Some(InvalidCharacter) =>
          ("invalidName", "control character or whitespace in name")
        None => return
      }
      invalid.push(issue(code, message, Some(i), Some(span)))
    }
    check_symbol(table.name, table.span)
    for chain in table.chains {
      check_symbol(chain.name, chain.span)
      for rule in chain.rules {
        if rule.action.target_chain() is Some(target) {
          check_symbol(target, rule.span)
        }
        if rule.in_iface is Some(name) {
          check_symbol(name, rule.span)
        }
        if rule.out_iface is Some(name) {
          check_symbol(name, rule.span)
        }
        rule.unmodeled_flags.each(name => check_symbol(name, rule.span))
        rule.unmodeled_modules.each(name => check_symbol(name, rule.span))
      }
    }
  }
  // Unlike a closing quote, a standalone negation must be separated from
  // the next field. Use the lexer so quoted comments and escapes stay opaque.
  // After a clean parse each Bang belongs to a rule in the latest table.
  let mut owner = 0
  for i, token in tokens {
    if token.kind is Bang &&
      tokens.get(i + 1) is Some(next) &&
      !(next.kind is Newline) &&
      token.span.line == next.span.line &&
      token.span.col + token.span.len == next.span.col {
      while owner + 1 < tables.length() &&
            tables[owner + 1].span.line <= token.span.line {
        owner += 1
      }
      invalid.push(
        issue(
          "missingSeparator",
          "expected whitespace after '!'",
          Some(owner),
          Some(token.span),
        ),
      )
    }
  }
  if invalid.length() != prior_errors {
    return None
  }
  guard tables.search_by(t => t.name == ComparisonTable) is Some(index) else {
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
  guard table.find_chain(ComparisonEntry) is Some(chain) else {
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
  // An explicit filter table cannot contain implicit user chains. The
  // parser also rejects duplicate declarations and reserved action names.
  // Keep diagnostics for extra built-in hooks ahead of rule issues.
  let mut has_users = false
  for other in table.chains {
    if other.default_policy is None {
      has_users = true
    } else if other.name != ComparisonEntry && !other.rules.is_empty() {
      unsupported.push(
        issue(
          "chain",
          "unsupported chain '\{other.name}'",
          Some(index),
          Some(other.span),
        ),
      )
    }
  }
  // OrderedRule stores only the positive tuple. Flattening an exclusion
  // could treat the excluded set as terminal and hide later cuts.
  let multi = if has_users ||
    chain.rules.any(r => {
      r.action is Return || r.in_iface is Some(_) || !r.is_exact_match_space()
    }) {
    Some(partition_index(Some(table)))
  } else {
    None
  }
  for other in table.chains {
    if other.name != ComparisonEntry && !(other.default_policy is None) {
      continue
    }
    // Inspect even unreachable rules. Like trace_packet, resolve a declared
    // user chain before considering target extensions such as MARK.
    for rule in other.rules {
      if unsupported_input_rule(rule, self.in_iface) is Some((code, message)) {
        unsupported.push(issue(code, message, Some(index), Some(rule.span)))
        continue
      }
      let action : InputAction = match rule.action {
        Accept => Accept
        Drop => Drop
        Return => continue
        Jump(target) | Goto(target) if multi is Some(chains) &&
          chains.contains(target) &&
          !@lib.is_builtin_chain_in_table(table.name, target) => continue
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
      if multi is None {
        rules.push({ space: rule.match_space, action, span: rule.span, })
      }
    }
  }
  // Conservatively reject all cycles, even those behind disjoint selectors.
  // The topology pass also checks disconnected components without recursion.
  if has_users {
    for d in @lib.analyze_table_topology(table) {
      // Keep the topology pass's truncation notice after the last cycle.
      if d.code == "FW004" || d.code == "FW008" {
        unsupported.push(issue("chain", d.message, Some(index), Some(d.span)))
      }
    }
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
    ipv6: parsed.policy.is_ipv6,
    admission: {
      origin,
      default_policy: chain.default_policy,
      in_iface: self.in_iface,
      ipv6: self.ipv6,
    },
    text,
    original,
    multi,
    rules: ReadOnlyArray::from_array(rules),
    fallback: if chain.default_policy is Accept {
      Accept
    } else {
      Drop
    },
  })
}
