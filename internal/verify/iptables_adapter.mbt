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
/// Validate the filter domain before consulting either policy.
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
  chain~ : String = DefaultComparisonEntry,
  in_iface? : String,
  out_iface? : String,
  ctstate? : String,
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
    chain~,
    in_iface?,
    out_iface?,
    ctstate?,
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
    self.chain,
    self.in_iface,
    self.out_iface,
    self.ctstate,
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
      chain: self.chain,
      in_iface: self.in_iface,
      out_iface: self.out_iface,
      ctstate: self.ctstate,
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
  commits : Array[@lib.Token],
) -> Map[Int32, Int32] {
  let mut last_diagnostic = 0
  for diag in parsed.diagnostics {
    last_diagnostic = last_diagnostic.max(diag.span.line)
  }
  let ends = Map([])
  // On parse failure only lexically intact, line-leading COMMITs survive.
  for token in commits {
    if token.span.line > last_diagnostic {
      break
    }
    ends[token.span.line] = true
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
// Static callers only. Do not prune by protocol, previous actions or budgets
// here. A helper can be shared by multiple entries, including through Goto.
fn comparison_callers(
  index : Map[String, Array[@lib.Chain]],
) -> Map[String, Array[String]] {
  let callers : Map[String, Array[String]] = Map([])
  for entry in ["INPUT", "OUTPUT", "FORWARD"] {
    let pending = [entry]
    while pending.pop() is Some(name) {
      guard index.get(name) is Some([chain]) else { continue }
      match callers.get(name) {
        Some(entries) if entries.contains(entry) => continue
        Some(entries) => entries.push(entry)
        None => callers[name] = [entry]
      }
      for rule in chain.rules {
        if rule.action.target_chain() is Some(target) &&
          !@lib.is_builtin_chain_in_table(ComparisonTable, target) {
          pending.push(target)
        }
      }
    }
  }
  callers
}

///|
fn ComparisonQuery::unsupported_rule(
  self : ComparisonQuery,
  rule : @lib.Rule,
  entries : Array[String],
) -> (String, String)? {
  if rule.negate_in_iface || rule.negate_out_iface {
    return Some(("interface", "negated interface conditions are unsupported"))
  }
  if rule.in_iface is Some(_) || rule.out_iface is Some(_) {
    // Only a static path from this entry can require its packet names.
    // Removing the last edge from another hook must not add a requirement.
    fn applicable(entry : String) -> Bool {
      (entry != "OUTPUT" || rule.in_iface is None) &&
      (entry != "INPUT" || rule.out_iface is None)
    }
    if entries.contains(self.chain) {
      if !applicable(self.chain) {
        return Some(
          ("interface", "interface direction does not apply to \{self.chain}"),
        )
      }
      if rule.in_iface is Some(_) && self.in_iface is None {
        return Some(
          ("interface", "supply inIface for inbound interface conditions"),
        )
      }
      if rule.out_iface is Some(_) && self.out_iface is None {
        return Some(
          ("interface", "supply outIface for outbound interface conditions"),
        )
      }
    } else if !entries.is_empty() && !entries.any(applicable) {
      return Some(
        ("interface", "interface direction does not apply to any calling entry"),
      )
    }
  }
  if !rule.state_clauses.is_empty() {
    // A known state cannot discharge another extension or an unknown list
    // member. Only chains statically reachable from this query are inspected.
    if rule.ctstate_selector() is None {
      return Some(("state", "unsupported state condition or additional match"))
    }
    if entries.contains(self.chain) && self.ctstate is None {
      return Some(("state", "supply ctstate for conntrack state conditions"))
    }
  } else if rule.has_unmodeled_match ||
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
  let (parsed, markers) = @lib.parse_iptables_with_markers(text, ipv6=self.ipv6)
  let tables = parsed.policy.tables
  if !parsed.diagnostics.is_empty() {
    let indices = diagnostic_tables(parsed, markers)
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
  // outside the selected entry. The AST retains a rule's directive span, not the argument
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
  // Marked negations touch a following field on the same physical line.
  let mut owner = 0
  for token in markers {
    if token.kind is Bang {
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
  guard markers.any(t => t.span == table.span && t.kind is TableHeader("filter")) else {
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
  guard table.find_chain(self.chain) is Some(chain) else {
    let code = if self.chain == "INPUT" {
      "missingInput"
    } else {
      "missingChain"
    }
    invalid.push(
      issue(code, "missing \{self.chain} declaration", Some(index), None),
    )
    return None
  }
  guard markers.any(t => {
      t.span == chain.span && t.kind is ChainDecl(name) && name == self.chain
    }) &&
    chain.default_policy is (Accept | Drop) else {
    invalid.push(
      issue(
        "missingDefault",
        "expected an explicit \{self.chain} default",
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
  let has_users = table.chains.any(c => c.default_policy is None)
  let chains = partition_index(Some(table))
  let callers = comparison_callers(chains)
  // Only selected rules choose the partitioner. A helper used by another
  // entry must not change shadow pruning or the budget for a flat entry.
  let flat = chain.rules.all(r => {
    r.action is (Accept | Drop) &&
    r.in_iface is None &&
    r.out_iface is None &&
    r.is_exact_match_space()
  })
  for other in table.chains {
    let entries = callers.get(other.name).unwrap_or([])
    // Syntax is still checked for the whole file. Unsupported conditions
    // only affect this query when the chain is statically reachable from
    // the selected entry, including jumps after an earlier terminator.
    // Unreachable chains keep the conservative whole-file parse, but they
    // cannot force the query itself to UNKNOWN.
    let reachable = other.name == self.chain || entries.contains(self.chain)
    if !reachable {
      continue
    }
    // Like trace_packet, resolve a declared user chain before considering
    // target extensions such as MARK.
    for rule in other.rules {
      if self.unsupported_rule(rule, entries) is Some((code, message)) {
        unsupported.push(issue(code, message, Some(index), Some(rule.span)))
        continue
      }
      let action : InputAction = match rule.action {
        Accept => Accept
        Drop => Drop
        Return => continue
        Jump(target) | Goto(target) if chains.contains(target) &&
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
      if flat && other.name == self.chain {
        rules.push({ space: rule.match_space, action, span: rule.span, })
      }
    }
  }
  // Reject cycles that the selected entry can statically reach, even when
  // a selector would make the back edge miss for this query. A cycle in a
  // disconnected component cannot affect the query. If cycle reporting
  // was truncated, keep the conservative UNKNOWN fallback: an omitted
  // edge might still be reachable.
  if has_users {
    let mut truncated = None
    for d in @lib.analyze_table_topology(table) {
      if d.code == "FW008" {
        truncated = Some(d)
        continue
      }
      if d.code == "FW004" {
        let reachable = d.chain == self.chain ||
          callers.get(d.chain).unwrap_or([]).contains(self.chain)
        if reachable {
          unsupported.push(issue("chain", d.message, Some(index), Some(d.span)))
        }
      }
    }
    if truncated is Some(d) {
      unsupported.push(issue("chain", d.message, Some(index), Some(d.span)))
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
      out_iface: self.out_iface,
      ctstate: self.ctstate,
      ipv6: self.ipv6,
    },
    text,
    original,
    multi: if flat {
      None
    } else {
      Some(chains)
    },
    rules: ReadOnlyArray::from_array(rules),
    fallback: if chain.default_policy is Accept {
      Accept
    } else {
      Drop
    },
  })
}
