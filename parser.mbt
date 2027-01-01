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
/// Parses an IPv4 `iptables-save` file (or bare `-A` ACL snippet) into an AST + diagnostics.
pub fn parse_iptables_v4(input : String) -> ParseResult {
  parse_iptables_internal(input, false, None)
}

///|
/// Parses an IPv6 `ip6tables-save` file (or bare `-A` ACL snippet) into an AST + diagnostics.
pub fn parse_iptables_v6(input : String) -> ParseResult {
  parse_iptables_internal(input, true, None)
}

///|
/// Internal mutable table builder used while streaming logical lines.
priv struct TableBuilder {
  name : String
  is_ipv6 : Bool
  span : SourceSpan
  chains : Array[Chain]
  // Chain array index and whether a ':CHAIN' declaration has been seen.
  chain_index : Map[String, (Int32, Bool)]
  explicit : Bool
  mut committed : Bool
  mut has_parse_errors : Bool
}

///|
/// Parses a policy and returns sparse source markers in file order.
/// On success these are explicit table headers, chain declarations, leading
/// COMMIT words, and standalone ! tokens touching the next field on their line.
/// On error only leading COMMIT words on lexically intact lines are returned
/// (even with trailing fields), so callers can attribute diagnostics to tables.
/// Each call owns its result. No markers or tokens can be supplied by the caller.
pub fn parse_iptables_with_markers(
  input : String,
  ipv6~ : Bool,
) -> (ParseResult, Array[Token]) {
  let markers = []
  let parsed = parse_iptables_internal(input, ipv6, Some(markers))
  if parsed.diagnostics.is_empty() {
    (parsed, markers)
  } else {
    // A truncated Array can still own the discarded names in its spare slots.
    (parsed, markers.filter(t => t.kind is Word("COMMIT")))
  }
}

///|
// Consume the line before the next call reuses the lexer's buffers. Preserve
// the public diagnostic order: lexical errors first, then parser recovery.
fn parse_iptables_internal(
  input : String,
  is_ipv6 : Bool,
  markers : Array[Token]?,
) -> ParseResult {
  let lexer = IptablesLexer::new(input)
  let lexical : Array[ParseDiagnostic] = []
  let diagnostics : Array[ParseDiagnostic] = []
  let tables : Array[Table] = []
  let mut current : TableBuilder? = None
  let mut pending_bare_error = false
  while lexer.next_line() {
    let line_tokens = lexer.tokens[:]
    if !lexer.errors.is_empty() {
      for err in lexer.errors {
        lexical.push({ code: "PARSE001", message: err.message, span: err.span, })
      }
      // Even a tokenless error taints the active table. Between tables a
      // damaged header starts its own scope. Other errors await a bare rule.
      if current is Some(tb) {
        tb.has_parse_errors = true
      } else if line_tokens.is_empty() ||
        !(line_tokens[0].kind is TableHeader(_)) {
        pending_bare_error = true
      }
      if line_tokens.is_empty() {
        continue
      }
      // Keep the damaged header's scope but never execute its directives.
      if line_tokens[0].kind is TableHeader(tname) {
        if current is Some(prev) {
          if prev.explicit && !prev.committed {
            diagnostics.push({
              code: "PARSE002",
              message: "table '*\{prev.name}' missing 'COMMIT' before '*\{tname}'",
              span: prev.span,
            })
          }
          tables.push(finalize_table(prev, diagnostics))
        }
        if pending_bare_error && !tables.is_empty() {
          let last_idx = tables.length() - 1
          tables[last_idx] = { ..tables[last_idx], has_parse_errors: true, }
        }
        current = Some({
          name: tname,
          is_ipv6,
          span: line_tokens[0].span,
          chains: [],
          chain_index: Map([]),
          explicit: true,
          committed: false,
          has_parse_errors: true,
        })
        pending_bare_error = false
      }
      continue
    }
    // Support `iptables-save -c` per-rule leading `[pkts:bytes]` counters before `-A`/`-I`.
    let effective_tokens = strip_leading_rule_counter(line_tokens)
    let first = effective_tokens[0]
    if markers is Some(found) &&
      (
        first.kind is Word("COMMIT") ||
        (
          lexical.is_empty() &&
          diagnostics.is_empty() &&
          first.kind is (TableHeader(_) | ChainDecl(_))
        )
      ) {
      found.push(first)
    }
    match first.kind {
      TableHeader(tname) => {
        let valid_table = is_known_table_name(tname)
        if !valid_table {
          diagnostics.push({
            code: "PARSE002",
            message: "unknown table name '*\{tname}'",
            span: first.span,
          })
        }
        let trailing = effective_tokens.length() > 1
        if trailing {
          diagnostics.push({
            code: "PARSE002",
            message: "unexpected trailing token after '*\{tname}'",
            span: effective_tokens[1].span,
          })
        }
        if current is Some(prev) {
          if prev.explicit && !prev.committed {
            diagnostics.push({
              code: "PARSE002",
              message: "table '*\{prev.name}' missing 'COMMIT' before '*\{tname}'",
              span: prev.span,
            })
          }
          tables.push(finalize_table(prev, diagnostics))
        } else if pending_bare_error && !tables.is_empty() {
          let last_idx = tables.length() - 1
          tables[last_idx] = { ..tables[last_idx], has_parse_errors: true, }
        }
        current = Some({
          name: tname,
          is_ipv6,
          span: first.span,
          chains: [],
          chain_index: Map([]),
          explicit: true,
          committed: false,
          has_parse_errors: trailing || !valid_table,
        })
        pending_bare_error = false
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
            tables.push(finalize_table(tb, diagnostics))
            current = None
          }
          pending_bare_error = true
        } else {
          match current {
            Some(tb) => {
              tb.committed = true
              tables.push(finalize_table(tb, diagnostics))
              current = None
            }
            None => {
              pending_bare_error = true
              diagnostics.push({
                code: "PARSE002",
                message: "'COMMIT' without an active '*table' declaration",
                span: first.span,
              })
            }
          }
        }
      ChainDecl(_)
      | Flag("-A")
      | Flag("--append")
      | Flag("-I")
      | Flag("--insert") => {
        let tb = match current {
          Some(t) => t
          None => {
            let implicit : TableBuilder = {
              name: "filter",
              is_ipv6,
              span: first.span,
              chains: [],
              chain_index: Map([]),
              explicit: false,
              committed: true,
              has_parse_errors: pending_bare_error,
            }
            pending_bare_error = false
            current = Some(implicit)
            implicit
          }
        }
        let before = diagnostics.length()
        if first.kind is ChainDecl(cname) {
          parse_chain_decl(tb, cname, effective_tokens, diagnostics)
        } else {
          parse_rule_line(tb, effective_tokens, diagnostics)
        }
        if diagnostics.length() > before {
          tb.has_parse_errors = true
        } else if markers is Some(found) &&
          lexical.is_empty() &&
          diagnostics.is_empty() {
          // Use source order, including for -I. Quoted text is a single token.
          for i in 0..<(effective_tokens.length() - 1) {
            let token = effective_tokens[i]
            if token.kind is Bang &&
              token.span.col + token.span.len ==
              effective_tokens[i + 1].span.col {
              found.push(token)
            }
          }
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
        } else {
          pending_bare_error = true
        }
      }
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
    tables.push(finalize_table(rem, diagnostics))
  } else if pending_bare_error && !tables.is_empty() {
    let last_idx = tables.length() - 1
    tables[last_idx] = { ..tables[last_idx], has_parse_errors: true, }
  }
  // A name-based lookup cannot distinguish two snapshots of the same table.
  // Preserve both for analysis, but prevent a verdict based on either one.
  let first_table : Map[String, Int32] = Map([])
  for idx, table in tables {
    if first_table.get(table.name) is Some(first_idx) {
      let first = tables[first_idx]
      diagnostics.push({
        code: "PARSE002",
        message: "ambiguous table '*\{table.name}' (first defined on line \{first.span.line})",
        span: table.span,
      })
      tables[first_idx] = { ..first, has_parse_errors: true, }
      tables[idx] = { ..table, has_parse_errors: true, }
    } else {
      first_table[table.name] = idx
    }
  }
  if lexical.is_empty() {
    { policy: { is_ipv6, tables, }, diagnostics, }
  } else {
    lexical.append(diagnostics[:])
    { policy: { is_ipv6, tables, }, diagnostics: lexical, }
  }
}

///|
/// Converts a `TableBuilder` into an immutable `Table` AST node.
fn finalize_table(
  tb : TableBuilder,
  diagnostics : Array[ParseDiagnostic],
) -> Table {
  // A saved policy needs an explicit default for each used built-in hook.
  // Do not cascade a prior malformed declaration into a second error.
  if tb.explicit && tb.committed && !tb.has_parse_errors {
    for chain in tb.chains {
      if !tb.chain_index[chain.name].1 {
        diagnostics.push({
          code: "PARSE003",
          message: "missing default policy declaration for chain '\{chain.name}' in table '*\{tb.name}'",
          span: chain.span,
        })
        tb.has_parse_errors = true
      }
    }
  }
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
  line_tokens : ArrayView[Token],
  diagnostics : Array[ParseDiagnostic],
) -> Unit {
  let span = line_tokens[0].span
  if is_builtin_verdict_target(cname) {
    diagnostics.push({
      code: "PARSE003",
      message: "chain name '\{cname}' conflicts with a built-in action",
      span,
    })
    return
  }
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
  if line_tokens.length() > 2 {
    let policy_span = line_tokens[1].span
    let counter_span = line_tokens[2].span
    if policy_span.line == counter_span.line &&
      policy_span.col + policy_span.len == counter_span.col {
      diagnostics.push({
        code: "PARSE003",
        message: "missing whitespace before counter for chain ':\{cname}'",
        span: counter_span,
      })
      return
    }
    if !(line_tokens[2].kind is Counter(raw) && is_valid_counter_text(raw)) {
      diagnostics.push({
        code: "PARSE003",
        message: "invalid counter for chain ':\{cname}' (expected [packets:bytes])",
        span: line_tokens[2].span,
      })
      return
    }
    if line_tokens.length() > 3 {
      diagnostics.push({
        code: "PARSE003",
        message: "unexpected trailing token after chain ':\{cname}'",
        span: line_tokens[3].span,
      })
      return
    }
  }
  if tb.name is ("filter" | "security" | "nat" | "mangle" | "raw") &&
    is_builtin_chain_in_table(tb.name, cname) == (policy == ChainPolicy::None) {
    diagnostics.push({
      code: "PARSE003",
      message: "chain ':\{cname}' requires ACCEPT or DROP for a built-in hook and '-' for a user-defined chain",
      span: line_tokens[1].span,
    })
    return
  }
  match tb.chain_index.get(cname) {
    Some((_, true)) =>
      diagnostics.push({
        code: "PARSE003",
        message: "duplicate declaration for chain ':\{cname}'",
        span,
      })
    Some((i, false)) => {
      // A bare rule may have created this chain before its declaration.
      let chain = tb.chains[i]
      tb.chains[i] = { ..chain, default_policy: policy, span, }
      tb.chain_index[cname] = (i, true)
    }
    None => {
      tb.chain_index[cname] = (tb.chains.length(), true)
      tb.chains.push({
        name: cname,
        is_ipv6: tb.is_ipv6,
        default_policy: policy,
        span,
        rules: [],
      })
    }
  }
}

///|
/// Strips an optional `iptables-save -c` leading `[pkts:bytes]` counter token before `-A`/`-I`.
/// Fails closed (returns original tokens unchanged) if the counter format is malformed or not
/// followed by a rule directive.
fn strip_leading_rule_counter(
  line_tokens : ArrayView[Token],
) -> ArrayView[Token] {
  if line_tokens.length() < 2 {
    return line_tokens
  }
  match (line_tokens[0].kind, line_tokens[1].kind) {
    (Counter(raw), Flag("-A") | Flag("--append") | Flag("-I") | Flag("--insert")
    ) => {
      let c_span = line_tokens[0].span
      let f_span = line_tokens[1].span
      let separated = c_span.line != f_span.line ||
        c_span.col + c_span.len < f_span.col
      if separated && is_valid_counter_text(raw) {
        line_tokens[1:]
      } else {
        line_tokens
      }
    }
    _ => line_tokens
  }
}

///|
fn is_known_table_name(name : String) -> Bool {
  name is ("filter" | "security" | "nat" | "mangle" | "raw")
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
