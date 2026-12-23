///|
priv enum DnatEvidence {
  Rewrite(@lib.Ipv4Addr, Int32?)
  Unsupported
  Unrelated
}

///|
/// Only the terminal event can supply a mapping. Let trace_packet handle
/// jumps, ordering, definite mismatches, and missing interface information.
fn dnat_evidence(
  tokens : Array[@lib.Token],
  table_index : Int32,
  policy : @lib.PolicyFile,
  trace : @lib.TraceResult,
) -> DnatEvidence {
  guard trace.steps.last() is Some(step) &&
    trace.stop_span == Some(step.span) &&
    trace.stop_chain == step.chain else {
    return Unrelated
  }
  let reasons = match (trace.outcome, step.event) {
    (UnmodeledTarget("DNAT"), Matched(Jump("DNAT"))) => []
    (UncertainMatch, Uncertain(Jump("DNAT"), [UnmodeledMatch(flags)])) => flags
    _ => return Unrelated
  }
  guard policy.tables.get(table_index) is Some(table) &&
    table.name == "nat" &&
    trace.table == table.name &&
    table.find_chain("DNAT") is None &&
    table.chains.filter(c => c.name == step.chain) is [chain] else {
    return Unrelated
  }
  guard chain.rules.filter(r => r.span == step.span) is [rule] &&
    rule.chain == step.chain &&
    rule.action is Jump("DNAT") &&
    rule.state_clauses.is_empty() &&
    rule.unmodeled_modules.is_empty() &&
    rule.unmodeled_flags == reasons &&
    source_rule(tokens, table, rule) is Some(line) else {
    return Unrelated
  }
  // Repeated selectors also appear in this array. Never discard those or
  // an unrecognized match option when explaining an uncertain event.
  for flag in rule.unmodeled_flags {
    if !(flag
      is ("--to-destination" | "--random" | "--random-fully" | "--persistent")) &&
      !flag.has_prefix("--to-destination=") {
      return Unrelated
    }
  }
  guard rule.unmodeled_flags is ["--to-destination"] else { return Unsupported }
  // The parser deduplicates opaque flags. Check multiplicity on the original
  // tokens, including options before -j, and require this exact final clause.
  guard line
    is [
      .. prefix,
      { kind: Flag("-j"), span: jump, },
      { kind: Word("DNAT"), .. },
      { kind: Flag("--to-destination"), .. },
      { kind: Word(raw), .. },
    ] else {
    return Unsupported
  }
  // A closing quote or '!' can create separate tokens without whitespace.
  // Reject an attached target and leave ambiguous selectors unexplained.
  guard prefix.last() is Some(prev) && prev.span.col + prev.span.len < jump.col else {
    return Unsupported
  }
  for i, token in prefix {
    if i > 0 {
      let prev = prefix[i - 1].span
      if prev.col + prev.len >= token.span.col {
        return Unrelated
      }
    }
    if token.kind is Flag("--to-destination") {
      return Unsupported
    }
  }
  match raw.split_once(":") {
    None =>
      match @lib.Ipv4Addr::parse(raw) {
        Some(addr) => Rewrite(addr, None)
        None => Unsupported
      }
    Some((host, port)) => {
      // Even equal endpoints (80:80 or 80-80) denote a range here.
      guard !rule.negate_proto &&
        rule.match_space.proto is (Tcp | Udp) &&
        @lib.Ipv4Addr::parse(host.to_owned()) is Some(addr) &&
        @lib.PortRange::parse(port.to_owned()) is Some(range) &&
        range.start > 0 &&
        range.start.to_string()[:] == port else {
        return Unsupported
      }
      Rewrite(addr, Some(range.start))
    }
  }
}

///|
/// Both spans originate in this same lexer stream. The parser records the
/// directive span even with a leading counter, and preserves it across -I.
fn source_rule(
  tokens : Array[@lib.Token],
  table : @lib.Table,
  rule : @lib.Rule,
) -> ArrayView[@lib.Token]? {
  let mut selected = false
  for i, token in tokens {
    if token.kind is TableHeader(name) {
      selected = name == table.name && token.span == table.span
    }
    if token.span == rule.span {
      guard selected &&
        token.kind
        is (Flag("-A") | Flag("-I") | Flag("--insert") | Flag("--append")) &&
        tokens.get(i + 1) is Some({ kind: Word(chain), .. }) &&
        chain == rule.chain else {
        return None
      }
      let mut end = i + 2
      while end < tokens.length() && !(tokens[end].kind is Newline) {
        end += 1
      }
      return Some(tokens[i:end])
    }
  }
  None
}
