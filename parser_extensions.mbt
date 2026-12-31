///|
fn RuleDraft::read_module(self : RuleDraft, name : String) -> Unit {
  let lower = name.to_lower()
  if lower == "conntrack" {
    self.conntrack_modules += 1
  }
  match lower {
    "tcp" => self.tcp_module = true
    "udp" => self.udp_module = true
    "comment" => ()
    "multiport" => self.multiport_module = true
    _ => push_unique_string(self.unmodeled_modules, lower)
  }
}

///|
/// Record syntax facts only. Interpretation of connection state belongs to analysis.
fn RuleDraft::read_states(
  self : RuleDraft,
  opt : RuleOption,
  arg : (String, SourceSpan),
) -> Unit raise RuleParseError {
  let (raw, span) = arg
  let states = []
  for part in raw.split(",") {
    if part.length() == 0 {
      raise rule_error("PARSE004", span, "empty state in '\{opt.flag}' list")
    }
    states.push(part.to_owned().to_upper())
  }
  self.state_clauses.push({
    flag: opt.flag,
    states,
    negated: opt.negated,
    bound_to_conntrack: self.conntrack_modules == 1,
  })
}

///|
fn RuleDraft::read_action(
  self : RuleDraft,
  opt : RuleOption,
  arg : (String, SourceSpan),
  table_name : String,
) -> Unit raise RuleParseError {
  let (target, span) = arg
  if self.action is Some(_) {
    raise rule_error("PARSE004", span, "duplicate '-j'/'-g' action in rule")
  }
  if opt.flag is ("-g" | "--goto") {
    if is_builtin_verdict_target(target) ||
      is_builtin_chain_in_table(table_name, target) {
      raise rule_error(
        "PARSE004",
        span,
        "'-g'/'--goto' requires a user-defined chain target, not built-in target '\{target}'",
      )
    }
    self.action = Some(Goto(target))
  } else {
    self.action = Some(parse_action(target))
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
    "ACCEPT" | "DROP" | "REJECT" | "RETURN" | "LOG" | "QUEUE" => true
    _ => false
  }
}
