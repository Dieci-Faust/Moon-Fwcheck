///|
priv struct RuleOption {
  flag : String
  span : SourceSpan
  negated : Bool
}

///|
/// Consume a flag and its optional negation. A following '! -s' belongs to
/// the next selector, while '-s ! value' is the legacy post-flag spelling.
fn RuleCursor::read_flag(self : RuleCursor) -> RuleOption raise RuleParseError {
  let tokens = self.tokens
  let prefix = tokens[self.idx].kind is Bang
  if prefix {
    self.idx += 1
    if self.idx == tokens.length() {
      raise rule_error(
        "PARSE004",
        tokens[0].span,
        "dangling negation '!' at end of rule",
      )
    }
  }
  let tok = tokens[self.idx]
  let flag = match tok.kind {
    Flag(s) => s
    Bang =>
      raise rule_error("PARSE004", tok.span, "duplicate negation '!' in rule")
    _ => raise rule_error("PARSE004", tok.span, "unexpected token in rule")
  }
  self.idx += 1
  let suffix = self.idx + 1 < tokens.length() &&
    tokens[self.idx].kind is Bang &&
    !is_flag_or_bang(tokens[self.idx + 1].kind)
  if suffix {
    if prefix {
      raise rule_error(
        "PARSE004",
        tokens[self.idx].span,
        "double negation around flag '\{flag}'",
      )
    }
    self.idx += 1
  }
  let negated = prefix || suffix
  if negated &&
    flag
    is ("-j"
    | "--jump"
    | "-g"
    | "--goto"
    | "-m"
    | "--match"
    | "--comment"
    | "--reject-with"
    | "--log-prefix"
    | "--log-level") {
    raise rule_error(
      "PARSE004",
      tok.span,
      "negation is not supported for '\{flag}'",
    )
  }
  { flag, span: tok.span, negated, }
}

///|
/// Read exactly one Word or Quoted argument. A missing argument points to
/// the flag, whereas an invalid argument points to its own original token.
fn RuleCursor::read_argument(
  self : RuleCursor,
  option : RuleOption,
) -> (String, SourceSpan) raise RuleParseError {
  let flag = option.flag
  if self.idx >= self.tokens.length() {
    raise rule_error(
      "PARSE004",
      option.span,
      "missing argument after '\{flag}'",
    )
  }
  let tok = self.tokens[self.idx]
  match tok.kind {
    Word(s) | Quoted(s) if s.length() > 0 ||
      flag is ("--comment" | "--log-prefix") => {
      if tok.kind is Quoted(_) &&
        option.span.line == tok.span.line &&
        option.span.col + option.span.len == tok.span.col {
        raise rule_error(
          "PARSE004",
          tok.span,
          "separate option '\{flag}' from its quoted argument with whitespace",
        )
      }
      if flag is ("-j" | "--jump" | "-g" | "--goto" | "-m" | "--match") &&
        s.trim().is_empty() {
        raise rule_error(
          "PARSE004",
          tok.span,
          "empty or whitespace-only argument after '\{flag}'",
        )
      }
      self.idx += 1
      (s, tok.span)
    }
    _ =>
      raise rule_error(
        "PARSE004",
        tok.span,
        "expected value argument after '\{flag}'",
      )
  }
}

///|
/// Only the cursor consumes tokens. Each known option has one argument.
/// Opaque options retain their flag and skip values up to the next flag or '!'.
fn RuleCursor::read_option(
  self : RuleCursor,
  draft : RuleDraft,
  table_name : String,
  is_ipv6 : Bool,
) -> Unit raise RuleParseError {
  let opt = self.read_flag()
  match opt.flag {
    "-s" | "--source" | "--src" =>
      draft.read_address(opt, self.read_argument(opt), is_ipv6~, source=true)
    "-d" | "--destination" | "--dst" =>
      draft.read_address(opt, self.read_argument(opt), is_ipv6~, source=false)
    "-p" | "--protocol" => draft.read_protocol(opt, self.read_argument(opt))
    "--sport" | "--source-port" =>
      draft.read_port(opt, self.read_argument(opt), source=true, multi=false)
    "--dport" | "--destination-port" =>
      draft.read_port(opt, self.read_argument(opt), source=false, multi=false)
    "--sports" | "--source-ports" =>
      draft.read_port(opt, self.read_argument(opt), source=true, multi=true)
    "--dports" | "--destination-ports" =>
      draft.read_port(opt, self.read_argument(opt), source=false, multi=true)
    "--ports" => draft.read_either_port(opt, self.read_argument(opt))
    "-i" | "--in-interface" | "-o" | "--out-interface" =>
      draft.read_interface(opt, self.read_argument(opt).0)
    "-m" | "--match" => draft.read_module(self.read_argument(opt).0)
    "--ctstate" | "--state" => draft.read_states(opt, self.read_argument(opt))
    "--comment" => draft.comment = Some(self.read_argument(opt).0)
    "-j" | "--jump" | "-g" | "--goto" =>
      draft.read_action(opt, self.read_argument(opt), table_name)
    "--reject-with" | "--log-prefix" | "--log-level" => {
      ignore(self.read_argument(opt))
      if opt.flag == "--reject-with" {
        draft.requires_reject = true
      } else {
        draft.requires_log = true
      }
    }
    _ => {
      // Reject abbreviated --jump/--goto (GNU getopt_long prefixes) and
      // attached/equals spellings of known options instead of swallowing them.
      let flag = opt.flag
      if is_disallowed_option_form(flag) {
        raise rule_error(
          "PARSE004",
          opt.span,
          "separate option from its value with whitespace and spell '--jump'/'--goto' in full",
        )
      }
      push_unique_string(draft.unmodeled_flags, flag)
      while self.idx < self.tokens.length() &&
            !is_flag_or_bang(self.tokens[self.idx].kind) {
        self.idx += 1
      }
    }
  }
}

///|
fn is_prefix_option(base : String, full : String, min_len : Int32) -> Bool {
  base.length() >= min_len &&
  base.length() <= full.length() &&
  full.has_prefix(base)
}

///|
fn is_disallowed_option_form(flag : String) -> Bool {
  if flag.length() > 2 &&
    !flag.has_prefix("--") &&
    (
      flag.has_prefix("-j") ||
      flag.has_prefix("-g") ||
      flag.has_prefix("-s") ||
      flag.has_prefix("-d") ||
      flag.has_prefix("-p") ||
      flag.has_prefix("-i") ||
      flag.has_prefix("-o") ||
      flag.has_prefix("-m")
    ) {
    return true
  }
  let has_eq = flag.contains("=")
  let base = match flag.find("=") {
    Some(eq) => flag[:eq].to_owned()
    None => flag
  }
  if is_prefix_option(base, "--jump", 3) || is_prefix_option(base, "--goto", 3) {
    return true
  }
  if !base.has_prefix("--") {
    return false
  }
  // Reject GNU getopt_long proper prefixes and '=' spellings of modeled options.
  // Keep min_len above distinct xtables extensions (e.g. --mark, --mac-source,
  // --match-set, --connlimit, --connmark, --ctstatus, --statistic, --string).
  let match_modeled = is_prefix_option(base, "--source", 4) ||
    is_prefix_option(base, "--source-port", 4) ||
    is_prefix_option(base, "--source-ports", 4) ||
    is_prefix_option(base, "--src", 4) ||
    is_prefix_option(base, "--destination", 4) ||
    is_prefix_option(base, "--destination-port", 4) ||
    is_prefix_option(base, "--destination-ports", 4) ||
    is_prefix_option(base, "--dst", 4) ||
    is_prefix_option(base, "--protocol", 4) ||
    is_prefix_option(base, "--sport", 4) ||
    is_prefix_option(base, "--sports", 4) ||
    is_prefix_option(base, "--dport", 4) ||
    is_prefix_option(base, "--dports", 4) ||
    is_prefix_option(base, "--ports", 5) ||
    is_prefix_option(base, "--in-interface", 4) ||
    is_prefix_option(base, "--out-interface", 4) ||
    is_prefix_option(base, "--match", 5) ||
    is_prefix_option(base, "--ctstate", 6) ||
    is_prefix_option(base, "--state", 6) ||
    is_prefix_option(base, "--comment", 5) ||
    is_prefix_option(base, "--reject-with", 5) ||
    is_prefix_option(base, "--log-prefix", 7) ||
    is_prefix_option(base, "--log-level", 7) ||
    base == "--s" ||
    base == "--d" ||
    base == "--p" ||
    base == "--i" ||
    base == "--o" ||
    base == "--m"
  if match_modeled {
    return has_eq ||
      !(base
      is ("--source"
      | "--src"
      | "--destination"
      | "--dst"
      | "--protocol"
      | "--source-port"
      | "--sport"
      | "--destination-port"
      | "--dport"
      | "--source-ports"
      | "--sports"
      | "--destination-ports"
      | "--dports"
      | "--ports"
      | "--in-interface"
      | "--out-interface"
      | "--match"
      | "--ctstate"
      | "--state"
      | "--comment"
      | "--reject-with"
      | "--log-prefix"
      | "--log-level"))
  }
  false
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
/// Appends `value` to `arr` only if not already present (preserves deterministic order).
fn push_unique_string(arr : Array[String], value : String) -> Unit {
  for existing in arr {
    if existing == value {
      return
    }
  }
  arr.push(value)
}
