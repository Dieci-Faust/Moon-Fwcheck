///|
/// Bound the input before tokenization, including streams without a known size.
async fn read_rules(reader : &@io.BinaryReader) -> String {
  let buf = @buffer.Buffer()
  while reader.read() is Some(chunk) {
    if chunk.length() > 4 * 1024 * 1024 - buf.length() {
      raise Invalid("policy exceeds 4 MiB")
    }
    buf.write_bytesview(chunk)
  }
  let rules = @utf8.decode(buf.to_bytes(), ignore_bom=true) catch {
    _ => raise Invalid("expected a UTF-8 policy")
  }
  validate_input(rules)
  rules
}

///|
fn validate_input(rules : String) -> Unit raise CliError {
  let mut lines = 0
  let mut width = 0
  let mut prev_cr = false
  for c in rules {
    if c == '\n' && prev_cr {
      prev_cr = false
      continue
    }
    if width == 0 {
      lines += 1
      if lines > 20000 {
        raise Invalid("policy exceeds 20000 lines")
      }
    }
    prev_cr = c == '\r'
    if prev_cr || c == '\n' {
      width = 0
    } else {
      if c == '\u0000' {
        raise Invalid("policy contains NUL")
      }
      width += 1
      if width > 16384 {
        raise Invalid("policy line exceeds 16384 characters")
      }
    }
  }
}

///|
async fn load_rules(path : String) -> String {
  if path == "-" {
    return read_rules(stdin)
  }
  let file = @fs.open(path, mode=ReadOnly)
  defer file.close()
  read_rules(file)
}

///|
/// Encode a filesystem path as a URI reference, never as an arbitrary URL.
fn file_uri(path : String) -> String {
  if path == "-" {
    return "stdin.iptables"
  }
  let bytes = @utf8.encode(path.replace_all(old="\\", new="/"))
  let out = StringBuilder::StringBuilder()
  fn letter(b : Byte) -> Bool {
    (b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z')
  }
  let drive = bytes is [first, b':', b'/', ..] && letter(first)
  if drive {
    out.write_string("file:///")
  } else if bytes.has_prefix(b"//") {
    out.write_string("file:")
  }
  for i, b in bytes {
    match b {
      _ if letter(b) || (b >= b'0' && b <= b'9') => out.write_char(b.to_char())
      b'-' | b'_' | b'.' | b'~' | b'/' => out.write_char(b.to_char())
      b':' if drive && i == 1 => out.write_char(':')
      _ => {
        out.write_char('%')
        let digits = b"0123456789ABCDEF"
        out.write_char(digits[b.to_int() >> 4].to_char())
        out.write_char(digits[b.to_int() & 15].to_char())
      }
    }
  }
  out.to_string()
}

///|
fn meets_threshold(level : @lib.Severity, threshold : @lib.Severity?) -> Bool {
  match threshold {
    None => false
    Some(Info) => true
    Some(Warning) => level != Info
    Some(Error) => level == Error
  }
}

///|
/// These names can be repeated for every visit to a chain or back edge.
/// Reject oversized symbols before building paths, without limiting comments.
fn validate_symbols(
  policy : @lib.PolicyFile,
  query : Query?,
) -> Unit raise CliError {
  fn check(name : String) -> Unit raise CliError {
    if name.char_length() > 128 {
      raise Invalid(
        "table, chain, target, interface, module and option names are limited to 128 characters",
      )
    }
    if name.any(c => @terminal.is_control(c) || c == ' ' || c == '\t') {
      raise Invalid(
        "control characters and whitespace are not supported in table, chain, target, interface, module or option names",
      )
    }
  }
  if query is Some(q) {
    check(q.table)
    check(q.chain)
    if q.packet.in_iface is Some(name) {
      check(name)
    }
    if q.packet.out_iface is Some(name) {
      check(name)
    }
  }
  for table in policy.tables {
    check(table.name)
    for chain in table.chains {
      check(chain.name)
      for rule in chain.rules {
        if rule.action.target_chain() is Some(name) {
          check(name)
        }
        if rule.in_iface is Some(name) {
          check(name)
        }
        if rule.out_iface is Some(name) {
          check(name)
        }
        for flag in rule.unmodeled_flags {
          check(flag)
        }
        for mod_name in rule.unmodeled_modules {
          check(mod_name)
        }
      }
    }
  }
}

///|
fn utf8_byte_length(s : String) -> Int64 {
  let mut total : Int64 = 0
  for c in s {
    let n = c.to_int()
    total += if n <= 0x7F {
      1
    } else if n <= 0x7FF {
      2
    } else if n <= 0xFFFF {
      3
    } else {
      4
    }
  }
  total
}

///|
fn escape_cli_controls(text : String) -> String {
  let clean = StringBuilder::StringBuilder()
  for c in text {
    if @terminal.is_control(c) {
      clean.write_string("\\u{\{c.to_int().to_string(radix=16)}}")
    } else {
      clean.write_char(c)
    }
  }
  clean.to_string()
}

///|
fn evaluate(opts : Options, rules : String) -> (String, Int32) raise CliError {
  let parsed = if opts.ipv6 {
    @lib.parse_iptables_v6(rules)
  } else {
    @lib.parse_iptables_v4(rules)
  }
  if parsed.diagnostics.is_empty() &&
    parsed.policy.tables.all(t => t.chains.is_empty()) {
    raise Invalid("no policy found in input")
  }
  validate_symbols(parsed.policy, opts.query)
  let diagnostics = @lib.analyze_policy(parsed.policy)
  let traces = match opts.query {
    None => []
    Some(query) =>
      [
        @lib.trace_packet(
          parsed.policy,
          query.packet,
          query.table,
          query.chain,
          max_steps=query.max_steps,
        ),
      ]
  }
  let status = if !parsed.diagnostics.is_empty() {
    2
  } else if traces is [trace] &&
    !(trace.outcome is (RuleVerdict(_) | DefaultPolicy(_))) {
    3
  } else if diagnostics.any(d => meets_threshold(d.severity, opts.fail_on)) {
    1
  } else {
    0
  }
  let source_uri = file_uri(opts.file)
  // SARIF repeats the source URI in each primary, related and trace location.
  // Bound that expansion before constructing the JSON tree.
  if opts.format == Sarif {
    let mut locations = parsed.diagnostics.length()
    for d in diagnostics {
      locations += if d.related_line is Some(_) { 2 } else { 1 }
    }
    for trace in traces {
      locations += 1 + trace.steps.length()
    }
    if locations > 16 * 1024 * 1024 / source_uri.length() {
      raise Invalid(
        "SARIF source URIs exceed 16 MiB. Use a shorter relative path or JSON.",
      )
    }
  }
  let report = @lib.render_report(
    opts.format,
    source_uri~,
    parse_diagnostics=parsed.diagnostics,
    diagnostics~,
    traces~,
  )
  if utf8_byte_length(report) > 16L * 1024L * 1024L {
    raise Invalid(
      "report exceeds 16 MiB. Reduce input size or narrow the query.",
    )
  }
  (report, status)
}

///|
async fn run(argv : ArrayView[String]) -> Int32 {
  let (text, code) = match parse_args(argv) {
    Display(text) => (text, 0)
    Run(opts) => evaluate(opts, load_rules(opts.file))
  }
  stdout.text.write(text)
  if !text.has_suffix("\n") {
    stdout.text.write("\n")
  }
  code
}

///|
async fn main {
  let status = run(@env.args()[1:]) catch {
    Invalid(message) => {
      eprintln("moon-fwcheck: \{escape_cli_controls(message)}")
      2
    }
    err => {
      eprintln(
        "moon-fwcheck: I/O failure: \{escape_cli_controls(err.to_string())}",
      )
      2
    }
  }
  if status != 0 {
    @env.exit(status)
  }
}
