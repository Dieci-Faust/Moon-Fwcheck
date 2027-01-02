///|
priv enum InputKind {
  Rules
  Packets
  Requirements
  PathQuery
  ComparisonRange
}

///|
/// Keep at most one byte beyond the limit. This lets the two-policy
/// preflight diagnose oversized input alongside errors in the other file.
async fn read_bounded(reader : &@io.BinaryReader, limit : Int32) -> Bytes {
  let buf = @buffer.Buffer()
  while reader.read() is Some(chunk) {
    let room = limit - buf.length()
    if chunk.length() > room {
      buf.write_bytesview(chunk[:room + 1])
      break
    }
    buf.write_bytesview(chunk)
  }
  buf.to_bytes()
}

///|
async fn read_input(reader : &@io.BinaryReader, kind : InputKind) -> String {
  let (label, mib) = match kind {
    Rules => ("policy", 4)
    Packets => ("packet list", 1)
    Requirements => ("requirement list", 1)
    PathQuery => ("path query", 1)
    ComparisonRange => ("comparison range", 1)
  }
  let limit = mib * 1024 * 1024
  let bytes = read_bounded(reader, limit)
  if bytes.length() > limit {
    raise Invalid("\{label} exceeds \{mib} MiB")
  }
  let text = @utf8.decode(bytes, ignore_bom=true) catch {
    _ => raise Invalid("expected a UTF-8 \{label}")
  }
  if kind is Rules {
    validate_input(bytes)
  }
  text
}

///|
async fn load_comparison_policy(path : String) -> Bytes {
  let limit = 4 * 1024 * 1024
  if path == "-" {
    return read_bounded(stdin, limit)
  }
  let file = @fs.open(path, mode=ReadOnly)
  defer file.close()
  read_bounded(file, limit)
}

///|
fn validate_input(rules : Bytes) -> Unit raise CliError {
  match @terminal.check_input(rules, max_lines=20000) {
    Some(TooManyLines) => raise Invalid("policy exceeds 20000 lines")
    Some(LineTooLong) => raise Invalid("policy line exceeds 10238 UTF-8 bytes")
    Some(BareCr) => raise Invalid("policy contains a bare CR. Use LF or CRLF.")
    Some(ContainsNul) => raise Invalid("policy contains NUL")
    None => ()
  }
}

///|
async fn load_input(path : String, kind : InputKind) -> String {
  if path == "-" {
    return read_input(stdin, kind)
  }
  let file = @fs.open(path, mode=ReadOnly)
  defer file.close()
  read_input(file, kind)
}

///|
/// Encode a filesystem path as a URI reference, never as an arbitrary URL.
fn file_uri(path : String, windows~ : Bool = @path.sep == '\\') -> String {
  if path == "-" {
    return "stdin.iptables"
  }
  // Backslashes are ordinary file name characters on POSIX. On Windows,
  // strip the extended-length prefix before recognizing drives and UNC hosts.
  let normalized = if windows {
    let slashed = path.replace_all(old="\\", new="/")
    match slashed.strip_prefix("//?/") {
      Some(rest) =>
        if rest.split_once("/") is Some((name, tail)) &&
          name.to_upper() == "UNC" {
          "//" + tail.to_owned()
        } else {
          rest.to_owned()
        }
      None => slashed
    }
  } else {
    path
  }
  let bytes = @utf8.encode(normalized)
  let out = StringBuilder::StringBuilder()
  fn letter(b : Byte) -> Bool {
    (b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z')
  }
  let drive = windows && bytes is [first, b':', b'/', ..] && letter(first)
  if drive {
    out.write_string("file:///")
  } else if bytes.has_prefix(b"//") {
    out.write_string(if windows { "file:" } else { "file://" })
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
    match @terminal.check_name(name) {
      Some(NameTooLong) =>
        raise Invalid(
          "table, chain, target, interface, module and option names are limited to 128 characters",
        )
      Some(InvalidCharacter) =>
        raise Invalid(
          "control characters and whitespace are not supported in table, chain, target, interface, module or option names",
        )
      None => ()
    }
  }
  fn check_optional(name : String?) -> Unit raise CliError {
    if name is Some(value) {
      check(value)
    }
  }
  if query is Some(q) {
    check(q.table)
    check(q.chain)
    check_optional(q.packet.in_iface)
    check_optional(q.packet.out_iface)
  }
  for table in policy.tables {
    check(table.name)
    for chain in table.chains {
      check(chain.name)
      for rule in chain.rules {
        check_optional(rule.action.target_chain())
        check_optional(rule.in_iface)
        check_optional(rule.out_iface)
        rule.unmodeled_flags.each(check)
        rule.unmodeled_modules.each(check)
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
fn parse_policy(
  rules : String,
  ipv6 : Bool,
  query : Query?,
  allow_empty_tables~ : Bool = false,
) -> @lib.ParseResult raise CliError {
  let parsed = if ipv6 {
    @lib.parse_iptables_v6(rules)
  } else {
    @lib.parse_iptables_v4(rules)
  }
  // A declared, empty table can still explain a missing entry in a trace.
  let empty = if allow_empty_tables {
    parsed.policy.tables.is_empty()
  } else {
    parsed.policy.tables.all(t => t.chains.is_empty())
  }
  if parsed.diagnostics.is_empty() && empty {
    raise Invalid("no policy found in input")
  }
  validate_symbols(parsed.policy, query)
  parsed
}

///|
fn report_status(
  parse_errors~ : Bool,
  violated~ : Bool = false,
  undecided~ : Bool,
  diagnostics : Array[@lib.Diagnostic],
  fail_on : @lib.Severity?,
) -> Int32 {
  if parse_errors {
    2
  } else if violated {
    4
  } else if undecided {
    3
  } else if diagnostics.any(d => meets_threshold(d.severity, fail_on)) {
    1
  } else {
    0
  }
}

///|
fn evaluate(opts : Options, rules : String) -> (String, Int32) raise CliError {
  let parsed = parse_policy(rules, opts.ipv6, opts.query)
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
  let status = report_status(
    parse_errors=!parsed.diagnostics.is_empty(),
    undecided=traces is [trace] &&
      !(trace.outcome is (RuleVerdict(_) | DefaultPolicy(_))),
    diagnostics,
    opts.fail_on,
  )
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
fn evaluate_path(
  file : String,
  rules : String,
  query : String,
  max_output_bytes~ : Int32 = 16 * 1024 * 1024,
) -> (String, Int32) raise CliError {
  let parsed = parse_policy(rules, false, None, allow_empty_tables=true)
  let report = @ingress.evaluate(
    rules,
    parsed,
    query,
    source_uri=file_uri(file),
    max_bytes=max_output_bytes,
  ) catch {
    @ingress.Invalid(message) => raise Invalid(message)
  }
  let status = report_status(
    parse_errors=report.parse_errors,
    undecided=report.undecided,
    [],
    None,
  )
  (report.text, status)
}

///|
fn evaluate_comparison(
  opts : CompareOptions,
  left_rules : String,
  right_rules : String,
  queries : Array[@compare.Query],
  max_output_bytes~ : Int32 = 16 * 1024 * 1024,
) -> (String, Int32) raise CliError {
  let left = parse_policy(left_rules, opts.ipv6, None, allow_empty_tables=true)
  let right = parse_policy(
    right_rules,
    opts.ipv6,
    None,
    allow_empty_tables=true,
  )
  let report = @compare.evaluate(
    left,
    right,
    queries,
    left_uri=file_uri(opts.left),
    right_uri=file_uri(opts.right),
    left_index=opts.left_index,
    right_index=opts.right_index,
    max_total_steps=50000,
    // run() appends one LF to compact JSON and SARIF.
    max_bytes=max_output_bytes - 1,
    format=opts.format,
  ) catch {
    @compare.Invalid(message) => raise Invalid(message)
  }
  let status = report_status(
    parse_errors=!left.diagnostics.is_empty() || !right.diagnostics.is_empty(),
    undecided=report.undecided,
    report.diagnostics,
    opts.fail_on,
  )
  (report.text, status)
}

///|
priv enum VerificationBatch {
  Concrete(Array[@verify.Requirement])
  Ranges(Array[@verify.RangeRequirement])
}

///|
fn parse_verification(
  opts : VerifyOptions,
  text : String,
) -> VerificationBatch raise CliError {
  try {
    if opts.ranges {
      Ranges(@verify.parse_ranges(text, opts.ipv6, max_ranges=16))
    } else {
      Concrete(@verify.parse_requirements(text, opts.ipv6, max_packets=256))
    }
  } catch {
    @verify.Invalid(message) => raise Invalid(message)
  }
}

///|
fn evaluate_verification(
  opts : VerifyOptions,
  rules : String,
  requirements : VerificationBatch,
  max_output_bytes~ : Int32 = 16 * 1024 * 1024,
) -> (String, Int32) raise CliError {
  let parsed = parse_policy(rules, opts.ipv6, None, allow_empty_tables=true)
  let source_uri = file_uri(opts.file)
  let table_index = opts.table_index
  let max_total_steps = 50000
  // Include the final LF written by run().
  let max_bytes = max_output_bytes - 1
  let report = try {
    match requirements {
      Concrete(batch) =>
        @verify.evaluate(
          parsed,
          batch,
          source_uri~,
          table_index~,
          max_total_steps~,
          max_bytes~,
        )
      Ranges(batch) =>
        @verify.evaluate_ranges(
          parsed,
          batch,
          source_uri~,
          table_index~,
          max_total_steps~,
          max_bytes~,
        )
    }
  } catch {
    @verify.Invalid(message) => raise Invalid(message)
  }
  let status = report_status(
    parse_errors=!parsed.diagnostics.is_empty(),
    violated=report.violated,
    undecided=report.undecided,
    report.diagnostics,
    opts.fail_on,
  )
  (report.text, status)
}

///|
fn evaluate_range_comparison(
  query : @verify.ComparisonQuery,
  left : Bytes,
  right : Bytes,
  left_path~ : String,
  right_path~ : String,
  partition~ : RangePartition = Global,
  compact~ : Bool = false,
  max_output_bytes~ : Int32 = 16 * 1024 * 1024,
) -> (String, Int32) raise CliError {
  try {
    let left_uri = file_uri(left_path)
    let right_uri = file_uri(right_path)
    let result = match partition {
      Global => query.compare_bytes(left, right, left_uri~, right_uri~)
      Local => query.compare_local_bytes(left, right, left_uri~, right_uri~)
      Adaptive =>
        query.compare_adaptive_bytes(left, right, left_uri~, right_uri~)
    }
    // Finish the entire bounded document before touching stdout. Reserve LF.
    let text = @verify.render_comparison(
      result,
      max_bytes=max_output_bytes - 1,
      compact~,
    )
    let status = match result {
      Err(_) => 2
      Ok({ verdict: Different(_), .. }) => 4
      Ok({ verdict: Unknown, .. }) => 3
      Ok({ verdict: Equivalent, .. }) => 0
    }
    (text, status)
  } catch {
    @verify.Invalid(message) => raise Invalid(message)
  }
}

///|
async fn run(argv : ArrayView[String]) -> Int32 {
  let (text, code) = match parse_args(argv) {
    Display(text) => (text, 0)
    Run(opts) => evaluate(opts, load_input(opts.file, Rules))
    TracePath(file, query) =>
      evaluate_path(file, load_input(file, Rules), load_input(query, PathQuery))
    Verify(opts) => {
      let text = load_input(opts.requirements, Requirements)
      let requirements = parse_verification(opts, text)
      evaluate_verification(opts, load_input(opts.file, Rules), requirements)
    }
    CompareRange(left, right, range, ipv6, partition, compact) => {
      let input = load_input(range, ComparisonRange)
      let query = @verify.parse_comparison_query(input, ipv6~) catch {
        @verify.Invalid(message) => raise Invalid(message)
      }
      evaluate_range_comparison(
        query,
        load_comparison_policy(left),
        load_comparison_policy(right),
        left_path=left,
        right_path=right,
        partition~,
        compact~,
      )
    }
    Compare(opts) => {
      let packets = load_input(opts.packets, Packets)
      let queries = @compare.parse_queries(packets, opts.ipv6, max_packets=256) catch {
        @compare.Invalid(message) => raise Invalid(message)
      }
      evaluate_comparison(
        opts,
        load_input(opts.left, Rules),
        load_input(opts.right, Rules),
        queries,
      )
    }
  }
  write_output(stdout.text, text)
  code
}

///|
async fn write_output(writer : &@io.TextWriter, text : String) -> Unit {
  // The whole document has already passed validation. Bound the transient
  // UTF-8 encoding buffer without cutting through a Unicode surrogate pair.
  let chunk = 32 * 1024
  let mut start = 0
  while text.length() - start > chunk {
    let mut end = start + chunk
    if text[end - 1].is_leading_surrogate() {
      end -= 1
    }
    writer.write(text[start:end])
    start = end
  }
  writer.write(text[start:])
  if !text.has_suffix("\n") {
    writer.write("\n")
  }
}

///|
fn cli_message(error : CliError) -> String {
  match error {
    Usage(text) => text.strip_suffix("\n").unwrap_or(text[:]).to_owned()
    Invalid(message) => @terminal.escape_controls(message)
  }
}

///|
async fn main {
  let status = run(@env.args()[1:]) catch {
    CliError::_ as err => {
      eprintln("moon-fwcheck: \{cli_message(err)}")
      2
    }
    err => {
      eprintln(
        "moon-fwcheck: I/O failure: \{@terminal.escape_controls(err.to_string())}",
      )
      2
    }
  }
  if status != 0 {
    @env.exit(status)
  }
}
