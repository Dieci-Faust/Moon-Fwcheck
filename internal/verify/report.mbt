///|
pub struct Report {
  text : String
  violated : Bool
  undecided : Bool
  diagnostics : Array[@lib.Diagnostic]
}

///|
fn verdict_label(v : @lib.TraceVerdict) -> String {
  match v {
    Accept => "ACCEPT"
    Drop => "DROP"
    Reject => "REJECT"
  }
}

///|
fn Expectation::to_string(self : Expectation) -> String {
  match self {
    Exact(v) => verdict_label(v)
    NoAccept => "NO_ACCEPT"
  }
}

///|
fn Status::to_string(self : Status) -> String {
  match self {
    Satisfied => "satisfied"
    Violated => "violated"
    Undecided => "undecided"
  }
}

///|
/// Stream compact single-trace fragments into a bounded report. No part of
/// the batch reaches stdout until this writer has finished successfully.
priv struct Writer {
  builder : StringBuilder
  mut remaining : Int32
  diagnostics : Array[@lib.Diagnostic]
  traces : @compare.TraceEnvelope
  table : @lib.Table?
}

///|
fn Writer::append(self : Writer, text : StringView) -> Unit raise VerifyError {
  let bytes = @utf8.encode(text).length()
  guard bytes <= self.remaining else {
    raise Invalid(
      "verification report too large. Reduce the batch or input size.",
    )
  }
  self.remaining -= bytes
  self.builder.write_view(text)
}

///|
fn Writer::start(
  parsed : @lib.ParseResult,
  source_uri : String,
  table_index : Int32?,
  summary : Map[String, Int32],
  max_bytes : Int32,
) -> Writer raise VerifyError {
  // Keep the original document's diagnostics, even for an explicit selection.
  let diagnostics = @lib.analyze_policy(parsed.policy)
  let base = @lib.render_report(
    Json,
    source_uri~,
    parse_diagnostics=parsed.diagnostics,
    diagnostics~,
  )
  guard base.strip_suffix(",\"traces\":[]}") is Some(header) else {
    raise Invalid("unexpected diagnostics report layout")
  }
  let out : Writer = {
    builder: StringBuilder::StringBuilder(),
    remaining: max_bytes,
    diagnostics,
    traces: @compare.TraceEnvelope::json() catch {
      @compare.Invalid(message) => raise Invalid(message)
    },
    table: table_index.map(i => parsed.policy.tables[i]),
  }
  let family = if parsed.policy.is_ipv6 { "ipv6" } else { "ipv4" }
  let index = table_index.map(@json.to_json).unwrap_or(Json::null())
  out.append(header)
  out.append(",\"family\":\"\{family}\",\"tableIndex\":\{index.stringify()},")
  out.append("\"summary\":\{@json.to_json(summary).stringify()},\"checks\":[")
  out
}

///|
fn Writer::finish(
  self : Writer,
  violated~ : Bool,
  undecided~ : Bool,
) -> Report raise VerifyError {
  self.append("]}")
  {
    text: self.builder.to_string(),
    violated,
    undecided,
    diagnostics: self.diagnostics,
  }
}

///|
fn Writer::begin_check(
  self : Writer,
  i : Int32,
  expected : Expectation,
  limit : Int32,
) -> Unit raise VerifyError {
  if i > 0 {
    self.append(",")
  }
  self.append(
    "{\"index\":\{i},\"expect\":\"\{expected.to_string()}\",\"maxSteps\":\{limit},",
  )
}

///|
fn Writer::evidence(self : Writer, check : Check) -> Unit raise VerifyError {
  let actual = check.actual
    .map(v => @json.to_json(verdict_label(v)))
    .unwrap_or(Json::null())
  self.append(
    "\"status\":\"\{check.status.to_string()}\",\"actual\":\{actual.stringify()},\"trace\":",
  )
  let trace = self.traces.json_trace(check.trace) catch {
    @compare.Invalid(message) => raise Invalid(message)
  }
  self.append(trace)
}

///|
/// In a bare fragment the parser uses the first rule span as the missing
/// declaration's span. Explicit declarations occupy their own physical line.
/// Check all rules because an insert may have changed their order.
fn Writer::assumptions(
  self : Writer,
  entry : String,
  inbound : String?,
  outbound : String?,
  used_default_accept : Bool,
) -> Unit raise VerifyError {
  let notes : Array[String] = []
  if used_default_accept &&
    self.table is Some(table) &&
    table.find_chain(entry) is Some(chain) &&
    chain.rules.any(rule => rule.span == chain.span) {
    notes.push("implicitDefaultAccept")
  }
  if entry == "INPUT" && outbound is Some(_) {
    notes.push("inputWithOutputInterface")
  }
  if entry == "OUTPUT" && inbound is Some(_) {
    notes.push("outputWithInputInterface")
  }
  if (inbound is Some(name) && name.has_suffix("+")) ||
    (outbound is Some(name) && name.has_suffix("+")) {
    notes.push("literalInterfacePlus")
  }
  if !notes.is_empty() {
    self.append("\"assumptions\":\{@json.to_json(notes).stringify()},")
  }
}

///|
pub fn evaluate(
  parsed : @lib.ParseResult,
  requirements : Array[Requirement],
  source_uri~ : String,
  table_index~ : Int32?,
  max_total_steps~ : Int32,
  max_bytes~ : Int32,
) -> Report raise VerifyError {
  let checks = verify(
    parsed.policy,
    requirements,
    table_index~,
    max_total_steps~,
  )
  let summary : Map[String, Int32] = {
    "satisfied": 0,
    "violated": 0,
    "undecided": 0,
  }
  for check in checks {
    summary[check.status.to_string()] += 1
  }
  let out = Writer::start(
    parsed,
    source_uri,
    checks[0].table_index,
    summary,
    max_bytes,
  )
  for i, check in checks {
    out.begin_check(
      i,
      check.requirement.expected,
      check.requirement.query.max_steps,
    )
    let query = check.requirement.query
    out.assumptions(
      query.chain,
      query.packet.in_iface,
      query.packet.out_iface,
      check.trace.outcome is DefaultPolicy(Accept),
    )
    out.evidence(check)
    out.append("}")
  }
  out.finish(
    violated=summary["violated"] > 0,
    undecided=summary["undecided"] > 0,
  )
}
