///|
pub struct Report {
  text : String
  undecided : Bool
  diagnostics : Array[@lib.Diagnostic]
}

///|
fn location(trace : @lib.TraceResult, index : Int32) -> Json {
  let (kind, span) = match trace.steps.get(index) {
    Some(step) => ("step", Some(step.span))
    None => ("stop", trace.stop_span)
  }
  let position : Json = match span {
    Some(s) =>
      {
        "line": @json.to_json(s.line),
        "column": @json.to_json(s.col),
        "length": @json.to_json(s.len),
      }
    None => Json::null()
  }
  { "kind": @json.to_json(kind), "span": position }
}

///|
fn difference(pair : Pair) -> Json {
  match pair.first_difference {
    None => Json::null()
    Some(i) =>
      {
        "index": @json.to_json(i),
        "left": location(pair.left, i),
        "right": location(pair.right, i),
      }
  }
}

///|
priv struct Side {
  uri : String
  index : Int32?
  errors : Array[@lib.ParseDiagnostic]
  diagnostics : Array[@lib.Diagnostic]
  traces : Array[@lib.TraceResult]
}

///|
/// Buffer only serialized fragments until the entire batch fits. In particular,
/// keep neither side's full step tree alive while preparing the other side.
priv struct Output {
  builder : StringBuilder
  mut remaining : Int32
}

///|
fn Output::append(self : Output, text : StringView) -> Unit raise CompareError {
  let bytes = @utf8.encode(text).length()
  if bytes > self.remaining {
    raise Invalid(
      "comparison report too large. Reduce the batch or input size.",
    )
  }
  self.remaining -= bytes
  self.builder.write_view(text)
}

///|
/// The single-source renderer emits compact JSON. Compute the fixed envelope
/// from an empty report, then pass through the serialized trace (including
/// large arrays of steps) without decoding it into a second tree. Reject a
/// renderer layout change instead of clipping unverified offsets.
struct TraceEnvelope {
  format : @lib.ReportFormat
  prefix : StringView
  suffix : StringView
}

///|
fn envelope(format : @lib.ReportFormat) -> TraceEnvelope raise CompareError {
  let (key, suffix) : (StringView, StringView) = match format {
    Json => ("\"traces\":[", "]}")
    Sarif => ("\"results\":[", "]}]}")
    Text => raise Invalid("compare supports JSON or SARIF")
  }
  let empty = @lib.render_report(format, source_uri="")
  guard empty.strip_suffix(suffix) is Some(prefix) && prefix.has_suffix(key) else {
    raise Invalid("invalid trace report envelope")
  }
  { format, prefix, suffix, }
}

///|
fn TraceEnvelope::item(
  self : TraceEnvelope,
  trace : @lib.TraceResult,
  uri~ : String = "",
) -> StringView raise CompareError {
  let text = @lib.render_report(self.format, source_uri=uri, traces=[trace])
  guard text.strip_prefix(self.prefix) is Some(body) &&
    body.strip_suffix(self.suffix) is Some(item) &&
    item.has_prefix("{") &&
    item.has_suffix("}") else {
    raise Invalid("unexpected trace report layout")
  }
  item
}

///|
/// A batch of verification traces shares a single JSON envelope.
pub fn TraceEnvelope::json() -> TraceEnvelope raise CompareError {
  envelope(Json)
}

///|
pub fn TraceEnvelope::json_trace(
  self : TraceEnvelope,
  trace : @lib.TraceResult,
) -> StringView raise CompareError {
  self.item(trace)
}

///|
fn Side::table_index(self : Side) -> Json {
  self.index.map(@json.to_json).unwrap_or(Json::null())
}

///|
fn Side::write_metadata(self : Side, out : Output) -> Unit raise CompareError {
  let report = @lib.render_report(
    Json,
    source_uri=self.uri,
    parse_diagnostics=self.errors,
    diagnostics=self.diagnostics,
  )
  guard report.strip_suffix(",\"traces\":[]}") is Some(fields) else {
    raise Invalid("unexpected diagnostics report layout")
  }
  out.append(fields)
  out.append(",\"tableIndex\":\{self.table_index().stringify()}}")
}

///|
fn write_json(
  out : Output,
  left : Side,
  right : Side,
  pairs : Array[Pair],
  traces : TraceEnvelope,
) -> Unit raise CompareError {
  let summary : Map[String, Int32] = {
    "undecided": 0,
    "verdictChanged": 0,
    "pathChanged": 0,
    "same": 0,
  }
  for pair in pairs {
    summary[pair.classification.to_string()] += 1
  }
  out.append("{\"left\":")
  left.write_metadata(out)
  out.append(",\"right\":")
  right.write_metadata(out)
  out.append(",\"summary\":\{@json.to_json(summary).stringify()},\"packets\":[")
  for index, pair in pairs {
    if index > 0 {
      out.append(",")
    }
    let label = @json.to_json(pair.classification.to_string()).stringify()
    out.append(
      "{\"index\":\{index},\"classification\":\{label},\"firstDifference\":\{difference(pair).stringify()},\"left\":",
    )
    out.append(traces.item(pair.left))
    out.append(",\"right\":")
    out.append(traces.item(pair.right))
    out.append("}")
  }
  out.append("]}")
}

///|
fn Side::write_run(
  self : Side,
  out : Output,
  side : String,
  pairs : Array[Pair],
  traces : TraceEnvelope,
  header : String,
) -> Unit raise CompareError {
  let mut references = self.errors.length() + 1
  for d in self.diagnostics {
    references += if d.related_line is Some(_) { 2 } else { 1 }
  }
  for trace in self.traces {
    references += 2 + trace.steps.length()
  }
  if references > out.remaining / @utf8.encode(self.uri).length().max(1) {
    raise Invalid("SARIF source URIs too large. Use shorter paths or JSON.")
  }
  let report = @lib.render_report(
    Sarif,
    source_uri=self.uri,
    parse_diagnostics=self.errors,
    diagnostics=self.diagnostics,
  )
  guard report.strip_prefix(header) is Some(run) &&
    run.strip_suffix(traces.suffix) is Some(findings) else {
    raise Invalid("unexpected SARIF report layout")
  }
  out.append(findings)
  let source : Map[String, Json] = {
    "side": @json.to_json(side),
    "sourceUri": @json.to_json(self.uri),
    "tableIndex": self.table_index(),
  }
  for index, pair in pairs {
    if index > 0 || !self.errors.is_empty() || !self.diagnostics.is_empty() {
      out.append(",")
    }
    let trace = self.traces[index]
    let result = traces.item(trace, uri=self.uri)
    write_sarif_trace(
      out,
      result,
      source,
      index,
      pair,
      has_steps=!trace.steps.is_empty(),
    )
  }
  out.append("],\"properties\":\{Json::object(source).stringify()}}")
}

///|
/// Only decode the small TRACE001 object preceding codeFlows. The delimiter
/// cannot occur inside an escaped JSON string, even for quoted chain names.
fn write_sarif_trace(
  out : Output,
  result : StringView,
  source : Map[String, Json],
  index : Int32,
  pair : Pair,
  has_steps~ : Bool,
) -> Unit raise CompareError {
  let (head, flow) = match result.split_once(",\"codeFlows\":") {
    Some((head, tail)) if has_steps &&
      tail.has_prefix("[") &&
      tail.has_suffix("]}") => (head.to_owned() + "}", Some(tail))
    None if !has_steps => (result.to_owned(), None)
    _ => raise Invalid("unexpected SARIF code flow layout")
  }
  let entry = @json.parse(head) catch {
    _ => raise Invalid("invalid SARIF trace")
  }
  guard entry is { "ruleId": "TRACE001", "properties": Object(props), .. } else {
    raise Invalid("missing SARIF trace properties")
  }
  for k, v in source {
    props[k] = v
  }
  props["packetIndex"] = @json.to_json(index)
  props["classification"] = @json.to_json(pair.classification.to_string())
  props["firstDifference"] = difference(pair)
  let encoded = entry.stringify()
  if flow is Some(tail) {
    out.append(encoded[:encoded.length() - 1])
    out.append(",\"codeFlows\":")
    out.append(tail)
  } else {
    out.append(encoded)
  }
}

///|
fn render(
  left : Side,
  right : Side,
  pairs : Array[Pair],
  format : @lib.ReportFormat,
  max_bytes : Int32,
) -> String raise CompareError {
  let out : Output = {
    builder: StringBuilder::StringBuilder(),
    remaining: max_bytes,
  }
  let traces = envelope(format)
  if format == Sarif {
    guard traces.prefix.split_once("\"runs\":[") is Some((header, _)) else {
      raise Invalid("missing SARIF runs")
    }
    let header = "\{header}\"runs\":["
    out.append(header)
    left.write_run(out, "left", pairs, traces, header)
    out.append(",")
    right.write_run(out, "right", pairs, traces, header)
    out.append("]}")
  } else {
    write_json(out, left, right, pairs, traces)
  }
  out.builder.to_string()
}

///|
pub fn evaluate(
  left : @lib.ParseResult,
  right : @lib.ParseResult,
  queries : Array[Query],
  left_uri~ : String,
  right_uri~ : String,
  left_index~ : Int32?,
  right_index~ : Int32?,
  max_total_steps~ : Int32,
  max_bytes~ : Int32,
  format~ : @lib.ReportFormat,
) -> Report raise CompareError {
  guard select_table(left.policy, "filter", left_index) is Some(a) else {
    raise Invalid("left table index must select a filter table")
  }
  guard select_table(right.policy, "filter", right_index) is Some(b) else {
    raise Invalid("right table index must select a filter table")
  }
  guard compare(a, b, queries, max_total_steps~) is Some(pairs) else {
    raise Invalid(
      "comparison exceeds \{max_total_steps} total steps. Reduce the batch size.",
    )
  }
  let lhs : Side = {
    uri: left_uri,
    index: a.index,
    errors: left.diagnostics,
    diagnostics: @lib.analyze_policy(left.policy),
    traces: pairs.map(p => p.left),
  }
  let rhs : Side = {
    uri: right_uri,
    index: b.index,
    errors: right.diagnostics,
    diagnostics: @lib.analyze_policy(right.policy),
    traces: pairs.map(p => p.right),
  }
  let text = render(lhs, rhs, pairs, format, max_bytes)
  {
    text,
    undecided: pairs.any(p => p.classification == Undecided),
    diagnostics: [..lhs.diagnostics, ..rhs.diagnostics],
  }
}
