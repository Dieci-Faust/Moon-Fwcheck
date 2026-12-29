///|
// Keep the UTF-8 limit on the complete document. Never give the caller a
// successful prefix if the second trace or a later diagnostic does not fit.
priv struct ComparisonWriter {
  builder : StringBuilder
  mut remaining : Int32
}

///|
fn ComparisonWriter::append(
  self : ComparisonWriter,
  part : StringView,
) -> Unit raise VerifyError {
  let size = @utf8.encode(part).length()
  guard size <= self.remaining else {
    raise Invalid(
      "comparison report too large. Reduce the range or input size.",
    )
  }
  self.remaining -= size
  self.builder.write_view(part)
}

///|
fn Region::comparison_json(self : Region) -> Json {
  {
    "src": ip_bounds(self.src),
    "dst": ip_bounds(self.dst),
    "sport": port_bounds(self.sport, true),
    "dport": port_bounds(self.dport, true),
  }
}

///|
fn PolicySide::json(self : PolicySide) -> Json {
  match self {
    Left => "left"
    Right => "right"
  }
}

///|
fn comparison_span(span : @lib.SourceSpan?) -> Json {
  match span {
    Some(s) =>
      {
        "line": @json.to_json(s.line),
        "column": @json.to_json(s.col),
        "length": @json.to_json(s.len),
      }
    None => Json::null()
  }
}

///|
fn ComparisonWriter::diagnostics(
  self : ComparisonWriter,
  items : ReadOnlyArray[PolicyDiagnostic],
) -> Unit raise VerifyError {
  // Many diagnostics may refer to the same long source. Escape each URI
  // once and append one diagnostic at a time, charging every occurrence.
  let uris : Map[String, String] = Map([])
  self.append("\"diagnostics\":[")
  for i, d in items {
    if i > 0 {
      self.append(",")
    }
    let uri = match uris.get(d.source_uri) {
      Some(encoded) => encoded
      None => {
        let encoded = Json::string(d.source_uri).stringify()
        uris[d.source_uri] = encoded
        encoded
      }
    }
    let index = d.table_index.map(@json.to_json).unwrap_or(Json::null())
    self.append("{\"side\":\{d.side.json().stringify()},\"sourceUri\":")
    self.append(uri)
    self.append(
      ",\"tableIndex\":\{index.stringify()},\"span\":\{comparison_span(d.span).stringify()},",
    )
    let message = @terminal.escape_controls(d.message)
    self.append(
      "\"code\":\{Json::string(d.code).stringify()},\"message\":\{Json::string(message).stringify()}}",
    )
  }
  self.append("]")
}

///|
fn ComparisonEvidence::reason_json(self : ComparisonEvidence) -> Json {
  let (kind, side, span) = match self {
    Both(_, _) => return Json::null()
    StepLimit(side, at) => ("stepLimit", side.json(), Some(at))
    StepBudget(side, at) => ("stepBudget", side.json(), at)
    RegionLimit => ("regionLimit", Json::null(), None)
    Unsupported(_) => ("unsupported", Json::null(), None)
  }
  { "kind": Json::string(kind), "side": side, "span": comparison_span(span) }
}

///|
fn ComparisonWriter::cell(
  self : ComparisonWriter,
  cell : ComparisonCell,
  traces : @compare.TraceEnvelope,
) -> Unit raise VerifyError {
  self.append("{\"region\":\{cell.region.comparison_json().stringify()},")
  self.append(
    "\"leftSteps\":\{cell.left_steps},\"rightSteps\":\{cell.right_steps},",
  )
  if cell.evidence is Both(left, right) {
    fn write_trace(trace : @lib.TraceResult) -> Unit raise VerifyError {
      let fragment = traces.json_trace(trace) catch {
        @compare.Invalid(message) => raise Invalid(message)
      }
      self.append(fragment)
    }
    self.append("\"left\":")
    write_trace(left)
    self.append(",\"right\":")
    write_trace(right)
  } else {
    self.append("\"left\":null,\"right\":null")
  }
  self.append(",\"reason\":\{cell.evidence.reason_json().stringify()}}")
}

///|
fn ComparisonWriter::report(
  self : ComparisonWriter,
  report : ComparisonReport,
) -> Unit raise VerifyError {
  guard report.original_traces.length() == report.cells.length() else {
    raise Invalid("inconsistent comparison snapshot count")
  }
  guard report.proto is (Tcp | Udp) else {
    raise Invalid("invalid comparison protocol")
  }
  let ipv6 = report.region.src.is_v6()
  guard report.region.dst.is_v6() == ipv6 else {
    raise Invalid("mixed address families in comparison report")
  }
  let (verdict, index) = match report.verdict {
    Different(i) => ("DIFFERENT", @json.to_json(i))
    Equivalent => ("EQUIVALENT", Json::null())
    Unknown => ("UNKNOWN", Json::null())
  }
  let mut used = 0
  let mut diagnostics = ReadOnlyArray::from_array([])
  for i, cell in report.cells {
    guard cell.region.matches_family(ipv6) else {
      raise Invalid("inconsistent comparison cell family")
    }
    match cell.evidence {
      Unsupported(items) => diagnostics = items
      RegionLimit => ()
      Both(left, right) => {
        guard left.packet == right.packet &&
          left.packet ==
          cell.region.comparison_packet(report.proto, report.in_iface) else {
          raise Invalid("inconsistent comparison representative packet")
        }
        guard left.steps.length() == cell.left_steps &&
          right.steps.length() == cell.right_steps else {
          raise Invalid("inconsistent comparison trace length")
        }
        guard report.original_traces[i] is Some((l, r)) &&
          l.matches(left) &&
          r.matches(right) else {
          raise Invalid("comparison trace changed after evaluation")
        }
        used += 1
      }
      StepBudget(_, _) | StepLimit(_, _) => used += 1
    }
  }
  let model : Map[String, Json] = {
    "family": if ipv6 {
      "ipv6"
    } else {
      "ipv4"
    },
    "proto": Json::string(report.proto.to_string()),
    "table": "filter",
    "chain": "INPUT",
  }
  if report.in_iface is Some(name) {
    model["inIface"] = Json::string(name)
  }
  let budget : Json = {
    "maxSteps": @json.to_json(report.max_steps),
    "maxRegions": @json.to_json(report.max_regions),
    "maxTotalSteps": @json.to_json(report.max_total_steps),
    "stepsUsed": @json.to_json(report.steps_used),
    "regionsUsed": @json.to_json(used),
  }
  self.append(
    "\"verdict\":\"\{verdict}\",\"firstDifference\":\{index.stringify()},",
  )
  self.append("\"model\":\{Json::object(model).stringify()},")
  self.append("\"leftUri\":\{Json::string(report.left_uri).stringify()},")
  self.append("\"rightUri\":\{Json::string(report.right_uri).stringify()},")
  self.append("\"region\":\{report.region.comparison_json().stringify()},")
  self.append("\"budget\":\{budget.stringify()},\"cells\":[")
  let traces = @compare.TraceEnvelope::json() catch {
    @compare.Invalid(message) => raise Invalid(message)
  }
  for i, cell in report.cells {
    if i > 0 {
      self.append(",")
    }
    self.cell(cell, traces)
  }
  self.append("],")
  self.diagnostics(diagnostics)
}

///|
/// Render the fresh result of compare_policies. File errors carry only
/// diagnostics. The caller reserves any final line terminator separately.
pub fn render_comparison(
  result : Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]],
  max_bytes~ : Int32,
) -> String raise VerifyError {
  let out : ComparisonWriter = {
    builder: StringBuilder::StringBuilder(),
    remaining: max_bytes,
  }
  out.append("{")
  match result {
    Ok(report) => out.report(report)
    Err(errors) => out.diagnostics(errors)
  }
  out.append("}")
  out.builder.to_string()
}
