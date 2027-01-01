///|
// Keep the UTF-8 limit on the complete document. Never give the caller a
// successful prefix if the second trace or a later diagnostic does not fit.
priv struct ComparisonWriter {
  // Join the validated views once. Native and Wasm can then allocate the
  // exact UTF-16 length. JS uses string concatenation.
  parts : Array[StringView]
  mut remaining : Int32
}

///|
// JSON fragments are whole strings. Start with one byte per UTF-16 unit,
// then charge one more for each half of a pair (four bytes in total).
// Stop on overflow, even when the caller supplied a negative limit.
fn after_utf8(part : StringView, budget : Int32) -> Int32 {
  guard budget >= part.length() else { return -1 }
  let mut left = budget - part.length()
  for i in 0..<part.length() {
    let c = part[i]
    if c >= 0x80 {
      left -= if c < 0x800 ||
        c.is_leading_surrogate() ||
        c.is_trailing_surrogate() {
        1
      } else {
        2
      }
      if left < 0 {
        return -1
      }
    }
  }
  left
}

///|
fn ComparisonWriter::append(
  self : ComparisonWriter,
  part : StringView,
) -> Unit raise VerifyError {
  let available = after_utf8(part, self.remaining)
  guard available >= 0 else {
    raise Invalid(
      "comparison report too large. Reduce the range or input size.",
    )
  }
  self.remaining = available
  self.parts.push(part)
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
  traces : ComparisonTraces,
) -> Unit raise VerifyError {
  self.append("{\"region\":\{cell.region.comparison_json().stringify()},")
  self.append(
    "\"leftSteps\":\{cell.left_steps},\"rightSteps\":\{cell.right_steps},",
  )
  if cell.evidence is Both(left, right) {
    self.append("\"left\":")
    self.trace(traces, Left, left)
    self.append(",\"right\":")
    self.trace(traces, Right, right)
  } else {
    self.append("\"left\":null,\"right\":null")
  }
  self.append(",\"reason\":\{cell.evidence.reason_json().stringify()}}")
}

///|
fn ComparisonWriter::report(
  self : ComparisonWriter,
  report : ComparisonReport,
  compact : Bool,
) -> Unit raise VerifyError {
  report.check_snapshot()
  if compact {
    self.append("\"format\":\"fwcheck-range-steps-v1\",")
  }
  let ipv6 = report.region.src.is_v6()
  let (verdict, index) = match report.verdict {
    Different(i) => ("DIFFERENT", @json.to_json(i))
    Equivalent => ("EQUIVALENT", Json::null())
    Unknown => ("UNKNOWN", Json::null())
  }
  let mut used = 0
  let mut diagnostics = ReadOnlyArray::from_array([])
  for cell in report.cells {
    match cell.evidence {
      Unsupported(items) => diagnostics = items
      RegionLimit => ()
      Both(_, _) | StepBudget(_, _) | StepLimit(_, _) => used += 1
    }
  }
  let model : Map[String, Json] = {
    "family": if ipv6 {
      "ipv6"
    } else {
      "ipv4"
    },
    "proto": Json::string(report.proto.to_string()),
    "table": Json::string(ComparisonTable),
    "chain": Json::string(report.chain),
  }
  if report.in_iface is Some(name) {
    model["inIface"] = Json::string(name)
  }
  if report.out_iface is Some(name) {
    model["outIface"] = Json::string(name)
  }
  if report.ctstate is Some(state) {
    model["ctstate"] = Json::string(state)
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
  let traces : ComparisonTraces = if compact {
    Indexed(Map([]), Map([]))
  } else {
    Inline
  }
  for i, cell in report.cells {
    if i > 0 {
      self.append(",")
    }
    self.cell(cell, traces)
  }
  self.append("],")
  self.diagnostics(diagnostics)
  if traces is Indexed(left, right) {
    self.append(",\"stepTables\":{\"left\":")
    self.step_table(left)
    self.append(",\"right\":")
    self.step_table(right)
    self.append("}")
  }
}

///|
/// Render the fresh result of compare_policies. File errors carry only
/// diagnostics. The caller reserves any final line terminator separately.
pub fn render_comparison(
  result : Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]],
  max_bytes~ : Int32,
  compact~ : Bool = false,
) -> String raise VerifyError {
  let out : ComparisonWriter = { parts: [], remaining: max_bytes, }
  out.append("{")
  match result {
    Ok(report) => out.report(report, compact)
    Err(errors) => {
      guard !errors.is_empty() && !errors.any(PolicyDiagnostic::unsupported) else {
        raise Invalid("expected policy input errors")
      }
      out.diagnostics(errors)
    }
  }
  out.append("}")
  out.parts.join("")
}
