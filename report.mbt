///|
#derive(Eq, Debug)
pub(all) enum ReportFormat {
  Text
  Json
  Sarif
}

///|
/// Renders a report for one source artifact. Supply a URI reference (such as
/// "fixtures/rules.v4") for source_uri. Each input array is kept in caller order.
pub fn render_report(
  format : ReportFormat,
  source_uri~ : String = "rules.iptables",
  parse_diagnostics~ : Array[ParseDiagnostic] = [],
  diagnostics~ : Array[Diagnostic] = [],
  traces~ : Array[TraceResult] = [],
) -> String {
  match format {
    Text =>
      render_text_report(source_uri, parse_diagnostics, diagnostics, traces)
    Json =>
      render_json_report(source_uri, parse_diagnostics, diagnostics, traces).stringify()
    Sarif =>
      render_sarif_report(source_uri, parse_diagnostics, diagnostics, traces).stringify()
  }
}

///|
/// Escape untrusted fields before adding line breaks. Keep the original values
/// for JSON and SARIF consumers.
fn text_field(value : String) -> String {
  if !value.any(@terminal.is_control) {
    return value
  }
  let out = StringBuilder::StringBuilder()
  for c in value {
    if @terminal.is_control(c) {
      out.write_string("\\u{\{c.to_int().to_string(radix=16)}}")
    } else {
      out.write_char(c)
    }
  }
  out.to_string()
}

///|
fn render_text_report(
  source_uri : String,
  parse_diagnostics : Array[ParseDiagnostic],
  diagnostics : Array[Diagnostic],
  traces : Array[TraceResult],
) -> String {
  let out = StringBuilder::StringBuilder()
  out.write_string("Moon-Fwcheck report for \{text_field(source_uri)}\n")
  for d in parse_diagnostics {
    let position = d.span.to_string()
    out.write_string(
      text_field("[\{d.code}] error (\{position}): \{d.message}"),
    )
    out.write_char('\n')
  }
  for d in diagnostics {
    out.write_string(text_field(d.to_string()))
    out.write_char('\n')
  }
  for trace in traces {
    let pkt = trace.packet
    let src = report_endpoint(
      pkt.src_ip,
      pkt.src_port,
      pkt.proto.supports_ports(),
    )
    let dst = report_endpoint(
      pkt.dst_ip,
      pkt.dst_port,
      pkt.proto.supports_ports(),
    )
    let proto = pkt.proto.to_string()
    out.write_string(
      "Trace *\{text_field(trace.table)}/\{text_field(trace.entry_chain)} \{proto} \{src} -> \{dst}",
    )
    if pkt.in_iface is Some(name) {
      out.write_string(" in=\{text_field(name)}")
    }
    if pkt.out_iface is Some(name) {
      out.write_string(" out=\{text_field(name)}")
    }
    if pkt.ctstate is Some(state) {
      out.write_string(" ctstate=\{text_field(state)}")
    }
    out.write_char('\n')
    for step in trace.steps {
      let position = step.span.to_string()
      let message = trace_event_message(step.event)
      out.write_string(
        "  \{text_field(step.chain)} \{position} \{text_field(message)}\n",
      )
    }
    let (_, message) = trace_outcome_info(trace.outcome)
    out.write_string(
      "  Result \{text_field(message)} (\{text_field(trace.stop_chain)}",
    )
    if trace.stop_span is Some(span) {
      out.write_string(" \{span.to_string()}")
    }
    out.write_string(")\n")
  }
  out.to_string()
}

///|
fn report_endpoint(addr : IpAddr, port : Int32, has_port : Bool) -> String {
  let address = addr.to_string()
  if !has_port {
    address
  } else if addr is V6(_) {
    "[\{address}]:\{port}"
  } else {
    "\{address}:\{port}"
  }
}

///|
fn trace_verdict_label(verdict : TraceVerdict) -> String {
  match verdict {
    Accept => "ACCEPT"
    Drop => "DROP"
    Reject => "REJECT"
  }
}

///|
fn trace_outcome_info(outcome : TraceOutcome) -> (String, String) {
  match outcome {
    RuleVerdict(verdict) => ("ruleVerdict", trace_verdict_label(verdict))
    DefaultPolicy(verdict) =>
      ("defaultPolicy", "default policy \{trace_verdict_label(verdict)}")
    IncompletePolicy(MissingCommit) =>
      ("incompletePolicy", "selected table is incomplete: missing COMMIT")
    IncompletePolicy(ParseErrors) =>
      (
        "incompletePolicy", "selected table is incomplete: parse errors may have omitted rules",
      )
    NoDefaultPolicy => ("noDefaultPolicy", "entry chain has no default policy")
    UncertainMatch => ("uncertainMatch", "match is uncertain")
    MissingTable => ("missingTable", "table not found")
    MissingEntryChain => ("missingEntryChain", "entry chain not found")
    FamilyMismatch =>
      ("familyMismatch", "packet and rule set use different address families")
    MissingTarget(name) => ("missingTarget", "target chain '\{name}' not found")
    InvalidTarget(name) =>
      ("invalidTarget", "built-in chain '\{name}' cannot be a target")
    UnmodeledTarget(name) =>
      ("unmodeledTarget", "target extension '\{name}' is unmodeled")
    Loop(name) => ("loop", "loop re-enters '\{name}'")
    StepLimit => ("stepLimit", "trace step limit reached")
  }
}

///|
fn trace_action_label(action : PolicyAction) -> String {
  match action {
    Jump(target) => "JUMP \{target}"
    Goto(target) => "GOTO \{target}"
    _ => action.to_string()
  }
}

///|
fn trace_event_message(event : TraceEvent) -> String {
  match event {
    Skipped(action) => "skipped \{trace_action_label(action)}"
    Matched(action) => "matched \{trace_action_label(action)}"
    Uncertain(action, reasons) => {
      let descriptions = reasons.map(fn(reason) {
        match reason {
          MissingInputInterface => "input interface unspecified"
          MissingOutputInterface => "output interface unspecified"
          UnmodeledMatch(conditions) =>
            if conditions.is_empty() {
              "unmodeled match"
            } else {
              "unmodeled match [\{join_comma(conditions)}]"
            }
        }
      })
      "uncertain \{trace_action_label(action)} (\{join_comma(descriptions)})"
    }
    EndOfChain => "end of chain"
  }
}

///|
fn render_json_report(
  source_uri : String,
  parse_diagnostics : Array[ParseDiagnostic],
  diagnostics : Array[Diagnostic],
  traces : Array[TraceResult],
) -> Json {
  {
    "sourceUri": Json::string(source_uri),
    "parseDiagnostics": Json::array(
      parse_diagnostics.map(fn(d) {
        {
          "code": Json::string(d.code),
          "severity": "error",
          "message": Json::string(d.message),
          "span": report_span(d.span),
        }
      }),
    ),
    "diagnostics": Json::array(
      diagnostics.map(fn(d) {
        {
          "code": Json::string(d.code),
          "severity": Json::string(d.severity.to_string()),
          "table": Json::string(d.table),
          "chain": Json::string(d.chain),
          "line": Json::number(d.line.to_double()),
          "span": report_span(d.span),
          "relatedLine": d.related_line
          .map(line => Json::number(line.to_double()))
          .unwrap_or(Json::null()),
          "relatedSpan": d.related_span.map(report_span).unwrap_or(Json::null()),
          "message": Json::string(d.message),
        }
      }),
    ),
    "traces": Json::array(
      traces.map(fn(trace) {
        let fields = report_trace_fields(trace)
        fields["steps"] = Json::array(
          trace.steps.map(fn(step) {
            {
              "chain": Json::string(step.chain),
              "span": report_span(step.span),
              "event": report_trace_event(step.event),
            }
          }),
        )
        Json::object(fields)
      }),
    ),
  }
}

///|
fn report_span(span : SourceSpan) -> Json {
  {
    "line": Json::number(span.line.to_double()),
    "column": Json::number(span.col.to_double()),
    "length": Json::number(span.len.to_double()),
  }
}

///|
fn report_packet(packet : Packet) -> Json {
  let fields : Map[String, Json] = {
    "sourceIp": Json::string(packet.src_ip.to_string()),
    "destinationIp": Json::string(packet.dst_ip.to_string()),
    "protocol": Json::string(packet.proto.to_string()),
    "sourcePort": Json::number(packet.src_port.to_double()),
    "destinationPort": Json::number(packet.dst_port.to_double()),
    "inIface": packet.in_iface.map(Json::string).unwrap_or(Json::null()),
    "outIface": packet.out_iface.map(Json::string).unwrap_or(Json::null()),
  }
  if packet.ctstate is Some(state) {
    fields["ctstate"] = Json::string(state)
  }
  Json::object(fields)
}

///|
fn report_trace_fields(trace : TraceResult) -> Map[String, Json] {
  let (kind, message) = trace_outcome_info(trace.outcome)
  let outcome : Map[String, Json] = Map([
    ("kind", Json::string(kind)),
    ("message", Json::string(message)),
  ])
  match trace.outcome {
    RuleVerdict(verdict) | DefaultPolicy(verdict) =>
      outcome["verdict"] = Json::string(trace_verdict_label(verdict))
    MissingTarget(name)
    | InvalidTarget(name)
    | UnmodeledTarget(name)
    | Loop(name) => outcome["target"] = Json::string(name)
    IncompletePolicy(reason) =>
      outcome["reason"] = Json::string(
        match reason {
          MissingCommit => "missingCommit"
          ParseErrors => "parseErrors"
        },
      )
    _ => ()
  }
  Map([
    ("table", Json::string(trace.table)),
    ("entryChain", Json::string(trace.entry_chain)),
    ("packet", report_packet(trace.packet)),
    ("outcome", Json::object(outcome)),
    ("stopChain", Json::string(trace.stop_chain)),
    ("stopSpan", trace.stop_span.map(report_span).unwrap_or(Json::null())),
  ])
}

///|
fn report_trace_action(action : PolicyAction) -> Json {
  match action {
    Jump(target) => { "kind": "jump", "target": Json::string(target) }
    Goto(target) => { "kind": "goto", "target": Json::string(target) }
    _ => { "kind": Json::string(action.to_string().to_lower()) }
  }
}

///|
fn report_trace_event(event : TraceEvent) -> Json {
  match event {
    Skipped(action) =>
      { "kind": "skipped", "action": report_trace_action(action) }
    Matched(action) =>
      { "kind": "matched", "action": report_trace_action(action) }
    Uncertain(action, reasons) =>
      {
        "kind": "uncertain",
        "action": report_trace_action(action),
        "reasons": Json::array(
          reasons.map(fn(reason) {
            match reason {
              MissingInputInterface => { "kind": "missingInputInterface" }
              MissingOutputInterface => { "kind": "missingOutputInterface" }
              UnmodeledMatch(conditions) =>
                {
                  "kind": "unmodeledMatch",
                  "conditions": Json::array(conditions.map(Json::string)),
                }
            }
          }),
        ),
      }
    EndOfChain => { "kind": "endOfChain" }
  }
}

///|
fn sarif_catalog() -> Array[(String, String)] {
  [
    ("PARSE001", "Invalid token"),
    ("PARSE002", "Invalid table or top-level directive"),
    ("PARSE003", "Invalid or undeclared chain"),
    ("PARSE004", "Invalid rule syntax"),
    ("PARSE005", "Invalid IP range"),
    ("PARSE006", "Invalid protocol or port"),
    ("FW001", "Shadowed rule"),
    ("FW002", "Redundant rule"),
    ("FW003", "Conflicting partial overlap"),
    ("FW004", "Chain cycle"),
    ("FW005", "Invalid chain target"),
    ("FW006", "Unreachable chain"),
    ("FW007", "Sensitive port exposure"),
    ("FW008", "Potential exposure or incomplete analysis"),
    ("TRACE001", "Packet trace"),
  ]
}

///|
fn render_sarif_report(
  source_uri : String,
  parse_diagnostics : Array[ParseDiagnostic],
  diagnostics : Array[Diagnostic],
  traces : Array[TraceResult],
) -> Json {
  let catalog = sarif_catalog()
  let rule_index : Map[String, Int32] = Map([])
  for i, entry in catalog {
    rule_index[entry.0] = i
  }
  let register = fn(code : String) {
    if !rule_index.contains(code) {
      rule_index[code] = catalog.length()
      catalog.push((code, code))
    }
    rule_index[code]
  }
  let results : Array[Json] = []
  for d in parse_diagnostics {
    results.push(
      Json::object(
        sarif_finding(
          source_uri,
          d.code,
          register(d.code),
          "error",
          d.message,
          d.span,
        ),
      ),
    )
  }
  for d in diagnostics {
    let level = if d.severity == Info { "note" } else { d.severity.to_string() }
    let fields = sarif_finding(
      source_uri,
      d.code,
      register(d.code),
      level,
      d.message,
      d.span,
    )
    fields["properties"] = {
      "table": Json::string(d.table),
      "chain": Json::string(d.chain),
    }
    let related_region = match (d.related_span, d.related_line) {
      (Some(span), _) if span.line > 0 => sarif_region(span)
      (_, Some(line)) if line > 0 =>
        Some({ "startLine": Json::number(line.to_double()) })
      _ => None
    }
    if related_region is Some(region) {
      let related = sarif_location(source_uri, Some(region))
      related["id"] = 1
      related["message"] = { "text": "Related location" }
      fields["relatedLocations"] = Json::array([Json::object(related)])
    }
    results.push(Json::object(fields))
  }
  for trace in traces {
    results.push(sarif_trace(source_uri, register("TRACE001"), trace))
  }
  {
    "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
    "version": "2.1.0",
    "runs": [
      {
        "tool": {
          "driver": {
            "name": "moon-fwcheck",
            "rules": Json::array(
              catalog.map(fn(entry) {
                {
                  "id": Json::string(entry.0),
                  "shortDescription": { "text": Json::string(entry.1) },
                }
              }),
            ),
          },
        },
        "columnKind": "unicodeCodePoints",
        "newlineSequences": ["\r\n", "\n", "\r"],
        "results": Json::array(results),
      },
    ],
  }
}

///|
fn sarif_finding(
  source_uri : String,
  code : String,
  index : Int32,
  level : String,
  message : String,
  span : SourceSpan,
) -> Map[String, Json] {
  Map([
    ("ruleId", Json::string(code)),
    ("ruleIndex", Json::number(index.to_double())),
    ("level", Json::string(level)),
    ("message", { "text": Json::string(message) }),
    (
      "locations",
      Json::array([Json::object(sarif_location(source_uri, sarif_region(span)))]),
    ),
  ])
}

///|
fn sarif_region(span : SourceSpan) -> Json? {
  if span.line < 1 {
    return None
  }
  let region : Map[String, Json] = Map([
    ("startLine", Json::number(span.line.to_double())),
  ])
  if span.col > 0 {
    region["startColumn"] = Json::number(span.col.to_double())
    if span.len >= 0 {
      region["endColumn"] = Json::number(
        span.col.to_double() + span.len.to_double(),
      )
    }
  }
  Some(Json::object(region))
}

///|
fn sarif_location(source_uri : String, region : Json?) -> Map[String, Json] {
  let location : Map[String, Json] = Map([
    ("artifactLocation", { "uri": Json::string(source_uri) }),
  ])
  if region is Some(region) {
    location["region"] = region
  }
  Map([("physicalLocation", Json::object(location))])
}

///|
fn sarif_trace(source_uri : String, index : Int32, trace : TraceResult) -> Json {
  let (_, message) = trace_outcome_info(trace.outcome)
  let kind = match trace.outcome {
    RuleVerdict(_) | DefaultPolicy(_) => "informational"
    _ => "review"
  }
  let fields : Map[String, Json] = Map([
    ("ruleId", "TRACE001"),
    ("ruleIndex", Json::number(index.to_double())),
    ("level", "none"),
    ("kind", Json::string(kind)),
    (
      "message",
      {
        "text": Json::string(
          "Packet trace *\{trace.table}/\{trace.entry_chain}: \{message}",
        ),
      },
    ),
    ("properties", Json::object(report_trace_fields(trace))),
  ])
  let region = trace.stop_span.bind(sarif_region)
  fields["locations"] = Json::array([
    Json::object(sarif_location(source_uri, region)),
  ])
  if !trace.steps.is_empty() {
    let locations : Array[Json] = []
    for i, step in trace.steps {
      let location = sarif_location(source_uri, sarif_region(step.span))
      location["message"] = {
        "text": Json::string(
          "\{step.chain}: \{trace_event_message(step.event)}",
        ),
      }
      locations.push({
        "executionOrder": Json::number((i + 1).to_double()),
        "location": Json::object(location),
        "properties": {
          "chain": Json::string(step.chain),
          "event": report_trace_event(step.event),
        },
      })
    }
    fields["codeFlows"] = [
      { "threadFlows": [{ "locations": Json::array(locations) }] },
    ]
  }
  Json::object(fields)
}
