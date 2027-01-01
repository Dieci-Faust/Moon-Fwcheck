///|
// The source line is a cheap bucket within a single policy. Equality still
// compares the entire step, including skipped vs matched and jump vs goto.
#derive(Eq)
priv struct StepKey {
  step : @lib.TraceStep
}

///|
impl Hash for StepKey with fn hash_combine(self, hasher) {
  hasher.combine(self.step.span.line)
}

///|
priv enum ComparisonTraces {
  Inline
  Indexed(Map[StepKey, Int32], Map[StepKey, Int32])
}

///|
// Serialize only complete, previously checked comparison traces. Keep the
// field order of render_report so expansion reproduces its exact bytes.
fn comparison_trace_fields(
  trace : @lib.TraceResult,
) -> Map[String, Json] raise VerifyError {
  let p = trace.packet
  let (kind, message, verdict) = match trace.outcome {
    RuleVerdict(v) => ("ruleVerdict", verdict_label(v), verdict_label(v))
    DefaultPolicy(v) =>
      ("defaultPolicy", "default policy \{verdict_label(v)}", verdict_label(v))
    _ => raise Invalid("incomplete comparison trace")
  }
  let packet : Map[String, Json] = {
    "sourceIp": Json::string(p.src_ip.to_string()),
    "destinationIp": Json::string(p.dst_ip.to_string()),
    "protocol": Json::string(p.proto.to_string()),
    "sourcePort": @json.to_json(p.src_port),
    "destinationPort": @json.to_json(p.dst_port),
    "inIface": p.in_iface.map(Json::string).unwrap_or(Json::null()),
    "outIface": p.out_iface.map(Json::string).unwrap_or(Json::null()),
  }
  if p.ctstate is Some(state) {
    packet["ctstate"] = Json::string(state)
  }
  {
    "table": Json::string(trace.table),
    "entryChain": Json::string(trace.entry_chain),
    "packet": Json::object(packet),
    "outcome": {
      "kind": Json::string(kind),
      "message": Json::string(message),
      "verdict": Json::string(verdict),
    },
    "stopChain": Json::string(trace.stop_chain),
    "stopSpan": comparison_span(trace.stop_span),
  }
}

///|
fn comparison_event(event : @lib.TraceEvent) -> Json raise VerifyError {
  fn action(a : @lib.PolicyAction) -> Json {
    match a {
      Jump(target) => { "kind": "jump", "target": Json::string(target) }
      Goto(target) => { "kind": "goto", "target": Json::string(target) }
      _ => { "kind": Json::string(a.to_string().to_lower()) }
    }
  }
  match event {
    Skipped(a) => { "kind": "skipped", "action": action(a) }
    Matched(a) => { "kind": "matched", "action": action(a) }
    EndOfChain => { "kind": "endOfChain" }
    Uncertain(_, _) => raise Invalid("uncertain comparison step")
  }
}

///|
fn indexed_step(step : @lib.TraceStep) -> Json raise VerifyError {
  {
    "chain": Json::string(step.chain),
    "span": comparison_span(Some(step.span)),
    "event": comparison_event(step.event),
  }
}

///|
fn ComparisonWriter::step_table(
  self : ComparisonWriter,
  ids : Map[StepKey, Int32],
) -> Unit raise VerifyError {
  self.append("[")
  let mut first = true
  for key, _ in ids {
    if !first {
      self.append(",")
    }
    first = false
    self.append(indexed_step(key.step).stringify())
  }
  self.append("]")
}

///|
// Keep serialized batches, never a JSON object tree for the whole path.
// Numeric fields use decimal Int32. All strings go through the JSON encoder.
fn ComparisonWriter::inline_steps(
  self : ComparisonWriter,
  steps : Array[@lib.TraceStep],
) -> Unit raise VerifyError {
  let buffer = StringBuilder::StringBuilder()
  let mut last = None
  let mut label = ""
  for i, step in steps {
    if i > 0 {
      buffer.write_char(',')
    }
    if last != Some(step.chain) {
      label = Json::string(step.chain).stringify()
      last = Some(step.chain)
    }
    let span = step.span
    let event = comparison_event(step.event).stringify()
    buffer.write_string(
      "{\"chain\":\{label},\"span\":{\"line\":\{span.line},\"column\":\{span.col},\"length\":\{span.len}},\"event\":\{event}}",
    )
    if (i + 1) % 128 == 0 {
      self.append(buffer.to_string())
      buffer.reset(keep_capacity=true)
    }
  }
  buffer.write_string("]}")
  self.append(buffer.to_string())
}

///|
fn ComparisonWriter::trace(
  self : ComparisonWriter,
  traces : ComparisonTraces,
  side : PolicySide,
  trace : @lib.TraceResult,
) -> Unit raise VerifyError {
  let fields = comparison_trace_fields(trace)
  match traces {
    Inline => {
      guard Json::object(fields).stringify().strip_suffix("}") is Some(head) else {
        raise Invalid("unexpected trace fields")
      }
      self.append(head)
      self.append(",\"steps\":[")
      self.inline_steps(trace.steps)
    }
    Indexed(left, right) => {
      let ids = if side == Left { left } else { right }
      let refs = trace.steps.map(fn(step) {
        let key : StepKey = { step, }
        let id = match ids.get(key) {
          Some(id) => id
          None => {
            // Map preserves insertion order. Encode the side in the low bit so
            // a reference from the other policy cannot be silently accepted.
            let next = ids.length() * 2 + (if side == Left { 0 } else { 1 })
            ids[key] = next
            next
          }
        }
        @json.to_json(id)
      })
      fields["stepRefs"] = Json::array(refs)
      self.append(Json::object(fields).stringify())
    }
  }
}
