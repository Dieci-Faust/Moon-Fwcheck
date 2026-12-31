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
  Inline(@compare.TraceEnvelope)
  Indexed(Map[StepKey, Int32], Map[StepKey, Int32])
}

///|
// Serialize only complete, previously checked comparison traces. Keep the
// field order of render_report so expansion reproduces its exact bytes.
fn indexed_trace(
  trace : @lib.TraceResult,
  ids : Map[StepKey, Int32],
  side : PolicySide,
) -> Json raise VerifyError {
  let p = trace.packet
  let (kind, message, verdict) = match trace.outcome {
    RuleVerdict(v) => ("ruleVerdict", verdict_label(v), verdict_label(v))
    DefaultPolicy(v) =>
      ("defaultPolicy", "default policy \{verdict_label(v)}", verdict_label(v))
    _ => raise Invalid("incomplete comparison trace")
  }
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
    "stepRefs": Json::array(refs),
  }
}

///|
fn indexed_step(step : @lib.TraceStep) -> Json raise VerifyError {
  fn action(a : @lib.PolicyAction) -> Json {
    match a {
      Jump(target) => { "kind": "jump", "target": Json::string(target) }
      Goto(target) => { "kind": "goto", "target": Json::string(target) }
      _ => { "kind": Json::string(a.to_string().to_lower()) }
    }
  }
  let event : Json = match step.event {
    Skipped(a) => { "kind": "skipped", "action": action(a) }
    Matched(a) => { "kind": "matched", "action": action(a) }
    EndOfChain => { "kind": "endOfChain" }
    Uncertain(_, _) => raise Invalid("uncertain comparison step")
  }
  {
    "chain": Json::string(step.chain),
    "span": comparison_span(Some(step.span)),
    "event": event,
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
fn ComparisonWriter::trace(
  self : ComparisonWriter,
  traces : ComparisonTraces,
  side : PolicySide,
  trace : @lib.TraceResult,
) -> Unit raise VerifyError {
  match traces {
    Inline(envelope) => {
      let fragment = envelope.json_trace(trace) catch {
        @compare.Invalid(message) => raise Invalid(message)
      }
      self.append(fragment)
    }
    Indexed(left, right) => {
      let ids = if side == Left { left } else { right }
      self.append(indexed_trace(trace, ids, side).stringify())
    }
  }
}
