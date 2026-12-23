///|
pub(all) suberror PathError {
  Invalid(String)
}

///|
pub struct Report {
  text : String
  undecided : Bool
  parse_errors : Bool
}

///|
fn Route::json(self : Route) -> Json {
  let fields : Map[String, Json] = {
    "kind": Json::string(self.kind),
    "dst": Json::string(self.dst.to_string()),
  }
  if self.out_iface is Some(name) {
    fields["outIface"] = Json::string(name)
  }
  Json::object(fields)
}

///|
/// Keep the short input spellings and omit absent fields so the query can
/// be submitted verbatim, including when the missing field caused the stop.
fn Query::json(self : Query) -> Json {
  let p = self.packet
  let packet : Map[String, Json] = {
    "src": Json::string(p.src_ip.to_string()),
    "sport": @json.to_json(p.src_port),
    "dst": Json::string(p.dst_ip.to_string()),
    "dport": @json.to_json(p.dst_port),
    "proto": Json::string(p.proto.to_string()),
  }
  if p.in_iface is Some(name) {
    packet["inIface"] = Json::string(name)
  }
  let fields : Map[String, Json] = {
    "packet": Json::object(packet),
    "maxSteps": @json.to_json(self.max_steps),
  }
  if self.first_packet is Some(first) {
    fields["firstPacketOfNewConnection"] = @json.to_json(first)
  }
  if self.route is Some(route) {
    fields["route"] = route.json()
  }
  Json::object(fields)
}

///|
fn packet_json(p : @lib.Packet) -> Json {
  {
    "sourceIp": Json::string(p.src_ip.to_string()),
    "destinationIp": Json::string(p.dst_ip.to_string()),
    "protocol": Json::string(p.proto.to_string()),
    "sourcePort": @json.to_json(p.src_port),
    "destinationPort": @json.to_json(p.dst_port),
    "inIface": p.in_iface.map(@json.to_json).unwrap_or(Json::null()),
    "outIface": p.out_iface.map(@json.to_json).unwrap_or(Json::null()),
  }
}

///|
fn span_json(span : @lib.SourceSpan?) -> Json {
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
fn Stop::json(self : Stop) -> Json {
  {
    "stage": Json::string(self.stage),
    "reason": Json::string(self.reason),
    "chain": self.chain.map(@json.to_json).unwrap_or(Json::null()),
    "span": span_json(self.span),
  }
}

///|
fn verdict_json(v : @lib.TraceVerdict) -> Json {
  match v {
    Accept => "ACCEPT"
    Drop => "DROP"
    Reject => "REJECT"
  }
}

///|
priv struct Output {
  builder : StringBuilder
  mut remaining : Int32
}

///|
fn Output::append(self : Output, text : StringView) -> Unit raise PathError {
  let size = @utf8.encode(text).length()
  guard size <= self.remaining else {
    raise Invalid("path report too large. Reduce the input size or step limit.")
  }
  self.remaining -= size
  self.builder.write_view(text)
}

///|
/// Reuse the single-table renderer for every executed trace, without
/// decoding the (possibly large) step array into a second JSON tree.
fn Output::stage(
  self : Output,
  stage : Stage,
  result : NatResult?,
) -> Unit raise PathError {
  let fields : Map[String, Json] = {
    "tableIndex": stage.index.map(@json.to_json).unwrap_or(Json::null()),
    "stepsRemaining": @json.to_json(stage.remaining),
  }
  if result is Some(outcome) {
    let (label, output) = match outcome {
      Unchanged => ("unchanged", packet_json(stage.packet))
      Dnat(p) => ("dnat", packet_json(p))
      Drop => ("drop", Json::null())
      Unknown => ("unknown", Json::null())
    }
    fields["result"] = Json::string(label)
    fields["outputPacket"] = output
    fields["rewrite"] = if outcome is Dnat(_) {
      {
        "chain": stage.stop.chain.map(@json.to_json).unwrap_or(Json::null()),
        "span": span_json(stage.stop.span),
        "before": packet_json(stage.packet),
        "after": output,
      }
    } else {
      Json::null()
    }
  }
  match stage.trace {
    Some(trace) => {
      let fragment = @compare.TraceEnvelope::json().json_trace(trace) catch {
        @compare.Invalid(message) => raise Invalid(message)
      }
      guard fragment.strip_suffix("}") is Some(start) &&
        Json::object(fields).stringify().strip_prefix("{") is Some(end) else {
        raise Invalid("unexpected trace report layout")
      }
      if stage.stop.reason == "missingSeparator" {
        // Only the prefix was traced. Its artificial step limit is not the
        // path's stop reason. Retain its location and steps verbatim.
        guard trace.outcome is StepLimit &&
          start.split_once(",\"outcome\":") is Some((before, rest)) &&
          rest.split_once(",\"stopChain\":") is Some((_, after)) else {
          raise Invalid("unexpected trace prefix layout")
        }
        self.append(before)
        self.append(
          ",\"outcome\":{\"kind\":\"missingSeparator\"},\"stopChain\":",
        )
        self.append(after)
      } else {
        self.append(start)
      }
      self.append(",")
      self.append(end)
    }
    None => {
      // Duplicate snapshots and bare fragments must never be handed to
      // the permissive single-table entry point.
      fields["table"] = Json::string(stage.stop.stage)
      fields["entryChain"] = Json::string(stage.entry)
      fields["packet"] = packet_json(stage.packet)
      fields["outcome"] = { "kind": Json::string(stage.stop.reason) }
      fields["stopChain"] = stage.stop.chain
        .map(@json.to_json)
        .unwrap_or(Json::null())
      fields["stopSpan"] = span_json(stage.stop.span)
      fields["steps"] = Json::array([])
      self.append(Json::object(fields).stringify())
    }
  }
}

///|
/// The CLI parses and validates symbols before passing the same source text
/// and parse result here. The byte budget includes the final CLI newline.
pub fn evaluate(
  source : String,
  parsed : @lib.ParseResult,
  query_text : String,
  source_uri~ : String,
  max_bytes~ : Int32,
) -> Report raise PathError {
  let query = parse_query(query_text)
  let path = trace_path(source, parsed.policy, query)
  let base = @lib.render_report(
    Json,
    source_uri~,
    parse_diagnostics=parsed.diagnostics,
    diagnostics=@lib.analyze_policy(parsed.policy),
  )
  guard base.strip_suffix(",\"traces\":[]}") is Some(header) else {
    raise Invalid("unexpected diagnostics report layout")
  }
  let out : Output = {
    builder: StringBuilder::StringBuilder(),
    remaining: max_bytes - 1,
  }
  // Scope is independent of how far this query progressed. Preserve the
  // original file indices even when the prerequisite or routing check fails.
  let ignored : Array[Json] = []
  for i, table in parsed.policy.tables {
    if !(table.name is ("nat" | "filter")) {
      ignored.push({
        "table": Json::string(table.name),
        "tableIndex": @json.to_json(i),
      })
    }
  }
  out.append(header)
  out.append(",\"ignoredTables\":\{Json::array(ignored).stringify()}")
  out.append(
    ",\"family\":\"ipv4\",\"query\":\{query.json().stringify()},\"nat\":",
  )
  let mut remaining = query.max_steps
  match path.nat {
    None => out.append("null")
    Some((stage, result)) => {
      out.stage(stage, Some(result))
      remaining = stage.remaining
    }
  }
  let routing : Json = match path.routing {
    Some(r) =>
      {
        "dst": Json::string(r.dst.to_string()),
        "route": query.route.map(Route::json).unwrap_or(Json::null()),
        "entryChain": r.entry.map(@json.to_json).unwrap_or(Json::null()),
      }
    None => Json::null()
  }
  out.append(",\"routing\":\{routing.stringify()},\"filter\":")
  match path.filter {
    None => out.append("null")
    Some(stage) => {
      out.stage(stage, None)
      remaining = stage.remaining
    }
  }
  let verdict = path.verdict.map(verdict_json).unwrap_or(Json::null())
  out.append(
    ",\"stepsUsed\":\{query.max_steps - remaining},\"stepsRemaining\":\{remaining},",
  )
  out.append(
    "\"verdict\":\{verdict.stringify()},\"stop\":\{path.stop.json().stringify()}}",
  )
  {
    text: out.builder.to_string(),
    undecided: path.verdict is None,
    parse_errors: !parsed.diagnostics.is_empty(),
  }
}
