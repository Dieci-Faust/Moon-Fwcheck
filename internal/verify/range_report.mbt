///|
fn ip_bounds(range : @lib.IpRange) -> Json {
  @json.to_json([first_ip(range).to_string(), last_ip(range).to_string()])
}

///|
fn port_bounds(range : @lib.PortRange, has_ports : Bool) -> Json {
  if has_ports {
    @json.to_json([range.start, range.end])
  } else {
    Json::null()
  }
}

///|
fn Writer::region(
  self : Writer,
  part : RegionCheck,
  ports : Bool,
) -> Unit raise VerifyError {
  let r = part.region
  self.append(
    "{\"src\":\{ip_bounds(r.src).stringify()},\"dst\":\{ip_bounds(r.dst).stringify()},",
  )
  self.append(
    "\"sport\":\{port_bounds(r.sport, ports).stringify()},\"dport\":\{port_bounds(r.dport, ports).stringify()},",
  )
  match part.evidence {
    Traced(result) => self.evidence(result)
    RegionLimit | StepBudget => {
      let reason = if part.evidence is RegionLimit {
        "regionLimit"
      } else {
        "stepBudget"
      }
      self.append(
        "\"status\":\"undecided\",\"actual\":null,\"trace\":null,\"reason\":\"\{reason}\"",
      )
    }
  }
  self.append("}")
}

///|
fn Writer::range_check(
  self : Writer,
  index : Int32,
  check : RangeCheck,
) -> Unit raise VerifyError {
  let req = check.requirement
  self.begin_check(index, req.expected, req.max_steps)
  self.assumptions(
    req.chain,
    req.in_iface,
    req.out_iface,
    check.regions.any(part => {
      part.evidence
      is Traced({ trace: { outcome: DefaultPolicy(Accept), .. }, .. })
    }),
  )
  // The assumptions are required even if no representative could be traced.
  let status = match check.proof() {
    Proven => "PROVEN"
    Violated => "VIOLATED"
    Unknown => "UNKNOWN"
  }
  let context : Json = {
    "chain": @json.to_json(req.chain),
    "proto": @json.to_json(req.proto.to_string()),
    "inIface": req.in_iface.map(@json.to_json).unwrap_or(Json::null()),
    "outIface": req.out_iface.map(@json.to_json).unwrap_or(Json::null()),
  }
  let witness = check.counterexample.map(@json.to_json).unwrap_or(Json::null())
  self.append(
    "\"status\":\"\{status}\",\"counterexample\":\{witness.stringify()},",
  )
  self.append("\"context\":\{context.stringify()},\"regions\":[")
  for i, part in check.regions {
    if i > 0 {
      self.append(",")
    }
    self.region(part, req.proto.supports_ports())
  }
  self.append("]}")
}

///|
pub fn evaluate_ranges(
  parsed : @lib.ParseResult,
  requirements : Array[RangeRequirement],
  source_uri~ : String,
  table_index~ : Int32?,
  max_total_steps~ : Int32,
  max_bytes~ : Int32,
) -> Report raise VerifyError {
  let checks = verify_ranges(
    parsed.policy,
    requirements,
    table_index~,
    max_total_steps~,
  )
  let summary : Map[String, Int32] = {
    "proven": 0,
    "violated": 0,
    "unknown": 0,
  }
  for check in checks {
    match check.proof() {
      Proven => summary["proven"] += 1
      Violated => summary["violated"] += 1
      Unknown => summary["unknown"] += 1
    }
  }
  let out = Writer::start(
    parsed,
    source_uri,
    checks[0].table_index,
    summary,
    max_bytes,
  )
  for i, check in checks {
    out.range_check(i, check)
  }
  out.finish(violated=summary["violated"] > 0, undecided=summary["unknown"] > 0)
}
