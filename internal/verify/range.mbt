///|
#derive(Eq, Debug)
pub struct Region {
  src : @lib.IpRange
  dst : @lib.IpRange
  sport : @lib.PortRange
  dport : @lib.PortRange
}

///|
pub struct RangeRequirement {
  region : Region
  proto : @lib.Protocol
  chain : String
  in_iface : String?
  out_iface : String?
  max_steps : Int32
  expected : Expectation
}

///|
/// A singleton IPv4 range always has an exact /32 representation.
fn v4_address(value : UInt32) -> @lib.IpAddr {
  V4(@lib.Ipv4Range::new(value, value).unwrap().to_cidr().unwrap().addr)
}

///|
fn first_ip(range : @lib.IpRange) -> @lib.IpAddr {
  match range {
    V4(r) => v4_address(r.start)
    V6(r) => V6(r.start)
  }
}

///|
fn last_ip(range : @lib.IpRange) -> @lib.IpAddr {
  match range {
    V4(r) => v4_address(r.end)
    V6(r) => V6(r.end)
  }
}

///|
#derive(Eq, Debug)
enum Proof {
  Proven
  Violated
  Unknown
}

///|
priv enum Evidence {
  Traced(Check)
  RegionLimit
  StepBudget
}

///|
priv struct RegionCheck {
  region : Region
  evidence : Evidence
}

///|
priv struct RangeCheck {
  requirement : RangeRequirement
  table_index : Int32?
  regions : Array[RegionCheck]
  counterexample : Int32?
}

///|
fn RangeCheck::proof(self : RangeCheck) -> Proof {
  if self.counterexample is Some(_) {
    Violated
  } else if !self.regions.is_empty() &&
    self.regions.all(part => part.evidence is Traced({ status: Satisfied, .. })) {
    Proven
  } else {
    Unknown
  }
}

///|
fn RangeRequirement::probe(
  self : RangeRequirement,
  region : Region,
  i : Int32,
) -> Requirement raise VerifyError {
  guard @lib.Packet::new(
      first_ip(region.src),
      first_ip(region.dst),
      self.proto,
      region.sport.start,
      region.dport.start,
      in_iface?=self.in_iface,
      out_iface?=self.out_iface,
    )
    is Some(packet) else {
    raise Invalid("requirements[\{i}]: invalid address family or protocol")
  }
  {
    expected: self.expected,
    query: { packet, chain: self.chain, max_steps: self.max_steps, },
  }
}

///|
fn verify_ranges(
  policy : @lib.PolicyFile,
  requirements : Array[RangeRequirement],
  table_index~ : Int32? = None,
  max_total_steps~ : Int32 = 50000,
  max_regions~ : Int32 = 256,
) -> Array[RangeCheck] raise VerifyError {
  guard !requirements.is_empty() && max_regions >= 0 && max_total_steps >= 0 else {
    raise Invalid("expected at least one range and nonnegative budgets")
  }
  guard @compare.select_table(policy, "filter", table_index) is Some(selected) else {
    raise Invalid("table index must select a filter table")
  }
  let validated = []
  for i, req in requirements {
    let query = req.probe(req.region, i).query
    validate_query(query, policy.is_ipv6, i)
    if !query.packet.proto.supports_ports() &&
      (req.region.sport.end != 0 || req.region.dport.end != 0) {
      raise Invalid("requirements[\{i}]: ports apply only to TCP/UDP")
    }
    // Partition and trace with the same canonical protocol (e.g. Other(6) is TCP).
    validated.push({ ..req, proto: query.packet.proto, })
  }
  let index = partition_index(selected.index.map(i => policy.tables[i]))
  let mut remaining = max_total_steps
  let checks = []
  for i, req in validated {
    let regions : Array[RegionCheck] = []
    let mut counterexample = None
    if remaining == 0 {
      regions.push({ region: req.region, evidence: StepBudget, })
    } else {
      let spaces = cut_spaces(index, req)
      let (cells, rest) = partition(req.region, spaces, max_regions)
      for region in cells {
        if remaining == 0 {
          regions.push({ region, evidence: StepBudget, })
          continue
        }
        let probe = req.probe(region, i)
        let limit = remaining.min(req.max_steps)
        let trace = selected.trace({ ..probe.query, max_steps: limit, })
        remaining -= trace.steps.length()
        // A shorter aggregate budget must not look like the caller's own
        // maxSteps. Only keep traces replayable under the declared parameters.
        if limit < req.max_steps && trace.outcome is StepLimit {
          regions.push({ region, evidence: StepBudget, })
          continue
        }
        let result = check(probe, selected.index, trace)
        if counterexample is None && result.status == Violated {
          counterexample = Some(regions.length())
        }
        regions.push({ region, evidence: Traced(result), })
      }
      for region in rest {
        regions.push({ region, evidence: RegionLimit, })
      }
    }
    checks.push({
      requirement: req,
      table_index: selected.index,
      regions,
      counterexample,
    })
  }
  checks
}
