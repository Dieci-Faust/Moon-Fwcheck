///|
#derive(Eq, Debug)
pub(all) enum Expectation {
  Exact(@lib.TraceVerdict)
  NoAccept
}

///|
#derive(Eq, Debug)
pub(all) enum Status {
  Satisfied
  Violated
  Undecided
}

///|
pub(all) struct Requirement {
  query : @compare.Query
  expected : Expectation
}

///|
pub struct Check {
  requirement : Requirement
  table_index : Int32?
  trace : @lib.TraceResult
  actual : @lib.TraceVerdict?
  status : Status
}

///|
pub(all) suberror VerifyError {
  Invalid(String)
}

///|
/// An undecided trace is evidence for neither satisfaction nor violation.
fn check(
  requirement : Requirement,
  table_index : Int32?,
  trace : @lib.TraceResult,
) -> Check {
  let actual = match trace.outcome {
    RuleVerdict(v) | DefaultPolicy(v) => Some(v)
    _ => None
  }
  let status = match (actual, requirement.expected) {
    (None, _) => Undecided
    (Some(v), Exact(expected)) =>
      if v == expected {
        Satisfied
      } else {
        Violated
      }
    (Some(Accept), NoAccept) => Violated
    (Some(Drop | Reject), NoAccept) => Satisfied
  }
  { requirement, table_index, trace, actual, status, }
}

///|
/// Validate typed callers too. Packet::new already ensures the two IPs have
/// the same family and the protocol is concrete.
fn validate_query(
  query : @compare.Query,
  ipv6 : Bool,
  i : Int32,
) -> Unit raise VerifyError {
  let packet = query.packet
  guard (packet.src_ip is V6(_)) == ipv6 else {
    raise Invalid(
      "requirements[\{i}]: packet must match the selected address family",
    )
  }
  if !packet.proto.supports_ports() &&
    (packet.src_port != 0 || packet.dst_port != 0) {
    raise Invalid("requirements[\{i}]: ports apply only to TCP/UDP")
  }
  for name in [Some(query.chain), packet.in_iface, packet.out_iface] {
    if name is Some(n) && (n.is_empty() || @terminal.check_name(n) is Some(_)) {
      raise Invalid("requirements[\{i}]: invalid chain or interface name")
    }
  }
  guard 1 <= query.max_steps && query.max_steps <= 100000 else {
    raise Invalid("requirements[\{i}]: maxSteps must be in 1..100000")
  }
}

///|
/// Check ordered concrete packets on one filter table. Invalid requests and
/// aggregate overflow fail the batch. Per-packet limits keep their trace.
pub fn verify(
  policy : @lib.PolicyFile,
  requirements : Array[Requirement],
  table_index~ : Int32? = None,
  max_total_steps~ : Int32 = 50000,
) -> Array[Check] raise VerifyError {
  guard !requirements.is_empty() else {
    raise Invalid("expected at least one requirement")
  }
  guard max_total_steps >= 0 else {
    raise Invalid("total step budget must be nonnegative")
  }
  guard @compare.select_table(policy, "filter", table_index) is Some(selected) else {
    raise Invalid("table index must select a filter table")
  }
  for i, requirement in requirements {
    validate_query(requirement.query, policy.is_ipv6, i)
  }
  let mut remaining = max_total_steps
  let checks = []
  for requirement in requirements {
    let query = requirement.query
    // As in compare, one extra step distinguishes aggregate overflow from a
    // valid trace that stopped exactly at its own limit.
    let bounded = if query.max_steps > remaining {
      { ..query, max_steps: remaining + 1, }
    } else {
      query
    }
    let trace = selected.trace(bounded)
    remaining -= trace.steps.length()
    guard remaining >= 0 else {
      raise Invalid(
        "verification exceeds \{max_total_steps} total steps. Reduce the batch size.",
      )
    }
    checks.push(check(requirement, selected.index, trace))
  }
  checks
}
