///|
/// Only Both carries replayable traces. A budget stop has no span if the
/// indicated side could not start. RegionLimit means no slot was assigned.
/// Unsupported is emitted only for a whole domain rejected at preflight.
pub enum ComparisonEvidence {
  Both(@lib.TraceResult, @lib.TraceResult)
  StepLimit(PolicySide, @lib.SourceSpan)
  StepBudget(PolicySide, @lib.SourceSpan?)
  RegionLimit
  Unsupported(ReadOnlyArray[PolicyDiagnostic])
}

///|
pub struct ComparisonCell {
  region : Region
  left_steps : Int32
  right_steps : Int32
  evidence : ComparisonEvidence
}

///|
/// Admission has checked both complete inputs. Unsupported conditions on
/// chains unreachable from the query entry do not block evaluation.
/// Select the algorithm per side. A jump covering the entire domain can
/// still return. Only the original flat subset may stop at any full hit.
fn comparison_cuts(
  input : PreparedInput,
  domain : @lib.MatchSpace,
  cuts : Array[@lib.MatchSpace],
  on_cut? : (@lib.Rule, @lib.IpRange, Int32) -> Unit,
) -> Unit {
  if input.multi is Some(index) {
    let root : CutDomain = {
      src: domain.src_ip,
      dst: domain.dst_ip,
      sports: domain.src_port,
      dports: domain.dst_port,
    }
    collect_chain_cuts(
      index,
      root,
      input.origin.chain,
      domain.proto,
      input.admission.in_iface,
      input.admission.out_iface,
      cuts,
      ctstate?=input.admission.ctstate,
      on_cut?,
    )
    return
  }
  // All flat rules are exact and terminal. As in collect_chain_cuts, a
  // subset of the last retained rule cannot be hit. Omit only its cuts,
  // never the instruction. Traces still charge every executed skip.
  let mut shadow : @lib.MatchSpace? = None
  for rule in input.rules {
    if !rule.space.overlaps(domain) {
      continue
    }
    if rule.space.contains(domain) {
      break
    }
    if shadow is Some(prior) && prior.contains(rule.space) {
      continue
    }
    shadow = Some(rule.space)
    cuts.push(rule.space)
  }
}

///|
/// Every call is bounded by the fuel available immediately before this side.
/// Do not expose a truncated trace as a completed verdict.
fn trace_comparison_side(
  input : PreparedInput,
  packet : @lib.Packet,
  max_steps : Int32,
  remaining : Int32,
) -> Result[@lib.TraceResult, (ComparisonEvidence, Int32)] raise VerifyError {
  let side = input.origin.side
  if remaining == 0 {
    return Err((StepBudget(side, None), 0))
  }
  let limit = remaining.min(max_steps)
  let trace = input.original.trace({
    packet,
    chain: input.origin.chain,
    max_steps: limit,
  })
  match trace.outcome {
    RuleVerdict(Accept | Drop) | DefaultPolicy(Accept | Drop) => Ok(trace)
    StepLimit => {
      guard trace.steps.length() == limit else {
        raise Invalid("incomplete comparison step allowance")
      }
      // Check the pending instruction before discarding this partial path.
      ignore(input.walk_packet(packet, limit, trace~))
      guard trace.stop_span is Some(span) else {
        raise Invalid("missing stop position in comparison trace")
      }
      let reason : ComparisonEvidence = if remaining < max_steps {
        StepBudget(side, Some(span))
      } else {
        StepLimit(side, span)
      }
      Err((reason, trace.steps.length()))
    }
    _ => raise Invalid("unexpected trace outcome for admitted entry")
  }
}

///|
fn Region::comparison_packet(
  self : Region,
  proto : @lib.Protocol,
  in_iface : String?,
  out_iface? : String,
  ctstate? : String,
) -> @lib.Packet raise VerifyError {
  guard @lib.Packet::new(
      first_ip(self.src),
      first_ip(self.dst),
      proto,
      self.sport.start,
      self.dport.start,
      in_iface?,
      out_iface?,
      ctstate?,
    )
    is Some(packet) else {
    raise Invalid("invalid comparison region")
  }
  packet
}

///|
fn PreparedComparison::trace_cell(
  self : PreparedComparison,
  region : Region,
  remaining : Int32,
) -> ComparisonCell raise VerifyError {
  let packet = region.comparison_packet(
    self.proto,
    self.in_iface,
    out_iface?=self.out_iface,
    ctstate?=self.ctstate,
  )
  let l = match
    trace_comparison_side(self.left, packet, self.max_steps, remaining) {
    Ok(trace) => trace
    Err((evidence, left_steps)) =>
      return { region, left_steps, right_steps: 0, evidence, }
  }
  let left_steps = l.steps.length()
  match
    trace_comparison_side(
      self.right,
      packet,
      self.max_steps,
      remaining - left_steps,
    ) {
    Ok(r) =>
      {
        region,
        left_steps,
        right_steps: r.steps.length(),
        evidence: Both(l, r),
      }
    Err((evidence, right_steps)) =>
      { region, left_steps, right_steps, evidence, }
  }
}

///|
/// Return the assigned prefix in traversal order followed by the disjoint
/// remainder rectangles. This operation makes no whole-domain verdict.
pub fn PreparedComparison::trace_regions(
  self : PreparedComparison,
) -> Array[ComparisonCell] raise VerifyError {
  self.trace_partition(partition)
}

///|
// Keep admission, trace order and charges identical for both partitioners.
fn PreparedComparison::trace_partition(
  self : PreparedComparison,
  partition : (Region, Array[@lib.MatchSpace], Int32) -> (
    Array[Region],
    Array[Region],
  ),
  on_cut? : (@lib.Rule, @lib.IpRange, Int32) -> Unit,
) -> Array[ComparisonCell] raise VerifyError {
  self.validate()
  let r = self.region
  guard @lib.MatchSpace::new(r.src, r.dst, self.proto, r.sport, r.dport)
    is Some(domain) else {
    raise Invalid("invalid comparison domain")
  }
  let cuts = []
  if self.max_regions > 0 {
    comparison_cuts(self.left, domain, cuts, on_cut?)
    comparison_cuts(self.right, domain, cuts, on_cut?)
  }
  // Allocation precedes fuel accounting, including when total fuel is zero.
  let (cells, rest) = partition(r, cuts, self.max_regions)
  let mut remaining = self.max_total_steps
  let result = []
  for region in cells {
    let cell = self.trace_cell(region, remaining)
    remaining -= cell.left_steps + cell.right_steps
    result.push(cell)
  }
  for region in rest {
    result.push({
      region,
      left_steps: 0,
      right_steps: 0,
      evidence: RegionLimit,
    })
  }
  result
}
