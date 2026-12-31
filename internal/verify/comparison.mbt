///|
/// Different carries the zero-based index of the first proven difference.
#derive(Eq, Debug)
pub enum ComparisonVerdict {
  Different(Int32)
  Equivalent
  Unknown
}

///|
/// TCP or UDP at one filter entry. Cells retain the original complete
/// traces and every unclassified rectangle, in partition traversal order.
pub struct ComparisonReport {
  left_uri : String
  right_uri : String
  region : Region
  proto : @lib.Protocol
  chain : String
  in_iface : String?
  out_iface : String?
  ctstate : String?
  max_regions : Int32
  max_total_steps : Int32
  max_steps : Int32
  steps_used : Int32
  cells : ReadOnlyArray[ComparisonCell]
  verdict : ComparisonVerdict
  priv original_query : ComparisonQuery
  priv original_sources : (String, String)
  priv original_traces : ReadOnlyArray[ComparisonCellSnapshot]
}

///|
// EndOfChain is the same instruction for opposite default policies.
// Preserve the decision and stop alongside the immutable copy of the steps.
priv struct ComparisonTraceSnapshot {
  steps : ReadOnlyArray[@lib.TraceStep]
  outcome : @lib.TraceOutcome
  stop_chain : String
  stop_span : @lib.SourceSpan?
}

///|
fn comparison_snapshot(t : @lib.TraceResult) -> ComparisonTraceSnapshot {
  {
    steps: ReadOnlyArray::from_array(t.steps),
    outcome: t.outcome,
    stop_chain: t.stop_chain,
    stop_span: t.stop_span,
  }
}

///|
fn ComparisonTraceSnapshot::matches(
  self : ComparisonTraceSnapshot,
  t : @lib.TraceResult,
  chain : String,
) -> Bool {
  t.table == ComparisonTable &&
  t.entry_chain == chain &&
  self.outcome == t.outcome &&
  self.stop_chain == t.stop_chain &&
  self.stop_span == t.stop_span &&
  self.steps[:] == t.steps[:]
}

///|
/// Invalid requests and inconsistent evidence raise VerifyError. File errors
/// return the original diagnostics without a verdict. Unsupported inputs
/// leave one unknown region with their diagnostics, even with zero budgets.
pub fn compare_policies(
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
  src~ : String,
  dst~ : String,
  sport~ : (Int32, Int32),
  dport~ : (Int32, Int32),
  max_regions~ : Int32,
  max_total_steps~ : Int32,
  max_steps~ : Int32 = 10000,
  ipv6~ : Bool = false,
  proto~ : @lib.Protocol = Tcp,
  chain~ : String = DefaultComparisonEntry,
  in_iface? : String,
  out_iface? : String,
  ctstate? : String,
) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
  let query = comparison_query(
    src,
    dst,
    sport,
    dport,
    max_regions,
    max_total_steps,
    max_steps,
    ipv6~,
    proto~,
    chain~,
    in_iface?,
    out_iface?,
    ctstate?,
  )
  query.compare_bytes(left, right, left_uri~, right_uri~)
}

///|
pub fn ComparisonQuery::compare_bytes(
  self : ComparisonQuery,
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
  self.compare_with(
    left,
    right,
    left_uri~,
    right_uri~,
    PreparedComparison::trace_regions,
  )
}

///|
// The CLI can select a local grid. Both entry points must
// validate, summarize and freeze the evidence in exactly the same way.
fn ComparisonQuery::compare_with(
  self : ComparisonQuery,
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
  trace : (PreparedComparison) -> Array[ComparisonCell] raise VerifyError,
) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
  let region = self.region
  let preparation = self.preflight(left, right, left_uri~, right_uri~)
  let cells : Array[ComparisonCell] = match preparation {
    InvalidPolicies(ds) => return Err(ds)
    UnsupportedPolicies(ds) =>
      [{ region, left_steps: 0, right_steps: 0, evidence: Unsupported(ds), }]
    Ready(pair) => trace(pair)
  }
  let (verdict, steps_used) = summarize_comparison(
    region,
    cells,
    max_total_steps=self.max_total_steps,
    prepared?=match preparation {
      Ready(pair) => Some(pair)
      _ => None
    },
  )
  let cells = ReadOnlyArray::from_array(cells)
  Ok({
    left_uri,
    right_uri,
    region,
    proto: self.proto,
    chain: self.chain,
    in_iface: self.in_iface,
    out_iface: self.out_iface,
    ctstate: self.ctstate,
    max_regions: self.max_regions,
    max_total_steps: self.max_total_steps,
    max_steps: self.max_steps,
    steps_used,
    cells,
    verdict,
    original_query: self,
    original_sources: (left_uri, right_uri),
    original_traces: cells.map(ComparisonCell::snapshot),
  })
}

///|
/// A rule hit and a chain default can give the same terminal action.
fn comparison_action(
  trace : @lib.TraceResult,
  region : Region,
  input? : PreparedInput,
) -> @lib.TraceVerdict raise VerifyError {
  if input is Some(source) {
    let result = source.walk_packet(
      trace.packet,
      trace.steps.length(),
      trace~,
      region~,
    )
    guard result.outcome is (RuleVerdict(v) | DefaultPolicy(v)) else {
      raise Invalid("incomplete comparison trace")
    }
    return v
  }
  // Standalone coverage checks without an admitted policy can only verify shape.
  guard trace.table == ComparisonTable &&
    trace.entry_chain == DefaultComparisonEntry &&
    trace.stop_chain == trace.entry_chain &&
    trace.steps.last() is Some(last) &&
    last.chain == trace.entry_chain &&
    trace.stop_span == Some(last.span) else {
    raise Invalid("expected a stop in filter/INPUT")
  }
  for i in 0..<(trace.steps.length() - 1) {
    let step = trace.steps[i]
    guard step.chain == trace.entry_chain &&
      step.event is Skipped(Accept | Drop) else {
      raise Invalid("expected a skipped INPUT rule before the verdict")
    }
  }
  match (trace.outcome, last.event) {
    (RuleVerdict(Accept), Matched(Accept))
    | (DefaultPolicy(Accept), EndOfChain) => Accept
    (RuleVerdict(Drop), Matched(Drop)) | (DefaultPolicy(Drop), EndOfChain) =>
      Drop
    _ => raise Invalid("nonterminal or unsupported comparison evidence")
  }
}

///|
// A stop on the left precludes any work on the right. A missing stop
// position means the shared budget ran out before this side could start.
fn ComparisonCell::valid_charges(self : ComparisonCell) -> Bool {
  let l = self.left_steps
  let r = self.right_steps
  match self.evidence {
    RegionLimit | Unsupported(_) | StepBudget(Left, None) => l == 0 && r == 0
    StepLimit(Left, _) | StepBudget(Left, Some(_)) | StepBudget(Right, None) =>
      l > 0 && r == 0
    StepLimit(Right, _) | StepBudget(Right, Some(_)) | Both(_, _) =>
      l > 0 && r > 0
  }
}

///|
// A region tail starts only after all slots are assigned. For a pending
// instruction, a tie belongs to the per-packet limit, on either side.
fn ComparisonCell::fits_budget(
  self : ComparisonCell,
  regions : Int32,
  steps : Int32,
  index : Int32,
  remaining : Int32,
) -> Bool {
  if self.evidence is RegionLimit {
    if regions == 0 {
      return index == 0
    }
    return index >= regions && index < regions + 4
  }
  let l = self.left_steps
  let r = self.right_steps
  if index >= regions || l > steps || r > steps {
    return false
  }
  match self.evidence {
    Both(_, _) => true
    StepLimit(side, _) => (if side == Left { l } else { r }) == steps
    StepBudget(side, _) =>
      l + r == remaining && (if side == Left { l } else { r }) < steps
    Unsupported(_) | RegionLimit => false
  }
}

///|
/// Only internal traces can enter this fold. Check the whole cover even
/// after finding a difference, and keep searching after an interruption.
fn summarize_comparison(
  domain : Region,
  cells : Array[ComparisonCell],
  max_total_steps~ : Int32 = 50000,
  prepared? : PreparedComparison,
) -> (ComparisonVerdict, Int32) raise VerifyError {
  if prepared is Some(pair) {
    pair.validate()
    // Evidence may describe a subrange of the original request.
    guard pair.region.src.contains(domain.src) &&
      pair.region.dst.contains(domain.dst) &&
      pair.region.sport.contains(domain.sport) &&
      pair.region.dport.contains(domain.dport) else {
      raise Invalid("comparison evidence outside the admitted domain")
    }
    return fold_comparison(
      domain,
      cells,
      Admitted(pair),
      pair.max_total_steps.min(max_total_steps),
    )
  }
  // No prepared pair exists for unsupported policies or isolated shape tests.
  fold_comparison(domain, cells, Standalone, max_total_steps)
}

///|
// The writer reuses the same charge and verdict rules. It checks immutable
// evidence captured after admission instead of keeping either parsed policy.
priv enum ComparisonCheck {
  Admitted(PreparedComparison)
  Recorded(ComparisonReport)
  Standalone
}

///|
fn fold_comparison(
  domain : Region,
  cells : ArrayView[ComparisonCell],
  check : ComparisonCheck,
  total : Int32,
) -> (ComparisonVerdict, Int32) raise VerifyError {
  check_comparison_coverage(domain, cells)
  let (proto, in_iface, out_iface, ctstate, limits) = match check {
    Admitted(p) =>
      (
        p.proto,
        p.in_iface,
        p.out_iface,
        p.ctstate,
        Some((p.max_regions, p.max_steps)),
      )
    Recorded(r) =>
      (
        r.proto,
        r.in_iface,
        r.out_iface,
        r.ctstate,
        Some((r.max_regions, r.max_steps)),
      )
    Standalone => (Tcp, None, None, None, None)
  }
  let mut first = None
  let mut complete = true
  let mut spent = 0
  for i, cell in cells {
    let remaining = total - spent
    guard cell.valid_charges() &&
      cell.left_steps <= remaining &&
      cell.right_steps <= remaining - cell.left_steps else {
      raise Invalid("inconsistent comparison step charges")
    }
    if cell.evidence is Unsupported(items) {
      guard !(check is Admitted(_)) &&
        cells.length() == 1 &&
        !items.is_empty() &&
        items.all(PolicyDiagnostic::unsupported) else {
        raise Invalid("expected a single unsupported domain with diagnostics")
      }
    } else if limits is Some((regions, steps)) &&
      !cell.fits_budget(regions, steps, i, remaining) {
      raise Invalid("comparison cell inconsistent with original limits")
    }
    spent += cell.left_steps + cell.right_steps
    match cell.evidence {
      Both(left, right) => {
        guard left.packet == right.packet &&
          left.packet ==
          cell.region.comparison_packet(proto, in_iface, out_iface?, ctstate?) else {
          raise Invalid("inconsistent comparison representative packet")
        }
        guard left.steps.length() == cell.left_steps &&
          right.steps.length() == cell.right_steps else {
          raise Invalid("inconsistent comparison trace length")
        }
        let (a, b) = match check {
          Admitted(pair) =>
            (
              comparison_action(left, cell.region, input=pair.left),
              comparison_action(right, cell.region, input=pair.right),
            )
          Recorded(report) =>
            report.original_traces[i].actions(
              cell.region,
              report.chain,
              left,
              right,
            )
          Standalone =>
            (
              comparison_action(left, cell.region),
              comparison_action(right, cell.region),
            )
        }
        if a != b && first is None {
          first = Some(i)
        }
      }
      other => {
        match check {
          Admitted(pair) =>
            match other {
              StepLimit(side, at) =>
                pair.check_interruption(cell, side, Some(at))
              StepBudget(side, at) => pair.check_interruption(cell, side, at)
              _ => ()
            }
          Recorded(report) => report.original_traces[i].check_unknown(cell)
          Standalone => ()
        }
        complete = false
      }
    }
  }
  let verdict : ComparisonVerdict = match first {
    Some(i) => Different(i)
    None if complete => Equivalent
    None => Unknown
  }
  (verdict, spent)
}

///|
// After the original partial trace is discarded, charges alone cannot
// establish that the reported side actually stopped at a pending instruction.
fn PreparedComparison::check_interruption(
  self : PreparedComparison,
  cell : ComparisonCell,
  side : PolicySide,
  pending : @lib.SourceSpan?,
) -> Unit raise VerifyError {
  if side == Left && pending is None {
    return
  }
  let region = cell.region
  let packet = region.comparison_packet(
    self.proto,
    self.in_iface,
    out_iface?=self.out_iface,
    ctstate?=self.ctstate,
  )
  if side == Right {
    let left = self.left.walk_packet(packet, cell.left_steps, region~)
    guard left.steps == cell.left_steps &&
      left.outcome is (RuleVerdict(_) | DefaultPolicy(_)) else {
      raise Invalid("right stop without completed left comparison")
    }
  }
  guard pending is Some(span) else { return }
  let (input, cost) = if side == Left {
    (self.left, cell.left_steps)
  } else {
    (self.right, cell.right_steps)
  }
  let stop = input.walk_packet(packet, cost, region~)
  guard stop.outcome is StepLimit &&
    stop.steps == cost &&
    stop.stop_span == span else {
    raise Invalid("inconsistent pending comparison instruction")
  }
}

///|
/// Return the carry into the next outer axis. Only an unfinished axis
/// needs a successor, so even the maximum IPv6 address never wraps.
fn[A : Compare] comparison_axis(
  bounds : (A, A),
  previous : (A, A),
  current : (A, A),
  carry : Bool,
  next : (A) -> A,
) -> Bool raise VerifyError {
  let reset = carry && previous.1 == bounds.1
  let follows = if !carry {
    current == previous
  } else if reset {
    current.0 == bounds.0
  } else {
    current.0 == next(previous.1)
  }
  guard follows && current.0 <= current.1 && current.1 <= bounds.1 else {
    raise Invalid("gap, overlap or out-of-domain comparison cell")
  }
  reset
}

///|
fn comparison_port_axis(
  bounds : @lib.PortRange,
  previous : @lib.PortRange,
  current : @lib.PortRange,
  carry : Bool,
) -> Bool raise VerifyError {
  comparison_axis(
    (bounds.start, bounds.end),
    (previous.start, previous.end),
    (current.start, current.end),
    carry,
    n => n + 1,
  )
}

///|
fn comparison_ip_axis(
  bounds : @lib.IpRange,
  previous : @lib.IpRange,
  current : @lib.IpRange,
  carry : Bool,
) -> Bool raise VerifyError {
  match (bounds, previous, current) {
    (V4(b), V4(p), V4(c)) =>
      comparison_axis(
        (b.start, b.end),
        (p.start, p.end),
        (c.start, c.end),
        carry,
        n => n + 1U,
      )
    (V6(b), V6(p), V6(c)) =>
      comparison_axis(
        (b.start, b.end),
        (p.start, p.end),
        (c.start, c.end),
        carry,
        next_ipv6,
      )
    _ => raise Invalid("comparison cell does not match the domain family")
  }
}

///|
/// Check the ordered cover, including the coalesced RegionLimit suffix.
/// At a boundary reset exhausted inner axes, advance the first unfinished
/// axis by one and keep outer intervals unchanged. The initial bounds make
/// every axis reset on the first cell. Only that cell may reset all four.
fn check_comparison_coverage(
  domain : Region,
  cells : ArrayView[ComparisonCell],
) -> Unit raise VerifyError {
  guard !cells.is_empty() else { raise Invalid("empty comparison cover") }
  guard domain.src.same_family(domain.dst) else {
    raise Invalid("mixed address families in comparison domain")
  }
  let mut previous = domain
  for i, cell in cells {
    let current = cell.region
    let carry = comparison_port_axis(
      domain.dport,
      previous.dport,
      current.dport,
      true,
    )
    let carry = comparison_port_axis(
      domain.sport,
      previous.sport,
      current.sport,
      carry,
    )
    let carry = comparison_ip_axis(domain.dst, previous.dst, current.dst, carry)
    let carry = comparison_ip_axis(domain.src, previous.src, current.src, carry)
    guard !carry || i == 0 else { raise Invalid("repeated comparison cover") }
    previous = current
  }
  guard previous.dport.end == domain.dport.end &&
    previous.sport.end == domain.sport.end &&
    last_ip(previous.dst) == last_ip(domain.dst) &&
    last_ip(previous.src) == last_ip(domain.src) else {
    raise Invalid("incomplete comparison cover")
  }
}
