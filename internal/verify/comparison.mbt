///|
/// Different carries the zero-based index of the first proven difference.
#derive(Eq, Debug)
pub enum ComparisonVerdict {
  Different(Int32)
  Equivalent
  Unknown
}

///|
/// TCP or UDP in one filter/INPUT family. Cells retain the original complete
/// traces and every unclassified rectangle, in partition traversal order.
pub struct ComparisonReport {
  left_uri : String
  right_uri : String
  region : Region
  proto : @lib.Protocol
  in_iface : String?
  max_regions : Int32
  max_total_steps : Int32
  max_steps : Int32
  steps_used : Int32
  cells : ReadOnlyArray[ComparisonCell]
  verdict : ComparisonVerdict
  priv original_traces : ReadOnlyArray[
    (ComparisonTraceSnapshot, ComparisonTraceSnapshot)?,
  ]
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
) -> Bool {
  t.table == "filter" &&
  t.entry_chain == "INPUT" &&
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
  in_iface? : String,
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
    in_iface?,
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
  let region = self.region
  let preparation = self.preflight(left, right, left_uri~, right_uri~)
  let cells : Array[ComparisonCell] = match preparation {
    InvalidPolicies(ds) => return Err(ds)
    UnsupportedPolicies(ds) =>
      [{ region, left_steps: 0, right_steps: 0, evidence: Unsupported(ds), }]
    Ready(pair) => pair.trace_regions()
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
    in_iface: self.in_iface,
    max_regions: self.max_regions,
    max_total_steps: self.max_total_steps,
    max_steps: self.max_steps,
    steps_used,
    cells,
    verdict,
    original_traces: cells.map(cell => {
      match cell.evidence {
        Both(l, r) => Some((comparison_snapshot(l), comparison_snapshot(r)))
        _ => None
      }
    }),
  })
}

///|
/// A rule hit and a chain default can give the same terminal action.
fn comparison_action(
  trace : @lib.TraceResult,
  input? : PreparedInput,
) -> @lib.TraceVerdict raise VerifyError {
  if input is Some(source) {
    let result = source.walk_packet(trace.packet, trace.steps.length(), trace~)
    guard result.outcome is (RuleVerdict(v) | DefaultPolicy(v)) else {
      raise Invalid("incomplete comparison trace")
    }
    return v
  }
  // Standalone coverage checks without an admitted policy can only verify shape.
  guard trace.table == "filter" &&
    trace.entry_chain == "INPUT" &&
    trace.stop_chain == "INPUT" &&
    trace.steps.last() is Some(last) &&
    last.chain == "INPUT" &&
    trace.stop_span == Some(last.span) else {
    raise Invalid("expected a stop in filter/INPUT")
  }
  for i in 0..<(trace.steps.length() - 1) {
    let step = trace.steps[i]
    guard step.chain == "INPUT" && step.event is Skipped(Accept | Drop) else {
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
  pair : PreparedComparison,
  index : Int32,
  remaining : Int32,
) -> Bool {
  if self.evidence is RegionLimit {
    return index >= pair.max_regions && index < pair.max_regions + 4
  }
  let l = self.left_steps
  let r = self.right_steps
  if index >= pair.max_regions || l > pair.max_steps || r > pair.max_steps {
    return false
  }
  match self.evidence {
    Both(_, _) => true
    StepLimit(side, _) => (if side == Left { l } else { r }) == pair.max_steps
    StepBudget(side, _) =>
      l + r == remaining && (if side == Left { l } else { r }) < pair.max_steps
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
  check_comparison_coverage(domain, cells)
  let (proto, in_iface) = match prepared {
    Some(pair) => {
      pair.validate()
      // Evidence may describe a subrange of the original request.
      guard pair.region.src.contains(domain.src) &&
        pair.region.dst.contains(domain.dst) &&
        pair.region.sport.contains(domain.sport) &&
        pair.region.dport.contains(domain.dport) else {
        raise Invalid("comparison evidence outside the admitted domain")
      }
      (pair.proto, pair.in_iface)
    }
    // Only unsupported inputs lack a prepared pair in production. The
    // standalone coverage tests use the original TCP domain.
    None => (Tcp, None)
  }
  let mut first = None
  let mut complete = true
  let mut spent = 0
  let total = match prepared {
    Some(pair) => pair.max_total_steps.min(max_total_steps)
    None => max_total_steps
  }
  for i, cell in cells {
    let remaining = total - spent
    guard cell.valid_charges() &&
      cell.left_steps <= remaining &&
      cell.right_steps <= remaining - cell.left_steps else {
      raise Invalid("inconsistent comparison step charges")
    }
    if prepared is Some(pair) && !cell.fits_budget(pair, i, remaining) {
      raise Invalid("comparison cell inconsistent with original limits")
    }
    spent += cell.left_steps + cell.right_steps
    match cell.evidence {
      Both(left, right) => {
        guard left.packet == right.packet &&
          left.packet == cell.region.comparison_packet(proto, in_iface) &&
          left.steps.length() == cell.left_steps &&
          right.steps.length() == cell.right_steps else {
          raise Invalid("inconsistent packet or step count in comparison")
        }
        let a = comparison_action(left, input?=prepared.map(p => p.left))
        let b = comparison_action(right, input?=prepared.map(p => p.right))
        if a != b && first is None {
          first = Some(i)
        }
      }
      RegionLimit | StepLimit(_, _) | StepBudget(_, _) | Unsupported(_) =>
        complete = false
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
  cells : Array[ComparisonCell],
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
