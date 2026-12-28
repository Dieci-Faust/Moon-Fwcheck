///|
/// Different carries the zero-based index of the first proven difference.
#derive(Eq, Debug)
pub enum ComparisonVerdict {
  Different(Int32)
  Equivalent
  Unknown
}

///|
/// IPv4 TCP or UDP in filter/INPUT. Cells retain both the original complete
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
  // The public trace API exposes mutable step arrays. Keep the admitted
  // steps for a later render, bounded by the same shared step budget.
  priv original_steps : ReadOnlyArray[
    (ReadOnlyArray[@lib.TraceStep], ReadOnlyArray[@lib.TraceStep])?,
  ]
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
    original_steps: cells.map(cell => {
      match cell.evidence {
        Both(l, r) =>
          Some(
            (
              ReadOnlyArray::from_array(l.steps),
              ReadOnlyArray::from_array(r.steps),
            ),
          )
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
  if input is Some(source) && source.multi is Some(_) {
    let result = source.walk_chains(trace.packet, trace.steps.length(), trace~)
    guard result.outcome is (RuleVerdict(v) | DefaultPolicy(v)) else {
      raise Invalid("incomplete comparison chain trace")
    }
    return v
  }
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
    Some(pair) => (pair.proto, pair.in_iface)
    // Only unsupported inputs lack a prepared pair in production. The
    // standalone coverage tests use the original TCP domain.
    None => (Tcp, None)
  }
  let mut first = None
  let mut complete = true
  let mut spent = 0
  for i, cell in cells {
    guard cell.valid_charges() &&
      cell.left_steps <= max_total_steps - spent &&
      cell.right_steps <= max_total_steps - spent - cell.left_steps else {
      raise Invalid("inconsistent comparison step charges")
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
        if prepared is Some(pair) &&
          (
            cell.left_steps > pair.max_steps ||
            cell.right_steps > pair.max_steps
          ) {
          raise Invalid("comparison trace exceeds its per-packet limit")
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
/// Innermost axis first. No address or packet-count product is needed.
fn Region::comparison_bounds(
  self : Region,
) -> Array[(UInt32, UInt32)] raise VerifyError {
  guard self.src is V4(src) && self.dst is V4(dst) else {
    raise Invalid("expected IPv4 comparison bounds")
  }
  [
    (
      self.dport.start.reinterpret_as_uint(),
      self.dport.end.reinterpret_as_uint(),
    ),
    (
      self.sport.start.reinterpret_as_uint(),
      self.sport.end.reinterpret_as_uint(),
    ),
    (dst.start, dst.end),
    (src.start, src.end),
  ]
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
  let bounds = domain.comparison_bounds()
  let mut previous = bounds
  for i, cell in cells {
    let current = cell.region.comparison_bounds()
    let mut carry = true
    for axis, (lo, hi) in current {
      let (start, end) = bounds[axis]
      let follows = if !carry {
        current[axis] == previous[axis]
      } else if previous[axis].1 == end {
        lo == start
      } else {
        carry = false
        lo == previous[axis].1 + 1U
      }
      guard follows && lo <= hi && hi <= end else {
        raise Invalid("gap, overlap or out-of-domain comparison cell")
      }
    }
    guard !carry || i == 0 else { raise Invalid("repeated comparison cover") }
    previous = current
  }
  for axis, (_, end) in bounds {
    guard previous[axis].1 == end else {
      raise Invalid("incomplete comparison cover")
    }
  }
}
