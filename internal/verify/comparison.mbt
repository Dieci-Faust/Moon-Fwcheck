///|
/// Different carries the zero-based index of the first proven difference.
#derive(Eq, Debug)
pub enum ComparisonVerdict {
  Different(Int32)
  Equivalent
  Unknown
}

///|
/// IPv4 TCP filter/INPUT only. Cells retain both the original complete
/// traces and every unclassified rectangle, in partition traversal order.
pub struct ComparisonReport {
  left_uri : String
  right_uri : String
  region : Region
  max_regions : Int32
  max_total_steps : Int32
  max_steps : Int32
  steps_used : Int32
  cells : ReadOnlyArray[ComparisonCell]
  verdict : ComparisonVerdict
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
) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
  let query = comparison_query(
    src, dst, sport, dport, max_regions, max_total_steps, max_steps,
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
  let (verdict, steps_used) = summarize_comparison(region, cells)
  Ok({
    left_uri,
    right_uri,
    region,
    max_regions: self.max_regions,
    max_total_steps: self.max_total_steps,
    max_steps: self.max_steps,
    steps_used,
    cells: ReadOnlyArray::from_array(cells),
    verdict,
  })
}

///|
/// A rule hit and a chain default can give the same terminal action.
fn comparison_action(
  trace : @lib.TraceResult,
) -> @lib.TraceVerdict raise VerifyError {
  guard trace.table == "filter" &&
    trace.entry_chain == "INPUT" &&
    trace.stop_chain == "INPUT" &&
    trace.stop_span is Some(_) else {
    raise Invalid("expected a stop in filter/INPUT")
  }
  match trace.outcome {
    RuleVerdict(Accept) | DefaultPolicy(Accept) => Accept
    RuleVerdict(Drop) | DefaultPolicy(Drop) => Drop
    _ => raise Invalid("nonterminal or unsupported comparison evidence")
  }
}

///|
/// Only internal traces can enter this fold. Check the whole cover even
/// after finding a difference, and keep searching after an interruption.
fn summarize_comparison(
  domain : Region,
  cells : Array[ComparisonCell],
) -> (ComparisonVerdict, Int32) raise VerifyError {
  check_comparison_coverage(domain, cells)
  let mut first = None
  let mut complete = true
  let mut spent = 0
  for i, cell in cells {
    spent += cell.left_steps + cell.right_steps
    match cell.evidence {
      Both(left, right) => {
        guard left.packet == right.packet &&
          left.packet == cell.region.comparison_packet() &&
          left.steps.length() == cell.left_steps &&
          right.steps.length() == cell.right_steps else {
          raise Invalid("inconsistent packet or step count in comparison")
        }
        if comparison_action(left) != comparison_action(right) && first is None {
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
