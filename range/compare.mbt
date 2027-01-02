///|
/// Different carries the zero-based index of the first confirmed action change.
/// Other cells may still be unresolved. Equivalent requires complete coverage.
#derive(Eq, Debug)
pub enum Verdict {
  Equivalent
  Different(Int32)
  Unknown
}

///|
#derive(Eq, Debug)
pub enum Side {
  Left
  Right
}

///|
pub struct Diagnostic {
  side : Side
  code : String
  span : @fw.SourceSpan?
  message : String
}

///|
/// An invalid request or policy has no verdict. A valid but unsupported
/// policy instead returns an Unknown report with diagnostics on its cell.
pub enum Failure {
  InvalidQuery(String)
  InvalidPolicies(ReadOnlyArray[Diagnostic])
  Inconsistent(String)
}

///|
/// Compared carries the representative packet and the old and new actions.
/// A shared budget can run out before the indicated side starts (no span).
pub enum Outcome {
  Compared(@fw.Packet, @fw.TraceVerdict, @fw.TraceVerdict)
  StepLimit(Side, @fw.SourceSpan)
  StepBudget(Side, @fw.SourceSpan?)
  RegionLimit
  Unsupported(ReadOnlyArray[Diagnostic])
}

///|
/// Where one side stopped. `chain` is the deciding chain, which may be a
/// user chain rather than the query entry. `span` is absent only when a
/// completed trace itself has no source location.
pub struct Stop {
  chain : String
  span : @fw.SourceSpan?
}

///|
/// Closed intervals. Count the product of their sizes, not the number of
/// cells, when measuring coverage. IPv6 volumes can exceed 128 bits.
/// Completed cells also keep typed stop positions for both sides.
pub struct Cell {
  src : @fw.IpRange
  dst : @fw.IpRange
  sport : @fw.PortRange
  dport : @fw.PortRange
  outcome : Outcome
  left_stop : Stop?
  right_stop : Stop?
}

///|
/// Original policy bytes that can be compared against many queries.
pub struct PolicyPair {
  before : Bytes
  after : Bytes
}

///|
pub fn PolicyPair::new(before : Bytes, after : Bytes) -> PolicyPair {
  { before, after, }
}

///|
/// Compare this pair for one validated query. Budgets restart on every call.
pub fn PolicyPair::compare(
  self : PolicyPair,
  query : Query,
  partition~ : Partition = Global,
) -> Result[Report, Failure] {
  compare_query(self.before, self.after, query, partition~)
}

///|
/// Compare this pair against each query independently, in order.
/// A failure on one query does not skip or rewrite the others.
pub fn PolicyPair::compare_batch(
  self : PolicyPair,
  queries : Array[Query],
  partition~ : Partition = Global,
) -> Array[Result[Report, Failure]] {
  queries.map(query => self.compare(query, partition~))
}

///|
pub struct Report {
  verdict : Verdict
  steps_used : Int32
  cells : ReadOnlyArray[Cell]
}

///|
/// Whether both policies reached a decision everywhere in the query.
pub fn Report::complete(self : Report) -> Bool {
  self.cells.all(cell => cell.outcome is Compared(_, _, _))
}

///|
fn side(s : @verify.PolicySide) -> Side {
  match s {
    Left => Left
    Right => Right
  }
}

///|
fn diagnostics(
  items : ReadOnlyArray[@verify.PolicyDiagnostic],
) -> ReadOnlyArray[Diagnostic] {
  items.map(d => {
    side: side(d.side),
    code: d.code,
    span: d.span,
    message: d.message,
  })
}

///|
/// Partition choice may change cell order and which differences fit a budget.
pub(all) enum Partition {
  Global
  Local
  Adaptive
}

///|
/// Compare two iptables-save files for a single compare-range JSON query.
/// Inputs are the original bytes. Default to IPv4 and the global grid.
/// The result retains typed bounds, actions and interruption reasons, but
/// no mutable traces. Use the CLI to export the full replayable evidence.
pub fn compare(
  before : Bytes,
  after : Bytes,
  query : Bytes,
  ipv6~ : Bool = false,
  partition~ : Partition = Global,
) -> Result[Report, Failure] {
  if query.length() > 1024 * 1024 {
    return Err(InvalidQuery("comparison range exceeds 1 MiB"))
  }
  let text = @utf8.decode(query, ignore_bom=true) catch {
    _ => return Err(InvalidQuery("expected a UTF-8 comparison range"))
  }
  let request = @verify.parse_comparison_query(text, ipv6~) catch {
    Invalid(message) => return Err(InvalidQuery(message))
  }
  compare_query(before, after, { request, }, partition~)
}

///|
/// Compare the original policy bytes for a validated query.
/// Defaults to the same global grid as compare.
pub fn compare_query(
  before : Bytes,
  after : Bytes,
  query : Query,
  partition~ : Partition = Global,
) -> Result[Report, Failure] {
  let request = query.request
  let result = try {
    match partition {
      Local =>
        request.compare_local_bytes(
          before,
          after,
          left_uri="before",
          right_uri="after",
        )
      Adaptive =>
        request.compare_adaptive_bytes(
          before,
          after,
          left_uri="before",
          right_uri="after",
        )
      Global =>
        request.compare_bytes(
          before,
          after,
          left_uri="before",
          right_uri="after",
        )
    }
  } catch {
    Invalid(message) => return Err(Inconsistent(message))
  }
  let report = match result {
    Err(items) => return Err(InvalidPolicies(diagnostics(items)))
    Ok(report) => report
  }
  let cells : Array[Cell] = []
  for cell in report.cells {
    let mut left_stop : Stop? = None
    let mut right_stop : Stop? = None
    let outcome : Outcome = match cell.evidence {
      Both(left, right) => {
        guard left.outcome is (RuleVerdict(a) | DefaultPolicy(a)) &&
          right.outcome is (RuleVerdict(b) | DefaultPolicy(b)) else {
          return Err(Inconsistent("expected two terminal verdicts"))
        }
        left_stop = Some({ chain: left.stop_chain, span: left.stop_span, })
        right_stop = Some({ chain: right.stop_chain, span: right.stop_span, })
        Compared(left.packet, a, b)
      }
      StepLimit(s, at) => StepLimit(side(s), at)
      StepBudget(s, at) => StepBudget(side(s), at)
      RegionLimit => RegionLimit
      Unsupported(items) => Unsupported(diagnostics(items))
    }
    let { src, dst, sport, dport, } = cell.region
    cells.push({ src, dst, sport, dport, outcome, left_stop, right_stop, })
  }
  let verdict : Verdict = match report.verdict {
    Equivalent => Equivalent
    Different(i) => Different(i)
    Unknown => Unknown
  }
  Ok({
    verdict,
    steps_used: report.steps_used,
    cells: ReadOnlyArray::from_array(cells),
  })
}
