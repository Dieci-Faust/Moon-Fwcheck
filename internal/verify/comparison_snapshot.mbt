///|
// Keep the checked bounds even for a stopped cell. Only a complete pair
// contains mutable step arrays, copied once by comparison_snapshot.
priv enum ComparisonCellSnapshot {
  Paired(Region, ComparisonTraceSnapshot, ComparisonTraceSnapshot)
  UnknownCell(ComparisonCell)
}

///|
fn ComparisonCell::snapshot(self : ComparisonCell) -> ComparisonCellSnapshot {
  match self.evidence {
    Both(l, r) =>
      Paired(self.region, comparison_snapshot(l), comparison_snapshot(r))
    _ => UnknownCell(self)
  }
}

///|
fn ComparisonCellSnapshot::actions(
  self : ComparisonCellSnapshot,
  region : Region,
  chain : String,
  left : @lib.TraceResult,
  right : @lib.TraceResult,
) -> (@lib.TraceVerdict, @lib.TraceVerdict) raise VerifyError {
  guard self is Paired(bounds, l, r) &&
    bounds == region &&
    l.matches(left, chain) &&
    r.matches(right, chain) &&
    l.outcome is (RuleVerdict(a) | DefaultPolicy(a)) &&
    r.outcome is (RuleVerdict(b) | DefaultPolicy(b)) else {
    raise Invalid("comparison trace changed after evaluation")
  }
  (a, b)
}

///|
fn PolicyDiagnostic::unsupported(self : PolicyDiagnostic) -> Bool {
  self.code
  is ("table"
  | "chain"
  | "action"
  | "interface"
  | "state"
  | "unmodeled"
  | "negation"
  | "protocol")
}

///|
fn same_diagnostics(
  a : ReadOnlyArray[PolicyDiagnostic],
  b : ReadOnlyArray[PolicyDiagnostic],
) -> Bool {
  guard a.length() == b.length() else { return false }
  for i, x in a {
    let y = b[i]
    guard x.side == y.side &&
      x.source_uri == y.source_uri &&
      x.table_index == y.table_index &&
      x.span == y.span &&
      x.code == y.code &&
      x.message == y.message else {
      return false
    }
  }
  true
}

///|
fn ComparisonCellSnapshot::check_unknown(
  self : ComparisonCellSnapshot,
  cell : ComparisonCell,
) -> Unit raise VerifyError {
  guard self is UnknownCell(c) &&
    c.region == cell.region &&
    c.left_steps == cell.left_steps &&
    c.right_steps == cell.right_steps else {
    raise Invalid("comparison cell changed after evaluation")
  }
  let same = match (c.evidence, cell.evidence) {
    (StepLimit(s, p), StepLimit(t, q)) => s == t && p == q
    (StepBudget(s, p), StepBudget(t, q)) => s == t && p == q
    (RegionLimit, RegionLimit) => true
    (Unsupported(a), Unsupported(b)) => same_diagnostics(a, b)
    _ => false
  }
  guard same else {
    raise Invalid("comparison reason changed after evaluation")
  }
}

///|
fn ComparisonReport::check_snapshot(
  self : ComparisonReport,
) -> Unit raise VerifyError {
  guard self.original_traces.length() == self.cells.length() else {
    raise Invalid("inconsistent comparison snapshot count")
  }
  let q = self.original_query
  guard q.region == self.region &&
    self.region.matches_family(q.ipv6) &&
    q.proto == self.proto &&
    q.chain == self.chain &&
    q.in_iface == self.in_iface &&
    q.out_iface == self.out_iface &&
    q.ctstate == self.ctstate &&
    q.max_steps == self.max_steps &&
    q.max_regions == self.max_regions &&
    q.max_total_steps == self.max_total_steps &&
    self.original_sources == (self.left_uri, self.right_uri) else {
    raise Invalid("comparison request changed after evaluation")
  }
  let (verdict, spent) = fold_comparison(
    self.region,
    self.cells[:],
    Recorded(self),
    self.max_total_steps,
  )
  guard verdict == self.verdict && spent == self.steps_used else {
    raise Invalid("comparison summary changed after evaluation")
  }
}
