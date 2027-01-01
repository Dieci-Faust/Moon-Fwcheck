///|
// The hook bit chooses among *only* the two other built-ins. All targets
// are terminal. Neither the generator nor deletion can introduce an edge
// from the selected hook or move any of the original seven source lines.
#derive(Eq, Debug)
priv enum M22Selector {
  Tcp
  Udp
  Exclude
  Interface
}

///|
#derive(Eq, Debug)
priv struct M22Edit {
  side : PolicySide
  second : Bool
  selector : M22Selector
  port : Int32
}

///|
const M22Seed : UInt64 = 22

///|
fn m22_inputs() -> Array[Array[M22Edit]] {
  let edit = @quickcheck.elements([PolicySide::Left, Right])
    .zip(@quickcheck.elements([false, true]))
    .zip_with3(
      @quickcheck.elements([M22Selector::Tcp, Udp, Exclude, Interface]),
      @quickcheck.int_range(8000, 8100, inclusive=true),
      (target, selector, port) => M22Edit::{
        side: target.0,
        second: target.1,
        selector,
        port,
      },
    )
  @quickcheck.int_range(2, 6, inclusive=true)
  .flat_map(n => edit.array_with_size(n))
  .samples(count=16, seed=M22Seed)
}

///|
fn m22_policy(
  entry : String,
  side : PolicySide,
  changed : Bool,
  edits : Array[M22Edit],
) -> Bytes raise {
  let change = if changed && side == Right { entry } else { "" }
  let lines = @utf8.decode(m18_three_chains(change))
    .split("\n")
    .map(s => s.to_owned())
    .collect()
  let hooks = ["INPUT", "OUTPUT", "FORWARD"]
  let others = hooks.filter(name => name != entry)
  assert_eq(others.length(), 2)
  let edited = Array::make(2, false)
  let extra = StringBuilder()
  for e in edits {
    if e.side != side {
      continue
    }
    let i = if e.second { 1 } else { 0 }
    let hook = others[i]
    let selector = match e.selector {
      Tcp => "-p tcp"
      Udp => "-p udp"
      Exclude => "! -s 192.0.2.1 -p tcp"
      Interface =>
        if hook == "OUTPUT" {
          "-o wan+ -p tcp"
        } else {
          "-i lan0 -p tcp"
        }
    }
    let action = if e.selector == Udp { "DROP" } else { "ACCEPT" }
    let rule = "-A \{hook} \{selector} --dport \{e.port} -j \{action}"
    if edited[i] {
      extra.write_string(rule + "\n")
    } else {
      lines[4 + hooks.search(hook).unwrap()] = rule
      edited[i] = true
    }
  }
  assert_eq(lines[7], "COMMIT")
  lines[7] = extra.to_string() + lines[7]
  @utf8.encode(lines.join("\n"))
}

///|
// Capture both ends of an interruption mismatch. A missing budget span
// means the side never started, distinct from a stop at any instruction.
#derive(Eq, Debug)
priv enum M22Stop {
  Complete
  Unallocated
  PerSide(PolicySide, @lib.SourceSpan)
  Shared(PolicySide, @lib.SourceSpan?)
}

///|
fn m22_stop(evidence : ComparisonEvidence) -> M22Stop raise {
  match evidence {
    Both(_, _) => Complete
    RegionLimit => Unallocated
    StepLimit(side, span) => PerSide(side, span)
    StepBudget(side, span) => Shared(side, span)
    Unsupported(_) => fail("M22 expected legal, admitted policies")
  }
}

///|
// Different(i) includes the first proven cell. TraceResult equality includes
// the packet, each event and span (including skips), outcome and stop.
#derive(Eq, Debug)
priv enum M22Difference {
  Request
  Verdict(ComparisonVerdict, ComparisonVerdict)
  TotalSteps(Int32, Int32)
  CellCount
  Bounds(Int32)
  Charge(Int32, PolicySide, Int32, Int32)
  Path(Int32, PolicySide)
  UnknownReason(Int32, M22Stop, M22Stop)
}

///|
fn m22_difference(
  base : ComparisonReport,
  actual : ComparisonReport,
) -> M22Difference? raise {
  for report in [base, actual] {
    guard !report.cells.any(c => c.evidence is Unsupported(_)) else {
      fail("M22 expected legal, admitted policies")
    }
  }
  if base.left_uri != actual.left_uri ||
    base.right_uri != actual.right_uri ||
    base.chain != actual.chain ||
    base.region != actual.region ||
    base.proto != actual.proto ||
    base.in_iface != actual.in_iface ||
    base.out_iface != actual.out_iface ||
    base.ctstate != actual.ctstate ||
    base.max_steps != actual.max_steps ||
    base.max_total_steps != actual.max_total_steps ||
    base.max_regions != actual.max_regions {
    return Some(Request)
  }
  if base.verdict != actual.verdict {
    return Some(Verdict(base.verdict, actual.verdict))
  }
  if base.steps_used != actual.steps_used {
    return Some(TotalSteps(base.steps_used, actual.steps_used))
  }
  if base.cells.length() != actual.cells.length() {
    return Some(CellCount)
  }
  for i, a in base.cells {
    let b = actual.cells[i]
    if a.region != b.region {
      return Some(Bounds(i))
    }
    if a.left_steps != b.left_steps {
      return Some(Charge(i, Left, a.left_steps, b.left_steps))
    }
    if a.right_steps != b.right_steps {
      return Some(Charge(i, Right, a.right_steps, b.right_steps))
    }
    match (a.evidence, b.evidence) {
      (Both(l, r), Both(x, y)) => {
        if l != x {
          return Some(Path(i, Left))
        }
        if r != y {
          return Some(Path(i, Right))
        }
      }
      (before, after) => {
        let expected = m22_stop(before)
        let observed = m22_stop(after)
        if expected != observed {
          return Some(UnknownReason(i, expected, observed))
        }
      }
    }
  }
  None
}

///|
// The first difference is a diagnostic, not a unique failure signature.
// With a fixed baseline, require every visible field of the failing report
// to survive each deletion. A charge can hide a different interruption,
// and two paths can differ at distinct instructions on the same side.
// The fixed point is minimal under single deletions, not globally minimal.
fn m22_shrink(
  original : Array[M22Edit],
  failed : ComparisonReport,
  replay : (Array[M22Edit]) -> ComparisonReport raise,
) -> Array[M22Edit] raise {
  let mut current = original
  let mut i = 0
  while i < current.length() {
    let candidate = current.copy()
    ignore(candidate.remove(i))
    if m22_difference(failed, replay(candidate)) is None {
      current = candidate
      i = 0
    } else {
      i += 1
    }
  }
  assert_eq(m22_difference(failed, replay(current)), None)
  current
}

///|
fn m22_check_sample(
  base : ComparisonReport,
  index : Int32,
  edits : Array[M22Edit],
  replay : (Array[M22Edit]) -> ComparisonReport raise,
) -> Unit raise {
  errdefer println("sample=\{index} original=\{@debug.to_string(edits)}")
  let actual = replay(edits)
  if m22_difference(base, actual) is Some(cause) {
    let reduced = m22_shrink(edits, actual, replay)
    fail(
      "M22 cause=\{@debug.to_string(cause)} reduced=\{@debug.to_string(reduced)}",
    )
  }
}

///|
fn m22_check_samples(
  samples : Array[Array[M22Edit]],
  query : ComparisonQuery,
  use_local : Bool,
  changed : Bool,
  spent : Int32,
) -> Int32 raise {
  let entry = query.chain
  let a = m18_three_chains("")
  let b = m18_three_chains(if changed { entry } else { "" })
  let base = m18_isolation_report(query, a, b, use_local)
  let complete = query.max_regions == 3 &&
    query.max_steps == 2 &&
    query.max_total_steps == 10
  // In this matrix even limit=1 reaches the explicit 8080 rule.
  // It leaves the two misses unknown just before the default action.
  let witness = query.max_total_steps >= 6 && changed
  assert_eq(base.steps_used, spent)
  assert_eq(
    base.verdict,
    if witness {
      Different(1)
    } else if complete {
      Equivalent
    } else {
      Unknown
    },
  )
  fn replay(input : Array[M22Edit]) -> ComparisonReport raise {
    let left = m22_policy(entry, Left, changed, input)
    let right = m22_policy(entry, Right, changed, input)
    assert_eq(left == a && right == b, input.is_empty())
    m18_isolation_report(query, left, right, use_local)
  }
  for index, edits in samples {
    m22_check_sample(base, index, edits, replay)
  }
  samples.length()
}

///|
// Keep the replay independent of future changes in core/quickcheck's stream.
fn m22_seed_22_first() -> Array[M22Edit] {
  [
    { side: Left, second: true, selector: Udp, port: 8064, },
    { side: Left, second: true, selector: Udp, port: 8032, },
    { side: Right, second: true, selector: Exclude, port: 8076, },
    { side: Right, second: false, selector: Udp, port: 8063, },
  ]
}

///|
test "M22 generated legal edits isolate all entries at fixed budgets" {
  let samples = m22_inputs()
  assert_eq(samples[0], m22_seed_22_first())
  assert_true(samples.all(xs => xs.length() >= 2 && xs.length() <= 6))
  for kind in [M22Selector::Tcp, Udp, Exclude, Interface] {
    for side in [PolicySide::Left, Right] {
      assert_true(
        samples.any(xs => xs.any(e => e.side == side && e.selector == kind)),
      )
    }
  }
  let mut comparisons = 0
  for entry in ["INPUT", "OUTPUT", "FORWARD"] {
    for wide in [false, true] {
      // The wider query exposes spurious cuts inside the two misses.
      let q = m18_isolation_query(chain=entry, wide~)
      for use_local in [false, true] {
        for changed in [false, true] {
          errdefer println(
            "seed=\{M22Seed} entry=\{entry} wide=\{wide} local=\{use_local} changed=\{changed}",
          )
          for
            (slots, limit, fuel, spent) in [
              (3, 2, 0, 0),
              (3, 2, 3, 3),
              (3, 2, 5, 5),
              (3, 2, 6, 6),
              (3, 2, 10, 10),
              (2, 2, 10, 6),
              (3, 1, 10, 4),
            ] {
            errdefer println("slots=\{slots} limit=\{limit} fuel=\{fuel}")
            let query = {
              ..q,
              max_regions: slots,
              max_steps: limit,
              max_total_steps: fuel,
            }
            comparisons += m22_check_samples(
              samples, query, use_local, changed, spent,
            )
          }
        }
      }
    }
  }
  assert_eq(comparisons, 2688)
}

///|
test "M22 reachable control exposes the first difference and changed path" {
  let a = m18_three_chains("")
  for entry in ["INPUT", "OUTPUT", "FORWARD"] {
    let q = m18_isolation_query(chain=entry)
    for use_local in [false, true] {
      let base = m18_isolation_report(q, a, a, use_local)
      let changed = m18_isolation_report(
        q,
        a,
        m18_three_chains(entry),
        use_local,
      )
      assert_eq(
        m22_difference(base, changed),
        Some(Verdict(Equivalent, Different(1))),
      )
      // Even the skipped action at 8079 changes. Hide just the verdict
      // from the comparator to check that it also detects that event.
      assert_eq(
        m22_difference(base, { ..changed, verdict: base.verdict, }),
        Some(Path(0, Right)),
      )
    }
  }
}

///|
test "M22 synthetic replay preserves the failure class during shrinking" {
  // Freeze seed 22, sample 0 as data so replay does not silently change
  // when the generator changes. For OUTPUT the other hooks are INPUT and
  // FORWARD, in that order. Synthetic defects apply only after admission.
  let original = m22_seed_22_first()
  let reduced : Array[M22Edit] = [
    { side: Right, second: true, selector: Exclude, port: 8076, },
  ]
  let entry = "OUTPUT"
  let q = {
    ..m18_isolation_query(chain=entry, wide=true),
    max_regions: 3,
    max_steps: 2,
    max_total_steps: 5,
  }
  let base = m18_isolation_report(
    q,
    m18_three_chains(""),
    m18_three_chains(entry),
    true,
  )
  assert_eq((base.verdict, base.steps_used), (Unknown, 5))
  fn synthetic(edits : Array[M22Edit]) -> ComparisonReport raise {
    let left = m22_policy(entry, Left, true, edits)
    let right = m22_policy(entry, Right, true, edits)
    let actual = m18_isolation_report(q, left, right, true)
    assert_eq(m22_difference(base, actual), None)
    if edits.any(e => e.side == Right && e.selector == Exclude) {
      { ..actual, steps_used: actual.steps_used + 1, }
    } else if !edits.is_empty() {
      { ..actual, verdict: Equivalent, }
    } else {
      actual
    }
  }
  let failed = synthetic(original)
  assert_eq(m22_difference(base, failed), Some(TotalSteps(5, 6)))
  assert_eq(
    m22_difference(base, synthetic([original[3]])),
    Some(Verdict(Unknown, Equivalent)),
  )
  assert_eq(m22_shrink(original, failed, synthetic), reduced)
  assert_eq(m22_difference(base, synthetic(reduced)), Some(TotalSteps(5, 6)))
  assert_eq(m22_difference(base, synthetic([])), None)
}

///|
test "M22 synthetic shrinking preserves the interruption in the same cell" {
  let original = m22_seed_22_first()
  let q = {
    ..m18_isolation_query(chain="OUTPUT", wide=true),
    max_regions: 3,
    max_steps: 2,
    max_total_steps: 5,
  }
  let base = m18_isolation_report(
    q,
    m18_three_chains(""),
    m18_three_chains("OUTPUT"),
    true,
  )
  assert_true(base.cells[1].evidence is StepBudget(Right, None))
  let span = @lib.SourceSpan::new(6, 1, 2)
  fn replace(evidence : ComparisonEvidence) -> ComparisonReport {
    let cells = base.cells[:].to_owned()
    cells[1] = { ..cells[1], evidence, }
    { ..base, cells: ReadOnlyArray::from_array(cells), }
  }
  let limited = replace(StepLimit(Right, span))
  fn synthetic(edits : Array[M22Edit]) -> ComparisonReport {
    if edits.is_empty() {
      return base
    }
    // Removing the third edit changes a per-side limit fault into a
    // wrong-side shared budget fault, still in cell 1.
    if edits.contains(original[2]) {
      limited
    } else {
      replace(StepBudget(Left, None))
    }
  }
  let cause = M22Difference::UnknownReason(
    1,
    Shared(Right, None),
    PerSide(Right, span),
  )
  let failed = synthetic(original)
  assert_eq(m22_difference(base, failed), Some(cause))
  assert_eq(m22_shrink(original, failed, edits => synthetic(edits)), [
    original[2],
  ])
  assert_eq(
    m22_difference(base, synthetic([original[3]])),
    Some(UnknownReason(1, Shared(Right, None), Shared(Left, None))),
  )
  // Vary just the kind, side or source position on each side of the
  // comparison. None of these substitutions preserves the same failure.
  for
    other in [
      ComparisonEvidence::StepBudget(Right, Some(span)),
      StepBudget(Left, None),
      StepLimit(Left, span),
      StepLimit(Right, @lib.SourceSpan::new(6, 2, 2)),
      RegionLimit,
    ] {
    let alternate = replace(other)
    assert_true(m22_difference(base, alternate) != Some(cause))
    assert_true(m22_difference(alternate, limited) != Some(cause))
  }
}
