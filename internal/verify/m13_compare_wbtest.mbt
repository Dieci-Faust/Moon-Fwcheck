///|
// Grid, predictions and budgets all originate from the independent inputs.
// Replaying the witness is an additional check after the verdict is fixed.
fn M13Results::report(
  self : M13Results,
  sample : M13Case,
  grid : M13Grid,
  regions~ : Int32 = 256,
  steps~ : Int32 = 10000,
  total~ : Int32 = 50000,
) -> ComparisonReport raise {
  errdefer println(
    "\{sample.name} regions=\{regions} steps=\{steps} total=\{total}",
  )
  let raw = sample.domain.query()
  guard raw is Object(fields) else { fail("expected a range object") }
  fields["maxRegions"] = @json.to_json(regions)
  fields["maxSteps"] = @json.to_json(steps)
  fields["maxTotalSteps"] = @json.to_json(total)
  let query = parse_comparison_query(raw.stringify())
  let a = @utf8.encode(sample.left.text)
  let b = @utf8.encode(sample.right.text)
  guard query.compare_bytes(a, b, left_uri="a", right_uri="b") is Ok(report) else {
    fail("expected two supported policies")
  }
  assert_eq((report.left_uri, report.right_uri), ("a", "b"))
  assert_eq(
    (report.max_regions, report.max_steps, report.max_total_steps),
    (regions, steps, total),
  )
  let assigned = grid.leaders.length().min(regions)
  m13_check_cover(grid, report, assigned)
  let mut spent = 0
  let mut unknown = assigned < grid.leaders.length()
  let mut witness = None
  for i in 0..<assigned {
    let j = grid.leaders[i]
    let row = grid.rows[j]
    errdefer println("cell \{i} packet \{j} remaining=\{total - spent}")
    let (cost, complete) = m13_check_evidence(
      sample,
      row,
      report.cells[i],
      steps,
      total - spent,
    )
    spent += cost
    if !complete {
      unknown = true
    } else if row.left != row.right && witness is None {
      witness = Some(i)
    }
  }
  assert_eq(report.steps_used, spent)
  match witness {
    Some(i) => {
      assert_eq(report.verdict, Different(i))
      let packet = grid.rows[grid.leaders[i]].point.packet()
      assert_true(m12_replay_differs(a, b, report.cells[i], packet, steps))
    }
    None =>
      assert_eq(report.verdict, if unknown { Unknown } else { Equivalent })
  }
  self.record(grid, report, assigned)
  report
}

///|
fn m13_swap(sample : M13Case) -> M13Case {
  {
    ..sample,
    name: sample.name + "/reverse",
    left: sample.right,
    right: sample.left,
  }
}

///|
test "M13.2 exhaustive dual verdicts, witnesses and full-budget symmetry" {
  let samples = m13_hand().map(pair => pair.0) + m13_generated()
  let original : M13Results = Default::default()
  let reversed : M13Results = Default::default()
  let mut points = 0
  let mut cells = 0
  let mut changed = 0
  let mut different = 0
  let mut left = 0
  let mut right = 0
  let mut saturated = 0
  for sample in samples {
    errdefer println(sample.name)
    let reverse = m13_swap(sample)
    let grid = m13_grid(sample)
    let other = m13_grid(reverse)
    m13_check_members(sample, grid)
    assert_eq(grid.owners, other.owners)
    assert_eq(grid.leaders, other.leaders)
    let ab = original.report(sample, grid)
    let ba = reversed.report(reverse, other)
    assert_eq(ab.verdict, ba.verdict)
    assert_false(ab.verdict is Unknown)
    assert_eq(ab.steps_used, ba.steps_used)
    if ab.verdict is Different(_) {
      different += 1
    }
    if ab.cells.length() == 256 {
      saturated += 1
    }
    points += grid.rows.length()
    cells += ab.cells.length()
    for i, cell in ab.cells {
      errdefer println("swap cell \{i}")
      let swapped = ba.cells[i]
      assert_eq(cell.region, swapped.region)
      guard cell.evidence is Both(l, r) && swapped.evidence is Both(x, y) else {
        fail("full budget should finish both orders")
      }
      assert_eq(l, y)
      assert_eq(r, x)
      assert_eq(
        (cell.left_steps, cell.right_steps),
        (swapped.right_steps, swapped.left_steps),
      )
      left += cell.left_steps
      right += cell.right_steps
      let leader = grid.rows[grid.leaders[i]]
      if leader.left != leader.right {
        changed += 1
      }
    }
  }
  // Independent enumeration of the 40 exported policy pairs.
  assert_eq((samples.length(), points, cells), (40, 8548, 6021))
  assert_eq((different, changed, saturated), (38, 3203, 5))
  assert_eq((left, right), (21586, 21641))
  original.check(
    "original",
    reports=(2, 38, 0, 0),
    packets=(8548, 8548, 4552),
    cells=(6021, 6021, 3203),
    rectangles=6021,
    steps=43227,
  )
  reversed.check(
    "swapped",
    reports=(2, 38, 0, 0),
    packets=(8548, 8548, 4552),
    cells=(6021, 6021, 3203),
    rectangles=6021,
    steps=43227,
  )
}
