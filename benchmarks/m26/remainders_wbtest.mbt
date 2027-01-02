///|
// M26.2 uses only source suffixes 0..7 and destination ports 80..87.
// A bit belongs to a rule, never to a fragment. Two pieces of one rule
// have the same bit and do not introduce a second evaluation step.
fn source_fragments(selector : Span, negated : Bool) -> Array[Span] {
  guard negated else { return [selector] }
  let spans = []
  if selector.lo > 0 {
    spans.push({ ..selector, lo: 0, hi: selector.lo - 1, })
  }
  if selector.hi < 7 {
    spans.push({ ..selector, lo: selector.hi + 1, hi: 7, })
  }
  spans
}

///|
priv struct Projection {
  input : Sample
  pieces : Array[Span]
}

///|
// Keep the original source cuts even when an inner projection falls back.
// The two sides have identical selectors and differ on the second action.
fn hole_case(overlap : Bool) -> Projection {
  let pieces = []
  let second = if overlap { (0, 7, 81) } else { (6, 6, 86) }
  let sources = axis(0, 7, s => {
    let first = if s < 2 || s > 3 { 5 } else { 0 }
    first | (if second.0 <= s && s <= second.1 { 10 } else { 0 })
  })
  let ports = axis(80, 87, p => {
    (if p == 81 { 5 } else { 0 }) | (if p == second.2 { 10 } else { 0 })
  })
  for shift in [0, 2] {
    pieces.append(source_fragments({ lo: 2, hi: 3, mask: 1 << shift, }, true))
    pieces.append(
      source_fragments({ lo: second.0, hi: second.1, mask: 2 << shift, }, false),
    )
  }
  let input : Sample = {
    name: if overlap {
      "overlap"
    } else {
      "late"
    },
    axes: [sources, ports],
    old: [true, true],
    current: [true, false],
    slots: (0, 0),
    max_steps: 132,
  }
  { input, pieces, }
}

///|
// Pay for complete rows only. If a row does not fit, its original global
// port grid and every subsequent one are retained. Never merge across rows.
fn project_rows(plan : Projection, limit : Int32) -> (Array[Cell], Int32) {
  let mut scans = 0
  let cells = []
  for row in plan.input.axes[0] {
    let fits = plan.pieces.length() <= limit - scans
    let mut active = row.mask
    if fits {
      active = 0
      for piece in plan.pieces {
        scans += 1
        if piece.lo <= row.lo && row.hi <= piece.hi {
          active = active | piece.mask
        }
      }
    }
    let ports = []
    for p in plan.input.axes[1] {
      let span = { ..p, mask: p.mask & active, }
      if fits {
        append_span(ports, span)
      } else {
        ports.push(span)
      }
    }
    for p in ports {
      cells.push({ bounds: [(row.lo, row.hi), (p.lo, p.hi)], mask: p.mask, })
    }
  }
  (cells, scans)
}

///|
// Recompute each point's full predicate vector and both first-match stops
// without projection or bit operations. Shadowed conditions count too.
fn check_points(cells : Array[Cell], overlap : Bool, run : Run) -> Bool {
  guard run.visits.length() == cells.length() else { return false }
  let seen = Array::make(64, false)
  for i, cell in cells {
    let (a, b) = cell.bounds[0]
    let (lo, hi) = cell.bounds[1]
    guard a >= 0 && a <= b && b <= 7 && lo >= 80 && lo <= hi && hi <= 87 else {
      return false
    }
    for s in a..<=b {
      for p in lo..<=hi {
        let id = s * 8 + p - 80
        guard !seen[id] else { return false }
        seen[id] = true
        let first = s != 2 && s != 3 && p == 81
        let second = if overlap { p == 81 } else { s == 6 && p == 86 }
        let expected = match (first, second) {
          (false, false) => 0
          (true, false) => 5
          (false, true) => 10
          (true, true) => 15
        }
        guard cell.mask == expected else { return false }
        let (cost, line) = if first {
          (1, 3)
        } else if second {
          (2, 4)
        } else {
          (3, 2)
        }
        let (left, right) = run.visits[i]
        guard left.steps == cost &&
          right.steps == cost &&
          left.result == Some((line, first || second)) &&
          right.result == Some((line, first)) else {
          return false
        }
      }
    }
  }
  seen.all(x => x)
}

///|
test "M26.2: same 60 steps, 32 vs 56 decided, first loss at 100 vs 52" {
  let plan = hole_case(false)
  for
    (limit, count, full, first, unknown) in [
      (0, 25, 132, (18, 100), 32),
      (29, 17, 84, (10, 52), 8),
      (30, 15, 72, (10, 52), 8),
    ] {
    let (cells, scans) = project_rows(plan, limit)
    assert_eq((cells.length(), scans), (count, limit / 6 * 6))
    assert_eq(cells[first.0].bounds, [(6, 6), (86, 86)])
    let before = replay(plan.input, cells, first.1 - 1)
    assert_eq((before.lost, before.first_lost), (0, None))
    assert_eq(before.visits[first.0].1.steps, 1)
    let after = replay(plan.input, cells, first.1)
    assert_eq((after.lost, after.first_lost), (1, Some(first)))
    let cut = replay(plan.input, cells, 60)
    assert_eq((cut.spent, cut.unknown), (60, unknown))
    let end = replay(plan.input, cells, plan.input.max_steps)
    assert_eq((end.spent, end.same, end.lost, end.unknown), (full, 63, 1, 0))
  }
}

///|
test "M26.2: shadowing, no reduction despite 18 extra fragment visits" {
  let plan = hole_case(true)
  let (global, _) = project_rows(plan, 0)
  let (projected, scans) = project_rows(plan, 18)
  assert_eq((scans, projected.length()), (18, 9))
  assert_true(@json.to_json(projected) == @json.to_json(global))
  let end = replay(plan.input, projected, plan.input.max_steps)
  assert_eq((end.spent, end.same, end.lost), (44, 62, 2))
  assert_eq(end.first_lost, Some((4, 24)))
  assert_eq(end.visits[1].1.result, Some((3, true)))
  assert_eq(end.visits[4].1.result, Some((4, false)))
}

///|
test "M26.2: every scan limit preserves the projected prefix and global suffix" {
  for overlap in [false, true] {
    let plan = hole_case(overlap)
    let rows = plan.input.axes[0]
    let max = 6 * rows.length()
    let (global, _) = project_rows(plan, 0)
    let (projected, _) = project_rows(plan, max)
    for limit in 0..<=(max + 1) {
      let (cells, scans) = project_rows(plan, limit)
      let run = replay(plan.input, cells, plan.input.max_steps)
      assert_true(check_points(cells, overlap, run))
      assert_eq(scans, limit / 6 * 6)
      let expected = []
      for i, row in rows {
        let reference = if i < limit / 6 { projected } else { global }
        for cell in reference {
          if cell.bounds[0].0 == row.lo {
            expected.push(cell)
          }
        }
      }
      assert_true(@json.to_json(cells) == @json.to_json(expected))
    }
  }
}

///|
test "M26.2: detect dropped right piece, duplicate, gap and shadowed mutation" {
  let plan = hole_case(false)
  let (cells, _) = project_rows(plan, 30)
  fn rejects(xs : Array[Cell], overlap : Bool) -> Bool {
    let run = replay(hole_case(overlap).input, xs, 200)
    !check_points(xs, overlap, run)
  }
  assert_true(rejects(cells[1:].to_owned(), false))
  let corrupt = cells.copy()
  corrupt.push(cells[0])
  assert_true(rejects(corrupt, false))
  let missing = { ..plan, pieces: plan.pieces.filter(s => s.lo != 4), }
  let (broken, _) = project_rows(missing, 30)
  assert_true(rejects(broken, false))
  let (hidden, _) = project_rows(hole_case(true), 18)
  hidden[1] = { ..hidden[1], mask: 5, }
  assert_true(rejects(hidden, true))
}
