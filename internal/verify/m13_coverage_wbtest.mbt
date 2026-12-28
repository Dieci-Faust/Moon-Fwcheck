///|
// Validate the endpoints before any unsigned subtraction or iteration.
// The first and last enumerated points are opposite corners of the query.
fn m13_box(
  region : Region,
  first : M11Point,
  last : M11Point,
) -> (M11Point, M11Point) raise {
  guard region.src is V4(s) && region.dst is V4(d) else {
    fail("expected an IPv4 box")
  }
  let sp = region.sport
  let dp = region.dport
  guard first.src <= s.start &&
    s.start <= s.end &&
    s.end <= last.src &&
    first.dst <= d.start &&
    d.start <= d.end &&
    d.end <= last.dst &&
    first.sport <= sp.start &&
    sp.start <= sp.end &&
    sp.end <= last.sport &&
    first.dport <= dp.start &&
    dp.start <= dp.end &&
    dp.end <= last.dport else {
    fail("empty or out-of-domain rectangle")
  }
  (
    { src: s.start, dst: d.start, sport: sp.start, dport: dp.start, },
    { src: s.end, dst: d.end, sport: sp.end, dport: dp.end, },
  )
}

///|
// Expand each actual box into packet ordinals, not a contiguous slice.
// A RegionLimit box may coalesce several independent cells. Only the
// original, unallocated points may appear in those boxes.
fn m13_check_cover(
  grid : M13Grid,
  report : ComparisonReport,
  assigned : Int32,
) -> Unit raise {
  let first = grid.rows[0].point
  let last = grid.rows[grid.rows.length() - 1].point
  let (start, end) = m13_box(report.region, first, last)
  assert_eq(
    (start.src, start.dst, start.sport, start.dport),
    (first.src, first.dst, first.sport, first.dport),
  )
  assert_eq(
    (end.src, end.dst, end.sport, end.dport),
    (last.src, last.dst, last.sport, last.dport),
  )
  let cells = report.cells
  if assigned == grid.leaders.length() {
    assert_eq(cells.length(), assigned)
  } else if assigned == 0 {
    assert_eq(cells.length(), 1)
  } else {
    assert_true(assigned < cells.length() && cells.length() <= assigned + 4)
  }
  let nd = (last.dst - first.dst).reinterpret_as_int() + 1
  let nsport = last.sport - first.sport + 1
  let ndport = last.dport - first.dport + 1
  let seen = Array::make(grid.rows.length(), false)
  let mut previous = -1
  for i, cell in cells {
    errdefer println("coverage cell \{i}")
    let (lo, hi) = m13_box(cell.region, first, last)
    let allocated = i < assigned
    if !allocated {
      assert_true(cell.evidence is RegionLimit)
      assert_eq((cell.left_steps, cell.right_steps), (0, 0))
    }
    let mut lowest = -1
    let s0 = (lo.src - first.src).reinterpret_as_int()
    let s1 = (hi.src - first.src).reinterpret_as_int()
    let d0 = (lo.dst - first.dst).reinterpret_as_int()
    let d1 = (hi.dst - first.dst).reinterpret_as_int()
    for s in s0..<=s1 {
      for d in d0..<=d1 {
        for sp in lo.sport..<(hi.sport + 1) {
          let base = ((s * nd + d) * nsport + sp - first.sport) * ndport
          for dp in lo.dport..<(hi.dport + 1) {
            let j = base + dp - first.dport
            errdefer println("packet \{j}")
            if lowest == -1 {
              lowest = j
            }
            assert_false(seen[j])
            seen[j] = true
            if allocated {
              assert_eq(grid.owners[j], i)
            } else {
              assert_true(grid.owners[j] >= assigned)
            }
          }
        }
      }
    }
    assert_true(lowest > previous)
    if allocated {
      assert_eq(lowest, grid.leaders[i])
    }
    previous = lowest
  }
  assert_false(seen.contains(false))
}

///|
// Prove on this finite sample that the representative also predicts the
// path of every other member. This includes same-action hits vs defaults.
fn m13_check_members(sample : M13Case, grid : M13Grid) -> Unit raise {
  for j, row in grid.rows {
    let i = grid.owners[j]
    if j == grid.leaders[i] {
      continue
    }
    errdefer println("\{sample.name} cell \{i} member \{j}")
    let leader = grid.rows[grid.leaders[i]]
    assert_eq((row.left, row.right), (leader.left, leader.right))
    for model in [sample.left.model, sample.right.model] {
      let limit = model.rules.length() + 1
      assert_eq(
        model.predict(row.point, limit),
        model.predict(leader.point, limit),
      )
    }
  }
}
