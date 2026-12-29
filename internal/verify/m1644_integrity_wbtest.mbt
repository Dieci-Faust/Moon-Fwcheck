///|
// Damage the actual local rectangles, including each unallocated tail.
// A global grid index need not exist after coalescing.
fn m1644_damage_cover(pair : PreparedComparison) -> Array[ComparisonCell] raise {
  let cells = pair.trace_local_regions()
  let r = pair.region
  check_comparison_coverage(r, cells)
  for i, cell in cells {
    errdefer println("damaged rectangle \{i}")
    m162_reject_cover(r, [..cells[:i], ..cells[i + 1:]])
    m162_reject_cover(r, [..cells[:i], cell, ..cells[i:]])
    if i > 0 {
      let swapped = cells.copy()
      swapped[i - 1] = cell
      swapped[i] = cells[i - 1]
      m162_reject_cover(r, swapped)
    }
    if i >= pair.max_regions {
      assert_true(cell.evidence is RegionLimit)
      assert_eq((cell.left_steps, cell.right_steps), (0, 0))
    }
  }
  m162_reject_cover(r, [..cells, ..cells])
  cells
}

///|
test "M16.4.4 local coverage rejects gaps and overlaps before and after a witness" {
  let edge = m11_text(
    "-A INPUT -s 255.255.255.255 -d 255.255.255.255 -p tcp --sport 65535 --dport 65535 -j ACCEPT",
  )
  guard prepare_comparison(
      @utf8.encode(empty_input),
      @utf8.encode(edge),
      left_uri="a",
      right_uri="b",
      src="0.0.0.0/0",
      dst="0.0.0.0/0",
      sport=(1, 65535),
      dport=(0, 65535),
      max_regions=5,
      max_total_steps=14,
    )
    is Ready(pair) else {
    fail("expected a supported edge rule")
  }
  assert_eq(pair.region, m12_grid_domain)
  for slots in 0..<=5 {
    let p = { ..pair, max_regions: slots, }
    let cells = m1644_damage_cover(p)
    // Four misses cost three steps each. The singleton costs two.
    assert_eq(
      summarize_comparison(p.region, cells, prepared=p),
      if slots == 5 {
        (Different(4), 14)
      } else {
        (Unknown, 3 * slots)
      },
    )
    let wide = { ..cells[0].region, sport: @lib.PortRange::any(), }
    m162_reject_cover(p.region, [{ ..cells[0], region: wide, }, ..cells[1:]])
  }
  let p = { ..m164_pair(4, drop_at=1), max_regions: 5, }
  let cells = m1644_damage_cover(p)
  assert_eq(cells.length(), 5 + 4)
  assert_eq(
    summarize_comparison(p.region, cells, prepared=p),
    (Different(4), 26),
  )
  let truncated = cells[:p.max_regions].to_owned()
  let error = try {
    ignore(summarize_comparison(p.region, truncated, prepared=p))
    None
  } catch {
    Invalid(message) => Some(message)
  }
  assert_eq(error, Some("incomplete comparison cover"))
}

///|
fn m1644_center(action : String) -> Bytes {
  @utf8.encode(m11_text("-A INPUT -p tcp --sport 1000 --dport 23 -j \{action}"))
}

///|
// All four corners miss. Enlarging the first cell to the entire domain
// keeps its representative, charges and coverage valid but hides the hit.
test "M16.4.4 local merging cannot hide an interior hit or a different charged prefix" {
  let empty = @utf8.encode(empty_input)
  for action in ["ACCEPT", "DROP"] {
    let rule = m1644_center(action)
    for (a, b) in [(empty, rule), (rule, empty)] {
      for steps in [1, 2] {
        let q = comparison_query(
          "192.0.2.10",
          "198.51.100.20",
          (999, 1001),
          (22, 24),
          5,
          14,
          steps,
        )
        guard q.preflight(a, b, left_uri="a", right_uri="b") is Ready(pair) else {
          fail("expected a supported center rule")
        }
        let cells = pair.trace_local_regions()
        let (verdict, _) = summarize_comparison(q.region, cells, prepared=pair)
        assert_eq(
          verdict,
          if action == "ACCEPT" {
            Different(2)
          } else if steps == 1 {
            Unknown
          } else {
            Equivalent
          },
        )
        let merged = [{ ..cells[0], region: q.region, }]
        check_comparison_coverage(q.region, merged)
        let error = try {
          ignore(summarize_comparison(q.region, merged, prepared=pair))
          None
        } catch {
          Invalid(message) => Some(message)
        }
        assert_eq(error, Some("nonuniform comparison cell"))
      }
    }
  }
}

///|
test "M16.4.4 local writer checks the representative, the witness and a later stop" {
  // Two misses and the hit use eight steps. The next right side stops
  // just before its default, and the final source port receives no slot.
  let q = comparison_query(
    "192.0.2.10",
    "198.51.100.20",
    (999, 1001),
    (22, 24),
    4,
    10,
    2,
  )
  let a = @utf8.encode(empty_input)
  let b = m1644_center("ACCEPT")
  let result = q.compare_local_bytes(a, b, left_uri="a", right_uri="b")
  guard result is Ok(r) &&
    r.cells.length() == 5 &&
    r.cells[0].evidence is Both(_, _) &&
    r.cells[2].evidence is Both(miss, _) &&
    r.cells[3].evidence is StepBudget(Right, Some(span)) &&
    r.cells[4].evidence is RegionLimit else {
    fail("expected both kinds of unknown after the witness")
  }
  assert_eq(span, m14_span(2))
  assert_true(
    m12_report_json(result)
    is { "firstDifference": 2, "verdict": "DIFFERENT", .. },
  )
  assert_true(m163_bad_report({ ..r, verdict: Unknown, }))
  assert_true(m163_bad_report({ ..r, steps_used: 8, }))
  // Both sides still agree on this packet inside the cell. Only its
  // position differs from the required lower corner.
  let first = r.cells[0].region
  assert_eq(first.dport, @lib.PortRange::new(22, 24).unwrap())
  let point = { ..first, dport: @lib.PortRange::single(23).unwrap(), }
  guard q.preflight(a, b, left_uri="a", right_uri="b") is Ready(pair) else {
    fail("expected an admitted pair")
  }
  let moved = pair.trace_cell(point, 10).evidence
  for
    (i, evidence, expected) in [
      (0, moved, "inconsistent comparison representative packet"),
      (2, Both(miss, miss), "comparison trace changed after evaluation"),
      (
        3,
        StepBudget(Right, Some(m14_span(5))),
        "comparison reason changed after evaluation",
      ),
      (
        4,
        StepBudget(Left, None),
        "comparison cell inconsistent with original limits",
      ),
    ] {
    let cells = r.cells[:].to_owned()
    cells[i] = { ..cells[i], evidence, }
    let bad = { ..r, cells: ReadOnlyArray::from_array(cells), }
    let error = try {
      ignore(render_comparison(Ok(bad), max_bytes=100000))
      None
    } catch {
      Invalid(message) => Some(message)
    }
    assert_eq(error, Some(expected))
  }
}
