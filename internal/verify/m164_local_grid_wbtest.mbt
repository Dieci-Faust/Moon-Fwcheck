///|
test "M16.4.2 correlated axes add four cells each and keep both witnesses" {
  // Each additional outer axis has three empty bands and two singleton
  // branches. Within each branch only one rule can still match.
  for axes in 1..<=4 {
    let pair = m164_pair(axes)
    let cells = pair.trace_local_regions()
    assert_eq(cells.length(), 4 * axes + 1)
    assert_eq(
      summarize_comparison(pair.region, cells, prepared=pair),
      (Equivalent, 24 * axes),
    )
  }
  for (n, index) in [(1, 4), (4, 12)] {
    let pair = m164_pair(4, drop_at=n)
    let cells = pair.trace_local_regions()
    assert_eq(
      summarize_comparison(pair.region, cells, prepared=pair),
      (Different(index), 96),
    )
    let (grid, _) = m164_split(pair, 625)
    assert_eq(cells[index].region, grid[if n == 1 { 156 } else { 468 }])
    guard cells[index].evidence is Both(l, r) else { fail("missing witness") }
    assert_eq(l.outcome, RuleVerdict(Accept))
    assert_eq(r.outcome, RuleVerdict(Drop))
  }
}

///|
test "M16.4.2 every local cutoff keeps its prefix and charges the first difference exactly" {
  for (n, index, required) in [(1, 4, 26), (4, 12, 72)] {
    let pair = m164_pair(4, drop_at=n)
    let full = pair.trace_local_regions()
    for slots in 0..<=18 {
      let p = { ..pair, max_regions: slots, }
      let cells = p.trace_local_regions()
      let (verdict, _) = summarize_comparison(p.region, cells, prepared=p)
      assert_eq(
        verdict,
        if slots <= index {
          Unknown
        } else {
          Different(index)
        },
      )
      let assigned = slots.min(17)
      assert_true(cells.length() - assigned <= 4)
      for i, cell in cells {
        if i < assigned {
          assert_eq(cell.region, full[i].region)
          assert_true(cell.evidence is Both(_, _))
        } else {
          assert_true(cell.evidence is RegionLimit)
        }
      }
      if slots == 0 {
        assert_eq(cells.length(), 1)
        assert_eq(cells[0].region, p.region)
      }
    }
    for fuel in 0..<=97 {
      let p = { ..pair, max_total_steps: fuel, }
      let cells = p.trace_local_regions()
      let verdict : ComparisonVerdict = if fuel < required {
        Unknown
      } else {
        Different(index)
      }
      assert_eq(
        summarize_comparison(p.region, cells, prepared=p),
        (verdict, fuel.min(96)),
      )
      assert_eq(cells.length(), 17)
      if fuel == 0 {
        assert_true(cells.all(c => c.evidence is StepBudget(Left, None)))
      } else if fuel == required - 1 {
        if n == 1 {
          assert_true(cells[index].evidence is StepBudget(Right, None))
        } else {
          assert_true(cells[index].evidence is StepBudget(Right, Some(_)))
        }
      }
    }
    let p = { ..pair, max_steps: 1, }
    let cells = p.trace_local_regions()
    let verdict = if n == 1 { Different(4) } else { Unknown }
    assert_eq(summarize_comparison(p.region, cells, prepared=p), (verdict, 18))
    assert_true(cells[0].evidence is StepLimit(Left, _))
    assert_true(cells[4].evidence is Both(_, _))
  }
}

///|
// A local rectangle is a union of complete global cells. Its first global
// member is its representative, even if later members are nonconsecutive.
test "M16.4.2 switching to global axes never loses a previously decided packet" {
  let pair = m164_pair(4, drop_at=1)
  let (grid, _) = m164_split(pair, 625)
  let baseline = pair.trace_regions()
  for scans in [0, 4, 8, 10, 12, 14, 16, 22, 36, LocalScanLimit] {
    errdefer println("scan limit=\{scans}")
    let cells = pair.trace_local_regions(scan_limit=scans)
    let (verdict, _) = summarize_comparison(pair.region, cells, prepared=pair)
    assert_true(verdict is Different(_))
    if scans == 0 {
      assert_eq(cells.map(c => c.region), baseline.map(c => c.region))
    } else {
      // The first source band misses both rules, even when scans run out
      // in the very next source band.
      assert_eq(cells[0].region.dport, pair.region.dport)
      assert_eq(cells[0].region.dst, pair.region.dst)
    }
    let mut prior = -1
    let mut covered = 0
    for c in cells {
      guard c.evidence is Both(_, _) else { continue }
      let mut first = true
      for i, old in grid {
        let r = c.region
        if r.src.contains(old.src) &&
          r.dst.contains(old.dst) &&
          r.sport.contains(old.sport) &&
          r.dport.contains(old.dport) {
          if first {
            assert_true(i > prior)
            assert_eq(
              r.comparison_packet(Tcp, None),
              old.comparison_packet(Tcp, None),
            )
            prior = i
            first = false
          }
          if i < 256 {
            covered += 1
          }
        }
      }
      assert_false(first)
    }
    assert_eq(covered, 256)
  }
}

///|
// Repeating a selector may cost extra tracing steps. It must not force
// a wholesale change of grid as soon as a 257th selector is collected.
test "M16.4.2 the scan cap is cumulative and independent of region slots" {
  let pair = m164_pair(4)
  let r = pair.region
  let cuts = Array::makei(256, i => pair.left.rules[i % 2].space)
  let expected = pair.trace_local_regions().map(c => c.region)
  for _ in 0..<2 {
    assert_eq(local_partition(r, cuts, 256, LocalScanLimit), (expected, []))
    let (first, rest) = local_partition(r, cuts, 4, LocalScanLimit)
    assert_eq(first, expected[:4].to_owned())
    assert_eq(rest.length(), 4)
    cuts.push(cuts[0])
  }
}

///|
test "M16.4.2 partition control and local grid" (it : @bench.T) {
  for axes in [1, 4] {
    let pair = m164_pair(axes)
    it.bench(name="global \{axes}", fn() {
      it.keep(m164_split(pair, pair.max_regions))
    })
    it.bench(name="local \{axes}", fn() {
      let r = pair.region
      let domain = @lib.MatchSpace::new(
        r.src,
        r.dst,
        pair.proto,
        r.sport,
        r.dport,
      ).unwrap()
      let cuts = []
      comparison_cuts(pair.left, domain, pair.in_iface, cuts)
      comparison_cuts(pair.right, domain, pair.in_iface, cuts)
      it.keep(local_partition(r, cuts, pair.max_regions, LocalScanLimit))
    })
  }
}

///|
// The global report for M12 D1 needs six cells and 21 steps. Only the
// last source can reach the DROP at port 65535. The first source saves
// a three-step trace pair by keeping ports 65534..65535 together.
test "M16.4.2 local JSON keeps the M12 witness even after an interruption" {
  let (a, b, _) = m11_example_texts()
  for (steps, fuel) in [(10000, 18), (1, 8)] {
    let query = comparison_query(
      "192.0.2.10/31",
      "198.51.100.20",
      (42000, 42000),
      (65533, 65535),
      5,
      fuel,
      steps,
    )
    let result = query.compare_local_bytes(
      @utf8.encode(a),
      @utf8.encode(b),
      left_uri="before",
      right_uri="after",
    )
    guard result is Ok(report) else { fail("expected valid rules") }
    assert_eq(report.steps_used, fuel)
    assert_eq(report.verdict, Different(4))
    assert_eq(report.cells.length(), 5)
    assert_true(
      m12_replay_differs(
        @utf8.encode(a),
        @utf8.encode(b),
        report.cells[4],
        m11_query(11, 65535).packet,
        steps,
      ),
    )
    assert_true(
      m12_report_json(result)
      is { "firstDifference": 4, "verdict": "DIFFERENT", .. },
    )
    if steps == 1 {
      assert_true(report.cells[0].evidence is StepLimit(Left, _))
    }
  }
}
