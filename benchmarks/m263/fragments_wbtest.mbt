///|
// This file is staged into internal/verify in the isolated build only.
fn m263_policy(rules : String) -> String {
  "*filter\n:INPUT DROP\n" + rules + "\nCOMMIT\n"
}

///|
fn m263_pair(
  q : ComparisonQuery,
  left : String,
  right : String,
) -> PreparedComparison raise {
  guard q.preflight(
      @utf8.encode(left),
      @utf8.encode(right),
      left_uri="left",
      right_uri="right",
    )
    is Ready(p) else {
    fail("expected admitted fragment fixture")
  }
  p
}

///|
// Both ends of the address space are live. For IPv6 the excluded /64
// requires a borrow on the left and a carry on the right. The second
// fixture in each family leaves only the highest address on the right.
test "M26.3 closed endpoints survive IPv4 and IPv6 source holes" {
  let top = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
  for
    (ipv6, hole, last, first) in [
      (false, "0.0.0.1", "0.0.0.0", "0.0.0.2"),
      (false, "255.255.255.254", "255.255.255.253", "255.255.255.255"),
      (true, "0:0:0:1::/64", "::ffff:ffff:ffff:ffff", "0:0:0:2::"),
      (
        true, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffd",
        top,
      ),
    ] {
    errdefer println(hole)
    let q = comparison_query(
      if ipv6 {
        "::/0"
      } else {
        "0.0.0.0/0"
      },
      if ipv6 {
        "2001:db8::1"
      } else {
        "198.51.100.1"
      },
      (7, 7),
      (65533, 65535),
      256,
      50000,
      8,
      ipv6~,
    )
    let rule = "-A INPUT ! -s \{hole} -p tcp --dport 65534 -j ACCEPT"
    let p = m263_pair(q, m263_policy(rule), m263_policy(""))
    let cells = p.trace_fragment_regions()
    assert_eq(p.trace_local_regions().length(), 9)
    assert_eq(cells.length(), 7)
    assert_eq(
      summarize_comparison(q.region, cells, prepared=p),
      (Different(1), 19),
    )
    assert_eq(cells[3].region, {
      ..q.region,
      src: @lib.IpRange::parse_cidr(hole).unwrap(),
    })
    let left_end = last_ip(cells[1].region.src)
    assert_eq(left_end, @lib.IpAddr::parse(last).unwrap())
    for i, c in cells {
      guard c.evidence is Both(t, _) else { fail("missing endpoint trace") }
      assert_eq(t.outcome is RuleVerdict(Accept), i == 1 || i == 5)
      if i == 5 {
        assert_eq(t.packet.src_ip, @lib.IpAddr::parse(first).unwrap())
        assert_eq(t.packet.dst_port, 65534)
      }
    }
  }
}

///|
// X sees a split in .0..3 and a disjoint exclusion in .4..5. The
// .6..7 suffix never calls X. The flat side contributes a cut but no
// chain callback, so an ordinal within the callback stream is insufficient.
test "M26.3 two calls to the same line use distinct source bounds on either side" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.1",
    (7, 7),
    (80, 84),
    256,
    50000,
    8,
  )
  let body =
    #|:X -
    #|-A INPUT -s 192.0.2.0/30 -j X
    #|-A INPUT -s 192.0.2.4/31 -g X
    #|-A X ! -s 192.0.2.1 -p tcp --dport 81 -j ACCEPT
  let shared = m263_policy(body)
  let flat = m263_policy("-A INPUT -s 192.0.2.0/30 -p tcp --dport 83 -j DROP")
  for (left, right) in [(flat, shared), (shared, flat)] {
    let p = m263_pair(q, left, right)
    let cells = p.trace_fragment_regions()
    assert_eq(p.trace_regions().length(), 25)
    // Both port cuts / only 83 / both / only 81 / none.
    assert_eq(cells.length(), 5 + 3 + 5 + 3 + 1)
    assert_eq(summarize_comparison(q.region, cells, prepared=p).0, Different(1))
    for i, cell in cells {
      guard cell.evidence is Both(a, b) else {
        fail("missing shared-chain trace")
      }
      let t = if left == shared { a } else { b }
      if i == 1 || i == 9 || i == 14 {
        assert_eq(t.outcome, RuleVerdict(Accept))
        assert_eq(t.stop_chain, "X")
        assert_eq(
          t.steps.map(s => s.span.line),
          if i == 14 {
            [4, 5, 6]
          } else {
            [4, 6]
          },
        )
      } else {
        assert_eq(t.outcome, DefaultPolicy(Drop))
      }
    }
    assert_eq(cells[16].region, {
      ..q.region,
      src: @lib.IpRange::parse_cidr("192.0.2.6/31").unwrap(),
    })
  }
}

///|
// 2 source starts, 3 destination visits and 3 source-port visits cost
// eight scans in the first band. One live source is rechecked entering
// the hole. The final band needs six more visits. The full grid has
// three source bands with 7, 1 and 7 cells instead of 27 each.
test "M26.3 exhaustion inside an inner axis keeps all earlier local intervals" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.0/30",
    (10, 12),
    (80, 82),
    256,
    50000,
    8,
  )
  let rule = "-A INPUT ! -s 192.0.2.2/31 -d 198.51.100.1 -p tcp --sport 11 --dport 81 -j ACCEPT"
  let p = m263_pair(q, m263_policy(rule), m263_policy(""))
  let global = p.trace_regions()
  let full = p.trace_fragment_regions()
  assert_eq(global.length(), 81)
  assert_eq(full.length(), 15)
  // At each cutoff the untouched global suffix starts at the given
  // global index. A widened cell emitted earlier cannot be split again.
  for
    (limit, prefix, suffix) in [
      (0, 0, 0),
      (1, 0, 0),
      (2, 0, 0),
      (3, 1, 9),
      (4, 1, 9),
      (5, 2, 12),
      (7, 6, 18),
      (8, 7, 27),
      (9, 8, 54),
      (14, 14, 72),
      (15, 15, 81),
    ] {
    errdefer println("scan limit=\{limit}")
    let cells = p.trace_fragment_regions(scan_limit=limit)
    let expected = [..full[:prefix], ..global[suffix:]]
    assert_eq(cells.map(c => c.region), expected.map(c => c.region))
    let first = if prefix == 0 { 13 } else if prefix == 1 { 5 } else { 3 }
    // Two accepted cells cost two steps, all others cost three.
    assert_eq(
      summarize_comparison(q.region, cells, prepared=p),
      (Different(first), 3 * expected.length() - 2),
    )
  }
}

///|
// Reach the real cap without tracing a long chain. Each of the first
// 126 sources keeps 510 left fragments and one right provider alive.
// The source sweep charges 2*510 + 126 + extra starts, then 126*511
// rechecks to reach .126. Later sources alone introduce port 81.
test "M26.3 default source sweep accepts 65536 visits but refuses 65537" {
  let q = comparison_query(
    "192.0.2.0/24",
    "198.51.100.1",
    (7, 7),
    (80, 81),
    127,
    0,
    8,
  )
  let left = StringBuilder()
  for _ in 0..<510 {
    left.write_string("-A INPUT ! -s 192.0.2.254 -j ACCEPT\n")
  }
  for extra in [4, 5] {
    let right = StringBuilder()
    for i in 0..<126 {
      right.write_string("-A INPUT -s 192.0.2.\{i} -j DROP\n")
    }
    for i in 0..<extra {
      right.write_string(
        "-A INPUT -s 192.0.2.\{253 - i} -p tcp --dport 81 -j DROP\n",
      )
    }
    let p = m263_pair(
      q,
      m263_policy(left.to_string()),
      m263_policy(right.to_string()),
    )
    let cells = p.trace_fragment_regions()
    for i in 0..<126 {
      assert_eq(cells[i].region.dport, q.region.dport)
    }
    assert_eq(cells[126].region.dport.start, 80)
    assert_eq(cells[126].region.dport.end, if extra == 4 { 81 } else { 80 })
    assert_true(cells[126].evidence is StepBudget(_, _))
    assert_true(cells[127].evidence is RegionLimit)
  }
}

///|
// M26.2's two-dimensional controls, now using the real evaluator.
fn m263_change(overlap : Bool) -> PreparedComparison raise {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.1",
    (7, 7),
    (80, 87),
    256,
    50000,
    8,
  )
  let first = "-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j ACCEPT\n"
  let second = if overlap {
    "-A INPUT -p tcp --dport 81 -j "
  } else {
    "-A INPUT -s 192.0.2.6 -p tcp --dport 86 -j "
  }
  m263_pair(
    q,
    m263_policy(first + second + "ACCEPT"),
    m263_policy(first + second + "DROP"),
  )
}

///|
test "M26.3 shadowing keeps both outer hits and reveals the change only in the hole" {
  let p = m263_change(true)
  let cells = p.trace_fragment_regions()
  assert_eq(cells.length(), 9)
  assert_eq(cells.map(c => c.region), p.trace_regions().map(c => c.region))
  assert_eq(
    summarize_comparison(p.region, cells, prepared=p),
    (Different(4), 44),
  )
  for i in [1, 4, 7] {
    guard cells[i].evidence is Both(a, b) else { fail("missing overlap trace") }
    assert_eq(a.outcome, RuleVerdict(Accept))
    assert_eq(
      b.outcome,
      if i == 4 {
        RuleVerdict(Drop)
      } else {
        RuleVerdict(Accept)
      },
    )
    assert_eq(b.stop_span.unwrap().line, if i == 4 { 4 } else { 3 })
  }
}

///|
// Seven default pairs at six steps and three early matches at two cost
// 48 before the changed rule. Each side needs two more steps.
test "M26.3 the right fragment reaches the first loss at cell 11 and step 52" {
  let base = m263_change(false)
  let full = base.trace_fragment_regions()
  assert_eq(full.length(), 15)
  assert_eq(
    summarize_comparison(base.region, full, prepared=base),
    (Different(10), 72),
  )
  let witness = full[10].region
  assert_eq(witness.src, @lib.IpRange::parse_cidr("192.0.2.6").unwrap())
  assert_eq(witness.dport, @lib.PortRange::new(86, 86).unwrap())
  for fuel in 48..<=52 {
    let p = { ..base, max_total_steps: fuel, }
    let cells = p.trace_fragment_regions()
    assert_eq(
      summarize_comparison(p.region, cells, prepared=p),
      (if fuel == 52 { Different(10) } else { Unknown }, fuel),
    )
    let c = cells[10]
    assert_eq(c.region, witness)
    assert_eq(
      (c.left_steps, c.right_steps),
      ((fuel - 48).min(2), (fuel - 50).max(0)),
    )
    match (fuel, c.evidence) {
      (48, StepBudget(Left, None)) | (50, StepBudget(Right, None)) => ()
      (49, StepBudget(Left, Some(at))) | (51, StepBudget(Right, Some(at))) =>
        assert_eq(at.line, 4)
      (52, Both(l, r)) => {
        assert_eq(l.outcome, RuleVerdict(Accept))
        assert_eq(r.outcome, RuleVerdict(Drop))
      }
      _ => fail("unexpected step boundary")
    }
    assert_true(cells[11].evidence is StepBudget(Left, None))
  }
  for slots in [10, 11] {
    let p = { ..base, max_regions: slots, }
    let cells = p.trace_fragment_regions()
    assert_eq(
      summarize_comparison(p.region, cells, prepared=p),
      if slots == 10 {
        (Unknown, 48)
      } else {
        (Different(10), 52)
      },
    )
    for i, cell in cells {
      assert_eq(cell.evidence is RegionLimit, i >= slots)
    }
  }
  let p = { ..base, max_steps: 1, }
  let cells = p.trace_fragment_regions()
  assert_eq(summarize_comparison(p.region, cells, prepared=p), (Unknown, 19))
  assert_true(cells[10].evidence is StepLimit(Left, _))
}

///|
test "M26.3 empty, disjoint and one-sided complements keep the old local grid" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.1",
    (7, 7),
    (80, 84),
    256,
    50000,
    8,
  )
  let other = m263_policy("-A INPUT -s 192.0.2.6 -p tcp --dport 83 -j DROP")
  for
    excluded in ["0.0.0.0/0", "203.0.113.0/24", "192.0.2.0/30", "192.0.2.4/30"] {
    let rule = "-A INPUT ! -s \{excluded} -p tcp ! --dport 81 -j ACCEPT"
    let p = m263_pair(q, m263_policy(rule), other)
    for scan_limit in 0..<=8 {
      let old = p.trace_local_regions(scan_limit~)
      let cells = p.trace_fragment_regions(scan_limit~)
      assert_eq(cells.map(c => c.region), old.map(c => c.region))
      assert_eq(
        summarize_comparison(q.region, cells, prepared=p),
        summarize_comparison(q.region, old, prepared=p),
      )
    }
  }
}

///|
test "M26.3 negated destination or source port restores the whole global grid" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.0/30",
    (1, 3),
    (80, 84),
    256,
    50000,
    8,
  )
  let split = m263_policy(
    "-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j ACCEPT",
  )
  for selector in ["! -d 198.51.100.0/31 -p tcp", "-p tcp ! --sport 1"] {
    let other = m263_policy("-A INPUT \{selector} --dport 83 -j DROP")
    for (a, b) in [(split, other), (other, split)] {
      let p = m263_pair(q, a, b)
      let cells = p.trace_fragment_regions()
      let global = p.trace_regions()
      assert_eq(global.length(), 30)
      assert_eq(cells.map(c => c.region), global.map(c => c.region))
      assert_eq(
        summarize_comparison(q.region, cells, prepared=p),
        summarize_comparison(q.region, global, prepared=p),
      )
    }
  }
}

///|
// The third disjoint call widens X's remembered domain to the entire
// query. X's port cut then reaches .6..7, even though no actual packet
// there enters X. The flat side contributes the last provider after all
// chain callbacks. Three jumps, three X cuts, one extra piece and the
// flat cut cost eight starts. Rechecks cost 3, 1, 3, 2 in that order.
test "M26.3 a third call widens the cut domain but never the trace" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.1",
    (7, 7),
    (80, 84),
    256,
    50000,
    8,
  )
  let body =
    #|:X -
    #|-A INPUT -s 192.0.2.0/31 -j X
    #|-A INPUT -s 192.0.2.2/31 -j X
    #|-A INPUT -s 192.0.2.4/31 -j X
    #|-A X ! -s 192.0.2.1 -p tcp --dport 81 -j ACCEPT
  let flat = m263_policy("-A INPUT -s 192.0.2.6/31 -p tcp --dport 83 -j DROP")
  let p = m263_pair(q, m263_policy(body), flat)
  let full = p.trace_fragment_regions()
  let global = p.trace_regions()
  assert_eq(full.length(), 15)
  assert_eq(global.length(), 25)
  assert_eq(
    summarize_comparison(q.region, full, prepared=p),
    (Different(1), 100),
  )
  for i in 10..<15 {
    guard full[i].evidence is Both(t, _) else { fail("missing widened tail") }
    assert_eq(t.steps.map(s => s.span.line), [4, 5, 6, 2])
    assert_eq(t.outcome, DefaultPolicy(Drop))
  }
  for
    (limit, prefix, suffix) in [
      (7, 0, 0),
      (8, 3, 5),
      (10, 3, 5),
      (11, 4, 10),
      (12, 7, 15),
      (14, 7, 15),
      (15, 10, 20),
      (17, 15, 25),
    ] {
    errdefer println("widened scan limit=\{limit}")
    let cells = p.trace_fragment_regions(scan_limit=limit)
    let expected = [..full[:prefix], ..global[suffix:]]
    assert_eq(cells.map(c => c.region), expected.map(c => c.region))
    assert_eq(summarize_comparison(q.region, cells, prepared=p).0, Different(1))
  }
}
