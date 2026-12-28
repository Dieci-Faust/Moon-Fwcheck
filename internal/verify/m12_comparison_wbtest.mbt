///|
// One TCP domain for the six-packet examples. Use a noncanonical source
// address to check that the reported domain survives both preflight branches.
fn m12_compare(
  left : String,
  right : String,
  regions~ : Int32 = 6,
  total~ : Int32 = 21,
  steps~ : Int32 = 10000,
  src~ : String = "192.0.2.11/31",
  dst~ : String = "198.51.100.20",
  sport~ : (Int32, Int32) = (42000, 42000),
  dport~ : (Int32, Int32) = (65533, 65535),
  witness? : @lib.Packet,
) -> ComparisonReport raise {
  let a = @utf8.encode(left)
  let b = @utf8.encode(right)
  guard compare_policies(
      a,
      b,
      left_uri="before",
      right_uri="after",
      src~,
      dst~,
      sport~,
      dport~,
      max_regions=regions,
      max_total_steps=total,
      max_steps=steps,
    )
    is Ok(report) else {
    fail("expected valid policies")
  }
  assert_eq((report.left_uri, report.right_uri), ("before", "after"))
  assert_eq(
    (report.max_regions, report.max_total_steps, report.max_steps),
    (regions, total, steps),
  )
  // Every expected difference must replay at the reported index with
  // a packet supplied by the fixture, independent of the partitioner.
  match witness {
    Some(packet) => {
      guard report.verdict is Different(i) else { fail("missing difference") }
      assert_true(m12_replay_differs(a, b, report.cells[i], packet, steps))
    }
    None => assert_false(report.verdict is Different(_))
  }
  report
}

///|
test "M12 D1 the last packet needs both sides and the full 21 steps" {
  let (a, b, _) = m11_example_texts()
  for (left, right, swapped) in [(a, b, false), (b, a, true)] {
    let short = m12_compare(left, right, total=20)
    assert_eq(short.verdict, Unknown)
    assert_eq(short.steps_used, 20)
    assert_eq(short.cells.length(), 6)
    assert_true(short.cells[5].evidence is StepBudget(Right, None))
    let limited = m12_compare(left, right, regions=5)
    assert_eq(limited.verdict, Unknown)
    assert_eq(limited.steps_used, 19)
    assert_true(limited.cells[5].evidence is RegionLimit)
    let full = m12_compare(left, right, witness=m11_query(11, 65535).packet)
    assert_eq(full.verdict, Different(5))
    assert_eq(full.steps_used, 21)
    assert_eq(
      full.region.src,
      @lib.IpRange::parse_cidr("192.0.2.10/31").unwrap(),
    )
    guard full.cells[5].evidence is Both(l, r) else { fail("missing witness") }
    let (permit, deny) = if swapped { (r, l) } else { (l, r) }
    assert_eq(permit.packet, m11_query(11, 65535).packet)
    assert_eq(deny.packet, permit.packet)
    assert_eq(permit.outcome, RuleVerdict(Accept))
    assert_eq(deny.outcome, RuleVerdict(Drop))
    assert_eq(permit.stop_span, Some(@lib.SourceSpan::new(5, 1, 2)))
    assert_eq(deny.stop_span, permit.stop_span)
  }
}

///|
test "M12 D2 a difference outranks later unknowns and keeps the first witness" {
  let (a, b, _) = m11_example_texts()
  let early = b
    .replace(old="192.0.2.11/32", new="192.0.2.10/32")
    .replace(old="--dport 65535 ", new="--dport 65534 ")
  for regions in [2, 6] {
    let report = m12_compare(
      a,
      early,
      regions~,
      total=7,
      witness=m11_query(10, 65534).packet,
    )
    assert_eq(report.verdict, Different(1))
    assert_eq(report.steps_used, 7)
    guard report.cells[1].evidence is Both(l, r) else { fail("no witness") }
    assert_eq(l.packet, m11_query(10, 65534).packet)
    assert_eq(l.outcome, RuleVerdict(Accept))
    assert_eq(r.outcome, RuleVerdict(Drop))
    if regions == 2 {
      assert_eq(report.cells.length(), 4)
      assert_true(report.cells[2].evidence is RegionLimit)
      assert_true(report.cells[3].evidence is RegionLimit)
    } else {
      assert_eq(report.cells.length(), 6)
      for i in 2..<6 {
        assert_true(report.cells[i].evidence is StepBudget(Left, None))
      }
    }
  }
  let witness = m11_query(10, 65534).packet
  let several = m12_compare(a, empty_input, witness~)
  assert_eq(several.verdict, Different(1))
  assert_eq(several.cells.length(), 2)
  let many = m12_compare(b, empty_input, witness~)
  assert_eq(many.verdict, Different(1))
  assert_eq(many.cells.length(), 6)
  guard many.cells[4].evidence is Both(l, r) else { fail("later difference") }
  assert_eq(l.outcome, RuleVerdict(Accept))
  assert_eq(r.outcome, DefaultPolicy(Drop))
}

///|
test "M12 compares actions only and allows exact exhaustion on a complete cover" {
  let (a, _, c) = m11_example_texts()
  let same = m12_compare(a, c, regions=4, total=15)
  assert_eq(same.cells.length(), 4)
  assert_eq(same.steps_used, 15)
  assert_eq(same.verdict, Equivalent)
  let left = @utf8.encode(a)
  let right = @utf8.encode(c)
  for i, cell in same.cells {
    let host = 10 + i / 2
    let port = 65533 + i % 2
    let packet = m11_query(host, port).packet
    assert_false(m12_replay_differs(left, right, cell, packet, same.max_steps))
    assert_eq(cell.region.dport.end, if port == 65533 { 65533 } else { 65535 })
  }
  assert_eq(m12_compare(a, c, regions=3).verdict, Unknown)
  assert_eq(m12_compare(a, c, total=14).verdict, Unknown)
  for action in ["ACCEPT", "DROP"] {
    let fallback = empty_input.replace(old="DROP", new=action)
    let explicit = m11_text("-A INPUT -j \{action}")
    let report = m12_compare(fallback, explicit, total=2, steps=1)
    assert_eq(report.verdict, Equivalent)
    assert_eq(report.steps_used, 2)
    guard report.cells[0].evidence is Both(l, r) else { fail("missing traces") }
    assert_true(l.outcome is DefaultPolicy(_))
    assert_true(r.outcome is RuleVerdict(_))
    assert_not_eq(l.stop_span, r.stop_span)
  }
}

///|
test "M12 does not stop at unknown or confuse an equal budget with equal policies" {
  let (a, b, _) = m11_example_texts()
  for total in [9, 10] {
    let witness = if total == 10 {
      Some(m11_query(11, 65535).packet)
    } else {
      None
    }
    let report = m12_compare(a, b, steps=1, total~, witness?)
    assert_eq(report.steps_used, total)
    assert_eq(report.verdict, if total == 9 { Unknown } else { Different(5) })
    for i in 0..<5 {
      assert_true(report.cells[i].evidence is StepLimit(_, _))
    }
    if total == 9 {
      assert_true(report.cells[5].evidence is StepBudget(Right, None))
    } else {
      assert_true(report.cells[5].evidence is Both(_, _))
    }
  }
  for regions in [0, 5, 6] {
    let report = m12_compare(a, b, regions~, total=0)
    assert_eq(report.verdict, Unknown)
    assert_eq(report.steps_used, 0)
    assert_eq(report.cells.length(), if regions == 0 { 1 } else { 6 })
    for i, cell in report.cells {
      if i < regions {
        assert_true(cell.evidence is StepBudget(Left, None))
      } else {
        assert_true(cell.evidence is RegionLimit)
      }
    }
  }
  let partial = m12_compare(a, a, total=1)
  assert_eq(partial.verdict, Unknown)
  assert_true(partial.cells[0].evidence is StepBudget(Left, Some(_)))
}

///|
test "M12 D3 the upper endpoint can be the only difference on any axis" {
  let left = m11_text("-A INPUT -p tcp --dport 65533:65535 -j ACCEPT")
  let right = m11_text("-A INPUT -p tcp --dport 65533:65534 -j ACCEPT")
  let last = m12_compare(
    left,
    right,
    src="192.0.2.10",
    witness=m11_query(10, 65535).packet,
  )
  assert_eq(last.verdict, Different(1))
  assert_eq(last.cells[1].region.dport, @lib.PortRange::single(65535).unwrap())
  let edge = m11_text(
    "-A INPUT -s 255.255.255.255 -d 255.255.255.255 -p tcp --sport 65535 -j ACCEPT",
  )
  let high = @lib.IpAddr::parse("255.255.255.255").unwrap()
  for regions in [7, 8] {
    let witness = if regions == 8 {
      @lib.Packet::new(high, high, Tcp, 65535, 0)
    } else {
      None
    }
    let report = m12_compare(
      empty_input,
      edge,
      src="255.255.255.255/31",
      dst="255.255.255.255/31",
      sport=(65534, 65535),
      dport=(0, 65535),
      regions~,
      total=23,
      witness?,
    )
    assert_eq(report.verdict, if regions == 7 { Unknown } else { Different(7) })
    assert_eq(report.cells.length(), 8)
    if regions == 8 {
      guard report.cells[7].evidence is Both(l, r) else { fail("last address") }
      assert_eq(l.packet.dst_ip.to_string(), "255.255.255.255")
      assert_eq(l.packet.src_ip, l.packet.dst_ip)
      assert_eq(l.packet.src_port, 65535)
      assert_eq(l.packet.dst_port, 0)
      assert_eq(r.outcome, RuleVerdict(Accept))
    }
  }
}

///|
test "M12 unsupported is a whole unknown domain even without budgets" {
  let state = m11_text("-A INPUT -m state --state NEW -j ACCEPT")
  for
    (left, right, count, budget) in [
      (state, state, 2, 0),
      (empty_input, state, 1, 6),
    ] {
    let report = m12_compare(left, right, regions=budget, total=budget)
    assert_eq(report.verdict, Unknown)
    assert_eq(report.steps_used, 0)
    assert_eq(report.cells.length(), 1)
    assert_eq(report.cells[0].region, report.region)
    assert_eq(
      report.region.src,
      @lib.IpRange::parse_cidr("192.0.2.10/31").unwrap(),
    )
    guard report.cells[0].evidence is Unsupported(ds) else {
      fail("missing unsupported diagnostics")
    }
    assert_eq(ds.length(), count)
    if count == 2 {
      assert_eq(ds[0].side, Left)
      assert_eq(ds[0].source_uri, "before")
    }
    let last = ds[count - 1]
    assert_eq(last.code, "state")
    assert_eq(last.side, Right)
    assert_eq(last.source_uri, "after")
    assert_eq(last.span, Some(@lib.SourceSpan::new(5, 1, 2)))
    assert_eq(last.table_index, Some(0))
  }
}

///|
test "M12 request and input errors never become an unknown verdict" {
  let unsupported = @utf8.encode(m11_text("-A INPUT -j REJECT"))
  fn attempt(
    left : Bytes,
    right : Bytes,
    limit : Int32,
  ) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
    compare_policies(
      left,
      right,
      left_uri="a",
      right_uri="b",
      src="0.0.0.0/0",
      dst="0.0.0.0/0",
      sport=(0, 65535),
      dport=(0, 65535),
      max_regions=limit,
      max_total_steps=0,
    )
  }
  for side in [Left, Right] {
    let result = if side == Left {
      attempt(b"\xff", unsupported, 0)
    } else {
      attempt(unsupported, b"\xff", 0)
    }
    guard result is Err(ds) else { fail("expected a file error") }
    assert_eq(ds.length(), 1)
    assert_eq(ds[0].side, side)
    assert_eq(ds[0].code, "encoding")
    assert_eq(ds[0].source_uri, if side == Left { "a" } else { "b" })
  }
  let rejected = try {
    ignore(attempt(b"", b"", 257))
    false
  } catch {
    Invalid(_) => true
  }
  assert_true(rejected)
}

///|
test "M12.4 package-local queries are checked before either policy" {
  let q = comparison_query(
    "192.0.2.10",
    "198.51.100.20",
    (42000, 42000),
    (22, 22),
    1,
    2,
    1,
  )
  let v6 = @lib.IpRange::parse_cidr("::/0").unwrap()
  let valid = @utf8.encode(empty_input)
  let unsupported = @utf8.encode(m11_text("-A INPUT -j REJECT"))
  for
    bad in [
      { ..q, max_regions: 257, },
      { ..q, max_total_steps: 50001, },
      { ..q, max_steps: 0, },
      { ..q, max_steps: 100001, },
      { ..q, region: { ..q.region, src: v6, }, },
      { ..q, region: { ..q.region, dst: v6, }, },
    ] {
    for input in [valid, unsupported, b"\xff"] {
      let rejected = try {
        ignore(bad.compare_bytes(input, valid, left_uri="a", right_uri="b"))
        false
      } catch {
        Invalid(_) => true
      }
      assert_true(rejected)
    }
  }
}

///|
test "M12.4 unknown cells must charge only the sides that ran" {
  let report = m12_compare(empty_input, empty_input, regions=0)
  let c = report.cells[0]
  let end = @lib.SourceSpan::new(2, 1, 6)
  for
    (evidence, left_steps, right_steps) in [
      (ComparisonEvidence::RegionLimit, 0, 1),
      (Unsupported(ReadOnlyArray::from_array([])), 1, 0),
      (StepLimit(Left, end), -1, 0),
      (StepLimit(Left, end), 0, 0),
      (StepLimit(Left, end), 1, 1),
      (StepLimit(Left, end), 4, 0),
      (StepLimit(Right, end), 0, 1),
      (StepLimit(Right, end), 1, 0),
      (StepLimit(Right, end), 1, 3),
      (StepBudget(Left, None), 1, 0),
      (StepBudget(Left, Some(end)), 0, 0),
      (StepBudget(Right, None), 0, 0),
      (StepBudget(Right, None), 1, 1),
      (StepBudget(Right, Some(end)), 1, -1),
      (StepBudget(Right, Some(end)), 1, 0),
    ] {
    let bad = { ..c, evidence, left_steps, right_steps, }
    let rejected = try {
      ignore(summarize_comparison(report.region, [bad], max_total_steps=3))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
}

///|
test "M12.4 even a skipped step must belong to INPUT" {
  let skip = "-A INPUT -p tcp --dport 22 -j DROP"
  let report = m12_compare(m11_text(skip), empty_input)
  let cell = report.cells[0]
  guard cell.evidence is Both(l, _) else { fail("missing defaults") }
  let other = m11_text(skip.replace(old="INPUT", new="FORWARD"))
  let forward = @lib.trace_packet(
    m11_policy(other),
    l.packet,
    "filter",
    "FORWARD",
  )
  assert_eq(forward.steps[0].event, l.steps[0].event)
  assert_eq(forward.steps[0].span, l.steps[0].span)
  l.steps[0] = forward.steps[0]
  let rejected = try {
    ignore(summarize_comparison(report.region, [cell]))
    false
  } catch {
    Invalid(_) => true
  }
  assert_true(rejected)
}

///|
test "M12 rejects inconsistent complete evidence before reporting equivalence" {
  let report = m12_compare(empty_input, empty_input)
  let cell = report.cells[0]
  guard cell.evidence is Both(l, r) else { fail("missing defaults") }
  let other = @lib.trace_packet(
    m11_policy(empty_input),
    m11_query(11, 65534).packet,
    "filter",
    "INPUT",
  )
  let pending = @lib.trace_packet(
    m11_policy(m11_text("-A INPUT -p tcp --dport 22 -j ACCEPT")),
    l.packet,
    "filter",
    "INPUT",
    max_steps=1,
  )
  let forward = @lib.trace_packet(
    m11_policy(m11_text("")),
    l.packet,
    "filter",
    "FORWARD",
  )
  assert_eq(pending.outcome, StepLimit)
  assert_eq(forward.outcome, DefaultPolicy(Drop))
  for
    bad in [
      { ..cell, evidence: Both(l, other), },
      { ..cell, evidence: Both(other, other), },
      { ..cell, evidence: Both(pending, pending), },
      { ..cell, evidence: Both(forward, r), },
      { ..cell, left_steps: 0, },
      { ..cell, right_steps: 2, },
    ] {
    let rejected = try {
      ignore(summarize_comparison(report.region, [bad]))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
}
