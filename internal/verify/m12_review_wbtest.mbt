///|
// The unconditional ACCEPT ends the left chain only. On the right, two
// insertions leave just one hole, inside both port intervals.
test "M12.4 an interior difference cannot be hidden by equal neighbours" {
  let left_rules =
    #|-A INPUT -j ACCEPT
    #|-A INPUT -p tcp --dport 65532 -j DROP
  let right_rules =
    #|-A INPUT -j DROP
    #|-I INPUT -p tcp -m multiport --dports 0:65532,65534:65535 -j ACCEPT
    #|-I INPUT -p tcp -m multiport --sports 0:2,4:65535 -j ACCEPT
  let left = m11_text(left_rules)
  let right = m11_text(right_rules)
  let packet = @lib.Packet::new(
    @lib.IpAddr::parse("192.0.2.10").unwrap(),
    @lib.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    3,
    65533,
  ).unwrap()
  for (a, b, swapped) in [(left, right, false), (right, left, true)] {
    for
      (regions, steps, spent, verdict) in [
        (4, 3, 9, ComparisonVerdict::Unknown),
        (5, 3, 13, Different(4)),
        (9, 3, 22, Different(4)),
        (9, 2, if swapped { 20 } else { 21 }, Unknown),
      ] {
      let witness = if verdict is Different(_) { Some(packet) } else { None }
      let report = m12_compare(
        a,
        b,
        src="192.0.2.10",
        sport=(1, 5),
        dport=(65531, 65535),
        regions~,
        steps~,
        total=22,
        witness?,
      )
      assert_eq(report.verdict, verdict)
      assert_eq(report.steps_used, spent)
      if regions < 9 {
        assert_eq(report.cells.length(), regions + 2)
        assert_true(report.cells[regions].evidence is RegionLimit)
        assert_true(report.cells[regions + 1].evidence is RegionLimit)
      } else {
        assert_eq(report.cells.length(), 9)
      }
      for i in 0..<regions {
        let c = report.cells[i]
        if i == 4 && steps == 2 {
          guard c.evidence is StepLimit(side, span) else {
            fail("missing central stop")
          }
          assert_eq(side, if swapped { Left } else { Right })
          assert_eq(span, @lib.SourceSpan::new(5, 1, 2))
          continue
        }
        guard c.evidence is Both(l, r) else { fail("missing completed pair") }
        let (plain, inserted) = if swapped { (r, l) } else { (l, r) }
        assert_eq(plain.outcome, RuleVerdict(Accept))
        assert_eq(
          inserted.outcome,
          if i == 4 {
            RuleVerdict(Drop)
          } else {
            RuleVerdict(Accept)
          },
        )
      }
    }
  }
  let filled = right.replace(old="0:2", new="0:3")
  let same = m12_compare(
    left,
    filled,
    src="192.0.2.10",
    sport=(1, 5),
    dport=(65531, 65535),
    regions=1,
    steps=1,
    total=2,
  )
  assert_eq(same.verdict, Equivalent)
  assert_eq(same.steps_used, 2)
}

///|
test "M12.4 an interrupted left side can save fuel for a later difference" {
  let a = m11_text("-A INPUT -p tcp --dport 100:101 -j ACCEPT")
  let b = m11_text("-A INPUT -p tcp --dport 101 -j DROP")
  let end = @lib.SourceSpan::new(2, 1, 6)
  let short = m12_compare(
    a,
    b,
    src="192.0.2.10",
    dport=(100, 102),
    steps=1,
    total=3,
  )
  assert_eq(short.verdict, Unknown)
  assert_eq(short.steps_used, 3)
  guard short.cells[0].evidence is StepLimit(Right, stop) else {
    fail("right limit")
  }
  assert_eq(stop, end)
  assert_true(short.cells[1].evidence is StepBudget(Right, None))
  assert_true(short.cells[2].evidence is StepBudget(Left, None))
  let earlier = m12_compare(
    b,
    a,
    src="192.0.2.10",
    dport=(100, 102),
    steps=1,
    total=3,
    witness=m11_query(10, 101).packet,
  )
  assert_eq(earlier.verdict, Different(1))
  assert_eq(earlier.steps_used, 3)
  assert_true(earlier.cells[0].evidence is StepLimit(Left, _))
  assert_eq(earlier.cells[0].right_steps, 0)
  assert_true(earlier.cells[2].evidence is StepBudget(Left, None))
  for (left, right) in [(a, b), (b, a)] {
    let full = m12_compare(
      left,
      right,
      src="192.0.2.10",
      dport=(100, 102),
      steps=2,
      total=9,
      witness=m11_query(10, 100).packet,
    )
    assert_eq(full.verdict, Different(0))
    assert_eq(full.steps_used, 9)
  }
}

///|
test "M12.4 the last shared step may still be needed for the right default" {
  let right = m11_text(
    "-A INPUT -p tcp --dport 50 -j ACCEPT\n-A INPUT -p tcp --dport 60 -j DROP",
  )
  let end = @lib.SourceSpan::new(2, 1, 6)
  for (steps, total) in [(2, 3), (3, 3), (3, 4)] {
    let report = m12_compare(empty_input, right, steps~, total~)
    assert_eq(report.cells.length(), 1)
    assert_eq(report.steps_used, total)
    let cell = report.cells[0]
    assert_eq((cell.left_steps, cell.right_steps), (1, total - 1))
    match (steps, total, cell.evidence) {
      (2, 3, StepLimit(Right, span)) | (3, 3, StepBudget(Right, Some(span))) => {
        assert_eq(span, end)
        assert_eq(report.verdict, Unknown)
      }
      (3, 4, Both(l, r)) => {
        assert_eq(report.verdict, Equivalent)
        assert_eq(l.outcome, DefaultPolicy(Drop))
        assert_eq(r.outcome, DefaultPolicy(Drop))
      }
      _ => fail("unexpected right-side stopping condition")
    }
  }
}

///|
test "M12.4 even two terminal prefixes cannot erase unsupported rules or errors" {
  let a = m11_text("-A INPUT -j ACCEPT\n-A INPUT -i eth0 -j DROP")
  let b = m11_text("-A INPUT -j DROP\n-A INPUT -m state --state NEW -j ACCEPT")
  for (regions, total) in [(0, 0), (256, 50000)] {
    let report = m12_compare(a, b, regions~, total~)
    assert_eq(report.verdict, Unknown)
    assert_eq(report.steps_used, 0)
    assert_eq(report.cells.length(), 1)
    assert_eq(report.cells[0].region, report.region)
    guard report.cells[0].evidence is Unsupported(ds) else {
      fail("incomplete preflight")
    }
    assert_eq(ds.length(), 2)
    assert_eq((ds[0].side, ds[0].code), (Left, "interface"))
    assert_eq((ds[1].side, ds[1].code), (Right, "state"))
    for d in ds {
      assert_eq(d.span, Some(@lib.SourceSpan::new(6, 1, 2)))
    }
  }
  let bad = m11_text(
    "-A INPUT -j DROP\n-A INPUT -p tcp --dport 65536 -j ACCEPT",
  )
  for (l, r, side) in [(a, bad, Right), (bad, b, Left)] {
    guard compare_policies(
        @utf8.encode(l),
        @utf8.encode(r),
        left_uri="a",
        right_uri="b",
        src="192.0.2.10",
        dst="198.51.100.20",
        sport=(42000, 42000),
        dport=(22, 22),
        max_regions=0,
        max_total_steps=0,
      )
      is Err(ds) else {
      fail("policy error lost")
    }
    assert_eq(ds.length(), 1)
    assert_eq((ds[0].side, ds[0].code), (side, "PARSE006"))
  }
}

///|
test "M12.4 a terminal verdict needs a matching last step before aggregation" {
  let report = m12_compare(empty_input, empty_input)
  let c = report.cells[0]
  guard c.evidence is Both(left, right) else { fail("missing defaults") }
  let hit = @lib.trace_packet(
    m11_policy(m11_text("-A INPUT -j ACCEPT")),
    left.packet,
    "filter",
    "INPUT",
  )
  right.steps[0] = hit.steps[0]
  for n in [1, 0] {
    if n == 0 {
      ignore(right.steps.pop())
    }
    let rejected = try {
      ignore(summarize_comparison(report.region, [{ ..c, right_steps: n, }]))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
  // Same source position, opposite terminal action. The first cell
  // already proves a difference, but the rest must still be checked.
  let permit = m11_text("-A INPUT -p tcp --dport 65533 -j ACCEPT")
  let deny = m11_text("-A INPUT -j DROP")
  let pair = m12_compare(permit, deny, witness=m11_query(10, 65533).packet)
  let first = pair.cells[0]
  let second = pair.cells[1]
  guard first.evidence is Both(accept, _) &&
    second.evidence is Both(missed, drop) else {
    fail("missing evidence")
  }
  assert_eq(accept.stop_span, drop.stop_span)
  for trace in [drop, missed] {
    let saved = trace.steps[0]
    trace.steps[0] = accept.steps[0]
    let rejected = try {
      ignore(summarize_comparison(pair.region, [first, second]))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
    trace.steps[0] = saved
  }
}

///|
test "M12.4 render refuses a same-length change to a skipped or final event" {
  let skip = m11_text(
    "-A INPUT -p tcp --dport 80 -j ACCEPT\n-A INPUT -p tcp --dport 81 -j ACCEPT",
  )
  for (a, b, swapped) in [(skip, empty_input, false), (empty_input, skip, true)] {
    let report = m12_compare(a, b)
    assert_eq(report.verdict, Equivalent)
    guard report.cells[0].evidence is Both(l, r) else {
      fail("missing defaults")
    }
    let trace = if swapped { r } else { l }
    let original = render_comparison(Ok(report), max_bytes=100000)
    for i in [0, 2] {
      let saved = trace.steps[i]
      trace.steps[i] = trace.steps[1]
      let rejected = try {
        ignore(render_comparison(Ok(report), max_bytes=100000))
        false
      } catch {
        Invalid(_) => true
      }
      assert_true(rejected)
      trace.steps[i] = saved
      assert_eq(render_comparison(Ok(report), max_bytes=100000), original)
    }
  }
}

///|
// Only one address axis varies. Losing either edge of the interior subnet
// would merge packets with different actions into the same cell.
fn m124_subnet(source~ : Bool) -> Unit raise {
  let (rule, src, dst, base, point) = if source {
    (
      "-s 192.0.2.64/26",
      "192.0.2.0/24",
      "198.51.100.20",
      0xc0000200U,
      M11Point::{ src: 0xc0000240U, dst: 0xc6336414U, sport: 42000, dport: 22, },
    )
  } else {
    (
      "-d 198.51.100.64/26",
      "192.0.2.10",
      "198.51.100.0/24",
      0xc6336400U,
      M11Point::{ src: 0xc000020aU, dst: 0xc6336440U, sport: 42000, dport: 22, },
    )
  }
  let allow = m11_text("-A INPUT \{rule} -j ACCEPT")
  for
    (a, b, swapped) in [(empty_input, allow, false), (allow, empty_input, true)] {
    let report = m12_compare(
      a,
      b,
      src~,
      dst~,
      dport=(22, 22),
      regions=3,
      steps=2,
      total=8,
      witness=point.packet(),
    )
    assert_eq(report.verdict, Different(1))
    assert_eq(report.steps_used, 8)
    assert_eq(report.cells.length(), 3)
    for i, (lo, hi) in [(0U, 63U), (64U, 127U), (128U, 255U)] {
      let cell = report.cells[i]
      let axis = if source { cell.region.src } else { cell.region.dst }
      assert_eq(axis, V4(@lib.Ipv4Range::new(base + lo, base + hi).unwrap()))
      guard cell.evidence is Both(l, r) else { fail("missing subnet evidence") }
      let (deny, subnet) = if swapped { (r, l) } else { (l, r) }
      assert_eq(deny.outcome, DefaultPolicy(Drop))
      assert_eq(
        subnet.outcome,
        if i == 1 {
          RuleVerdict(Accept)
        } else {
          DefaultPolicy(Drop)
        },
      )
      assert_eq(
        (deny.steps.length(), subnet.steps.length()),
        (1, if i == 1 { 1 } else { 2 }),
      )
    }
  }
}

///|
test "M12.4 an interior source /26 cuts a /24 on both sides" {
  m124_subnet(source=true)
}

///|
test "M12.4 an interior destination /26 cuts a /24 on both sides" {
  m124_subnet(source=false)
}

///|
test "M12.4 render controls visibly without changing parser positions" {
  let query = parse_comparison_query(m12_json)
  for
    (raw, code, display, line, col, width) in [
      ("*bad\u{202e}table\nCOMMIT\n", "PARSE002", "bad\\u{202e}table", 1, 1, 10),
      (
        m11_text("-A INPUT -s bad\u{2028}addr -j ACCEPT"),
        "PARSE005",
        "bad\\u{2028}addr",
        5,
        13,
        8,
      ),
      (
        m11_text("-A INPUT -p tcp --dport \u{9b}31m22 -j ACCEPT"),
        "PARSE006",
        "\\u{9b}31m22",
        5,
        25,
        6,
      ),
    ] {
    let result = query.compare_bytes(
      @utf8.encode(raw),
      @utf8.encode(empty_input),
      left_uri="a",
      right_uri="b",
    )
    guard result is Err(ds) else { fail("expected parser diagnostic") }
    let d = ds[0]
    assert_eq(d.code, code)
    assert_eq(d.span, Some(@lib.SourceSpan::new(line, col, width)))
    // The in-memory adapter still provides the original parser message.
    assert_eq(d.message, @lib.parse_iptables_v4(raw).diagnostics[0].message)
    assert_true(d.message.any(@terminal.is_control))
    let text = render_comparison(result, max_bytes=4096)
    assert_false(text.any(@terminal.is_control))
    guard m12_report_json(result)
      is { "diagnostics": [{ "message": String(message), .. }], .. } else {
      fail("expected a single diagnostic")
    }
    assert_true(message.contains(display))
    assert_false(message.any(@terminal.is_control))
  }
}
