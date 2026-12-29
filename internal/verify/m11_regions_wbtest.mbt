///|
fn m11_regions(
  left : String,
  right : String,
  src~ : String = "192.0.2.10/31",
  dst~ : String = "198.51.100.20",
  sport~ : (Int32, Int32) = (42000, 42000),
  dport~ : (Int32, Int32) = (65533, 65535),
  regions~ : Int32 = 256,
  total~ : Int32 = 50000,
  steps~ : Int32 = 10000,
) -> Array[ComparisonCell] raise {
  guard prepare_comparison(
      @utf8.encode(left),
      @utf8.encode(right),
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
    is Ready(pair) else {
    fail("expected a supported pair")
  }
  pair.trace_regions()
}

///|
test "M11 irrelevant boundaries do not spend the last region or erase trace steps" {
  let only_last = m11_text("-A INPUT -p tcp --dport 256 -j ACCEPT")
  for stopped in [false, true] {
    let rules = StringBuilder::StringBuilder()
    if stopped {
      rules.write_string("-A INPUT -j DROP\n")
    }
    let selector = if stopped { "" } else { "-s 192.0.2.0/24 " }
    for i in 0..<128 {
      rules.write_string(
        "-A INPUT \{selector}-p tcp --dport \{2*i+1} -j ACCEPT\n",
      )
    }
    let noisy = m11_text(rules.to_string())
    let cost = if stopped { 1 } else { 129 }
    for
      (lhs, rhs, swapped) in [
        (noisy, only_last, false),
        (only_last, noisy, true),
      ] {
      for regions in [2, 256] {
        let cells = m11_regions(
          lhs,
          rhs,
          src="203.0.113.8",
          dport=(0, 256),
          regions~,
        )
        assert_eq(cells.map(c => c.region.dport.to_string()), ["0:255", "256"])
        for i, cell in cells {
          guard cell.evidence is Both(l, r) else {
            fail("missing complete pair")
          }
          let (skip, edge) = if swapped { (r, l) } else { (l, r) }
          assert_eq(l.packet, r.packet)
          assert_eq(l.packet.dst_port, if i == 0 { 0 } else { 256 })
          assert_eq(
            (cell.left_steps, cell.right_steps),
            (l.steps.length(), r.steps.length()),
          )
          assert_eq(skip.steps.length(), cost)
          assert_eq(
            skip.outcome,
            if stopped {
              RuleVerdict(Drop)
            } else {
              DefaultPolicy(Drop)
            },
          )
          assert_eq(
            edge.outcome,
            if i == 0 {
              DefaultPolicy(Drop)
            } else {
              RuleVerdict(Accept)
            },
          )
        }
      }
    }
  }
}

///|
test "M11 prunes only outside the full tuple and stops each side independently" {
  // The third rule covers this domain, though it is not a global wildcard.
  let broad = m11_text(
    "-A INPUT -p tcp --sport 1 --dport 1 -j ACCEPT\n" +
    "-A INPUT -d 203.0.113.5 -p tcp --dport 2 -j ACCEPT\n" +
    "-A INPUT -s 192.0.2.0/24 -p tcp --dport 0:100 -j DROP\n" +
    "-A INPUT -p tcp --dport 4 -j ACCEPT",
  )
  let sparse = m11_text("-A INPUT -p tcp -m multiport --dports 5,7 -j ACCEPT")
  let cells = m11_regions(broad, sparse, dport=(0, 9))
  assert_eq(cells.map(c => c.region.dport.to_string()), [
    "0:4", "5", "6", "7", "8:9",
  ])
  for i, cell in cells {
    guard cell.evidence is Both(l, r) else { fail("complete cell") }
    assert_eq(l.outcome, RuleVerdict(Drop))
    assert_eq(l.steps.length(), 3)
    assert_eq(
      r.outcome,
      if i == 1 || i == 3 {
        RuleVerdict(Accept)
      } else {
        DefaultPolicy(Drop)
      },
    )
  }
}

///|
test "M11 zero steps still allocate the exact region prefix" {
  let (a, b, _) = m11_example_texts()
  for total in [0, 21] {
    let none = m11_regions(a, b, regions=0, total~)
    assert_eq(none.length(), 1)
    assert_true(none[0].evidence is RegionLimit)
    assert_eq(
      none[0].region.src,
      @lib.IpRange::parse_cidr("192.0.2.10/31").unwrap(),
    )
    assert_eq(none[0].region.dport.to_string(), "65533:65535")
  }
  let cells = m11_regions(a, b, regions=5, total=0)
  assert_eq(cells.length(), 6)
  for i, c in cells {
    assert_eq((c.left_steps, c.right_steps), (0, 0))
    assert_eq(c.region.dport.start, 65533 + i % 3)
    assert_eq(c.region.dport.end, c.region.dport.start)
    assert_eq(
      c.region.src,
      @lib.IpRange::parse_cidr("192.0.2.\{10+i/3}").unwrap(),
    )
    if i < 5 {
      assert_true(c.evidence is StepBudget(Left, None))
    } else {
      assert_true(c.evidence is RegionLimit)
    }
  }
}

///|
test "M11 only full original traces are paired at the exact shared limit" {
  let (a, b, c) = m11_example_texts()
  let prefix = [5, 8, 11, 16, 19, 21]
  for total in [20, 21] {
    for (lhs, rhs, swapped) in [(a, b, false), (b, a, true)] {
      let cells = m11_regions(lhs, rhs, total~)
      assert_eq(cells.length(), 6)
      let mut spent = 0
      for i, cell in cells {
        spent += cell.left_steps + cell.right_steps
        assert_eq(spent, prefix[i].min(total))
        if i == 5 && total == 20 {
          assert_true(cell.evidence is StepBudget(Right, None))
          assert_eq((cell.left_steps, cell.right_steps), (1, 0))
          continue
        }
        guard cell.evidence is Both(l, r) else { fail("two original traces") }
        let q = m11_query(10 + i / 3, 65533 + i % 3)
        assert_eq(
          l,
          @lib.trace_packet(m11_policy(lhs), q.packet, "filter", "INPUT"),
        )
        assert_eq(
          r,
          @lib.trace_packet(m11_policy(rhs), q.packet, "filter", "INPUT"),
        )
        if i == 5 {
          assert_eq(
            l.outcome,
            if swapped {
              RuleVerdict(Drop)
            } else {
              RuleVerdict(Accept)
            },
          )
          assert_eq(
            r.outcome,
            if swapped {
              RuleVerdict(Accept)
            } else {
              RuleVerdict(Drop)
            },
          )
        }
      }
    }
  }
  let split = m11_regions(a, c)
  assert_eq(split.length(), 4)
  for cell in split {
    guard cell.evidence is Both(l, r) else { fail("both complete") }
    assert_eq(l.outcome, r.outcome)
  }
}

///|
test "M11 shorter aggregate fuel, ties and subsequent cells have distinct stops" {
  let (a, b, _) = m11_example_texts()
  let tail = @lib.SourceSpan::new(2, 1, 6)
  let second = @lib.SourceSpan::new(6, 1, 2)
  for (steps, total) in [(1, 1), (2, 1), (2, 2), (2, 3), (2, 4), (3, 5)] {
    let cells = m11_regions(
      a,
      b,
      src="192.0.2.10",
      dport=(65533, 65533),
      steps~,
      total~,
    ) catch {
      Invalid(msg) => fail("\{msg}, steps=\{steps} total=\{total}")
      e => raise e
    }
    let c = cells[0]
    assert_eq(c.left_steps, total.min(2))
    assert_eq(c.right_steps, total - c.left_steps)
    match (c.evidence, steps, total) {
      (StepLimit(Left, s), 1, 1) => assert_eq(s, tail)
      (StepBudget(Left, Some(s)), 2, 1) => assert_eq(s, tail)
      (StepBudget(Right, None), 2, 2) => ()
      (StepBudget(Right, Some(s)), 2, 3) => assert_eq(s, second)
      (StepLimit(Right, s), 2, 4) => assert_eq(s, tail)
      (Both(l, r), 3, 5) => {
        assert_eq(l.outcome, DefaultPolicy(Drop))
        assert_eq(r.outcome, DefaultPolicy(Drop))
      }
      _ => fail("wrong stopping side or reason, steps=\{steps} total=\{total}")
    }
  }
  let cells = m11_regions(a, b, steps=1, total=9)
  assert_eq(cells.length(), 6)
  assert_true(cells[0].evidence is StepLimit(Left, _))
  assert_eq(cells[0].right_steps, 0)
  assert_true(cells[1].evidence is StepLimit(Right, _))
  assert_true(cells[4].evidence is StepLimit(Right, _))
  assert_true(cells[5].evidence is StepBudget(Right, None))
  let complete = m11_regions(a, b, steps=1, total=10)
  assert_true(complete[5].evidence is Both(_, _))
}

///|
test "M11 right hand destination and source port boundaries reach unsigned maxima" {
  let edge = m11_text(
    "-A INPUT -d 255.255.255.255 -p tcp --sport 65535 -j ACCEPT",
  )
  let cells = m11_regions(
    empty_input,
    edge,
    src="0.0.0.0/0",
    dst="255.255.255.255/31",
    sport=(65534, 65535),
    dport=(0, 65535),
  )
  assert_eq(cells.length(), 4)
  for i, c in cells {
    guard c.evidence is Both(l, r) else { fail("complete cell") }
    assert_eq(l.packet, r.packet)
    assert_eq(r.packet.src_ip.to_string(), "0.0.0.0")
    assert_eq(r.packet.dst_ip.to_string(), "255.255.255.\{254+i/2}")
    assert_eq(r.packet.src_port, 65534 + i % 2)
    assert_eq(r.packet.dst_port, 0)
    assert_eq(
      r.outcome,
      if i == 3 {
        RuleVerdict(Accept)
      } else {
        DefaultPolicy(Drop)
      },
    )
  }
}

///|
test "M11 genuinely relevant odd ports keep the final unallocated cell" {
  let rules = StringBuilder::StringBuilder()
  for i in 0..<128 {
    rules.write_string("-A INPUT -p tcp --dport \{2*i+1} -j ACCEPT\n")
  }
  let cells = m11_regions(
    empty_input,
    m11_text(rules.to_string()),
    dport=(0, 256),
  )
  assert_eq(cells.length(), 257)
  for port, cell in cells {
    assert_eq((cell.region.dport.start, cell.region.dport.end), (port, port))
    if port == 256 {
      assert_true(cell.evidence is RegionLimit)
      assert_eq((cell.left_steps, cell.right_steps), (0, 0))
    } else {
      guard cell.evidence is Both(l, r) else { fail("complete prefix") }
      assert_eq(l.outcome, DefaultPolicy(Drop))
      assert_eq(
        r.outcome,
        if port % 2 == 1 {
          RuleVerdict(Accept)
        } else {
          DefaultPolicy(Drop)
        },
      )
    }
  }
}

///|
test "M11 both consumers validate budgets in a package-local snapshot" {
  guard prepare_sample(empty_input, empty_input) is Ready(pair) else {
    fail("valid pair")
  }
  let v6 = @lib.IpRange::parse_cidr("::/0").unwrap()
  for
    bad in [
      { ..pair, region: { ..pair.region, src: v6, dst: v6, }, max_regions: 0, },
      { ..pair, max_steps: -1, },
      { ..pair, max_steps: 0, },
      { ..pair, max_steps: 100001, },
      { ..pair, max_total_steps: -1, },
      { ..pair, max_total_steps: 50001, },
      { ..pair, max_regions: -1, },
      { ..pair, max_regions: 257, },
    ] {
    let rejected_packet = try {
      ignore(bad.evaluate_packet(Left, m11_query(10, 22).packet))
      false
    } catch {
      Invalid(_) => true
    }
    let rejected_regions = try {
      ignore(bad.trace_regions())
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected_packet && rejected_regions)
  }
}

///|
test "M11 a first-cell change survives four disjoint remainder rectangles" {
  let one = m11_text(
    "-A INPUT -s 192.0.2.10 -d 198.51.100.20 -p tcp --sport 42000 --dport 65534 -j ACCEPT",
  )
  let cells = m11_regions(
    empty_input,
    one,
    dst="198.51.100.20/31",
    sport=(42000, 42001),
    dport=(65534, 65535),
    regions=1,
    total=2,
  )
  assert_eq(cells.length(), 5)
  guard cells[0].evidence is Both(l, r) else {
    fail("expected a completed first cell")
  }
  assert_eq(l.outcome, DefaultPolicy(Drop))
  assert_eq(r.outcome, RuleVerdict(Accept))
  assert_eq(l.packet, m11_query(10, 65534).packet)
  assert_eq(l.packet, r.packet)
  for i, c in cells {
    if i > 0 {
      assert_true(c.evidence is RegionLimit)
      assert_eq((c.left_steps, c.right_steps), (0, 0))
    }
  }
  // Each bit selects the high endpoint on one axis. The outermost
  // nonzero bit determines the suffix rectangle that owns this packet.
  for i in 0..<16 {
    let src = @lib.IpRange::parse_cidr("192.0.2.\{10+i/8}").unwrap()
    let dst = @lib.IpRange::parse_cidr("198.51.100.\{20+i/4%2}").unwrap()
    let owners = []
    for j, c in cells {
      let r = c.region
      if r.src.contains(src) &&
        r.dst.contains(dst) &&
        r.sport.contains_port(42000 + i / 2 % 2) &&
        r.dport.contains_port(65534 + i % 2) {
        owners.push(j)
      }
    }
    assert_eq(owners, [
      if i >= 8 {
        4
      } else if i >= 4 {
        3
      } else if i >= 2 {
        2
      } else {
        i
      },
    ])
  }
}
