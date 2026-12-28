///|
let m152_rule : String =
  #|*filter
  #|:INPUT DROP
  #|-A INPUT ! -s 192.0.2.2/31 ! -d 198.51.100.2/31 -p tcp ! --sport 11 -m multiport ! --dports 1,3:4 -j ACCEPT
  #|COMMIT

///|
// Handwritten bands, independent of the production cuts. Mark a band as
// allowed only when each of the four exclusions is satisfied.
fn m152_grid() -> Array[(Region, Bool)] {
  let bands = [(0U, 1U), (2U, 3U), (4U, 7U)]
  let grid = []
  for (s, t) in bands {
    let src = @lib.Ipv4Range::new(0xc0000200U + s, 0xc0000200U + t).unwrap()
    for (d, e) in bands {
      let dst = @lib.Ipv4Range::new(0xc6336400U + d, 0xc6336400U + e).unwrap()
      for sp in 10..<=12 {
        for (lo, hi) in [(0, 0), (1, 1), (2, 2), (3, 4), (5, 5)] {
          let region : Region = {
            src: V4(src),
            dst: V4(dst),
            sport: @lib.PortRange::single(sp).unwrap(),
            dport: @lib.PortRange::new(lo, hi).unwrap(),
          }
          let permit = s != 2U && d != 2U && sp != 11 && lo != 1 && lo != 3
          grid.push((region, permit))
        }
      }
    }
  }
  grid
}

///|
test "M15.2 single-policy cuts, tuple and trace match every packet in the exclusion grid" {
  let policy = m11_policy(m152_rule)
  let rule = policy.tables[0].chains[0].rules[0]
  let req : RangeRequirement = {
    ..ssh_range(0, 5),
    region: {
      src: @lib.IpRange::parse_cidr("192.0.2.0/29").unwrap(),
      dst: @lib.IpRange::parse_cidr("198.51.100.0/29").unwrap(),
      sport: @lib.PortRange::new(10, 12).unwrap(),
      dport: @lib.PortRange::new(0, 5).unwrap(),
    },
  }
  let result = verify_ranges(
      policy,
      [req],
      max_regions=135,
      max_total_steps=246,
    )[0]
  assert_eq(result.regions.length(), 135)
  let mut checked = 0
  let mut accepted = 0
  for i, (box, permit) in m152_grid() {
    let cell = result.regions[i]
    assert_eq(cell.region, box)
    guard cell.evidence is Traced(probe) else {
      fail("missing single-policy trace")
    }
    let expected : @lib.TraceOutcome = if permit {
      RuleVerdict(Accept)
    } else {
      DefaultPolicy(Drop)
    }
    assert_eq(probe.trace.outcome, expected)
    guard box.src is V4(s) && box.dst is V4(d) else { fail("IPv4 grid") }
    for src in s.start..<=s.end {
      for dst in d.start..<=d.end {
        for port in box.dport.start..<=box.dport.end {
          let point : M11Point = {
            src,
            dst,
            sport: box.sport.start,
            dport: port,
          }
          let packet = point.packet()
          guard packet.src_ip is V4(a) && packet.dst_ip is V4(b) else {
            fail("IPv4 packet")
          }
          assert_eq(rule.matches_v4(a, b, Tcp, point.sport, port), permit)
          let actual = @lib.trace_packet(policy, packet, "filter", "INPUT")
          assert_eq(actual.outcome, expected)
          assert_eq(
            actual.stop_span,
            Some(m14_span(if permit { 3 } else { 2 })),
          )
          checked += 1
          if permit {
            accepted += 1
          }
        }
      }
    }
  }
  assert_eq((checked, accepted), (1152, 216))
}

///|
test "M15.2 both orders cover all four excluded axes and preserve the first difference" {
  let all = "*filter\n:INPUT ACCEPT\nCOMMIT"
  let first : M11Point = {
    src: 0xc0000200U,
    dst: 0xc6336400U,
    sport: 10,
    dport: 1,
  }
  let grid = m152_grid()
  for (a, b, swapped) in [(all, m152_rule, false), (m152_rule, all, true)] {
    let report = m12_compare(
      a,
      b,
      src="192.0.2.0/29",
      dst="198.51.100.0/29",
      sport=(10, 12),
      dport=(0, 5),
      regions=135,
      total=381,
      steps=2,
      witness=first.packet(),
    )
    assert_eq(report.verdict, Different(1))
    assert_eq(report.steps_used, 381)
    assert_eq(report.cells.length(), grid.length())
    for i, (box, permit) in grid {
      let c = report.cells[i]
      assert_eq(c.region, box)
      guard c.evidence is Both(l, r) else { fail("missing paired traces") }
      let (filtered, plain) = if swapped { (l, r) } else { (r, l) }
      assert_eq(plain.outcome, DefaultPolicy(Accept))
      assert_eq(
        filtered.outcome,
        if permit {
          RuleVerdict(Accept)
        } else {
          DefaultPolicy(Drop)
        },
      )
      assert_eq(filtered.stop_span, Some(m14_span(if permit { 3 } else { 2 })))
      assert_eq(filtered.steps.length(), if permit { 1 } else { 2 })
    }
  }
}

///|
test "M15.2 full and disjoint exclusions cannot hide a later port boundary" {
  // A positive-only scan would either stop too early or discard a rule
  // whose excluded range is disjoint. Both mistakes lose the only change.
  for
    (body, cost) in [
      ("! -s 0.0.0.0/0 -j DROP\n-A INPUT -p tcp --dport 101 -j ACCEPT", 7),
      (
        "-p tcp ! --dport 0:65535 -j DROP\n-A INPUT -p tcp --dport 101 -j ACCEPT",
        7,
      ),
      ("! -d 203.0.113.0/24 -p tcp --dport 101 -j ACCEPT", 5),
      ("-p tcp ! --sport 10:20 --dport 101 -j ACCEPT", 5),
    ] {
    let rules = m11_text("-A INPUT " + body)
    for (a, b) in [(empty_input, rules), (rules, empty_input)] {
      for fuel in [cost - 1, cost] {
        let report = m12_compare(
          a,
          b,
          src="192.0.2.1",
          dport=(100, 101),
          regions=2,
          total=fuel,
          steps=3,
          witness?=if fuel == cost { Some(m13_chain_packet(101)) } else { None },
        )
        assert_eq(report.cells.length(), 2)
        assert_eq(report.steps_used, fuel)
        assert_eq(
          report.verdict,
          if fuel == cost {
            Different(1)
          } else {
            Unknown
          },
        )
        if fuel < cost {
          assert_true(report.cells[1].evidence is StepBudget(Right, _))
        }
      }
    }
  }
}

///|
test "M15.2 negated source and destination lists agree with the positive gaps at both port limits" {
  for (multi, single) in [("--sports", "--sport"), ("--dports", "--dport")] {
    let a = m11_text(
      "-A INPUT -p tcp -m multiport ! \{multi} 65535,2:3,0,3:4 -j ACCEPT",
    )
    let b = m11_text(
      "-A INPUT -p tcp \{single} 1 -j ACCEPT\n-A INPUT -p tcp \{single} 5:65534 -j ACCEPT",
    )
    let report = m12_compare(
      a,
      b,
      sport=(0, 65535),
      dport=(0, 65535),
      regions=5,
    )
    assert_eq(report.verdict, Equivalent)
    assert_eq(report.steps_used, 20)
    assert_eq(report.cells.length(), 5)
    for i, cell in report.cells {
      let axis = if multi == "--sports" {
        cell.region.sport
      } else {
        cell.region.dport
      }
      assert_eq(axis.to_string(), ["0", "1", "2:4", "5:65534", "65535"][i])
      guard cell.evidence is Both(l, r) else { fail("missing port traces") }
      let action : @lib.TraceOutcome = if i == 1 || i == 3 {
        RuleVerdict(Accept)
      } else {
        DefaultPolicy(Drop)
      }
      assert_eq((l.outcome, r.outcome), (action, action))
    }
  }
}

///|
test "M15.2 address exclusions at both IPv4 limits preserve the last packet" {
  let text = m11_text("-A INPUT ! -s 0.0.0.0 ! -d 255.255.255.255 -j ACCEPT")
  let point : M11Point = { src: 1U, dst: 0U, sport: 42000, dport: 22, }
  let report = m12_compare(
    empty_input,
    text,
    src="0.0.0.0/0",
    dst="0.0.0.0/0",
    dport=(22, 22),
    regions=4,
    total=11,
    witness=point.packet(),
  )
  assert_eq(report.verdict, Different(2))
  assert_eq(report.cells.length(), 4)
  assert_eq(report.steps_used, 11)
  for i, c in report.cells {
    guard c.region.src is V4(s) &&
      c.region.dst is V4(d) &&
      c.evidence is Both(_, r) else {
      fail("missing endpoint")
    }
    assert_eq(
      (s.start, s.end),
      if i < 2 {
        (0U, 0U)
      } else {
        (1U, 0xffffffffU)
      },
    )
    assert_eq(
      (d.start, d.end),
      if i % 2 == 0 {
        (0U, 0xfffffffeU)
      } else {
        (0xffffffffU, 0xffffffffU)
      },
    )
    assert_eq(
      r.outcome,
      if i == 2 {
        RuleVerdict(Accept)
      } else {
        DefaultPolicy(Drop)
      },
    )
  }
}

///|
test "M15.2 negated multiport keeps the input slot limit before normalization" {
  let ports = "1:2,3:4,5:6,7:8,9:10,11:12,13:14,15"
  for flag in ["--sports", "--dports"] {
    let prefix = "-A INPUT -p tcp -m multiport ! \{flag} "
    let valid = m11_text(prefix + ports + " -j ACCEPT")
    assert_true(prepare_sample(empty_input, valid) is Ready(_))
    for bad in [ports + ",16", "65536"] {
      check_m11_diagnostic(
        m11_text(prefix + bad + " -j ACCEPT"),
        "PARSE006",
        @lib.SourceSpan::new(5, prefix.length() + 1, bad.length()),
        invalid=true,
      )
    }
  }
}
