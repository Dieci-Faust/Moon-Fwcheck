///|
// Staged with the M26.3 fixtures in the isolated verify package.
fn m264_query() -> ComparisonQuery raise VerifyError {
  comparison_query(
    "192.0.2.0/29",
    "198.51.100.0/30",
    (10, 12),
    (80, 87),
    256,
    50000,
    16,
  )
}

///|
// A fallback can have the same grid. Observe the choice separately and
// compare the complete serialized cover, paths, charges and interruptions.
fn m264_check(
  q : ComparisonQuery,
  left : String,
  right : String,
  fast : Bool,
  scan_limit~ : Int32 = LocalScanLimit,
) -> ComparisonReport raise {
  let a = @utf8.encode(left)
  let b = @utf8.encode(right)
  let choices = []
  let expected = q.compare_with(a, b, left_uri="a", right_uri="b", p => {
    p.trace_fragment_regions(scan_limit~)
  })
  let actual = q.compare_with(a, b, left_uri="a", right_uri="b", p => {
    p.trace_adaptive_regions(scan_limit~, on_choice=c => choices.push(c))
  })
  assert_eq(choices, [fast])
  assert_eq(
    render_comparison(actual, max_bytes=1000000),
    render_comparison(expected, max_bytes=1000000),
  )
  guard actual is Ok(report) else { fail("expected an admitted comparison") }
  report
}

///|
// The left starts at 81 and 85 and ends just before 83 and 87.
// The right supplies those four cuts in the opposite direction. Without
// its final range, only the .2/31 band can merge ports 85 through 87.
test "M26.4 complementary sides must cover each clipped port cut" {
  let q = m264_query()
  let left = m263_policy(
    "-A INPUT ! -s 192.0.2.2/31 -p tcp -m multiport --dports 81:82,85:86 -j ACCEPT",
  )
  for (suffix, complete) in [(",87:90", true), ("", false)] {
    let right = m263_policy(
      "-A INPUT ! -s 192.0.2.4/31 -p tcp -m multiport --dports 79:80,83:84\{suffix} -j DROP",
    )
    assert_eq(m263_pair(q, left, right).trace_regions().length(), 20)
    let mut grouped = false
    ignore(
      m263_pair(q, left, right).trace_adaptive_regions(on_group=() => {
        grouped = true
      }),
    )
    assert_false(grouped)
    for (a, b) in [(left, right), (right, left)] {
      // Two original cuts. Four fragment starts and two rechecks are
      // necessary to retain the one wider interval on a failed probe.
      for scan_limit in [1, 2, 5, 6, LocalScanLimit] {
        let report = m264_check(
          q,
          a,
          b,
          complete && scan_limit >= 2,
          scan_limit~,
        )
        let merged = !complete && scan_limit >= 6
        assert_eq(report.cells.length(), if merged { 19 } else { 20 })
        assert_eq(
          report.cells[8].region.dport.end,
          if merged {
            87
          } else {
            86
          },
        )
      }
    }
  }
}

///|
test "M26.4 a flat positive provider closes a source gap only over the entire query" {
  let q = m264_query()
  let left = m263_policy(
    "-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j ACCEPT",
  )
  let flat = m263_policy(
    "-A INPUT -s 192.0.2.0/29 -p tcp -m multiport --dports 81,85 -j DROP",
  )
  let partial = m263_policy(
    "-A INPUT -s 192.0.2.0/30 -p tcp --dport 81 -j DROP",
  )
  // The second provider also introduces a new boundary pair around 85.
  assert_eq(m264_check(q, left, flat, true).cells.length(), 15)
  ignore(m264_check(q, flat, flat, false))
  ignore(m264_check(q, left, partial, false))
  for (a, b) in [(left, flat), (flat, left)] {
    for fuel in [5, 6] {
      let limited = { ..q, max_regions: 2, max_total_steps: fuel, }
      let report = m264_check(limited, a, b, true)
      assert_eq(report.verdict, if fuel == 5 { Unknown } else { Different(1) })
      assert_eq(report.cells[1].evidence is StepBudget(Right, None), fuel == 5)
      assert_true(report.cells[2].evidence is RegionLimit)
    }
  }
}

///|
// The second call sees an exclusion disjoint from its own source bound.
// Even when both narrow calls together cover the query, neither is a
// full-domain witness. The third call revisits X over the whole query.
test "M26.4 a shared negative needs the incoming domain of its own call" {
  let q = m264_query()
  let left = m263_policy("-A INPUT ! -s 192.0.2.6/31 -p tcp --dport 81 -j DROP")
  for
    (width, extra, fast, count) in [
      (31, "", false, 13),
      (30, "", false, 15),
      (31, "\n-A INPUT -j X", true, 15),
    ] {
    let body =
      $|:X -
      $|-A INPUT -s 192.0.2.0/30 -j X
      $|-A INPUT -s 192.0.2.4/\{width} -j X\{extra}
      $|-A X ! -s 192.0.2.1 -p tcp --dport 81 -j ACCEPT
    let report = m264_check(q, left, m263_policy(body), fast)
    assert_eq(report.cells.length(), count)
  }
}

///|
test "M26.4 a repeated port cut cannot hide a partial outer axis" {
  let q = m264_query()
  let flat = m263_policy("-A INPUT -p tcp --dport 81 -j DROP")
  for
    (selector, count) in [
      ("-d 198.51.100.1 -p tcp", 21),
      ("-p tcp -m multiport --sports 10,12", 21),
      ("! -d 198.51.100.1 -p tcp", 27),
      ("-p tcp ! --sport 11", 27),
    ] {
    let other = m263_policy(
      "-A INPUT ! -s 192.0.2.2/31 \{selector} --dport 81 -j ACCEPT",
    )
    assert_eq(m264_check(q, flat, other, false).cells.length(), count)
  }
}

///|
test "M26.4 IPv6 exclusions meet at one address or separate across a /64 carry" {
  let q = comparison_query(
    "ffff:ffff:ffff:fffe::/63",
    "2001:db8::1",
    (7, 7),
    (0, 65535),
    256,
    50000,
    8,
    ipv6=true,
  )
  let left = m263_policy(
    "-A INPUT ! -s ffff:ffff:ffff:fffe:ffff:ffff:ffff:ffff -p tcp -m multiport --dports 0,65535 -j ACCEPT",
  )
  for
    (hole, fast) in [
      ("ffff:ffff:ffff:ffff::", true),
      ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
      ("ffff:ffff:ffff:fffe:ffff:ffff:ffff:fffe/127", false),
    ] {
    let right = m263_policy(
      "-A INPUT ! -s \{hole} -p tcp ! --dport 1:65534 -j DROP",
    )
    let report = m264_check(q, left, right, fast)
    assert_eq(report.cells.length(), if fast { 12 } else { 10 })
  }
}

///|
test "M26.4 four-axis fallback keeps the step 136 and cell 25 witness" {
  let source = "! -s 192.0.2.2/31"
  let left = @utf8.decode(m165_fixture(source, "ACCEPT"))
  let right = @utf8.decode(m165_fixture(source, "DROP"))
  for (slots, fuel, spent) in [(24, 136, 132), (25, 135, 135), (25, 136, 136)] {
    let q = comparison_query(
      "192.0.2.0/29",
      "198.51.100.0/29",
      (1000, 1007),
      (2000, 2007),
      slots,
      fuel,
      8,
    )
    let report = m264_check(q, left, right, false)
    assert_eq(report.steps_used, spent)
    assert_eq(
      report.verdict,
      if spent == 136 {
        Different(24)
      } else {
        Unknown
      },
    )
    assert_eq(report.cells[24].evidence is RegionLimit, slots == 24)
    assert_eq(
      report.cells[24].evidence is StepBudget(Right, Some(_)),
      fuel == 135,
    )
  }
}

///|
// Three providers plus two runs per unresolved provider. The third
// identical port list can be reused only after the second closes all four gaps.
test "M26.4 the independent probe stops one visit short of a complete proof" {
  let r = m264_query().region
  fn cut(src : String) -> @lib.MatchSpace {
    @lib.MatchSpace::from_port_sets(
      @lib.IpRange::parse_cidr(src).unwrap(),
      r.dst,
      Tcp,
      @lib.PortSet::any(),
      @lib.PortSet::parse_list("81,85").unwrap(),
    ).unwrap()
  }
  let cuts = [cut("192.0.2.2/31"), cut("192.0.2.4/31"), cut("192.0.2.6/31")]
  let exclusions : Array[Exclusion] = []
  for index, m in cuts {
    exclusions.push({ index, domain: r.src, excluded: m.src_ip, })
  }
  assert_true(shared_port_cuts(r, cuts, exclusions, 6) is None)
  assert_eq(shared_port_cuts(r, cuts, exclusions, 7).unwrap().length(), 1)
}

///|
test "M26.4 an endpoint outside the 256-key certificate forces a miss" {
  let r = comparison_query(
      "192.0.2.0/29",
      "198.51.100.1",
      (1, 1),
      (0, 65535),
      256,
      0,
      8,
    ).region
  fn single(port : Int32) -> @lib.MatchSpace {
    @lib.MatchSpace::new(
      r.src,
      r.dst,
      Tcp,
      r.sport,
      @lib.PortRange::single(port).unwrap(),
    ).unwrap()
  }
  let cuts = Array::makei(128, i => single(2 * i + 1))
  assert_eq(shared_port_cuts(r, cuts, [], 1024).unwrap().length(), 128)
  cuts.push(single(65535))
  assert_true(shared_port_cuts(r, cuts, [], 1024) is None)
}

///|
// Charges at .14: 2*4095 negative starts, 7 + extra positive starts,
// then 14*4095 negative and 7 positive rechecks = 65534 + extra.
test "M26.4 weighted default limit preserves the last affordable port band" {
  let q = comparison_query(
    "192.0.2.0/24",
    "198.51.100.1",
    (1, 1),
    (80, 81),
    15,
    0,
    8,
  )
  let left = StringBuilder()
  for _ in 0..<4095 {
    left.write_string("-A INPUT ! -s 192.0.2.254 -j ACCEPT\n")
  }
  for extra in [2, 3] {
    let right = StringBuilder()
    for i in 0..<7 {
      right.write_string("-A INPUT -s 192.0.2.\{i*2+1} -j DROP\n")
    }
    for i in 0..<extra {
      right.write_string(
        "-A INPUT -s 192.0.2.\{253-i} -p tcp --dport 81 -j DROP\n",
      )
    }
    let p = m263_pair(
      q,
      m263_policy(left.to_string()),
      m263_policy(right.to_string()),
    )
    let mut grouped = false
    let cells = p.trace_adaptive_regions(on_group=() => grouped = true)
    assert_true(grouped)
    assert_eq(cells[14].region.dport.end, if extra == 2 { 81 } else { 80 })
    assert_eq(
      cells.map(c => c.region),
      p.trace_fragment_regions().map(c => c.region),
    )
  }
}

///|
// Four negative and two positive providers. The first cut is shared,
// while the second only belongs to .6. Charge 10 starts, then the live
// counts 4, 2, 2, 4 and 6 before visiting the next of the six bands.
test "M26.4 weighted starts and rechecks preserve the exact global suffix" {
  let q = m264_query()
  let rules =
    #|-A INPUT ! -s 192.0.2.1 -p tcp --dport 81 -j ACCEPT
    #|-A INPUT ! -s 192.0.2.2 -p tcp --dport 81 -j ACCEPT
    #|-A INPUT -s 192.0.2.6 -p tcp --dport 83 -j DROP
  let a = m263_policy(rules)
  let b = m263_policy(rules.replace(old="ACCEPT", new="DROP"))
  let p = m263_pair(q, a, b)
  for scan_limit in [9, 10, 13, 14, 15, 16, 17, 18, 21, 22, 27, 28] {
    let mut grouped = 0
    let cells = p.trace_adaptive_regions(scan_limit~, on_group=() => {
      grouped += 1
    })
    assert_eq(grouped, if scan_limit < 10 { 0 } else { 1 })
    let mut count = 30
    // At .6 both local and global have five port intervals.
    for step in [10, 14, 16, 18, 28] {
      if scan_limit >= step {
        count -= 2
      }
    }
    assert_eq(cells.length(), count)
    ignore(m264_check(q, a, b, false, scan_limit~))
  }
}

///|
test "M26.4 group keys retain source polarity and every port set" {
  let q = m264_query()
  let rules =
    #|-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j DROP
    #|-A INPUT -s 192.0.2.2/31 -p tcp --dport 81 -j ACCEPT
    #|-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 83 -j ACCEPT
  let a = m263_policy(rules)
  let p = m263_pair(q, a, a)
  let mut grouped = false
  let cells = p.trace_adaptive_regions(on_group=() => grouped = true)
  assert_true(grouped)
  assert_eq(cells.length(), 13)
  for slots in [4, 6, 7, 10, 13] {
    ignore(
      m264_check({ ..q, max_regions: slots, max_total_steps: 29, }, a, a, false),
    )
  }
}

///|
// Weights 2,1,1. Six starts, then 2 live selectors at .0, none at
// .2-.3, 2 at .4, 3 at .5 and 3 at .6. A global suffix has five
// intervals per source band. The last local band has only three.
test "M26.4 unmatched positive providers keep their own weights" {
  let q = m264_query()
  let a = m263_policy(
    (
      #|-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j DROP
      #|-A INPUT -s 192.0.2.5 -p tcp --dport 83 -j ACCEPT
    ),
  )
  let b = m263_policy(
    (
      #|-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j ACCEPT
      #|-A INPUT -s 192.0.2.6 -p tcp --dport 83 -j DROP
    ),
  )
  for (scan_limit, count) in [(6, 28), (7, 28), (8, 22), (15, 22), (16, 20)] {
    let mut grouped = false
    let cells = m263_pair(q, a, b).trace_adaptive_regions(scan_limit~, on_group=() => {
      grouped = true
    })
    assert_true(grouped)
    assert_eq(cells.length(), count)
    ignore(m264_check(q, a, b, false, scan_limit~))
  }
}

///|
// Two identical sides with g keys cost g^2 lookups and 3g visits.
// 29^2+3*29 exactly fits 16*58, 30 keys run out on band visits,
// and 33 keys run out even before completing the lookups.
test "M26.4 IPv6 grouping pools lookup and source band work" {
  let q = comparison_query(
    "2001:db8::/125",
    "2001:db8:1::1",
    (7, 7),
    (0, 65535),
    128,
    0,
    100,
    ipv6=true,
  )
  let body = StringBuilder()
  for i in 1..<=33 {
    body.write_string(
      "-A INPUT ! -s 2001:db8::2 -p tcp --dport \{i} -j ACCEPT\n",
    )
    if i == 16 || i == 17 || i == 29 || i == 30 || i == 33 {
      let a = m263_policy(body.to_string())
      let mut grouped = false
      ignore(
        m263_pair(q, a, a).trace_adaptive_regions(on_group=() => grouped = true),
      )
      assert_eq(grouped, i <= 29)
      ignore(m264_check(q, a, a, false))
    }
  }
}

///|
// 17 distinct selectors first cost 136 comparisons. Repeating key 17
// k times costs 17k, leaving 85-k after reserving three bands. Compare
// each ordering with M26.3 on that same input, since traces can change.
test "M26.4 a late hot key uses the last lookup or misses by one" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.1",
    (7, 7),
    (0, 20),
    100,
    100,
    100,
  )
  fn line(i : Int32) -> String {
    "-A INPUT ! -s 192.0.2.2 -p tcp --dport \{i} -j ACCEPT\n"
  }
  for late in [true, false] {
    let left = StringBuilder()
    for i in 1..<=17 {
      left.write_string(line(if late { i } else { 18 - i }))
    }
    let a = m263_policy(left.to_string())
    let right = StringBuilder()
    for i in 1..<=86 {
      right.write_string(line(17))
      if i >= 85 {
        let b = m263_policy(right.to_string())
        let mut grouped = false
        ignore(
          m263_pair(q, a, b).trace_adaptive_regions(on_group=() => {
            grouped = true
          }),
        )
        assert_eq(grouped, !late || i == 85)
        ignore(m264_check(q, a, b, false))
      }
    }
  }
}
