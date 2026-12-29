///|
// Locate points by closed endpoints. Neither the global grid's cell numbers
// nor the candidate's choice of representative determines the expected path.
fn m164_in_v6_cell(
  box : Region,
  src : @lib.Ipv6Addr,
  dst : @lib.Ipv6Addr,
  sport : Int32,
  dport : Int32,
) -> Bool {
  box.src is V6(s) &&
  box.dst is V6(d) &&
  s.start <= src &&
  src <= s.end &&
  d.start <= dst &&
  dst <= d.end &&
  box.sport.start <= sport &&
  sport <= box.sport.end &&
  box.dport.start <= dport &&
  dport <= box.dport.end
}

///|
test "M16.4.2 IPv6 Goto and exclusions preserve the full path at every point" {
  for name in ["eth1", "lo"] {
    let q = m162_query(Udp, name)
    let points = m162_points(Udp, name)
    for swapped in [false, true] {
      let (a, b) = if swapped {
        (m162_branch, m162_flat)
      } else {
        (m162_flat, m162_branch)
      }
      guard q.preflight(
          @utf8.encode(a),
          @utf8.encode(b),
          left_uri="a",
          right_uri="b",
        )
        is Ready(pair) else {
        fail("expected admitted IPv6 grid")
      }
      let cells = pair.trace_local_regions()
      let seen = Array::make(256, false)
      let mut changes = 0
      let mut first = None
      let mut cost = 0
      for i, c in cells {
        let mut head = None
        for j, p in points {
          let pkt = p.packet
          guard pkt.src_ip is V6(s) && pkt.dst_ip is V6(d) else {
            fail("IPv6 only")
          }
          if !m164_in_v6_cell(c.region, s, d, pkt.src_port, pkt.dst_port) {
            continue
          }
          errdefer println("\{name} swapped=\{swapped} cell=\{i} point=\{j}")
          assert_false(seen[j])
          seen[j] = true
          let (l, r) = if swapped {
            (p.branch, p.flat)
          } else {
            (p.flat, p.branch)
          }
          if head is Some(paths) {
            assert_eq((l, r), paths)
          } else {
            head = Some((l, r))
            let (steps, ok) = m14_charge(
              c,
              pkt,
              l,
              r,
              q.max_steps,
              q.max_total_steps - cost,
            )
            assert_true(ok)
            cost += steps
          }
          // Only explicit ACCEPT and default DROP occur in this fixture.
          if l.outcome != r.outcome {
            changes += 1
            if first is None {
              first = Some(i)
            }
          }
        }
        assert_true(head is Some(_))
      }
      assert_false(seen.contains(false))
      assert_eq(changes, if name == "eth1" { 4 } else { 0 })
      let verdict : ComparisonVerdict = match first {
        Some(i) => Different(i)
        None => Equivalent
      }
      assert_eq(
        summarize_comparison(q.region, cells, prepared=pair),
        (verdict, cost),
      )
    }
  }
}

///|
// Two disjoint callers straddle a /64 carry. The child's negated source
// is true throughout the second call. Only there do the inner cuts matter.
test "M16.4.2 shared Jump preserves distinct DROP paths through the IPv6 maximum" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -s ffff:ffff:ffff:fffe::/64 -j X
    #|-A INPUT -s ffff:ffff:ffff:ffff::/64 -j X
    #|-A INPUT -j DROP
    #|-A X ! -s ffff:ffff:ffff:fffe::/64 -d ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff -p udp ! --sport 65534 --dport 65535 -j RETURN
    #|-A X -s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff -d ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff -p udp --sport 65534 --dport 65535 -j DROP
    #|COMMIT
  let q = comparison_query(
    "ffff:ffff:ffff:fffe::/63",
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127",
    (65534, 65535),
    (65534, 65535),
    256,
    50000,
    6,
    ipv6=true,
    proto=Udp,
  )
  guard q.preflight(
      @utf8.encode(empty_input),
      @utf8.encode(rules),
      left_uri="a",
      right_uri="b",
    )
    is Ready(pair) else {
    fail("expected admitted shared chain")
  }
  let cells = pair.trace_local_regions()
  let (verdict, _) = summarize_comparison(q.region, cells, prepared=pair)
  assert_eq(verdict, Equivalent)
  let high = 0xffff_ffff_ffff_ffffUL
  let lower = @lib.Ipv6Addr::new(high - 1UL, high)
  let upper = @lib.Ipv6Addr::new(high, 0UL)
  let penultimate = @lib.Ipv6Addr::new(high, high - 1UL)
  let top = @lib.Ipv6Addr::new(high, high)
  for s in [lower, upper, penultimate, top] {
    for d in [penultimate, top] {
      for sp in 65534..<=65535 {
        for dp in 65534..<=65535 {
          let owners = cells.filter(c => m164_in_v6_cell(c.region, s, d, sp, dp))
          assert_eq(owners.length(), 1)
          guard owners[0].evidence is Both(l, r) else {
            fail("missing DROP paths")
          }
          assert_eq(l.outcome, DefaultPolicy(Drop))
          assert_eq(r.outcome, RuleVerdict(Drop))
          let lines = if s == lower {
            [4, 7, 8, 3, 5, 6]
          } else if d == top && sp == 65535 && dp == 65535 {
            [4, 5, 7, 6]
          } else if s == top && d == top && sp == 65534 && dp == 65535 {
            [4, 5, 7, 8]
          } else {
            [4, 5, 7, 8, 3, 6]
          }
          assert_eq(r.steps.map(step => step.span.line), lines)
        }
      }
    }
  }
}

///|
// Inside X only sport 2 survives clipping to the caller. A negated final
// selector still contributes both transitions. The unreachable exclusion
// and the rule after the terminal must not disable local filtering.
test "M16.4.2 a clipped Jump retains the two sides of a destination port hole" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|:UNUSED -
    #|-A INPUT -s 192.0.2.1 -p tcp --sport 1:2 -j X
    #|-A INPUT -j DROP
    #|-A INPUT ! -s 192.0.2.1 -j ACCEPT
    #|-A X -p tcp --sport 2:3 ! --dport 23 -j ACCEPT
    #|-A UNUSED ! -d 198.51.100.1 -j ACCEPT
    #|COMMIT
  let q = comparison_query(
    "192.0.2.0/30",
    "198.51.100.1",
    (0, 3),
    (22, 24),
    256,
    50000,
    10,
  )
  for (a, b) in [(empty_input, rules), (rules, empty_input)] {
    guard q.preflight(
        @utf8.encode(a),
        @utf8.encode(b),
        left_uri="a",
        right_uri="b",
      )
      is Ready(pair) else {
      fail("expected supported jump")
    }
    let cells = pair.trace_local_regions()
    assert_eq(pair.trace_regions().length(), 36)
    assert_eq(cells.length(), 8)
    // Three INPUT steps including the empty side for four outside
    // cells. Two fall-throughs via X cost five, two hits cost three.
    assert_eq(
      summarize_comparison(pair.region, cells, prepared=pair),
      (Different(3), 28),
    )
    for i in 3..<=5 {
      guard cells[i].evidence is Both(l, r) else { fail("missing evidence") }
      let trace = if a == rules { l } else { r }
      assert_eq(trace.packet.src_ip.to_string(), "192.0.2.1")
      assert_eq(trace.packet.src_port, 2)
      assert_eq(trace.packet.dst_port, 22 + i - 3)
      if i == 4 {
        assert_eq(trace.steps.map(s => s.span.line), [5, 8, 3, 6])
        assert_eq(trace.outcome, RuleVerdict(Drop))
      } else {
        assert_eq(trace.steps.map(s => s.span.line), [5, 8])
        assert_eq(trace.outcome, RuleVerdict(Accept))
      }
    }
  }
}
