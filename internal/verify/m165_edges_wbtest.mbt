///|
// Compare each interval pair against a literal set of eight offsets.
// Include both ends of IPv4 and the last /64 carry in IPv6.
test "M16.5 only one nonempty source run is a usable projection" {
  let high = 0xffff_ffff_ffff_ffffUL
  fn address(i : Int32) -> @lib.Ipv6Addr {
    if i < 4 {
      @lib.Ipv6Addr::new(high - 1UL, high - (3 - i).to_uint64())
    } else {
      @lib.Ipv6Addr::new(high, (i - 4).to_uint64())
    }
  }
  for mode in 0..<3 {
    fn interval(a : Int32, b : Int32) -> @lib.IpRange {
      if mode == 2 {
        return V6(@lib.Ipv6Range::new(address(a), address(b)).unwrap())
      }
      let base = if mode == 0 { 0U } else { 0xffff_fff8U }
      V4(
        @lib.Ipv4Range::new(
          base + a.reinterpret_as_uint(),
          base + b.reinterpret_as_uint(),
        ).unwrap(),
      )
    }
    let intervals = []
    for a in 0..<8 {
      for b in a..<8 {
        intervals.push((a, b, interval(a, b)))
      }
    }
    for (lo, hi, domain) in intervals {
      for (a, b, excluded) in intervals {
        let kept = []
        for i in lo..<=hi {
          if i < a || i > b {
            kept.push(i)
          }
        }
        let expected = if kept.is_empty() ||
          kept.last().unwrap() - kept[0] + 1 != kept.length() {
          None
        } else {
          Some(interval(kept[0], kept.last().unwrap()))
        }
        assert_eq(local_source_remainder(domain, excluded), expected)
      }
    }
  }
  assert_eq(
    local_source_remainder(@lib.IpRange::any_v4(), @lib.IpRange::any_v6()),
    None,
  )
}

///|
fn m165_pair(
  q : ComparisonQuery,
  a : String,
  b : String,
) -> PreparedComparison raise {
  guard q.preflight(
      @utf8.encode(a),
      @utf8.encode(b),
      left_uri="a",
      right_uri="b",
    )
    is Ready(p) else {
    fail("expected two admitted policies")
  }
  p
}

///|
// Excluding the whole domain leaves no hits or cuts, but still costs
// one step. A disjoint exclusion can hit on both sides of the /31.
test "M16.5 empty and full source complements keep distinct port effects" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT ! -s 0.0.0.0/0 -p tcp --dport 82 -j ACCEPT
    #|-A INPUT ! -s 203.0.113.0/24 -p tcp --dport 81 -j ACCEPT
    #|-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 83 -j ACCEPT
    #|COMMIT
  let q = comparison_query(
    "192.0.2.0/30",
    "198.51.100.1",
    (7, 7),
    (80, 84),
    256,
    50000,
    8,
  )
  let p = m165_pair(q, rules, empty_input)
  let cells = p.trace_local_regions()
  assert_eq(p.trace_regions().length(), 10)
  assert_eq(cells.length(), 8)
  assert_eq(
    summarize_comparison(q.region, cells, prepared=p),
    (Different(1), 35),
  )
  for i, c in cells {
    guard c.evidence is Both(t, _) else { fail("missing source path") }
    assert_eq(t.steps[0].event, Skipped(Accept))
    let line = match i {
      1 | 6 => 4
      3 => 5
      _ => 2
    }
    assert_eq(t.stop_span.unwrap().line, line)
    assert_eq(
      t.outcome,
      if line == 2 {
        DefaultPolicy(Drop)
      } else {
        RuleVerdict(Accept)
      },
    )
  }
}

///|
// The same X rule has a one-point complement in the first call and
// a disjoint exclusion in the second. A flat side contributes a cut
// without a callback, so callback counts cannot identify cut indices.
test "M16.5 clipped source tests use the right call domain on either side" {
  let flat = m11_text("-A INPUT -s 192.0.2.0/31 -p tcp --dport 82 -j DROP")
  let shared =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -s 192.0.2.0/31 -j X
    #|-A INPUT -s 192.0.2.2/31 -g X
    #|-A X ! -s 192.0.2.1 -p tcp --dport 81 -j ACCEPT
    #|COMMIT
  let q = comparison_query(
    "192.0.2.0/30",
    "198.51.100.1",
    (7, 7),
    (80, 82),
    256,
    50000,
    8,
  )
  for swapped in [false, true] {
    let p = if swapped {
      m165_pair(q, shared, flat)
    } else {
      m165_pair(q, flat, shared)
    }
    assert_eq(p.trace_regions().length(), 9)
    let cells = m1644_damage_cover(p)
    assert_eq(cells.length(), 8)
    assert_eq(summarize_comparison(q.region, cells, prepared=p).0, Different(1))
    for i, cell in cells {
      guard cell.evidence is Both(l, r) else { fail("missing path") }
      let t = if swapped { l } else { r }
      if i == 1 || i == 6 {
        assert_eq(t.outcome, RuleVerdict(Accept))
        assert_eq(t.stop_chain, "X")
        assert_eq(
          t.steps.map(s => s.span.line),
          if i == 1 {
            [4, 6]
          } else {
            [4, 5, 6]
          },
        )
      } else {
        assert_eq(t.outcome, DefaultPolicy(Drop))
      }
    }
    assert_eq(cells[3].region.dport, @lib.PortRange::new(80, 81).unwrap())
  }
}

///|
// Two source bands, each with a different port boundary. Exhausting
// the scan quota after band one must keep its three local intervals
// and restore all four global intervals only in band two.
test "M16.5 source filtering can stop mid-scan without weakening trace checks" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT ! -s 192.0.2.0/31 -p tcp ! --dport 82 -j ACCEPT
    #|-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j ACCEPT
    #|COMMIT
  let q = comparison_query(
    "192.0.2.0/30",
    "198.51.100.1",
    (7, 7),
    (80, 83),
    256,
    50000,
    8,
  )
  let pair = m165_pair(q, rules, empty_input)
  let global = pair.trace_regions()
  let full = pair.trace_local_regions()
  assert_eq(global.length(), 8)
  assert_eq(full.length(), 6)
  for scans in 0..<=4 {
    let cells = pair.trace_local_regions(scan_limit=scans)
    let (verdict, _) = summarize_comparison(q.region, cells, prepared=pair)
    assert_eq(verdict, Different(1))
    let expected = if scans < 2 {
      global
    } else if scans < 4 {
      [..full[:3], ..global[4:]]
    } else {
      full
    }
    assert_eq(cells.map(c => c.region), expected.map(c => c.region))
  }
  for steps in [1, 8] {
    let p = { ..pair, max_steps: steps, }
    let first = p.trace_local_regions()[0]
    assert_eq(first.evidence is StepLimit(Left, _), steps == 1)
    let merged = [{ ..first, region: q.region, }]
    check_comparison_coverage(q.region, merged)
    let error = try {
      ignore(summarize_comparison(q.region, merged, prepared=p))
      None
    } catch {
      Invalid(message) => Some(message)
    }
    assert_eq(error, Some("nonuniform comparison cell"))
  }
}

///|
// The third independent call widens the remembered bound to the whole
// domain. A previously representable exclusion can then split in two.
test "M16.5 split and unsupported outer axes fall back for the entire pair" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.0/30",
    (1, 3),
    (80, 82),
    256,
    50000,
    8,
  )
  let first = m11_text("-A INPUT ! -s 192.0.2.4/30 -p tcp --dport 82 -j DROP")
  let widened =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -s 192.0.2.0/31 -j X
    #|-A INPUT -s 192.0.2.2/31 -j X
    #|-A INPUT -s 192.0.2.4/31 -j X
    #|-A X ! -s 192.0.2.1 -p tcp --dport 81 -j ACCEPT
    #|COMMIT
  for
    other in [
      widened,
      m11_text("-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j ACCEPT"),
      m11_text("-A INPUT ! -d 198.51.100.0/31 -p tcp --dport 81 -j ACCEPT"),
      m11_text("-A INPUT -p tcp ! --sport 1 --dport 81 -j ACCEPT"),
    ] {
    for (a, b) in [(first, other), (other, first)] {
      let left = @utf8.encode(a)
      let right = @utf8.encode(b)
      let candidate = q.compare_local_bytes(
        left,
        right,
        left_uri="a",
        right_uri="b",
      )
      let global = q.compare_bytes(left, right, left_uri="a", right_uri="b")
      assert_eq(
        render_comparison(candidate, max_bytes=1000000),
        render_comparison(global, max_bytes=1000000),
      )
    }
  }
}

///|
test "M16.5 IPv6 top singleton and /64 borrow retain both FORWARD paths" {
  let hi = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
  let empty = "*filter\n:FORWARD DROP\nCOMMIT"
  let q = comparison_query(
    "ffff:ffff:ffff:fffe::/63",
    "2001:db8::1",
    (53, 53),
    (52, 54),
    256,
    50000,
    4,
    ipv6=true,
    proto=Udp,
    chain="FORWARD",
    in_iface="lan0",
    out_iface="wan0",
  )
  for
    (excluded, index) in [
      ("ffff:ffff:ffff:fffe::/64", 2),
      ("ffff:ffff:ffff:ffff::/64", 1),
      (hi, 1),
    ] {
    let rule = "-A FORWARD -i lan+ -o wan0 ! -s \{excluded} -p udp --dport 53 -j ACCEPT"
    let p = m165_pair(
      q,
      empty,
      empty.replace(old="COMMIT", new=rule + "\nCOMMIT"),
    )
    let cells = p.trace_local_regions()
    assert_eq(p.trace_regions().length(), 6)
    assert_eq(cells.length(), 4)
    assert_eq(
      summarize_comparison(q.region, cells, prepared=p),
      (Different(index), 11),
    )
    guard cells[index].evidence is Both(_, t) else { fail("missing hit") }
    assert_eq(t.outcome, RuleVerdict(Accept))
    assert_eq(t.entry_chain, "FORWARD")
    assert_eq(t.packet.dst_port, 53)
    if excluded == hi {
      assert_eq(cells[3].region.src, @lib.IpRange::parse_cidr(hi).unwrap())
      assert_eq(cells[3].region.dport, q.region.dport)
    }
  }
}
