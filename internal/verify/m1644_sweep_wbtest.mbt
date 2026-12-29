///|
fn m1644_dense() -> PreparedComparison raise {
  let rules = StringBuilder::StringBuilder()
  for i in 0..<130 {
    rules.write_string(
      "-A INPUT -s 192.0.2.1 -d 198.51.100.\{i} -p tcp -j ACCEPT\n",
    )
  }
  for i in 0..<126 {
    rules.write_string(
      "-A INPUT -s 192.0.2.1 -d 198.51.101.\{i} -p tcp --sport \{150+i} -j ACCEPT\n",
    )
  }
  let data = @utf8.encode(m11_text(rules.to_string()))
  guard prepare_comparison(
      data,
      data,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.0/23",
      sport=(0, 511),
      dport=(0, 0),
      max_regions=256,
      max_total_steps=50000,
    )
    is Ready(pair) else {
    fail("dense policy")
  }
  pair
}

///|
fn m1644_cuts(pair : PreparedComparison) -> Array[@lib.MatchSpace] {
  let r = pair.region
  let domain = @lib.MatchSpace::new(r.src, r.dst, pair.proto, r.sport, r.dport).unwrap()
  let cuts = []
  comparison_cuts(pair.left, domain, pair.in_iface, cuts)
  comparison_cuts(pair.right, domain, pair.in_iface, cuts)
  cuts
}

///|
test "M16.4.4 dense destinations keep whole rows, a gap and a partial row" {
  let pair = m1644_dense()
  let cuts = m1644_cuts(pair)
  assert_eq(cuts.length(), 512)
  let r = pair.region
  let (parts, rest) = local_partition(r, cuts, 256, LocalScanLimit)
  assert_eq((parts.length(), rest.length()), (256, 2))
  // 512 starts plus at most 512 expirations on the destination axis.
  // The fixed destination port needs no extra filtering.
  assert_eq(local_partition(r, cuts, 256, 1024), (parts, rest))
  for i in 0..<=130 {
    assert_eq(parts[i].sport, r.sport)
  }
  guard parts[130].dst is V4(gap) else { fail("IPv4 expected") }
  assert_eq(gap.end - gap.start, 125U)
  for (fuel, complete, volume) in [(768, 27, 13824), (50000, 205, 143535)] {
    let p = { ..pair, max_total_steps: fuel, }
    let cells = p.trace_local_regions()
    assert_eq(summarize_comparison(r, cells, prepared=p), (Unknown, fuel))
    let mut packets = 0
    for i, c in cells {
      if i < complete {
        guard c.evidence is Both(_, _) && c.region.dst is V4(d) else {
          fail("missing trace")
        }
        packets += (d.end - d.start + 1U).reinterpret_as_int() *
          (c.region.sport.end - c.region.sport.start + 1)
      } else if i < 256 {
        assert_true(c.evidence is StepBudget(_, _))
      } else {
        assert_true(c.evidence is RegionLimit)
      }
    }
    assert_eq(packets, volume)
    if fuel == 50000 {
      // 130 rows, 126-row gap, 24 more rows, then ports 0..174.
      // 49,880 steps used. The next miss needs 257 steps per side.
      assert_eq((parts[204].sport.start, parts[204].sport.end), (174, 174))
      assert_eq((cells[205].left_steps, cells[205].right_steps), (120, 0))
      assert_true(cells[205].evidence is StepBudget(Left, Some(_)))
    }
  }
}

///|
test "M16.4.4 source ports reenter after holes and retain coincident starts" {
  let a = @lib.MatchSpace::any_v4()
  fn cut(ports : String, to : Int32) -> @lib.MatchSpace {
    @lib.MatchSpace::from_port_sets(
      a.src_ip,
      a.dst_ip,
      Tcp,
      @lib.PortSet::parse_list(ports).unwrap(),
      @lib.PortSet::from_range(@lib.PortRange::single(to).unwrap()),
    ).unwrap()
  }
  let cuts = [cut("1:3,6", 2), cut("0,2:4,6:7", 5), cut("1,4:6", 7)]
  let original = cuts.copy()
  let r = m164_pair(4).region
  let (boxes, rest) = local_partition(r, cuts, 256, LocalScanLimit)
  assert_eq(cuts, original)
  assert_true(rest.is_empty())
  for sp in 0..<=7 {
    let row = boxes.filter(b => b.sport.contains_port(sp))
    let starts = [0]
    if (1 <= sp && sp <= 3) || sp == 6 {
      starts.push(2)
      starts.push(3)
    }
    if sp == 0 || (2 <= sp && sp <= 4) || sp >= 6 {
      starts.push(5)
      starts.push(6)
    }
    if sp == 1 || (4 <= sp && sp <= 6) {
      starts.push(7)
    }
    assert_eq(row.map(b => b.dport.start), starts)
  }
  // Three providers fit exactly despite seven disjoint port intervals.
  // No room to recheck the live interval in row 1.
  let (global, _) = partition(r, cuts, 256)
  let (early, _) = local_partition(r, cuts, 256, 2)
  assert_eq(early, global)
  let (late, _) = local_partition(r, cuts, 256, 3)
  assert_eq(
    late.filter(b => b.sport.start == 0),
    boxes.filter(b => b.sport.start == 0),
  )
  assert_eq(
    late.filter(b => b.sport.start > 0),
    global.filter(b => b.sport.start > 0),
  )
}

///|
test "M16.4.4 overlapping IPv6 bands expire at the carry and retain the maximum" {
  fn space(src : String, port : Int32) -> @lib.MatchSpace {
    @lib.MatchSpace::new(
      @lib.IpRange::parse_cidr(src).unwrap(),
      @lib.IpRange::any_v6(),
      Tcp,
      @lib.PortRange::any(),
      @lib.PortRange::single(port).unwrap(),
    ).unwrap()
  }
  let upper = "ffff:ffff:ffff:ffff::/64"
  let top = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
  let lower = "ffff:ffff:ffff:fffe::/64"
  let window = "ffff:ffff:ffff:fffe::/63"
  let cuts = [space(top, 7), space(upper, 5), space(lower, 1), space(window, 3)]
  let saved = cuts.copy()
  let r = comparison_query(
      window,
      "::1",
      (0, 0),
      (0, 7),
      256,
      50000,
      10000,
      ipv6=true,
    ).region
  let (cells, tail) = local_partition(r, cuts, 256, LocalScanLimit)
  assert_true(tail.is_empty())
  assert_eq(cuts, saved)
  // Before the carry port 1 matters. At the carry port 5 replaces
  // it and at the maximum port 7 also matters. Port 3 spans both /64s.
  let high = 0xffff_ffff_ffff_ffffUL
  for
    (lo, hi, starts) in [
      (
        @lib.Ipv6Addr::new(high - 1UL, 0UL),
        @lib.Ipv6Addr::new(high - 1UL, high),
        [0, 1, 2, 3, 4],
      ),
      (
        @lib.Ipv6Addr::new(high, 0UL),
        @lib.Ipv6Addr::new(high, high - 1UL),
        [0, 3, 4, 5, 6],
      ),
      (
        @lib.Ipv6Addr::new(high, high),
        @lib.Ipv6Addr::new(high, high),
        [0, 3, 4, 5, 6, 7],
      ),
    ] {
    let row = cells.filter(b => b.src is V6(s) && s.start == lo && s.end == hi)
    assert_eq(row.map(b => b.dport.start), starts)
  }
  assert_eq(cells.length(), 16)
}

///|
test "M16.4.4 dense grid partition only" (it : @bench.T) {
  let pair = m1644_dense()
  it.bench(name="dense global", fn() {
    it.keep(partition(pair.region, m1644_cuts(pair), 256))
  })
  it.bench(name="dense local", fn() {
    it.keep(local_partition(pair.region, m1644_cuts(pair), 256, LocalScanLimit))
  })
}
