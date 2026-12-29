///|
fn m162_tail(region : Region) -> ComparisonCell {
  { region, left_steps: 0, right_steps: 0, evidence: RegionLimit, }
}

///|
fn m162_reject_cover(
  domain : Region,
  cells : Array[ComparisonCell],
) -> Unit raise {
  let rejected = try {
    check_comparison_coverage(domain, cells)
    false
  } catch {
    Invalid(_) => true
  }
  assert_true(rejected)
}

///|
// At this boundary both the correct start and the start after a /64 hole
// have zero low words. Checking only the low half accepts the hole.
test "M16.2.1 coverage distinguishes a missing /64 from a valid carry on either axis" {
  let base : Region = {
    ..m12_grid_domain,
    src: @lib.IpRange::parse_cidr("::1").unwrap(),
    dst: @lib.IpRange::parse_cidr("::1").unwrap(),
  }
  for source in [true, false] {
    fn axis(ip : @lib.IpRange) -> Region {
      if source {
        { ..base, src: ip, }
      } else {
        { ..base, dst: ip, }
      }
    }
    let domain = axis(@lib.IpRange::parse_cidr("2001:db8::/62").unwrap())
    let head = m162_tail(
      axis(@lib.IpRange::parse_cidr("2001:db8::/64").unwrap()),
    )
    let end = @lib.Ipv6Addr::parse("2001:db8:0:3:ffff:ffff:ffff:ffff").unwrap()
    fn tail(start : String) -> ComparisonCell {
      let lo = @lib.Ipv6Addr::parse(start).unwrap()
      m162_tail(axis(V6(@lib.Ipv6Range::new(lo, end).unwrap())))
    }
    for
      bad in [
        "2001:db8:0:2::", "2001:db8:0:1::1", "2001:db8::ffff:ffff:ffff:ffff", "2001:db8::",
      ] {
      m162_reject_cover(domain, [head, tail(bad)])
    }
    m162_reject_cover(domain, [head])
    m162_reject_cover(domain, [head, m162_tail(axis(@lib.IpRange::any_v4()))])
    check_comparison_coverage(domain, [head, tail("2001:db8:0:1::")])
    // An out-of-domain first end must not wrap back to the start at zero.
    let small = axis(@lib.IpRange::parse_cidr("::/127").unwrap())
    m162_reject_cover(small, [
      m162_tail(axis(@lib.IpRange::any_v6())),
      m162_tail(small),
    ])
  }
}

///|
test "M16.2.1 coverage checks both full IPv6 axes and every coalesced suffix" {
  let all = @lib.IpRange::any_v6()
  let domain = { ..m12_grid_domain, src: all, dst: all, }
  let top = @lib.IpRange::parse_cidr(
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
  ).unwrap()
  let high = @lib.PortRange::single(65535).unwrap()
  let corner = @lib.MatchSpace::new(top, top, Tcp, high, high).unwrap()
  for count in 0..<=16 {
    let (prefix, suffix) = partition(domain, [corner], count)
    assert_eq(prefix.length(), count)
    let cells = prefix.map(r => {
      ..m162_tail(r),
      evidence: StepBudget(Left, None),
    })
    cells.append(suffix.map(m162_tail))
    assert_eq(
      summarize_comparison(domain, cells, max_total_steps=0),
      (Unknown, 0),
    )
    if count == 1 {
      assert_eq(suffix.length(), 4)
      // While advancing dport, neither outer interval may grow even
      // when its lower endpoint stays unchanged.
      let first = suffix[0]
      for widened in [{ ..first, src: all, }, { ..first, dst: all, }] {
        m162_reject_cover(domain, [cells[0], m162_tail(widened), ..cells[2:]])
      }
    }
    for i in count..<cells.length() {
      m162_reject_cover(domain, [..cells[:i], ..cells[i + 1:]])
      m162_reject_cover(domain, [..cells[:i], cells[i], ..cells[i:]])
    }
    m162_reject_cover(domain, [..cells, m162_tail(domain)])
  }
  let last : Region = { src: top, dst: top, sport: high, dport: high, }
  check_comparison_coverage(last, [m162_tail(last)])
  let mixed = { ..last, dst: @lib.IpRange::any_v4(), }
  m162_reject_cover(mixed, [m162_tail(mixed)])
}

///|
// Hand-built bounds, independent of both partition and next_ipv6.
test "M16.2.1 a max-address singleton completes the cover but stays unknown" {
  let all = @lib.IpRange::any_v6()
  let one = @lib.IpRange::parse_cidr("2001:db8:2::20").unwrap()
  let penultimate = @lib.Ipv6Addr::parse(
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
  ).unwrap()
  let low : @lib.IpRange = V6(
    @lib.Ipv6Range::new(@lib.Ipv6Addr::new(0UL, 0UL), penultimate).unwrap(),
  )
  let top = @lib.IpRange::parse_cidr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").unwrap()
  for source in [true, false] {
    fn region(ip : @lib.IpRange) -> Region {
      {
        src: if source {
          ip
        } else {
          one
        },
        dst: if source {
          one
        } else {
          ip
        },
        sport: @lib.PortRange::single(42000).unwrap(),
        dport: @lib.PortRange::single(53).unwrap(),
      }
    }
    let domain = region(all)
    // Use the existing single-packet engine only to supply equal defaults.
    // This coverage test bypasses the comparison adapter.
    let policy = @lib.parse_iptables_v6(empty_input).policy
    fn checked(r : Region) -> ComparisonCell raise {
      let packet = r.comparison_packet(Tcp, None)
      let t = @lib.trace_packet(policy, packet, "filter", "INPUT")
      { region: r, left_steps: 1, right_steps: 1, evidence: Both(t, t), }
    }
    let head = checked(region(low))
    let tail = m162_tail(region(top))
    assert_eq(summarize_comparison(domain, [head, tail]), (Unknown, 2))
    assert_eq(
      summarize_comparison(domain, [head, checked(region(top))]),
      (Equivalent, 4),
    )
    m162_reject_cover(domain, [head])
    m162_reject_cover(domain, [tail])
    m162_reject_cover(domain, [head, tail, head, tail])
  }
}

///|
test "M16.2.1 a merged port tail must restart at the first port of the next source" {
  let domain : Region = {
    src: @lib.IpRange::parse_cidr("2001:db8::/126").unwrap(),
    dst: @lib.IpRange::parse_cidr("2001:db8:2::20").unwrap(),
    sport: @lib.PortRange::single(42000).unwrap(),
    dport: @lib.PortRange::new(22, 24).unwrap(),
  }
  let last = @lib.IpRange::parse_cidr("2001:db8::3").unwrap()
  let cut = @lib.MatchSpace::new(
    last,
    domain.dst,
    Tcp,
    domain.sport,
    @lib.PortRange::single(23).unwrap(),
  ).unwrap()
  let (prefix, rest) = partition(domain, [cut], 1)
  assert_eq(prefix.length(), 1)
  assert_eq(rest.length(), 2)
  assert_eq(rest[0].dport, @lib.PortRange::new(23, 24).unwrap())
  assert_eq(rest[1], { ..domain, src: last, })
  let head = { ..m162_tail(prefix[0]), evidence: StepBudget(Left, None), }
  let ports = m162_tail(rest[0])
  let sources = m162_tail(rest[1])
  check_comparison_coverage(domain, [head, ports, sources])
  let missed = { ..rest[1], dport: rest[0].dport, }
  m162_reject_cover(domain, [head, ports, m162_tail(missed)])
  m162_reject_cover(domain, [head, sources, ports])
}
