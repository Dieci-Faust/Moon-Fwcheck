///|
test "port range parse, bounds, and interval algebra" {
  let ssh = @moon_fwcheck.PortRange::parse("22").unwrap()
  assert_eq(ssh.start, 22)
  assert_eq(ssh.end, 22)
  assert_eq(ssh.to_string(), "22")
  assert_true(ssh.contains_port(22))
  assert_false(ssh.contains_port(23))
  // iptables colon syntax and ACL dash syntax
  let web_colon = @moon_fwcheck.PortRange::parse("80:443").unwrap()
  let web_dash = @moon_fwcheck.PortRange::parse("80-443").unwrap()
  assert_eq(web_colon, web_dash)
  assert_eq(web_colon.to_string(), "80:443")
  // Open-ended iptables port bounds
  let low = @moon_fwcheck.PortRange::parse(":1024").unwrap()
  assert_eq(low.start, 0)
  assert_eq(low.end, 1024)
  let high = @moon_fwcheck.PortRange::parse("1024:").unwrap()
  assert_eq(high.start, 1024)
  assert_eq(high.end, 65535)
  assert_true(low.overlaps(high))
  assert_true(high.overlaps(low))
  assert_true(low.contains(web_colon))
  assert_false(web_colon.contains(low))
  // Partial asymmetric overlap
  let p1 = @moon_fwcheck.PortRange::parse("100:200").unwrap()
  let p2 = @moon_fwcheck.PortRange::parse("150:300").unwrap()
  assert_true(p1.overlaps(p2))
  assert_true(p2.overlaps(p1))
  // Invalid inputs rejected (fail-closed)
  assert_true(@moon_fwcheck.PortRange::parse("") is None)
  assert_true(@moon_fwcheck.PortRange::parse(":") is None)
  assert_true(@moon_fwcheck.PortRange::parse("-") is None)
  assert_true(@moon_fwcheck.PortRange::parse("080") is None)
  assert_true(@moon_fwcheck.PortRange::parse("65536") is None)
  assert_true(@moon_fwcheck.PortRange::parse("443:80") is None)
  assert_true(@moon_fwcheck.PortRange::parse("-1") is None)
  assert_true(@moon_fwcheck.PortRange::parse("80:90:100") is None)
}

///|
test "protocol canonicalization and containment" {
  // Numeric protocol IDs canonicalize to named variants (防数字协议号绕过)
  assert_eq(@moon_fwcheck.Protocol::parse("TCP"), Some(Tcp))
  assert_eq(@moon_fwcheck.Protocol::parse("6"), Some(Tcp))
  assert_eq(@moon_fwcheck.Protocol::parse("udp"), Some(Udp))
  assert_eq(@moon_fwcheck.Protocol::parse("17"), Some(Udp))
  assert_eq(@moon_fwcheck.Protocol::parse("icmp"), Some(Icmp))
  assert_eq(@moon_fwcheck.Protocol::parse("1"), Some(Icmp))
  assert_eq(@moon_fwcheck.Protocol::parse("ipv6-icmp"), Some(Icmpv6))
  assert_eq(@moon_fwcheck.Protocol::parse("58"), Some(Icmpv6))
  assert_eq(@moon_fwcheck.Protocol::parse("all"), Some(Any))
  assert_eq(@moon_fwcheck.Protocol::parse("0"), Some(Any))
  assert_eq(@moon_fwcheck.Protocol::parse("47"), Some(Other(47)))
  assert_true(@moon_fwcheck.Protocol::parse("256") is None)
  assert_true(@moon_fwcheck.Protocol::parse("06") is None)
  assert_true(@moon_fwcheck.Protocol::parse("bogus") is None)
  // Containment & overlap algebra
  let any = @moon_fwcheck.Protocol::Any
  let tcp = @moon_fwcheck.Protocol::Tcp
  let udp = @moon_fwcheck.Protocol::Udp
  assert_true(any.contains(tcp))
  assert_false(tcp.contains(any))
  assert_true(tcp.contains(tcp))
  assert_true(any.overlaps(udp))
  assert_true(udp.overlaps(any))
  assert_false(tcp.overlaps(udp))
  assert_true(tcp.supports_ports())
  assert_false(@moon_fwcheck.Protocol::Icmp.supports_ports())
}

///|
test "protocol names match numeric rules and packets without modeling ports" {
  let src = @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap()
  let dst = @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap()
  for
    (name, number) in [
      ("igmp", 2),
      ("ipencap", 4),
      ("dccp", 33),
      ("gre", 47),
      ("esp", 50),
      ("ah", 51),
      ("ospf", 89),
      ("vrrp", 112),
      ("sctp", 132),
      ("udplite", 136),
    ] {
    let proto = @moon_fwcheck.Protocol::parse(name.to_upper()).unwrap()
    assert_eq(proto, Other(number))
    assert_eq(proto.to_string(), number.to_string())
    assert_false(proto.supports_ports())
    let parsed = @moon_fwcheck.parse_iptables_v4(
      ":INPUT DROP\n-A INPUT -p \{name} -j ACCEPT\n-A INPUT -p \{number} -j DROP",
    )
    assert_eq(parsed.diagnostics, [])
    let diags = @moon_fwcheck.analyze_rules(parsed.policy)
    assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
      ("FW001", 3, Some(2)),
    ])
    let packet = @moon_fwcheck.Packet::new(src, dst, Other(number), 0, 0).unwrap()
    let trace = @moon_fwcheck.trace_packet(
      parsed.policy,
      packet,
      "filter",
      "INPUT",
    )
    assert_eq(trace.outcome, RuleVerdict(Accept))
  }
}

///|
test "protocol aliases keep unsupported ports and extension matches conservative" {
  let src = @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap()
  let dst = @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap()
  let packet = @moon_fwcheck.Packet::new(src, dst, Other(50), 0, 0).unwrap()
  let parsed = @moon_fwcheck.parse_iptables_v4(
    ":INPUT DROP\n-A INPUT -p esp -m esp --espspi 250 -j ACCEPT",
  )
  assert_eq(parsed.diagnostics, [])
  let trace = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet,
    "filter",
    "INPUT",
  )
  assert_eq(trace.outcome, UncertainMatch)
  for proto in ["sctp", "132", "dccp", "33", "udplite", "136"] {
    let bad = @moon_fwcheck.parse_iptables_v4(
      ":INPUT DROP\n-A INPUT -p \{proto} --dport 443 -j ACCEPT",
    )
    assert_eq(bad.diagnostics.map(d => d.code), ["PARSE006"])
    assert_eq(
      @moon_fwcheck.trace_packet(bad.policy, packet, "filter", "INPUT").outcome,
      IncompletePolicy(ParseErrors),
    )
  }
}

///|
test "match space 5-tuple shadowing, overlap, cross-family, and packet match" {
  // Rule 1: broad allow from 10.0.0.0/8 on any protocol/port
  let broad = @moon_fwcheck.MatchSpace::new(
    @moon_fwcheck.IpRange::parse_cidr("10.0.0.0/8").unwrap(),
    @moon_fwcheck.IpRange::any_v4(),
    Any,
    @moon_fwcheck.PortRange::any(),
    @moon_fwcheck.PortRange::any(),
  ).unwrap()
  // Rule 2: narrow rule from 10.1.2.0/24 to TCP/22 (completely shadowed by broad!)
  let narrow = @moon_fwcheck.MatchSpace::new(
    @moon_fwcheck.IpRange::parse_cidr("10.1.2.0/24").unwrap(),
    @moon_fwcheck.IpRange::any_v4(),
    Tcp,
    @moon_fwcheck.PortRange::any(),
    @moon_fwcheck.PortRange::parse("22").unwrap(),
  ).unwrap()
  // Rule 3: partial overlap (10.1.2.0/24 -> TCP/20:80 vs narrow TCP/22, different dst subnet)
  let partial = @moon_fwcheck.MatchSpace::new(
    @moon_fwcheck.IpRange::parse_cidr("10.1.0.0/16").unwrap(),
    @moon_fwcheck.IpRange::parse_cidr("192.168.1.0/24").unwrap(),
    Tcp,
    @moon_fwcheck.PortRange::any(),
    @moon_fwcheck.PortRange::parse("20:80").unwrap(),
  ).unwrap()
  assert_true(broad.contains(narrow))
  assert_false(narrow.contains(broad))
  assert_true(narrow.overlaps(partial))
  assert_true(partial.overlaps(narrow))
  assert_false(partial.contains(narrow))
  assert_false(narrow.contains(partial))
  // Concrete IPv4 packet matching
  let src = @moon_fwcheck.Ipv4Addr::parse("10.1.2.99").unwrap()
  let dst = @moon_fwcheck.Ipv4Addr::parse("192.168.1.10").unwrap()
  assert_true(narrow.matches_v4(src, dst, Tcp, 54321, 22))
  assert_false(narrow.matches_v4(src, dst, Udp, 54321, 22))
  assert_false(narrow.matches_v4(src, dst, Tcp, 54321, 80))
  // Dual-stack isolation: IPv4 rule NEVER contains or overlaps IPv6 rule
  let v6_any = @moon_fwcheck.MatchSpace::any_v6()
  assert_false(broad.overlaps(v6_any))
  assert_false(v6_any.contains(broad))
  // Fail-closed invariants: reject mixed IPv4/IPv6 or ICMP with L4 ports
  assert_true(
    @moon_fwcheck.MatchSpace::new(
      @moon_fwcheck.IpRange::any_v4(),
      @moon_fwcheck.IpRange::any_v6(),
      Tcp,
      @moon_fwcheck.PortRange::any(),
      @moon_fwcheck.PortRange::any(),
    )
    is None,
  )
  assert_true(
    @moon_fwcheck.MatchSpace::new(
      @moon_fwcheck.IpRange::any_v4(),
      @moon_fwcheck.IpRange::any_v4(),
      Icmp,
      @moon_fwcheck.PortRange::any(),
      @moon_fwcheck.PortRange::parse("22").unwrap(),
    )
    is None,
  )
}

///|
test "port set canonicalization, discrete containment, and overlap algebra" {
  // Coalesces adjacent/overlapping intervals while preserving true gaps
  let merged = @moon_fwcheck.PortSet::parse_list(
    "443,80,81,8000:8010,8005:8020",
  ).unwrap()
  assert_eq(merged.to_string(), "80:81,443,8000:8020")
  assert_true(merged.contains_port(80))
  assert_true(merged.contains_port(81))
  assert_false(merged.contains_port(22))
  assert_false(merged.contains_port(100))
  // Discrete multiport `{20, 25}` does NOT contain 22, and is contained in `20:25`
  let discrete = @moon_fwcheck.PortSet::parse_list("25,20").unwrap()
  let span = @moon_fwcheck.PortSet::from_range(
    @moon_fwcheck.PortRange::parse("20:25").unwrap(),
  )
  assert_false(discrete.contains_port(22))
  assert_true(span.contains(discrete))
  assert_false(discrete.contains(span))
  // Single port 80 is contained in `{80, 443}`
  let web = @moon_fwcheck.PortSet::parse_list("80,443").unwrap()
  let http = @moon_fwcheck.PortSet::from_range(
    @moon_fwcheck.PortRange::single(80).unwrap(),
  )
  let alt = @moon_fwcheck.PortSet::parse_list("443,8443").unwrap()
  assert_true(web.contains(http))
  assert_false(http.contains(web))
  assert_true(web.overlaps(alt))
  assert_false(web.contains(alt))
  assert_false(alt.contains(web))
  // Invalid lists fail closed
  assert_true(@moon_fwcheck.PortSet::parse_list("") is None)
  assert_true(@moon_fwcheck.PortSet::parse_list("80,,443") is None)
  assert_true(@moon_fwcheck.PortSet::parse_list("80,99999") is None)
  assert_true(@moon_fwcheck.PortSet::from_ranges([]) is None)
  // Encapsulation: mutating returned `ranges()` copy cannot corrupt internal PortSet invariants
  let copy = web.ranges()
  copy.clear()
  assert_eq(web.ranges().length(), 2)
  assert_true(web.contains_port(80))
  // Exact intersection
  let inter = web.intersect(alt).unwrap()
  assert_eq(inter.to_string(), "443")
  assert_true(
    web.intersect(@moon_fwcheck.PortSet::parse_list("22,3306").unwrap()) is None,
  )
}

///|
test "port set algebra agrees with every pair of nonempty six-port bitsets" {
  let sets : Array[@moon_fwcheck.PortSet?] = [None]
  for bits in 1..<64 {
    let ranges : Array[@moon_fwcheck.PortRange] = []
    for i in 0..<6 {
      if (bits & (1 << i)) != 0 {
        ranges.push(@moon_fwcheck.PortRange::single(i).unwrap())
      }
    }
    sets.push(@moon_fwcheck.PortSet::from_ranges(ranges))
  }
  for i in 1..<64 {
    let left = sets[i].unwrap()
    for j in 1..<64 {
      let right = sets[j].unwrap()
      assert_eq(left.contains(right), (i & j) == j)
      assert_eq(left.overlaps(right), (i & j) != 0)
      assert_eq(left.intersect(right), sets[i & j])
    }
  }
}

///|
test "port-constrained wildcard cannot overlap a protocol without modeled ports" {
  for
    (any_ip, proto) in [
      (@moon_fwcheck.IpRange::any_v4(), @moon_fwcheck.Protocol::Icmp),
      (@moon_fwcheck.IpRange::any_v6(), @moon_fwcheck.Protocol::Icmpv6),
    ] {
    let any = @moon_fwcheck.PortRange::any()
    let ssh = @moon_fwcheck.PortRange::single(22).unwrap()
    let control = @moon_fwcheck.MatchSpace::new(any_ip, any_ip, proto, any, any).unwrap()
    let all = @moon_fwcheck.MatchSpace::new(any_ip, any_ip, Any, any, any).unwrap()
    assert_true(all.overlaps(control))
    for (src, dst) in [(any, ssh), (ssh, any)] {
      let bounded = @moon_fwcheck.MatchSpace::new(any_ip, any_ip, Any, src, dst).unwrap()
      assert_true(all.overlaps(bounded))
      assert_false(bounded.overlaps(control))
      assert_false(control.overlaps(bounded))
    }
  }
}

///|
test "Rule and MatchSpace reject out-of-range transport port inputs" {
  let rule = @moon_fwcheck.parse_iptables_v4("-A INPUT -j ACCEPT").policy.tables[0].chains[0].rules[0]
  let addr = @moon_fwcheck.Ipv4Addr::parse("192.0.2.10").unwrap()
  for invalid in [-1, 65536] {
    assert_false(rule.matches_v4(addr, addr, Tcp, invalid, 22))
    assert_false(rule.match_space.matches_v4(addr, addr, Tcp, invalid, 22))
  }
}
