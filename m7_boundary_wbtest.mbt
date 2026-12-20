///|
test "IPv6 compressed trie splits at both sides of the high/low word boundary" {
  let trie : Ipv6Trie[Int32] = Ipv6Trie::new()
  let cidr = fn(s) { Ipv6Cidr::parse(s).unwrap() }
  let leaves = [
    "2001:db8::/65", "2001:db8:0:0:8000::/65", "2001:db8:0:1::/65", "2001:db8:0:1:8000::/65",
  ]
  // Split at bit 63 first, then at bit 64 on each side, before adding parents.
  for i in [3, 0, 2, 1] {
    trie.insert(cidr(leaves[i]), i)
  }
  assert_eq(trie.node_count(), 7)
  trie.insert(cidr("2001:db8:0:1::1/63"), 63)
  trie.insert(cidr("2001:db8::1/64"), 64)
  let fallback = -1
  trie.insert(cidr("::/0"), fallback)
  assert_eq(trie.node_count(), 8)
  let left = cidr("2001:db8::/64")
  let right = cidr("2001:db8:0:1::/64")
  assert_eq(trie.covered_prefixes(left), [64, 0, 1])
  assert_eq(trie.covered_prefixes(right), [2, 3])
  for i, leaf in leaves {
    let prefix = cidr(leaf)
    let range = prefix.to_range()
    let expected = if i < 2 { [fallback, 63, 64, i] } else { [fallback, 63, i] }
    for addr in [range.start, range.end] {
      assert_eq(trie.longest_prefix_match(addr), Some((prefix, [i])))
      assert_eq(trie.covering_prefixes({ addr, prefix_len: 128, }), expected)
    }
  }
  assert_eq(trie.covering_prefixes(cidr("2001:db8:0:2::/128")), [fallback])
}

///|
test "IPv6 interval subtraction borrows and carries across /64 boundaries without wrapping" {
  let max = 0xffff_ffff_ffff_ffffUL
  let addr = Ipv6Addr::new
  let interval = fn(start, end) -> IpRange { V6({ start, end, }) }
  let all = IpRange::any_v6()
  let first = interval(addr(0UL, 0UL), addr(0UL, max))
  let last = interval(addr(max, 0UL), addr(max, max))
  let middle = interval(addr(1UL, 0UL), addr(max - 1UL, max))
  assert_eq(subtract_ip_range(all, middle), [first, last])
  assert_eq(subtract_ip_range(all, first), [
    interval(addr(1UL, 0UL), addr(max, max)),
  ])
  assert_eq(subtract_ip_range(all, last), [
    interval(addr(0UL, 0UL), addr(max - 1UL, max)),
  ])
  assert_eq(subtract_ip_range(all, all), [])
}

///|
test "broad exposure threshold counts the final distinct address once across both families" {
  let max = 0xffff_ffff_ffff_ffffUL
  let box = fn(src_ip : IpRange) -> ProbeBox {
    let dst_ip = if src_ip.is_v6() {
      IpRange::any_v6()
    } else {
      IpRange::any_v4()
    }
    { src_ip, dst_ip, src_port: PortSet::any(), ifaces: [], }
  }
  // Width 2^127 - 1 requires a borrow. The disjoint last address carries
  // the sum across 2^127. Duplicate maximum endpoints must not wrap to zero.
  let almost_v6 = box(
    V6({
      start: Ipv6Addr::new(0UL, 2UL),
      end: Ipv6Addr::new(0x8000_0000_0000_0000UL, 0UL),
    }),
  )
  let last_v6 = Ipv6Addr::new(max, max)
  let one_v6 = box(V6({ start: last_v6, end: last_v6, }))
  let almost_v4 = box(V4({ start: 1U, end: 0x7fff_ffffU, }))
  let one_v4 = box(V4({ start: 0xffff_ffffU, end: 0xffff_ffffU, }))
  for
    (v6, almost, one) in [(true, almost_v6, one_v6), (false, almost_v4, one_v4)] {
    assert_false(reaches_broad_internet([almost, almost], v6))
    let trim = IpRange::parse_cidr(if v6 { "::2" } else { "0.0.0.1" }).unwrap()
    let two_short = box(subtract_ip_range(almost.src_ip, trim)[0])
    assert_false(reaches_broad_internet([one, two_short, one], v6))
    assert_true(reaches_broad_internet([one, almost, one], v6))
  }
  assert_true(reaches_broad_internet([box(IpRange::any_v6())], true))
}

///|
test "mapped IPv6 /96 accepts its exact endpoints and excludes adjacent addresses" {
  let parsed = parse_iptables_v6(
    (
      #|*filter
      #|:INPUT DROP [0:0]
      #|-A INPUT -s ::ffff:0:0/96 -p 6 --sport 0 --dport 65535 -j ACCEPT
      #|COMMIT
    ),
  )
  assert_eq(parsed.diagnostics, [])
  let diagnostics = analyze_policy(parsed.policy)
  assert_eq(diagnostics.map(d => (d.code, d.line, d.severity)), [
    ("FW008", 3, Info),
  ])
  assert_true(diagnostics[0].message.contains("::ffff:0:0/96"))
  let dst = IpAddr::parse("2001:db8::1").unwrap()
  for
    (address, inside) in [
      ("::fffe:ffff:ffff", false),
      ("::ffff:0:0", true),
      ("::FFFF:FFFF:FFFF", true),
      ("::1:0:0:0", false),
      ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ] {
    let src = IpAddr::parse(address).unwrap()
    let pkt = Packet::new(src, dst, Other(6), 0, 65535).unwrap()
    let trace = trace_packet(parsed.policy, pkt, "filter", "INPUT")
    if inside {
      assert_eq(trace.outcome, RuleVerdict(Accept))
      assert_eq(trace.stop_span.unwrap().line, 3)
    } else {
      assert_eq(trace.outcome, DefaultPolicy(Drop))
      assert_eq(trace.stop_span.unwrap().line, 2)
    }
  }
}

///|
test "IPv6 sibling prefixes and discrete port extremes keep exact diagnostic references" {
  let parsed = parse_iptables_v6(
    (
      #|*filter
      #|:INPUT DROP [0:0]
      #|-A INPUT -s 2001:db8::/65 -p tcp -m multiport --dports 0,65535 -j ACCEPT
      #|-A INPUT -s 2001:db8:0:0:8000::/65 -p tcp -m multiport --dports 0,65535 -j DROP
      #|-A INPUT -s 2001:db8:0:0:7fff:ffff:ffff:ffff -p tcp --dport 65535 -j DROP
      #|-A INPUT -s 2001:db8:0:0:8000:: -p 6 --dport 0 -j DROP
      #|-A INPUT -s 2001:db8::/64 -p tcp --dport 1:65534 -j ACCEPT
      #|-A INPUT -s 2001:db8:0:1::/64 -p tcp --dport 0 -j DROP
      #|-A INPUT -s 2001:db8::/63 -p 255 -j ACCEPT
      #|COMMIT
    ),
  )
  assert_eq(parsed.diagnostics, [])
  let diagnostics = analyze_policy(parsed.policy)
  assert_eq(diagnostics.map(d => (d.code, d.line, d.related_line)), [
    ("FW001", 5, Some(3)),
    ("FW002", 6, Some(4)),
  ])
  let src = IpAddr::parse("2001:db8:0:1::").unwrap()
  let dst = IpAddr::parse("2001:db8::").unwrap()
  assert_true(Packet::new(src, dst, Other(0), 0, 0) is None)
  let probe = Packet::new(src, dst, Other(255), 65535, 0).unwrap()
  let trace = trace_packet(parsed.policy, probe, "filter", "INPUT")
  assert_eq(trace.outcome, RuleVerdict(Accept))
  assert_eq(trace.stop_span.unwrap().line, 9)
}
