///|
test "trace clears goto history on return and still catches loops into it" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:A - [0:0]
    #|:B - [0:0]
    #|-A INPUT -p tcp --dport 22 -j A
    #|-A INPUT -p tcp --dport 22 -j A
    #|-A INPUT -p tcp --dport 80 -j A
    #|-A A -p tcp --dport 22 -g B
    #|-A A -p tcp --dport 80 -g C
    #|-A B -j RETURN
    #|:C - [0:0]
    #|-A C -j A
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let ssh = Packet::new(
    IpAddr::parse("192.0.2.1").unwrap(),
    IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    40000,
    22,
  ).unwrap()
  let r1 = trace_packet(parsed.policy, ssh, "filter", "INPUT")
  assert_eq(r1.outcome, DefaultPolicy(Drop))
  let http = Packet::new(
    IpAddr::parse("192.0.2.1").unwrap(),
    IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    40000,
    80,
  ).unwrap()
  let r2 = trace_packet(parsed.policy, http, "filter", "INPUT")
  assert_eq(r2.outcome, Loop("A"))
}

///|
test "trace treats goto to a builtin target extension as missing" {
  let rules =
    #|*nat
    #|:POSTROUTING ACCEPT [0:0]
    #|-A POSTROUTING -j MASQUERADE
    #|-A POSTROUTING -g MASQUERADE
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let pkt = Packet::new(
    IpAddr::parse("192.0.2.1").unwrap(),
    IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    40000,
    443,
  ).unwrap()
  let r1 = trace_packet(parsed.policy, pkt, "nat", "POSTROUTING")
  assert_eq(r1.outcome, UnmodeledTarget("MASQUERADE"))
  let goto_only = parse_iptables_v4(
    "*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -g MASQUERADE\nCOMMIT\n",
  )
  assert_true(goto_only.diagnostics.is_empty())
  let r2 = trace_packet(goto_only.policy, pkt, "nat", "POSTROUTING")
  assert_eq(r2.outcome, MissingTarget("MASQUERADE"))
}

///|
test "trace rejects negated cross-family IP matches, includes upper CIDR bound, and honors negated protocol" {
  let v4_range = IpRange::V4(
    Ipv4Cidr::parse("192.0.2.0/24").unwrap().to_range(),
  )
  let v6_range = IpRange::V6(
    Ipv6Cidr::parse("2001:db8::/32").unwrap().to_range(),
  )
  let v4_addr = IpAddr::parse("192.0.2.255").unwrap()
  let v6_addr = IpAddr::parse("2001:db8::1").unwrap()
  assert_false(trace_ip_matches(v4_range, true, v6_addr))
  assert_false(trace_ip_matches(v6_range, true, v4_addr))
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 192.0.2.0/24 -p tcp --dport 443 -j ACCEPT
    #|-A INPUT ! -p tcp -j ACCEPT
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let tcp_hi = Packet::new(
    v4_addr,
    IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    40000,
    443,
  ).unwrap()
  assert_eq(
    trace_packet(parsed.policy, tcp_hi, "filter", "INPUT").outcome,
    RuleVerdict(Accept),
  )
  let tcp_other = Packet::new(
    IpAddr::parse("203.0.113.9").unwrap(),
    IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    40000,
    80,
  ).unwrap()
  assert_eq(
    trace_packet(parsed.policy, tcp_other, "filter", "INPUT").outcome,
    DefaultPolicy(Drop),
  )
  let udp_pkt = Packet::new(
    IpAddr::parse("203.0.113.9").unwrap(),
    IpAddr::parse("198.51.100.20").unwrap(),
    Udp,
    40000,
    53,
  ).unwrap()
  assert_eq(
    trace_packet(parsed.policy, udp_pkt, "filter", "INPUT").outcome,
    RuleVerdict(Accept),
  )
}
