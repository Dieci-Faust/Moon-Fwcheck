///|
fn tcp_query(
  port : Int32,
  src~ : String = "203.0.113.9",
  max_steps~ : Int32 = 10000,
) -> Query {
  let packet = @lib.Packet::new(
    @lib.IpAddr::parse(src).unwrap(),
    @lib.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    42000,
    port,
  ).unwrap()
  { packet, chain: "INPUT", max_steps, }
}

///|
fn filter_selection(source : String) -> Selection {
  select_table(@lib.parse_iptables_v4(source).policy, "filter", None).unwrap()
}

///|
test "ordered batch keeps duplicates and both original single-packet traces" {
  let source =
    #|# A
    #|*filter
    #|:INPUT DROP
    #|:FORWARD DROP
    #|:OUTPUT ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 22,443,6379 -j ACCEPT
    #|-A INPUT -p tcp --dport 6379 -j DROP
    #|-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let a = filter_selection(source)
  let c = filter_selection(
    source.replace_all(
      old="-m multiport --dports 22,443,6379",
      new="--dport 443",
    ),
  )
  let probes = [
    tcp_query(6379),
    tcp_query(443),
    tcp_query(22),
    tcp_query(22, src="192.0.2.10"),
    tcp_query(6379),
  ]
  let pairs = compare(a, c, probes, max_total_steps=100).unwrap()
  let swapped = compare(c, a, probes, max_total_steps=100).unwrap()
  assert_eq(pairs.map(p => p.classification), [
    VerdictChanged,
    Same,
    VerdictChanged,
    PathChanged,
    VerdictChanged,
  ])
  assert_eq(pairs.map(p => p.first_difference), [
    Some(0),
    None,
    Some(0),
    Some(0),
    Some(0),
  ])
  for i, q in probes {
    let p = pairs[i]
    assert_eq(p.left, @lib.trace_packet(a.policy, q.packet, "filter", "INPUT"))
    assert_eq(p.right, @lib.trace_packet(c.policy, q.packet, "filter", "INPUT"))
    assert_eq(swapped[i].left, p.right)
    assert_eq(swapped[i].right, p.left)
    assert_eq(swapped[i].classification, p.classification)
    assert_eq(swapped[i].first_difference, p.first_difference)
  }
  assert_eq(pairs[3].left.stop_span.unwrap().line, 6)
  assert_eq(pairs[3].right.steps[0].span.line, 6)
  assert_eq(pairs[3].right.stop_span.unwrap().line, 8)
}

///|
test "ignore moved spans and counters but keep skipped actions and targets" {
  let policy =
    #|*filter
    #|:INPUT ACCEPT
    #|:A -
    #|:B -
    #|-A INPUT -j LOG
    #|-A INPUT -p udp -j A
    #|COMMIT
  let q = tcp_query(443)
  let original = filter_selection(policy).trace(q)
  let moved = filter_selection(
    "# heading\n" + policy.replace_all(old="-A INPUT", new="[2:3] -A INPUT"),
  ).trace(q)
  assert_eq(moved.steps[0].span.line, 6)
  assert_eq(pair(original, moved).classification, Same)
  for action in ["-j B", "-g A"] {
    let changed = filter_selection(policy.replace_all(old="-j A", new=action)).trace(
      q,
    )
    let p = pair(original, changed)
    assert_eq(p.classification, PathChanged)
    assert_eq(p.first_difference, Some(1))
  }
}

///|
test "compare stops after a shared prefix including empty traces" {
  let q = tcp_query(443)
  let allow = filter_selection("*filter\n:INPUT ACCEPT\nCOMMIT").trace(q)
  let deny = filter_selection("*filter\n:INPUT DROP\nCOMMIT").trace(q)
  assert_eq(pair(allow, deny).classification, VerdictChanged)
  assert_eq(pair(allow, deny).first_difference, Some(1))
  let explicit = filter_selection("-A INPUT -j DROP").trace(q)
  let reject = filter_selection("-A INPUT -j REJECT").trace(q)
  assert_eq(pair(deny, explicit).classification, PathChanged)
  assert_eq(pair(explicit, reject).classification, VerdictChanged)
  let jumped = "*filter\n:INPUT DROP\n-A INPUT -j A\n"
  let missing = filter_selection(jumped + "COMMIT").trace(q)
  let complete = filter_selection(jumped + ":A -\n-A A -j ACCEPT\nCOMMIT").trace(
    q,
  )
  assert_eq(missing.outcome, MissingTarget("A"))
  assert_eq(complete.outcome, RuleVerdict(Accept))
  assert_eq(pair(missing, complete).classification, Undecided)
  assert_eq(pair(missing, complete).first_difference, Some(1))
  let no_filter = filter_selection("*nat\n:INPUT ACCEPT\nCOMMIT")
  assert_eq(no_filter.index, None)
  let no_entry = filter_selection("*filter\n:FORWARD DROP\nCOMMIT")
  let p = compare(no_filter, no_entry, [q], max_total_steps=0).unwrap()[0]
  assert_eq(p.left.outcome, MissingTable)
  assert_eq(p.left.stop_span, None)
  assert_eq(p.right.outcome, MissingEntryChain)
  assert_eq(p.classification, Undecided)
  assert_eq(p.first_difference, Some(0))
}

///|
test "selected duplicate tables retain parse flags, source and static order" {
  let source =
    #|*nat
    #|:INPUT ACCEPT
    #|COMMIT
    #|*filter
    #|:INPUT DROP
    #|COMMIT
    #|*filter
    #|:INPUT ACCEPT
  let policy = @lib.parse_iptables_v4(source).policy
  let original = policy.tables.copy()
  for i in [-1, 0, 3] {
    assert_true(select_table(policy, "filter", Some(i)) is None)
  }
  let first = select_table(policy, "filter", None).unwrap()
  let last = select_table(policy, "filter", Some(2)).unwrap()
  assert_eq(first.index, Some(1))
  assert_eq(last.index, Some(2))
  let p = compare(first, last, [tcp_query(443)], max_total_steps=0).unwrap()[0]
  assert_eq(p.left.outcome, IncompletePolicy(ParseErrors))
  assert_eq(p.right.outcome, IncompletePolicy(MissingCommit))
  assert_eq(p.left.stop_span.unwrap().line, 4)
  assert_eq(p.right.stop_span.unwrap().line, 7)
  assert_eq(p.classification, Undecided)
  assert_eq(p.first_difference, Some(0))
  assert_eq(policy.tables, original)
}

///|
test "nonleading tables have a private trace view with the original source index" {
  let source =
    #|*nat
    #|:INPUT ACCEPT
    #|COMMIT
    #|*filter
    #|:INPUT DROP
    #|COMMIT
  let v6 = @lib.Packet::new(
    @lib.IpAddr::parse("2001:db8::1").unwrap(),
    @lib.IpAddr::parse("2001:db8::2").unwrap(),
    Tcp,
    42000,
    443,
  ).unwrap()
  let q = tcp_query(443)
  for
    (policy, probe) in [
      (@lib.parse_iptables_v4(source).policy, q),
      (@lib.parse_iptables_v6(source).policy, { ..q, packet: v6, }),
    ] {
    let original = policy.tables.copy()
    let nat = select_table(policy, "nat", Some(0)).unwrap()
    let implicit = select_table(policy, "filter", None).unwrap()
    let explicit = select_table(policy, "filter", Some(1)).unwrap()
    for chosen in [implicit, explicit] {
      assert_eq(chosen.index, Some(1))
      assert_eq(chosen.policy.is_ipv6, policy.is_ipv6)
      assert_eq(chosen.policy.tables, [original[1]])
      let result = chosen.trace(probe)
      assert_eq(result.outcome, DefaultPolicy(Drop))
      assert_eq(result.stop_span.unwrap().line, 5)
      assert_eq(nat.trace(probe).outcome, DefaultPolicy(Accept))
      assert_eq(chosen.trace(probe), result)
      assert_eq(policy.tables, original)
    }
  }
}

///|
test "uncertain events take precedence even on identical paths" {
  let q = tcp_query(8080)
  let unknown = filter_selection(
    "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
  ).trace(q)
  let drop = filter_selection("-A INPUT -j DROP").trace(q)
  assert_eq(unknown.outcome, UncertainMatch)
  assert_true(unknown.steps[0].event is Uncertain(Accept, [UnmodeledMatch(_)]))
  assert_eq(pair(unknown, drop).classification, Undecided)
  assert_eq(pair(unknown, unknown).classification, Undecided)
  assert_eq(pair(unknown, unknown).first_difference, None)
  // The trace records module and flag names, not unmodeled argument values.
  let other_state = filter_selection(
    "-A INPUT -m conntrack --ctstate NEW -j ACCEPT",
  ).trace(q)
  assert_eq(pair(unknown, other_state).classification, Undecided)
  assert_eq(pair(unknown, other_state).first_difference, None)
  let missing_iface = filter_selection("-A INPUT -i eth0 -j ACCEPT").trace(q)
  assert_eq(pair(unknown, missing_iface).first_difference, Some(0))
}

///|
test "keep negated networks, interface prefixes and unknown interfaces distinct" {
  let a = filter_selection(
    ":INPUT DROP\n-A INPUT -i eth+ ! -s 192.0.2.0/24 -p tcp -m multiport --dports 22,443 -j ACCEPT",
  )
  let b = filter_selection(
    ":INPUT DROP\n-A INPUT -i + ! -s 192.0.2.0/24 -p tcp --dport 22 -j ACCEPT",
  )
  let q = tcp_query(22)
  let missing = pair(a.trace(q), b.trace(q))
  assert_eq(missing.classification, Undecided)
  assert_eq(missing.left.outcome, UncertainMatch)
  assert_eq(missing.right.outcome, RuleVerdict(Accept))
  let inside = tcp_query(22, src="192.0.2.10")
  let excluded = pair(a.trace(inside), b.trace(inside))
  assert_eq(excluded.classification, Same)
  assert_eq(excluded.left.outcome, DefaultPolicy(Drop))
  for (iface, expected) in [("eth0", Same), ("br-app", VerdictChanged)] {
    let p = q.packet
    let packet = @lib.Packet::new(
      p.src_ip,
      p.dst_ip,
      p.proto,
      p.src_port,
      p.dst_port,
      in_iface=iface,
    ).unwrap()
    let probe = { ..q, packet, }
    assert_eq(pair(a.trace(probe), b.trace(probe)).classification, expected)
  }
}

///|
test "IPv6 per-side step limit is distinct from aggregate overflow" {
  let packet = @lib.Packet::new(
    @lib.IpAddr::parse("2001:db8:1::1").unwrap(),
    @lib.IpAddr::parse("2001:db8:2::1").unwrap(),
    Icmpv6,
    0,
    0,
  ).unwrap()
  let q : Query = { packet, chain: "INPUT", max_steps: 1, }
  let short = @lib.parse_iptables_v6("-A INPUT -p ipv6-icmp -j REJECT").policy
  let long = @lib.parse_iptables_v6(
      "-A INPUT -p udp -j ACCEPT\n-A INPUT -j DROP",
    ).policy
  let a = select_table(short, "filter", None).unwrap()
  let b = select_table(long, "filter", None).unwrap()
  let p = compare(a, b, [q], max_total_steps=2).unwrap()[0]
  assert_eq(p.classification, Undecided)
  assert_eq(p.left.outcome, RuleVerdict(Reject))
  assert_eq(p.right.outcome, StepLimit)
  assert_eq(p.right.steps.length(), 1)
  assert_eq(p.right.stop_span.unwrap().line, 2)
  let more = { ..q, max_steps: 100, }
  assert_eq(
    compare(a, b, [q, more], max_total_steps=5).unwrap()[1].right.outcome,
    RuleVerdict(Drop),
  )
  assert_true(compare(a, b, [q, more], max_total_steps=4) is None)
  assert_true(compare(b, a, [q, more], max_total_steps=3) is None)
}
