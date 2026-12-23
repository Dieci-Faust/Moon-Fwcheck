///|
fn input_packet(
  port : Int32,
  source~ : String = "203.0.113.9",
  in_iface? : String,
  out_iface? : String,
) -> @lib.Packet {
  @lib.Packet::new(
    @lib.IpAddr::parse(source).unwrap(),
    @lib.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    42000,
    port,
    in_iface?,
    out_iface?,
  ).unwrap()
}

///|
fn demand(
  packet : @lib.Packet,
  expected : Expectation,
  chain~ : String = "INPUT",
  max_steps~ : Int32 = 10000,
) -> Requirement {
  { query: { packet, chain, max_steps, }, expected, }
}

///|
fn assert_replay(
  policy : @lib.PolicyFile,
  request : Requirement,
  check : Check,
) -> Unit raise {
  let original = request.query
  assert_eq(check.requirement.expected, request.expected)
  assert_eq(check.requirement.query.packet, original.packet)
  assert_eq(check.requirement.query.chain, original.chain)
  assert_eq(check.requirement.query.max_steps, original.max_steps)
  assert_eq(
    check.trace,
    @lib.trace_packet(
      policy,
      original.packet,
      "filter",
      original.chain,
      max_steps=original.max_steps,
    ),
  )
}

///|
test "four expectations detect two, one and zero violations across A, B and C" {
  // examples/ai-order.v4, the intermediate edit in check_examples.py and
  // examples/compare/after.v4, in the order of examples/compare/packets.json.
  let a =
    #|# Simulated generated edit. The broad allow was placed before the exceptions.
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|-A INPUT -p tcp -m multiport --dports 22,443,6379 -j ACCEPT
    #|-A INPUT -p tcp -m tcp --dport 6379 -j DROP
    #|-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -j ACCEPT
    #|COMMIT
  let b = a.replace(old="22,443,6379", new="22,443")
  let c = a.replace(old="-m multiport --dports 22,443,6379", new="--dport 443")
  let requests = [
    demand(input_packet(6379), Exact(Drop)),
    demand(input_packet(443), Exact(Accept)),
    demand(input_packet(22), Exact(Drop)),
    demand(input_packet(22, source="192.0.2.10"), Exact(Accept)),
  ]
  let cases : Array[
    (String, Array[Status], Array[@lib.TraceVerdict?], Array[Int32]),
  ] = [
    (
      a,
      [Violated, Satisfied, Violated, Satisfied],
      [Some(Accept), Some(Accept), Some(Accept), Some(Accept)],
      [6, 6, 6, 6],
    ),
    (
      b,
      [Satisfied, Satisfied, Violated, Satisfied],
      [Some(Drop), Some(Accept), Some(Accept), Some(Accept)],
      [7, 6, 6, 6],
    ),
    (
      c,
      [Satisfied, Satisfied, Satisfied, Satisfied],
      [Some(Drop), Some(Accept), Some(Drop), Some(Accept)],
      [7, 6, 3, 8],
    ),
  ]
  for (source, statuses, verdicts, lines) in cases {
    let policy = @lib.parse_iptables_v4(source).policy
    let checks = verify(policy, requests)
    assert_eq(checks.map(check => check.status), statuses)
    assert_eq(checks.map(check => check.actual), verdicts)
    assert_eq(checks.map(check => check.trace.stop_span.unwrap().line), lines)
    for i, check in checks {
      assert_eq(check.table_index, Some(0))
      assert_replay(policy, requests[i], check)
    }
  }
}

///|
test "Docker FORWARD stops at unknown state with both interfaces and path intact" {
  // Keep the line numbers and the calls preceding line 12 of docker-bridges.v4.
  let rules =
    #|# Reduced and anonymized two-bridge lab. See examples/README.md for provenance.
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|:DOCKER-USER - [0:0]
    #|:LAB-ISOLATE - [0:0]
    #|:LAB-PEER - [0:0]
    #|:DOCKER - [0:0]
    #|-A FORWARD -j DOCKER-USER
    #|-A FORWARD -j LAB-ISOLATE
    #|-A FORWARD -o br-app -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|-A FORWARD -o br-app -j DOCKER
    #|-A FORWARD -i br-app ! -o br-app -j ACCEPT
    #|-A FORWARD -o br-db -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|-A FORWARD -o br-db -j DOCKER
    #|-A FORWARD -i br-db ! -o br-db -j ACCEPT
    #|-A DOCKER-USER -s 192.0.2.0/24 -o br-db -p tcp -m tcp --dport 5432 -j DROP
    #|-A DOCKER-USER -j RETURN
    #|-A LAB-ISOLATE -i br-app ! -o br-app -j LAB-PEER
    #|-A LAB-ISOLATE -i br-db ! -o br-db -j LAB-PEER
    #|-A LAB-ISOLATE -j RETURN
    #|-A LAB-PEER -o br-app -j DROP
    #|-A LAB-PEER -o br-db -j DROP
    #|-A LAB-PEER -j RETURN
    #|-A DOCKER -d 198.51.100.20/32 ! -i br-app -o br-app -p tcp -m tcp --dport 8080 -j ACCEPT
    #|COMMIT
  let policy = @lib.parse_iptables_v4(rules).policy
  let packet = input_packet(8080, in_iface="eth0", out_iface="br-app")
  for
    expected in [
      Expectation::NoAccept,
      Exact(Accept),
      Exact(Drop),
      Exact(Reject),
    ] {
    let request = demand(packet, expected, chain="FORWARD", max_steps=40)
    let check = verify(policy, [request])[0]
    assert_eq(check.status, Undecided)
    assert_eq(check.actual, None)
    assert_eq(check.trace.outcome, UncertainMatch)
    assert_eq(check.trace.stop_span.unwrap().line, 12)
    assert_eq(check.trace.steps.map(step => step.span.line), [
      10, 18, 19, 11, 20, 21, 22, 12,
    ])
    assert_eq(
      check.trace.steps.last().unwrap().event,
      Uncertain(Accept, [UnmodeledMatch(["conntrack", "--ctstate"])]),
    )
    assert_replay(policy, request, check)
  }
}

///|
test "valid requests with missing or unsupported paths remain undecided" {
  let request = demand(input_packet(22), NoAccept)
  let cases : Array[(String, @lib.TraceOutcome)] = [
    ("*nat\n:INPUT DROP\nCOMMIT", MissingTable),
    ("*filter\n:FORWARD ACCEPT\nCOMMIT", MissingEntryChain),
    ("-A INPUT -i eth0 -j DROP", UncertainMatch),
    (":INPUT DROP\n-A INPUT -j A\n:A -\n-A A -j A", Loop("A")),
    ("-A INPUT -j A", MissingTarget("A")),
    ("-A INPUT -j OUTPUT", InvalidTarget("OUTPUT")),
    ("-A INPUT -j MARK", UnmodeledTarget("MARK")),
  ]
  for (rules, reason) in cases {
    let policy = @lib.parse_iptables_v4(rules).policy
    let check = verify(policy, [request])[0]
    assert_eq(check.status, Undecided)
    assert_eq(check.actual, None)
    assert_eq(check.trace.outcome, reason)
    assert_eq(
      check.table_index,
      if reason == MissingTable {
        None
      } else {
        Some(0)
      },
    )
    assert_replay(policy, request, check)
  }
  let user_chain = @lib.parse_iptables_v4(":A -").policy
  let no_default = verify(user_chain, [
      demand(input_packet(22), Exact(Drop), chain="A"),
    ])[0]
  assert_eq(no_default.status, Undecided)
  assert_eq(no_default.trace.outcome, NoDefaultPolicy)
}

///|
test "duplicate filter tables preserve distinct incomplete reasons and original order" {
  let rules =
    #|*nat
    #|:INPUT ACCEPT
    #|COMMIT
    #|*filter
    #|:INPUT DROP
    #|COMMIT
    #|*filter
    #|:INPUT ACCEPT
  let policy = @lib.parse_iptables_v4(rules).policy
  let tables = policy.tables.copy()
  let requests = [demand(input_packet(443), NoAccept)]
  let first = verify(policy, requests, max_total_steps=0)[0]
  let second = verify(policy, requests, table_index=Some(2), max_total_steps=0)[0]
  assert_eq(first.table_index, Some(1))
  assert_eq(first.trace.outcome, IncompletePolicy(ParseErrors))
  assert_eq(first.trace.stop_span.unwrap().line, 4)
  assert_eq(second.table_index, Some(2))
  assert_eq(second.trace.outcome, IncompletePolicy(MissingCommit))
  assert_eq(second.trace.stop_span.unwrap().line, 7)
  for check in [first, second] {
    assert_eq(check.status, Undecided)
    assert_eq(check.actual, None)
  }
  for index in [-1, 0, 3] {
    assert_true(
      (Some(verify(policy, requests, table_index=Some(index))) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
  assert_eq(policy.tables, tables)
}

///|
test "IPv6 duplicates keep distinct expectations and per-packet budgets" {
  let policy = @lib.parse_iptables_v6(
      ":INPUT ACCEPT\n-A INPUT -p tcp -j DROP\n-A INPUT -p ipv6-icmp -j REJECT",
    ).policy
  let packet = @lib.Packet::new(
    @lib.IpAddr::parse("2001:db8::1").unwrap(),
    @lib.IpAddr::parse("2001:db8::2").unwrap(),
    Icmpv6,
    0,
    0,
  ).unwrap()
  let short = demand(packet, Exact(Reject), max_steps=1)
  let full = demand(packet, Exact(Reject), max_steps=2)
  let requests = [short, full, demand(packet, Exact(Accept)), full]
  let checks = verify(policy, requests, max_total_steps=7)
  assert_eq(checks.map(check => check.status), [
    Undecided,
    Satisfied,
    Violated,
    Satisfied,
  ])
  assert_eq(checks.map(check => check.actual), [
    None,
    Some(Reject),
    Some(Reject),
    Some(Reject),
  ])
  assert_eq(checks[0].trace.outcome, StepLimit)
  assert_eq(checks[0].trace.stop_span.unwrap().line, 3)
  for i, check in checks {
    assert_replay(policy, requests[i], check)
  }
  for budget in [-1, 0, 6] {
    assert_true(
      (Some(verify(policy, requests, max_total_steps=budget)) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
}

///|
test "bad requests return indexed input errors before consuming the trace budget" {
  let policy = @lib.parse_iptables_v4("*filter\n:INPUT ACCEPT\nCOMMIT").policy
  let packet = input_packet(22)
  let ok = demand(packet, NoAccept, max_steps=100000)
  let allowed = verify(policy, [ok])[0]
  assert_eq(allowed.status, Violated)
  assert_eq(allowed.actual, Some(Accept))
  assert_eq(allowed.trace.outcome, DefaultPolicy(Accept))
  assert_true((Some(verify(policy, [])) catch { Invalid(_) => None }) is None)
  let v6 = @lib.IpAddr::parse("2001:db8::1").unwrap()
  let icmp = @lib.Packet::new(packet.src_ip, packet.dst_ip, Icmp, 1, 0).unwrap()
  let icmp_dst = @lib.Packet::new(packet.src_ip, packet.dst_ip, Icmp, 0, 1).unwrap()
  for
    bad in [
      demand(packet, NoAccept, max_steps=0),
      demand(packet, NoAccept, max_steps=100001),
      demand(packet, NoAccept, chain=""),
      demand(packet, NoAccept, chain="BAD\nCHAIN"),
      demand(input_packet(22, in_iface="eth 0"), NoAccept),
      demand(input_packet(22, out_iface="a".repeat(129)), NoAccept),
      demand(@lib.Packet::new(v6, v6, Tcp, 42000, 22).unwrap(), NoAccept),
      demand(icmp, NoAccept),
      demand(icmp_dst, NoAccept),
    ] {
    let message = try {
      ignore(verify(policy, [ok, bad], max_total_steps=0))
      ""
    } catch {
      Invalid(reason) => reason
    }
    assert_true(message.has_prefix("requirements[1]:"))
  }
}
