///|
let m162_peer = "2001:db8:2::20"

///|
fn m162_axis_case(
  source : Bool,
  network : String,
  allowed : String,
  proto : String,
  port : Int32,
) -> (ComparisonQuery, String) raise {
  let (flag, src, dst) = if source {
    ("-s", network, m162_peer)
  } else {
    ("-d", m162_peer, network)
  }
  let rules =
    $|*filter
    $|:INPUT DROP
    $|-A INPUT \{flag} \{allowed} -p \{proto} --dport \{port} -j ACCEPT
    $|COMMIT
  let raw =
    $|{"src":"\{src}","dst":"\{dst}","proto":"\{proto}","sport":42000,"dport":\{port},"maxRegions":2,"maxTotalSteps":5,"maxSteps":2}
  (parse_comparison_query(raw, ipv6=true), rules)
}

///|
fn m162_run(q : ComparisonQuery, rules : String) -> ComparisonReport raise {
  guard q.compare_bytes(
      @utf8.encode(empty_input),
      @utf8.encode(rules),
      left_uri="a",
      right_uri="b",
    )
    is Ok(report) else {
    fail("expected valid IPv6 policies")
  }
  assert_eq(report.region, q.region)
  assert_eq(report.proto, q.proto)
  report
}

///|
// The fixture supplies the endpoints and port. Replay each side from its
// original text and check evaluate_packet at the same point.
fn m162_replay(
  q : ComparisonQuery,
  rules : String,
  cell : ComparisonCell,
  first : String,
  last : String,
  port : Int32,
  outcome : @lib.TraceOutcome,
  lines : Array[Int32],
  source~ : Bool = true,
) -> Unit raise {
  let start = @lib.Ipv6Addr::parse(first).unwrap()
  let end = @lib.Ipv6Addr::parse(last).unwrap()
  let peer = @lib.Ipv6Addr::parse(m162_peer).unwrap()
  let axis : @lib.IpRange = V6(@lib.Ipv6Range::new(start, end).unwrap())
  let fixed : @lib.IpRange = V6(@lib.Ipv6Range::new(peer, peer).unwrap())
  assert_eq(cell.region, {
    src: if source {
      axis
    } else {
      fixed
    },
    dst: if source {
      fixed
    } else {
      axis
    },
    sport: @lib.PortRange::single(42000).unwrap(),
    dport: @lib.PortRange::single(port).unwrap(),
  })
  let packet = @lib.Packet::new(
    V6(if source { start } else { peer }),
    V6(if source { peer } else { start }),
    q.proto,
    42000,
    port,
  ).unwrap()
  guard q.preflight(
      @utf8.encode(empty_input),
      @utf8.encode(rules),
      left_uri="a",
      right_uri="b",
    )
    is Ready(pair) &&
    cell.evidence is Both(left, right) else {
    fail("expected two complete IPv6 traces")
  }
  assert_true(pair.left.multi is None)
  assert_eq(pair.right.multi is Some(_), rules.contains(":SUB"))
  assert_eq(left.outcome, DefaultPolicy(Drop))
  assert_eq(left.stop_span, Some(m14_span(2)))
  assert_eq(right.outcome, outcome)
  assert_eq(right.steps.map(s => s.span.line), lines)
  assert_eq(right.stop_span, Some(m14_span(lines.last().unwrap())))
  assert_eq((cell.left_steps, cell.right_steps), (1, lines.length()))
  for
    (side, text, recorded) in [(Left, empty_input, left), (Right, rules, right)] {
    let parsed = @lib.parse_iptables_v6(text)
    assert_true(parsed.diagnostics.is_empty())
    let fresh = @lib.trace_packet(
      parsed.policy,
      packet,
      "filter",
      "INPUT",
      max_steps=q.max_steps,
    )
    assert_eq(recorded, fresh)
    let decision = pair.evaluate_packet(side, packet)
    assert_eq(decision.outcome, fresh.outcome)
    assert_eq(decision.steps, fresh.steps.length())
    assert_eq(decision.origin.chain, fresh.stop_chain)
    assert_eq(Some(decision.stop_span), fresh.stop_span)
  }
}

///|
test "M16.2.2 IPv6 TCP crosses the /64 boundary on either address axis" {
  for source in [true, false] {
    let (q, rules) = m162_axis_case(
      source, "2001:db8::/63", "2001:db8::/64", "tcp", 22,
    )
    assert_eq(q.proto, Tcp)
    let report = m162_run(q, rules)
    assert_eq((report.cells.length(), report.steps_used), (2, 5))
    assert_eq(report.verdict, Different(0))
    m162_replay(
      q,
      rules,
      report.cells[0],
      "2001:db8::",
      "2001:db8::ffff:ffff:ffff:ffff",
      22,
      RuleVerdict(Accept),
      [3],
      source~,
    )
    m162_replay(
      q,
      rules,
      report.cells[1],
      "2001:db8:0:1::",
      "2001:db8:0:1:ffff:ffff:ffff:ffff",
      22,
      DefaultPolicy(Drop),
      [3, 2],
      source~,
    )
  }
}

///|
test "M16.2.2 IPv6 UDP needs the final address and fifth step on either axis" {
  let top = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
  for source in [true, false] {
    let (q, rules) = m162_axis_case(source, "::/0", top + "/128", "udp", 53)
    assert_eq(q.proto, Udp)
    let full = m162_run(q, rules)
    assert_eq((full.cells.length(), full.steps_used), (2, 5))
    assert_eq(full.verdict, Different(1))
    m162_replay(
      q,
      rules,
      full.cells[0],
      "::",
      "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
      53,
      DefaultPolicy(Drop),
      [3, 2],
      source~,
    )
    m162_replay(
      q,
      rules,
      full.cells[1],
      top,
      top,
      53,
      RuleVerdict(Accept),
      [3],
      source~,
    )
    let short = m162_run({ ..q, max_total_steps: 4, }, rules)
    assert_eq((short.verdict, short.steps_used), (Unknown, 4))
    assert_eq(short.cells[1].region, full.cells[1].region)
    assert_true(short.cells[1].evidence is StepBudget(Right, None))
    let limited = m162_run({ ..q, max_regions: 1, }, rules)
    assert_eq((limited.verdict, limited.steps_used), (Unknown, 3))
    assert_eq(limited.cells[1].region, full.cells[1].region)
    assert_true(limited.cells[1].evidence is RegionLimit)
  }
}

///|
test "M16.2.2 IPv6 child exclusions return to the caller at step 19" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:SUB -
    #|-A INPUT -j SUB
    #|-A INPUT -j ACCEPT
    #|-A SUB ! -s 2001:db8::3/128 -j DROP
    #|-A SUB -p tcp -m multiport ! --dports 22,24 -j RETURN
    #|-A SUB -j DROP
    #|COMMIT
  let raw =
    #|{"src":"2001:db8::/126","dst":"2001:db8:2::20","proto":"tcp","sport":42000,"dport":[22,24],"maxSteps":4,"maxTotalSteps":24}
  let q = parse_comparison_query(raw, ipv6=true)
  assert_eq(q.proto, Tcp)
  let full = m162_run(q, rules)
  assert_eq((full.cells.length(), full.steps_used), (6, 24))
  assert_eq(full.verdict, Different(4))
  let host = "2001:db8::3"
  for i in 0..<3 {
    let port = 22 + i
    m162_replay(
      q,
      rules,
      full.cells[i],
      "2001:db8::",
      "2001:db8::2",
      port,
      RuleVerdict(Drop),
      [4, 6],
    )
    let allow = port == 23
    m162_replay(
      q,
      rules,
      full.cells[i + 3],
      host,
      host,
      port,
      if allow {
        RuleVerdict(Accept)
      } else {
        RuleVerdict(Drop)
      },
      [4, 6, 7, if allow { 5 } else { 8 }],
    )
  }
  // Three pairs cost three steps apiece. Each of the last three costs five.
  for fuel in [18, 19] {
    let limited = { ..q, max_total_steps: fuel, }
    let short = m162_run(limited, rules)
    assert_eq(short.steps_used, fuel)
    assert_true(short.cells[5].evidence is StepBudget(Left, None))
    if fuel == 18 {
      assert_eq(short.verdict, Unknown)
      guard short.cells[4].evidence is StepBudget(Right, Some(pending)) else {
        fail("missing pending INPUT verdict")
      }
      assert_eq(pending, m14_span(5))
    } else {
      assert_eq(short.verdict, Different(4))
      m162_replay(
        limited,
        rules,
        short.cells[4],
        host,
        host,
        23,
        RuleVerdict(Accept),
        [4, 6, 7, 5],
      )
    }
  }
}

///|
test "M16.2.2 a fixed IPv6 interface can skip the first terminal rule" {
  let a = @utf8.encode(empty_input)
  let b = @utf8.encode(
    m11_text("-A INPUT -i eth0 -j DROP\n-A INPUT -p udp --dport 53 -j ACCEPT"),
  )
  for name in ["eth0", "eth1"] {
    guard prepare_comparison(
        a,
        b,
        left_uri="a",
        right_uri="b",
        src="2001:db8::1",
        dst=m162_peer,
        sport=(42000, 42000),
        dport=(52, 53),
        max_regions=2,
        max_total_steps=7,
        proto=Udp,
        ipv6=true,
        in_iface=name,
      )
      is Ready(pair) &&
      compare_policies(
        a,
        b,
        left_uri="a",
        right_uri="b",
        src="2001:db8::1",
        dst=m162_peer,
        sport=(42000, 42000),
        dport=(52, 53),
        max_regions=2,
        max_total_steps=7,
        proto=Udp,
        ipv6=true,
        in_iface=name,
      )
      is Ok(report) else {
      fail("expected IPv6 policies with a fixed inbound interface")
    }
    let packet = @lib.Packet::new(
      @lib.IpAddr::parse("2001:db8::1").unwrap(),
      @lib.IpAddr::parse(m162_peer).unwrap(),
      Udp,
      42000,
      53,
      in_iface=name,
    ).unwrap()
    let right = pair.evaluate_packet(Right, packet)
    assert_eq(report.in_iface, Some(name))
    if name == "eth0" {
      assert_eq((right.outcome, right.stop_span.line), (RuleVerdict(Drop), 5))
      assert_eq((report.verdict, report.steps_used), (Equivalent, 2))
    } else {
      assert_eq((right.outcome, right.stop_span.line), (RuleVerdict(Accept), 6))
      assert_eq((report.verdict, report.steps_used), (Different(1), 7))
      guard report.cells[1].evidence is Both(l, r) else {
        fail("missing IPv6 interface witness")
      }
      assert_eq((l.packet, r.packet), (packet, packet))
    }
  }
}
