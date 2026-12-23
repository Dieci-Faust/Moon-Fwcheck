///|
fn ssh_range(start : Int32, end : Int32) -> RangeRequirement {
  {
    region: {
      src: @lib.IpRange::parse_cidr("203.0.113.8/30").unwrap(),
      dst: @lib.IpRange::parse_cidr("198.51.100.20").unwrap(),
      sport: @lib.PortRange::single(42000).unwrap(),
      dport: @lib.PortRange::new(start, end).unwrap(),
    },
    proto: Tcp,
    chain: "INPUT",
    in_iface: None,
    out_iface: None,
    expected: Exact(Drop),
    max_steps: 10000,
  }
}

///|
fn odd_port_policy(
  chain : String,
  proto : String,
  selector~ : String = "",
  before~ : String = "",
) -> @lib.ParseResult raise {
  let rules = StringBuilder::StringBuilder()
  rules.write_string(
    "*filter\n:INPUT DROP\n:OUTPUT ACCEPT\n:UNUSED -\n\{before}",
  )
  for i in 0..<128 {
    rules.write_string(
      "-A \{chain} \{selector} -p \{proto} --dport \{2 * i + 1} -j DROP\n",
    )
  }
  rules.write_string("COMMIT\n")
  let parsed = @lib.parse_iptables_v4(rules.to_string())
  assert_true(parsed.diagnostics.is_empty())
  parsed
}

///|
test "UDP rules consume TCP trace steps but only split the UDP request" {
  let policy = odd_port_policy("INPUT", "udp").policy
  let request = ssh_range(0, 256)
  let checks = verify_ranges(policy, [request, { ..request, proto: Udp, }])
  let tcp = checks[0]
  assert_eq(tcp.proof(), Proven)
  assert_eq(tcp.regions.map(r => r.region), [request.region])
  guard tcp.regions[0].evidence is Traced(result) else { fail("no trace") }
  assert_eq(result.trace.steps.length(), 129)
  assert_eq(result.trace.outcome, DefaultPolicy(Drop))
  let udp = checks[1]
  assert_eq(udp.proof(), Unknown)
  assert_eq(udp.regions.length(), 257)
  assert_true(udp.regions[256].evidence is RegionLimit)
  assert_eq(udp.regions[256].region.dport.to_string(), "256")
}

///|
test "unreferenced chains cost no region budget" {
  let request = ssh_range(0, 256)
  let unused = verify_ranges(odd_port_policy("UNUSED", "tcp").policy, [request])[0]
  assert_eq(unused.proof(), Proven)
  assert_eq(unused.regions.map(r => r.region), [request.region])
}

///|
test "a mismatch on one fixed field removes all odd-port cuts but keeps 129 steps" {
  let request = {
    ..ssh_range(0, 256),
    in_iface: Some("eth1"),
    out_iface: Some("br0"),
  }
  for
    selector in [
      "-i eth0", "! -i eth+", "! -i +", "-o wan+", "! -o br0", "-s 10.0.0.0/8", "! -s 203.0.113.8/30",
      "-d 192.0.2.1", "! -d 198.51.100.20", "--sport 1:41999", "-m multiport ! --sports 1,42000",
    ] {
    let policy = odd_port_policy("INPUT", "tcp", selector~).policy
    let check = verify_ranges(policy, [request])[0]
    assert_eq(check.proof(), Proven)
    assert_eq(check.regions.map(p => p.region), [request.region])
    guard check.regions[0].evidence is Traced(result) else { fail(selector) }
    assert_eq(result.trace.steps.length(), 129)
    assert_eq(result.trace.outcome, DefaultPolicy(Drop))
    assert_replay(policy, result.requirement, result)
  }
}

///|
test "only feasible continuations can spend the region budget" {
  let request = ssh_range(0, 256)
  let cases : Array[(String, String, @lib.TraceOutcome)] = [
    ("INPUT", "-A INPUT -j DROP", RuleVerdict(Drop)),
    ("INPUT", "-A INPUT ! -s 10.0.0.0/8 -j RETURN", DefaultPolicy(Drop)),
    ("INPUT", "-A INPUT -g UNUSED", DefaultPolicy(Drop)),
    ("OUTPUT", "-A INPUT -j OUTPUT", InvalidTarget("OUTPUT")),
    ("UNUSED", "-A INPUT ! -i + -j UNUSED", DefaultPolicy(Drop)),
    ("UNUSED", "-A INPUT -i eth+ -j UNUSED", UncertainMatch),
    ("UNUSED", "-A INPUT -p tcp --dport 9999 -g UNUSED", DefaultPolicy(Drop)),
  ]
  for (chain, first, outcome) in cases {
    let policy = odd_port_policy(chain, "tcp", before=first + "\n").policy
    let check = verify_ranges(policy, [request])[0]
    assert_eq(check.regions.map(p => p.region), [request.region])
    guard check.regions[0].evidence is Traced(result) else { fail(first) }
    assert_eq(result.trace.outcome, outcome)
    assert_replay(policy, result.requirement, result)
  }
}

///|
test "missing interfaces keep uncertain cuts, while actual names use literal plus signs" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:SUB -
    #|-A INPUT -i eth0 -p tcp --dport 23 -j SUB
    #|-A INPUT ! -o wan+ -p tcp --dport 24 -j ACCEPT
    #|-A SUB -j ACCEPT
    #|COMMIT
  let parsed = @lib.parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let base = ssh_range(22, 24)
  let checks = verify_ranges(parsed.policy, [
    base,
    { ..base, in_iface: Some("eth+"), out_iface: Some("wan0"), },
    { ..base, in_iface: Some("eth0"), out_iface: Some("+"), },
  ])
  assert_eq(checks.map(c => c.proof()), [Unknown, Proven, Violated])
  assert_eq(checks.map(c => c.regions.length()), [3, 1, 3])
  assert_eq(checks[2].counterexample, Some(1))
  for i in 1..<3 {
    guard checks[0].regions[i].evidence is Traced(result) else {
      fail("missing trace")
    }
    assert_eq(result.trace.outcome, UncertainMatch)
    assert_eq(result.trace.stop_span.unwrap().line, i + 3)
  }
}

///|
test "ambiguous tuple fields retain the other selectors and the exact uncertain path" {
  let request = ssh_range(22, 24)
  // Typed callers can retain stale bounds alongside a flag in this mutable
  // array. The parser itself resets repeated selectors to wildcards.
  for
    (selector, flag) in [
      ("-p udp", "-p"),
      ("-p tcp -s 10.0.0.1", "--source"),
      ("-p tcp -d 10.0.0.1", "-d"),
      ("-p tcp --sport 1", "--source-ports"),
    ] {
    let rules = "*filter\n:INPUT DROP\n-A INPUT \{selector} --dport 23 -j ACCEPT\nCOMMIT"
    let parsed = @lib.parse_iptables_v4(rules)
    assert_true(parsed.diagnostics.is_empty())
    parsed.policy.tables[0].chains[0].rules[0].unmodeled_flags.push(flag)
    let check = verify_ranges(parsed.policy, [request])[0]
    assert_eq(check.proof(), Unknown)
    assert_eq(check.regions.map(r => r.region.dport.to_string()), [
      "22", "23", "24",
    ])
    for i, part in check.regions {
      guard part.evidence is Traced(result) else { fail(flag) }
      assert_eq(
        result.trace.outcome,
        if i == 1 {
          UncertainMatch
        } else {
          DefaultPolicy(Drop)
        },
      )
      assert_replay(parsed.policy, result.requirement, result)
    }
  }
}

///|
test "nondefault entry keeps negated, ambiguous and cyclic jump and goto paths" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:FORWARD DROP
    #|:FIRST -
    #|:SECOND -
    #|:UDP_ONLY -
    #|-A FORWARD -p udp -j UDP_ONLY
    #|-A UDP_ONLY -s 203.0.113.9 -j ACCEPT
    #|-A FORWARD ! -p udp -g FIRST
    #|-A FIRST -j SECOND
    #|-A SECOND -p tcp --protocol udp --dport 23 -j REJECT
    #|-A SECOND -p tcp --dport 24 -j ACCEPT
    #|-A SECOND -p tcp --dport 25 -j FIRST
    #|COMMIT
  let parsed = @lib.parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let base = ssh_range(22, 25)
  let request = { ..base, chain: "FORWARD", proto: Other(6), }
  let check = verify_ranges(parsed.policy, [request])[0]
  assert_eq(check.proof(), Violated)
  assert_eq(check.counterexample, Some(2))
  let outcomes = []
  for part in check.regions {
    guard part.evidence is Traced(result) else { fail("no trace") }
    outcomes.push(result.trace.outcome)
  }
  assert_eq(outcomes, [
    DefaultPolicy(Drop),
    UncertainMatch,
    RuleVerdict(Accept),
    Loop("FIRST"),
  ])
}

///|
test "a violation at the inclusive upper endpoint yields a replayable counterexample" {
  let rules = "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 23 -j ACCEPT\nCOMMIT"
  let policy = @lib.parse_iptables_v4(rules).policy
  let request = ssh_range(22, 23)
  let result = verify_ranges(policy, [request])[0]
  assert_eq(result.proof(), Violated)
  assert_eq(result.counterexample, Some(1))
  guard result.regions[1].evidence is Traced(witness) else {
    fail("no counterexample")
  }
  assert_eq(witness.status, Violated)
  assert_eq(witness.trace.packet.dst_port, 23)
  assert_eq(witness.trace.packet.src_ip.to_string(), "203.0.113.8")
  assert_eq(witness.trace.stop_span.unwrap().line, 3)
  assert_replay(policy, witness.requirement, witness)
}

///|
test "unmodeled input and exhausted budgets never erase a definite violation" {
  let policy = @lib.parse_iptables_v4(
      "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 22 -i eth0 -j ACCEPT\n-A INPUT -p tcp --dport 23 -j REJECT\nCOMMIT",
    ).policy
  let request = ssh_range(22, 24)
  let checks = verify_ranges(policy, [
    request,
    { ..request, expected: NoAccept, },
    { ..request, expected: NoAccept, in_iface: Some("eth1"), },
    { ..request, in_iface: Some("eth0"), },
  ])
  assert_eq(checks.map(c => c.proof()), [Violated, Unknown, Proven, Violated])
  assert_eq(checks.map(c => c.counterexample), [Some(1), None, None, Some(0)])
  guard checks[0].regions[0].evidence is Traced(missing) else {
    fail("missing interface")
  }
  assert_eq(missing.trace.outcome, UncertainMatch)
  let short = verify_ranges(policy, [request], max_regions=1)[0]
  assert_eq(short.proof(), Unknown)
  assert_true(short.regions[1].evidence is RegionLimit)
  assert_eq(short.regions[1].region.dport.to_string(), "23:24")
  let partial = verify_ranges(policy, [request], max_regions=2)[0]
  assert_eq(partial.proof(), Violated)
  assert_true(partial.regions[2].evidence is RegionLimit)
  let limited = verify_ranges(policy, [request, request], max_total_steps=3)
  assert_eq(limited.map(c => c.proof()), [Violated, Unknown])
  assert_true(limited[0].regions[2].evidence is StepBudget)
  assert_true(limited[1].regions[0].evidence is StepBudget)
  let clipped = verify_ranges(policy, [request], max_total_steps=2)[0]
  assert_eq(clipped.proof(), Unknown)
  assert_true(clipped.regions[1].evidence is StepBudget)
  let per_packet = verify_ranges(policy, [{ ..request, max_steps: 1, }])[0]
  assert_eq(per_packet.proof(), Unknown)
  guard per_packet.regions[1].evidence is Traced(stopped) else {
    fail("missing step limit")
  }
  assert_eq(stopped.trace.outcome, StepLimit)
}

///|
test "the shared step budget follows request order and preserves an earlier witness" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -p tcp --dport 24 -j DROP
    #|COMMIT
  let policy = @lib.parse_iptables_v4(rules).policy
  let ssh = ssh_range(22, 22)
  let wide = ssh_range(23, 24)
  // Port 23 takes three steps and 24 takes two. SSH needs one more.
  let last = verify_ranges(policy, [wide, ssh], max_total_steps=5)
  assert_eq(last.map(c => c.proof()), [Proven, Unknown])
  assert_true(last[1].regions[0].evidence is StepBudget)
  let first = verify_ranges(policy, [ssh, wide], max_total_steps=5)
  assert_eq(first.map(c => c.proof()), [Violated, Unknown])
  assert_eq(first[0].counterexample, Some(0))
  assert_true(first[1].regions[1].evidence is StepBudget)
}

///|
test "IPv6 negated address and multiport return preserve coverage in child chains" {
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
  let parsed = @lib.parse_iptables_v6(rules)
  assert_true(parsed.diagnostics.is_empty())
  let base = ssh_range(22, 24)
  let request = {
    ..base,
    region: {
      ..base.region,
      src: @lib.IpRange::parse_cidr("2001:db8::/126").unwrap(),
      dst: @lib.IpRange::parse_cidr("2001:db8:1::/64").unwrap(),
    },
  }
  let check = verify_ranges(parsed.policy, [request])[0]
  assert_eq(check.proof(), Violated)
  let mut n = 0
  for part in check.regions {
    guard part.evidence is Traced(evidence) else { fail("missing trace") }
    assert_replay(parsed.policy, evidence.requirement, evidence)
    if evidence.status == Violated {
      n += 1
      assert_eq(
        part.region.src,
        @lib.IpRange::parse_cidr("2001:db8::3").unwrap(),
      )
      assert_eq(part.region.dport.to_string(), "23")
      assert_eq(evidence.trace.steps.map(s => s.span.line), [4, 6, 7, 5])
    }
  }
  assert_eq(n, 1)
}

///|
test "range report preserves the whole remainder and counterexample at the step budget" {
  let parsed = @lib.parse_iptables_v4(
    "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT",
  )
  let request = ssh_range(22, 23)
  let second = { ..request, chain: "FORWARD", in_iface: Some("br0"), }
  fn render(max_bytes : Int32) -> Report raise VerifyError {
    evaluate_ranges(
      parsed,
      [request, second],
      source_uri="月.v4",
      table_index=None,
      max_total_steps=2,
      max_bytes~,
    )
  }
  let result = render(100000)
  assert_true(result.violated && result.undecided)
  let json = @json.parse(result.text, reject_duplicate_keys=true)
  guard json
    is {
      "summary": { "proven": 0, "violated": 1, "unknown": 1, .. },
      "checks": [
        {
          "status": "VIOLATED",
          "counterexample": 0,
          "regions": [
            {
              "dport": [22, 22],
              "status": "violated",
              "actual": "ACCEPT",
              "trace": { "stopSpan": { "line": 3, .. }, .. },
              ..
            },
            {
              "dport": [23, 23],
              "status": "undecided",
              "reason": "stepBudget",
              "trace": Null,
              ..
            },
          ],
          ..
        },
        {
          "status": "UNKNOWN",
          "counterexample": Null,
          "context": { "inIface": "br0", "chain": "FORWARD", .. },
          "regions": [
            {
              "src": ["203.0.113.8", "203.0.113.11"],
              "dport": [22, 23],
              "actual": Null,
              "trace": Null,
              "reason": "stepBudget",
              ..
            },
          ],
          ..
        },
      ],
      ..
    } else {
    fail("lost range or counterexample at total step limit")
  }
  let bytes = @utf8.encode(result.text).length()
  assert_eq(render(bytes).text, result.text)
  assert_true((Some(render(bytes - 1)) catch { Invalid(_) => None }) is None)
}

///|
test "missing or incomplete filter tables cannot prove a range" {
  let request = ssh_range(22, 23)
  let absent = @lib.parse_iptables_v4("*nat\n:INPUT ACCEPT\nCOMMIT")
  let report = evaluate_ranges(
    absent,
    [request],
    source_uri="table.v4",
    table_index=None,
    max_total_steps=42,
    max_bytes=10000,
  )
  assert_true(report.undecided && !report.violated)
  assert_true(
    @json.parse(report.text)
    is {
      "tableIndex": Null,
      "checks": [
        {
          "status": "UNKNOWN",
          "counterexample": Null,
          "regions": [
            {
              "dport": [22, 23],
              "status": "undecided",
              "trace": { "outcome": { "kind": "missingTable", .. }, .. },
              ..
            },
          ],
          ..
        },
      ],
      ..
    },
  )
  let policy = @lib.parse_iptables_v4(
      "*filter\n:INPUT DROP\nCOMMIT\n*filter\n:INPUT ACCEPT",
    ).policy
  let result = verify_ranges(policy, [request], table_index=Some(1))[0]
  assert_eq(result.proof(), Unknown)
  assert_eq(result.table_index, Some(1))
  guard result.regions[0].evidence is Traced(check) else {
    fail("missing selected trace")
  }
  assert_eq(check.trace.outcome, IncompletePolicy(MissingCommit))
  assert_eq(check.trace.stop_span.unwrap().line, 4)
}

///|
test "bad range requests fail before tracing, including when the budget is zero" {
  let req = ssh_range(0, 22)
  let policy = @lib.parse_iptables_v4("*filter\n:INPUT DROP\nCOMMIT").policy
  for
    bad in [
      { ..req, proto: Any, },
      {
        ..req,
        proto: Icmp,
        region: { ..req.region, sport: @lib.PortRange::single(0).unwrap(), },
      },
      {
        ..req,
        proto: Icmp,
        region: {
          ..req.region,
          sport: @lib.PortRange::new(0, 22).unwrap(),
          dport: @lib.PortRange::single(0).unwrap(),
        },
      },
      { ..req, region: { ..req.region, dst: @lib.IpRange::any_v6(), }, },
      { ..req, max_steps: 0, },
    ] {
    let message = try {
      ignore(verify_ranges(policy, [req, bad], max_total_steps=0))
      ""
    } catch {
      Invalid(reason) => reason
    }
    assert_true(message.has_prefix("requirements[1]:"))
  }
  assert_true(
    (Some(verify_ranges(policy, [])) catch { Invalid(_) => None }) is None,
  )
  assert_true(
    (Some(verify_ranges(policy, [req], max_total_steps=-1)) catch {
      Invalid(_) => None
    })
    is None,
  )
  assert_true(
    (Some(verify_ranges(policy, [req], max_regions=-1)) catch {
      Invalid(_) => None
    })
    is None,
  )
  assert_true(
    (Some(verify_ranges(policy, [req], table_index=Some(-1))) catch {
      Invalid(_) => None
    })
    is None,
  )
}
