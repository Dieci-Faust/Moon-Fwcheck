///|
test "output wildcard verdicts agree inline and behind either kind of call" {
  let packet = Packet::new(
    IpAddr::parse("203.0.113.1").unwrap(),
    IpAddr::parse("198.51.100.1").unwrap(),
    Tcp,
    12345,
    22,
  ).unwrap()
  for
    (hook, gate, allowed) in [
      ("INPUT", "-o +", false),
      ("FORWARD", "! -o +", false),
      ("INPUT", "! -o +", true),
      ("FORWARD", "-o +", true),
    ] {
    for action in ["", "-j", "-g"] {
      let (call, target) = if action == "" {
        ("", hook)
      } else {
        (":C -\n-A \{hook} \{action} C\n", "C")
      }
      let parsed = parse_iptables_v4(
        "*filter\n:\{hook} DROP\n\{call}-A \{target} \{gate} -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
      )
      assert_eq(parsed.diagnostics, [])
      let diags = analyze_policy(parsed.policy)
      let trace = trace_packet(parsed.policy, packet, "filter", hook)
      if allowed {
        assert_true(trace.outcome is RuleVerdict(Accept))
        assert_eq(diags.map(d => (d.code, d.severity, d.chain)), [
          ("FW007", Warning, target),
        ])
      } else {
        assert_true(trace.outcome is DefaultPolicy(Drop))
        assert_eq(diags, [])
      }
    }
  }
}

///|
test "an impossible child DROP leaves the subsequent ACCEPT unconditional" {
  for (hook, gate) in [("INPUT", "-o +"), ("FORWARD", "! -o +")] {
    let drop = "\{gate} -p tcp --dport 22 -j DROP\n"
    let accept = "-p tcp --dport 22 -j ACCEPT\n"
    // Exercise the entry's prefix, a child prefix evaluated independently,
    // and propagation of an inbound context through an intermediate chain.
    for
      (body, source_chain) in [
        ("-A \{hook} \{drop}-A \{hook} \{accept}", hook),
        (":C -\n-A \{hook} -j C\n-A C \{drop}-A \{hook} \{accept}", hook),
        (":C -\n-A \{hook} -j C\n-A C \{drop}-A C \{accept}", "C"),
        (
          ":C -\n:D -\n-A \{hook} -j C\n-A C \{drop}-A C -g D\n-A D \{accept}",
          "D",
        ),
      ] {
      let parsed = parse_iptables_v4("*filter\n:\{hook} DROP\n\{body}COMMIT\n")
      assert_eq(parsed.diagnostics, [])
      let diags = analyze_policy(parsed.policy)
      assert_eq(diags.map(d => (d.code, d.severity, d.chain)), [
        ("FW007", Warning, source_chain),
      ])
      assert_true(diags[0].message.contains("[22/SSH]"))
    }
  }
}

///|
test "shared nested calls apply the original hook in either entry order" {
  for (first, second) in [("INPUT", "FORWARD"), ("FORWARD", "INPUT")] {
    for (gate, open_hook) in [("-o +", "INPUT"), ("! -o +", "FORWARD")] {
      let rules =
        $|*filter
        $|:\{first} DROP
        $|:\{second} DROP
        $|:C -
        $|:D -
        $|-A \{first} -j C
        $|-A \{first} -p tcp --dport 22 -j ACCEPT
        $|-A \{second} -j C
        $|-A \{second} -p tcp --dport 22 -j ACCEPT
        $|-A C -g D
        $|-A D \{gate} -p tcp --dport 22 -j DROP
        $|COMMIT
      let parsed = parse_iptables_v4(rules)
      assert_eq(parsed.diagnostics, [])
      let diags = analyze_policy(parsed.policy)
      let line = if open_hook == first { 7 } else { 9 }
      assert_eq(diags.map(d => (d.code, d.chain, d.line)), [
        ("FW007", open_hook, line),
      ])
    }
  }
}

///|
test "cached children bind their parents only on hook-dependent channels" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:FORWARD DROP
    #|:C -
    #|:D -
    #|-A INPUT -j C
    #|-A FORWARD -j C
    #|-A C -g D
    #|-A D -o + -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.tables[0]
  let all : ProbeBox = {
    src_ip: IpRange::any_v4(),
    dst_ip: IpRange::any_v4(),
    src_port: PortSet::any(),
    ifaces: [],
  }
  for (first, second) in [("INPUT", "FORWARD"), ("FORWARD", "INPUT")] {
    let budget = new_flow_eval_budget(6)
    // Warm D first. Its cache hit must still scope C's summary to this hook.
    for
      (hook, target, port) in [
        (first, "D", 22),
        (first, "C", 22),
        (second, "C", 22),
        (first, "C", 22),
        (second, "C", 22),
        (first, "C", 443),
        (second, "C", 443),
      ] {
      let result = eval_named_chain_for_flow(
        Some(table),
        target,
        [all],
        Tcp,
        port,
        [hook],
        table.chains[0].rules[0].span,
        budget,
      )
      assert_false(result.aborted_by_budget)
      if hook == "FORWARD" && port == 22 {
        assert_eq(result.accepted.exact.boxes.length(), 1)
        assert_true(result.accepted.exact.boxes[0].box == all)
        assert_true(result.returned.exact.boxes.is_empty())
      } else {
        assert_true(result.accepted.exact.boxes.is_empty())
        assert_true(result.returned.exact.boxes == [all])
      }
    }
    // Four summaries for SSH, two shared between both hooks for HTTPS.
    assert_eq(budget.memo.length(), 6)
    assert_eq(budget.steps_used, 6)
    assert_eq(budget.cache_hits, 4)
    assert_false(budget.budget_exhausted)
  }
}
