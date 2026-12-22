///|
test "only positive empty prefixes are exact for chain occlusion" {
  for gate in ["-i +", "-o +", "-i + -o +", "! -i +", "! -o +", "-i eth+"] {
    let parsed = parse_iptables_v4(
      "*filter\n:INPUT DROP\n-A INPUT \{gate} -p tcp --dport 22 -j DROP\n" +
      "-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
    )
    assert_eq(parsed.diagnostics, [])
    let rule = parsed.policy.tables[0].chains[0].rules[0]
    let exact = !gate.has_prefix("!") && gate != "-i eth+"
    assert_eq(rule.is_exact_match_space(), exact)
    let diags = analyze_policy(parsed.policy)
    if exact {
      assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
        ("FW001", 4, Some(3)),
      ])
    } else {
      assert_eq(diags.map(d => d.code), [
        if gate == "-i eth+" {
          "FW008"
        } else {
          "FW007"
        },
      ])
    }
  }
}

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
      ("INPUT", "-o +", true),
      ("FORWARD", "! -o +", false),
      ("INPUT", "! -o +", false),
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
  for (hook, gate) in [("INPUT", "! -o +"), ("FORWARD", "! -o +")] {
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
test "nested wildcard DROP is unconditional in either entry order" {
  for (first, second) in [("INPUT", "FORWARD"), ("FORWARD", "INPUT")] {
    for gate in ["-o +", "! -o +"] {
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
      if gate == "-o +" {
        assert_eq(diags, [])
      } else {
        assert_eq(diags.map(d => (d.code, d.chain, d.line)), [
          ("FW007", first, 7),
          ("FW007", second, 9),
        ])
      }
    }
  }
}

///|
test "wildcard summaries are reusable across entry hooks for identical inputs" {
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
    let budget = new_flow_eval_budget(4)
    // Warm D first. Both C and D should be shared across the two hooks.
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
      if port == 22 {
        assert_eq(result.accepted.exact.boxes.length(), 1)
        assert_true(result.accepted.exact.boxes[0].box == all)
        assert_true(result.returned.exact.boxes.is_empty())
      } else {
        assert_true(result.accepted.exact.boxes.is_empty())
        assert_true(result.returned.exact.boxes == [all])
      }
    }
    // Two targets per port. One hit inside C and four repeated calls to C.
    assert_eq(budget.memo.length(), 4)
    assert_eq(budget.steps_used, 4)
    assert_eq(budget.cache_hits, 5)
    assert_false(budget.budget_exhausted)
  }
}

///|
test "bare wildcards on call edges do not widen named interface constraints" {
  for call in ["-j", "-g"] {
    for gate in ["-o +", "! -o +", "-i +", "! -i +"] {
      let parsed = parse_iptables_v6(
        "*filter\n:INPUT DROP\n:C -\n-A INPUT \{gate} \{call} C\n" +
        "-A C -i eth+ -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
      )
      assert_eq(parsed.diagnostics, [])
      let packet = Packet::new(
        IpAddr::parse("2001:db8::1").unwrap(),
        IpAddr::parse("2001:db8::2").unwrap(),
        Tcp,
        12345,
        22,
      ).unwrap()
      let diags = analyze_policy(parsed.policy)
      let trace = trace_packet(parsed.policy, packet, "filter", "INPUT")
      if gate.has_prefix("!") {
        assert_eq(trace.outcome, DefaultPolicy(Drop))
        assert_eq(diags, [])
      } else {
        assert_eq(trace.outcome, UncertainMatch)
        assert_eq(trace.stop_chain, "C")
        assert_eq(diags.map(d => (d.code, d.chain, d.line)), [("FW008", "C", 5)])
        assert_true(diags[0].message.contains("-i eth+"))
        assert_false(diags[0].message.contains(gate))
      }
    }
  }
}
