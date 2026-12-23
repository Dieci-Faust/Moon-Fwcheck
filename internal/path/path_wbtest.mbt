///|
let ingress_rules : String =
  #|*nat
  #|:PREROUTING ACCEPT [0:0]
  #|-A PREROUTING -i eth0 -d 198.51.100.9 -p tcp --dport 443 -j DNAT --to-destination 198.51.100.20:8080
  #|COMMIT
  #|*filter
  #|:INPUT DROP [0:0]
  #|:FORWARD DROP [0:0]
  #|-A INPUT -i eth0 -p tcp -d 198.51.100.9 --dport 22 -j ACCEPT
  #|-A FORWARD -i eth0 -o br-app -p tcp -d 198.51.100.20 --dport 8080 -j ACCEPT
  #|COMMIT

///|
let forward_query : String =
  #|{"firstPacketOfNewConnection":true,"packet":{"src":"203.0.113.9","sport":42000,"dst":"198.51.100.9","dport":443,"proto":"tcp","inIface":"eth0"},"route":{"kind":"forward","dst":"198.51.100.20","outIface":"br-app"},"maxSteps":2}

///|
let local_query : String =
  #|{"firstPacketOfNewConnection":true,"packet":{"src":"203.0.113.9","sport":42000,"dst":"198.51.100.9","dport":22,"proto":"tcp","inIface":"eth0"},"route":{"kind":"local","dst":"198.51.100.9"},"maxSteps":3}

///|
fn run_path(rules : String, query : String) -> Json raise {
  let report = evaluate(
    rules,
    @lib.parse_iptables_v4(rules),
    query,
    source_uri="月.v4",
    max_bytes=16777216,
  )
  @json.parse(report.text, reject_duplicate_keys=true)
}

///|
test "forwarding uses both rewritten fields and selects FORWARD" {
  let json = run_path(ingress_rules, forward_query)
  guard json is { "nat": nat, "filter": filter, "routing": routing, .. } else {
    fail("missing stages")
  }
  assert_true(
    nat
    is {
      "result": "dnat",
      "tableIndex": 0,
      "stepsRemaining": 1,
      "steps": [
        { "span": { "line": 3, .. }, "event": { "kind": "uncertain", .. }, .. },
      ],
      ..
    },
  )
  guard nat is { "rewrite": rewrite, .. } else { fail("missing rewrite") }
  assert_true(
    rewrite
    is {
      "chain": "PREROUTING",
      "span": { "line": 3, .. },
      "before": {
        "destinationIp": "198.51.100.9",
        "destinationPort": 443,
        "outIface": Null,
        ..
      },
      ..
    },
  )
  assert_true(
    rewrite
    is {
      "after": {
        "destinationIp": "198.51.100.20",
        "destinationPort": 8080,
        "outIface": Null,
        ..
      },
      ..
    },
    msg="expected DNAT to 198.51.100.20:8080",
  )
  assert_true(
    routing is { "dst": "198.51.100.20", "entryChain": "FORWARD", .. },
    msg="expected a route to FORWARD",
  )
  assert_true(filter is { "tableIndex": 1, "entryChain": "FORWARD", .. })
  assert_true(
    filter
    is {
      "packet": {
        "protocol": "tcp",
        "sourceIp": "203.0.113.9",
        "sourcePort": 42000,
        "destinationIp": "198.51.100.20",
        "destinationPort": 8080,
        "inIface": "eth0",
        "outIface": "br-app",
        ..
      },
      ..
    },
  )
  assert_true(
    filter
    is {
      "steps": [
        { "event": { "kind": "matched", .. }, "span": { "line": 9, .. }, .. },
      ],
      ..
    },
  )
  assert_true(
    json
    is {
      "stepsUsed": 2,
      "stepsRemaining": 0,
      "verdict": "ACCEPT",
      "stop": {
        "stage": "filter",
        "reason": "ruleVerdict",
        "span": { "line": 9, .. },
        ..
      },
      ..
    },
  )
}

///|
test "local delivery continues past NAT default ACCEPT" {
  let json = run_path(ingress_rules, local_query)
  assert_true(
    json
    is {
      "stepsUsed": 3,
      "verdict": "ACCEPT",
      "filter": {
        "entryChain": "INPUT",
        "packet": { "outIface": Null, .. },
        ..
      },
      "stop": { "stage": "filter", "span": { "line": 8, .. }, .. },
      ..
    },
    msg="expected INPUT to decide after NAT ACCEPT",
  )
  assert_true(
    json
    is {
      "nat": {
        "result": "unchanged",
        "rewrite": Null,
        "stepsRemaining": 1,
        "steps": [
          { "span": { "line": 3, .. }, "event": { "kind": "skipped", .. }, .. },
          {
            "span": { "line": 2, .. },
            "event": { "kind": "endOfChain", .. },
            ..
          },
        ],
        ..
      },
      ..
    },
  )
}

///|
test "no new budget is granted at the filter entrance" {
  for (query, limit, line) in [(forward_query, 1, 9), (local_query, 2, 8)] {
    let shortened = query.replace(old="\{limit + 1}}", new="\{limit}}")
    let path = run_path(ingress_rules, shortened)
    assert_true(
      path
      is {
        "verdict": Null,
        "stepsRemaining": 0,
        "nat": { "stepsRemaining": 0, .. },
        "filter": { "steps": [], "outcome": { "kind": "stepLimit", .. }, .. },
        "stop": { "stage": "filter", "reason": "stepLimit", .. },
        ..
      },
      msg="expected zero remaining steps at filter entry",
    )
    guard path is { "stop": { "span": { "line": actual, .. }, .. }, .. } else {
      fail("missing next rule")
    }
    assert_eq(actual, @json.to_json(line))
  }
}

///|
test "unknown output interface never implies acceptance" {
  let query = forward_query.replace(old=",\"outIface\":\"br-app\"", new="")
  assert_true(
    run_path(ingress_rules, query)
    is {
      "verdict": Null,
      "stop": {
        "stage": "filter",
        "reason": "uncertainMatch",
        "span": { "line": 9, .. },
        ..
      },
      "filter": {
        "steps": [
          {
            "event": {
              "reasons": [{ "kind": "missingOutputInterface", .. }],
              ..
            },
            ..
          },
        ],
        ..
      },
      ..
    },
    msg="expected an unknown verdict for a missing interface",
  )
}

///|
test "route is checked after DNAT even with no steps left" {
  let query = forward_query.replace(old=":2}", new=":1}")
  let stale = query.replace(old="100.20", new="100.9")
  assert_true(
    run_path(ingress_rules, stale)
    is {
      "verdict": Null,
      "stepsUsed": 1,
      "filter": Null,
      "routing": { "entryChain": Null, "dst": "198.51.100.20", .. },
      "stop": { "stage": "routing", "reason": "routeDestinationMismatch", .. },
      ..
    },
    msg="expected stale routing to stop before filtering",
  )
  let to_input = forward_query
    .replace(old="\"forward\"", new="\"local\"")
    .replace(old=",\"outIface\":\"br-app\"", new="")
  assert_true(
    run_path(ingress_rules, to_input)
    is {
      "verdict": Null,
      "stop": {
        "stage": "filter",
        "chain": "INPUT",
        "reason": "stepLimit",
        "span": { "line": 6, .. },
        ..
      },
      ..
    },
  )
  assert_true(
    run_path(ingress_rules, to_input.replace(old=":2}", new=":3}"))
    is {
      "verdict": "DROP",
      "stepsUsed": 3,
      "stop": { "reason": "defaultPolicy", "span": { "line": 6, .. }, .. },
      ..
    },
  )
}

///|
test "a DNAT in a child chain ends NAT, preserving the UDP port and original table indices" {
  let rules =
    #|*filter
    #|:FORWARD DROP
    #|-A FORWARD -i eth0 -o br-app -p udp -d 198.51.100.20 --dport 443 -j ACCEPT
    #|COMMIT
    #|*nat
    #|:PREROUTING ACCEPT
    #|:SUB -
    #|-A PREROUTING -j SUB
    #|-A PREROUTING -p udp -j DNAT --to-destination 198.51.100.21:80
    #|-A SUB -j DNAT --to-destination 198.51.100.20
    #|-A SUB -j DROP
    #|COMMIT
  let query = forward_query
    .replace(old="tcp", new="udp")
    .replace(old=":2}", new=":3}")
  let json = run_path(rules, query)
  assert_true(
    json
    is {
      "nat": {
        "tableIndex": 1,
        "stepsRemaining": 1,
        "stopChain": "SUB",
        "rewrite": {
          "span": { "line": 10, .. },
          "after": { "destinationPort": 443, .. },
          ..
        },
        ..
      },
      ..
    },
  )
  assert_true(
    json
    is {
      "stepsUsed": 3,
      "filter": { "tableIndex": 0, "packet": { "protocol": "udp", .. }, .. },
      "stop": { "span": { "line": 3, .. }, .. },
      "verdict": "ACCEPT",
      ..
    },
  )
}

///|
test "a NAT rule cannot use DROP or REJECT as a supported action" {
  let query = parse_query(local_query)
  for
    (action, reason) in [
      ("-j DROP", "unsupportedNatAction"),
      ("-j REJECT", "unsupportedNatAction"),
      ("-j DNAT", "unsupportedDnat"),
      ("-j DNAT --to-destination", "unsupportedDnat"),
      ("-m state --state NEW -j DNAT", "uncertainMatch"),
      ("-j MISSING", "missingTarget"),
    ] {
    let rules = "*nat\n:PREROUTING ACCEPT\n-A PREROUTING \{action}\nCOMMIT"
    let path = trace_path(rules, @lib.parse_iptables_v4(rules).policy, query)
    assert_eq(path.stop.stage, "nat")
    assert_true(
      path.stop.reason == reason,
      msg="expected unsupported NAT rules to stay undecided",
    )
    assert_eq(path.stop.span.unwrap().line, 3)
    assert_true(path.routing is None && path.filter is None)
    assert_eq(path.verdict, None)
  }
}

///|
test "ignored tables are listed in file order even when entry is blocked" {
  let raw = "*raw\n:PREROUTING ACCEPT\n-A PREROUTING -j DROP\nCOMMIT\n"
  let extra = "*mangle\n:FORWARD DROP\nCOMMIT\n*security\n:FORWARD DROP\nCOMMIT\n"
  let rules = raw + ingress_rules + "\n" + extra
  for query in [forward_query, forward_query.replace(old="true", new="false")] {
    let report = run_path(rules, query)
    assert_true(
      report
      is {
        "ignoredTables": [
          { "table": "raw", "tableIndex": 0, .. },
          { "table": "mangle", "tableIndex": 3, .. },
          { "table": "security", "tableIndex": 4, .. },
        ],
        ..
      },
      msg="expected all out-of-scope tables in source order",
    )
    if query == forward_query {
      assert_true(
        report
        is {
          "nat": { "tableIndex": 1, .. },
          "filter": { "tableIndex": 2, .. },
          "verdict": "ACCEPT",
          ..
        },
      )
    } else {
      assert_true(report is { "nat": Null, "verdict": Null, .. })
    }
  }
  assert_true(
    run_path(ingress_rules, local_query) is { "ignoredTables": [], .. },
  )
}

///|
test "control characters in a comment do not create a source selector" {
  let prefix = "*nat\n:PREROUTING ACCEPT\nCOMMIT\n*filter\n:INPUT ACCEPT\n-A INPUT "
  for c in ["\u{000B}", "\u{000C}"] {
    let rules = prefix +
      "-m comment --comment ok\{c}-s\{c}10.0.0.1 -j DROP\nCOMMIT"
    assert_true(
      run_path(rules, local_query)
      is {
        "parseDiagnostics": [],
        "verdict": "DROP",
        "stepsUsed": 2,
        "stop": { "reason": "ruleVerdict", .. },
        ..
      },
      msg="expected a literal comment and an unconditional DROP",
    )
  }
}

///|
test "escaped input interface preserves both DNAT matching and the rule location" {
  let rules = ingress_rules.replace(old="-i eth0", new="-i \"et\\h0\"")
  let report = run_path(rules, forward_query)
  assert_true(
    report
    is {
      "nat": { "result": "dnat", "stopSpan": { "line": 3, .. }, .. },
      "verdict": "ACCEPT",
      "stepsUsed": 2,
      ..
    },
    msg="expected an escaped interface to match eth0",
  )
}

///|
test "a NAT return can continue to an explicit accept but never bypass filter DROP" {
  let rules =
    #|*nat
    #|:PREROUTING DROP
    #|:SUB -
    #|-A PREROUTING -j SUB
    #|-A PREROUTING -j ACCEPT
    #|-A SUB -j RETURN
    #|COMMIT
    #|*filter
    #|:INPUT DROP
    #|COMMIT
  let query = local_query.replace(old=":3}", new=":4}")
  let path = trace_path(
    rules,
    @lib.parse_iptables_v4(rules).policy,
    parse_query(query),
  )
  assert_eq(path.verdict, Some(Drop))
  assert_eq(path.stop.stage, "filter")
  assert_eq(path.stop.span.unwrap().line, 9)
  let (stage, result) = path.nat.unwrap()
  assert_true(result is Unchanged)
  assert_eq(stage.trace.unwrap().steps.map(s => s.span.line), [4, 6, 5])
  let tail = rules.replace(old="-j SUB", new="-g SUB")
  let path = trace_path(
    tail,
    @lib.parse_iptables_v4(tail).policy,
    parse_query(query),
  )
  assert_eq(path.verdict, Some(Drop))
  assert_eq(path.stop.stage, "nat")
  assert_eq(path.stop.span.unwrap().line, 2)
  assert_true(path.routing is None && path.filter is None)
}

///|
test "an absent or implicit table is never a default filter verdict" {
  let header = "*nat\n:PREROUTING ACCEPT\nCOMMIT\n"
  for
    (suffix, reason, index) in [
      ("", "missingTable", None),
      ("-A INPUT -j ACCEPT", "implicitTable", Some(1)),
      ("*filter\n:INPUT ACCEPT\n", "missingCommit", Some(1)),
      ("*filter\n:FORWARD ACCEPT\nCOMMIT", "missingEntryChain", Some(1)),
      ("*filter\n-A INPUT -j ACCEPT\nCOMMIT", "parseErrors", Some(1)),
      (
        "*filter\n:INPUT ACCEPT\nCOMMIT\n*filter\n:INPUT DROP\nCOMMIT",
        "duplicateTable",
        None,
      ),
    ] {
    let rules = header + suffix
    let path = trace_path(
      rules,
      @lib.parse_iptables_v4(rules).policy,
      parse_query(local_query),
    )
    assert_eq(path.verdict, None)
    assert_eq(path.stop.stage, "filter")
    assert_eq(path.stop.reason, reason)
    assert_eq(path.filter.unwrap().index, index)
    assert_eq(path.filter.unwrap().remaining, 2)
  }
}

///|
test "missing prerequisites survive replay without fabricated fields" {
  let packet =
    #|{"src":"203.0.113.9","sport":42000,"dst":"198.51.100.9","dport":22,"proto":"6","inIface":"eth0"}
  for
    (prefix, reason, used) in [
      ("", "missingFirstPacket", 0),
      ("\"firstPacketOfNewConnection\":false,", "unsupportedConnection", 0),
      ("\"firstPacketOfNewConnection\":true,", "missingRoute", 2),
    ] {
    let report = run_path(ingress_rules, "{\{prefix}\"packet\":\{packet}}")
    guard report
      is {
        "query": q,
        "stepsUsed": steps,
        "stop": { "reason": why, .. },
        "verdict": Null,
        ..
      } else {
      fail("missing stop details")
    }
    assert_eq(why, Json::string(reason))
    assert_eq(steps, @json.to_json(used))
    assert_true(
      q
      is {
        "maxSteps": 10000,
        "route"? : None,
        "packet": { "proto": "tcp", .. },
        ..
      },
    )
    assert_eq(run_path(ingress_rules, q.stringify()), report)
  }
}

///|
test "a joined selector cannot be skipped to another mapping or verdict" {
  for
    selector in [
      "-p \"tcp\"--dport 22", "-p tcp !-s 203.0.113.9", "-s !203.0.113.9",
    ] {
    let rules = ingress_rules.replace(
      old="-A PREROUTING",
      new="-A PREROUTING \{selector} -j DROP\n-A PREROUTING",
    )
    let query = forward_query.replace(old=":2}", new=":5}")
    let report = run_path(rules, query)
    assert_true(
      report
      is {
        "verdict": Null,
        "nat": { "result": "unknown", "steps": [], "rewrite": Null, .. },
        "routing": Null,
        "filter": Null,
        "stepsRemaining": 5,
        "stop": { "reason": "missingSeparator", "span": { "line": 3, .. }, .. },
        ..
      },
      msg="expected to stop before the joined selector",
    )
  }
}

///|
test "a joined filter selector stops at the visited rule with the exact prefix" {
  let rules = ingress_rules.replace(
    old="-A FORWARD",
    new=":SUB -\n-A FORWARD -j SUB\n[7:42] -I SUB 1 -m comment --comment \"x\"-j ACCEPT\n-A FORWARD",
  )
  let query = forward_query.replace(old=":2}", new=":4}")
  let report = run_path(rules, query)
  assert_true(
    report
    is {
      "verdict": Null,
      "stepsUsed": 2,
      "stepsRemaining": 2,
      "stop": {
        "stage": "filter",
        "reason": "missingSeparator",
        "chain": "SUB",
        "span": { "line": 11, "column": 8, .. },
        ..
      },
      ..
    },
    msg="expected the filter prefix to end at the joined selector",
  )
  guard report is { "filter": stage, "query": q, .. } else {
    fail("missing filter")
  }
  assert_true(
    stage
    is {
      "outcome": { "kind": "missingSeparator", .. },
      "stopChain": "SUB",
      "steps": [{ "span": { "line": 10, .. }, .. }],
      ..
    },
  )
  assert_eq(run_path(rules, q.stringify()), report)
  // The malformed line lies beyond the budget, or in a different branch.
  assert_true(
    run_path(rules, forward_query)
    is { "stop": { "reason": "stepLimit", "chain": "SUB", .. }, .. },
  )
  assert_true(run_path(rules, local_query) is { "verdict": "ACCEPT", .. })
}

///|
test "missing separators block only the reached rule and preserve valid spacing" {
  let bad = ingress_rules.replace(
    old="tcp --dport 443",
    new="\"tcp\"--dport 443",
  )
  for query in [local_query, forward_query] {
    assert_true(
      run_path(bad, query)
      is {
        "verdict": Null,
        "stop": { "stage": "nat", "reason": "missingSeparator", .. },
        ..
      },
    )
  }
  let bad_filter = ingress_rules
    .replace(old="--dport 22", new="--dport \"22\"")
    .replace(old="\"22\" -j", new="\"22\"-j")
  assert_true(
    run_path(bad_filter, local_query)
    is {
      "verdict": Null,
      "stop": { "stage": "filter", "reason": "missingSeparator", .. },
      ..
    },
  )
  for
    prefix in [
      "-p \"tcp\"\t", "! -s 192.0.2.1 -p tcp ", "-s ! 192.0.2.1 -p tcp ", "-m comment --comment \"月 🌙 !\" -p tcp ",
    ] {
    let valid = ingress_rules.replace(
      old="-p tcp --dport 443",
      new=prefix + "--dport 443",
    )
    assert_true(run_path(valid, forward_query) is { "verdict": "ACCEPT", .. })
  }
}

///|
test "a stale route cannot erase the mapping evidence" {
  let query = forward_query.replace(old="100.20", new="100.9")
  let report = run_path(ingress_rules, query)
  guard report is { "nat": nat, "routing": routing, .. } else {
    fail("missing route")
  }
  assert_true(
    nat
    is {
      "result": "dnat",
      "outputPacket": {
        "destinationIp": "198.51.100.20",
        "destinationPort": 8080,
        ..
      },
      "rewrite": { "span": { "line": 3, .. }, .. },
      ..
    },
    msg="expected the original DNAT evidence despite a stale route",
  )
  assert_true(
    routing
    is {
      "dst": "198.51.100.20",
      "entryChain": Null,
      "route": { "dst": "198.51.100.9", .. },
      ..
    },
  )
}

///|
test "a missing route preserves both sides of the rewrite" {
  let query = forward_query.replace(
    old="\"route\":{\"kind\":\"forward\",\"dst\":\"198.51.100.20\",\"outIface\":\"br-app\"},",
    new="",
  )
  let report = run_path(ingress_rules, query)
  guard report
    is {
      "stop": { "reason": "missingRoute", .. },
      "nat": {
        "packet": packet,
        "outputPacket": output,
        "rewrite": rewrite,
        ..
      },
      ..
    } else {
    fail("missing rewrite or lost stop reason")
  }
  guard rewrite is { "before": before, "after": after, .. } else {
    fail("missing mapping")
  }
  assert_true(
    before == packet && after == output && before != after,
    msg="expected both original and rewritten packets without a route",
  )
}
