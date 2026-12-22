///|
fn assert_unknown_scope(
  d : Diagnostic,
  first : Int32,
  second : Int32?,
) -> Unit raise {
  assert_eq((d.code, d.severity, d.chain), ("FW008", Info, "INPUT"))
  assert_eq((d.line, d.related_line), (first, second))
  assert_true(d.message.contains("unknown effective destination port scope"))
  for sp in sensitive_ports_catalog() {
    assert_false(d.message.contains(sp.service))
  }
}

///|
test "known and unknown destination scopes can reach half the source space together" {
  for
    (v6, first, second) in [
      (false, "0.0.0.0/2", "64.0.0.0/2"),
      (true, "::/2", "4000::/2"),
    ] {
    let known = "-A INPUT -s \{first} -p tcp --dport 22 -j ACCEPT"
    let unknown = "-A INPUT -s \{second} -m limit --limit 1/min -j ACCEPT"
    for (a, b, opaque_line) in [(known, unknown, 4), (unknown, known, 3)] {
      let rules = "*filter\n:INPUT DROP\n\{a}\n\{b}\nCOMMIT\n"
      let parsed = if v6 {
        parse_iptables_v6(rules)
      } else {
        parse_iptables_v4(rules)
      }
      assert_eq(parsed.diagnostics, [])
      let diags = analyze_policy(parsed.policy)
      assert_eq(diags.length(), 1)
      assert_unknown_scope(diags[0], 3, Some(4))
      assert_true(
        diags[0].message.contains("INPUT:line \{opaque_line} (ACCEPT)"),
      )
      assert_eq(
        analyze_chain_rules("filter", parsed.policy.tables[0].chains[0]),
        diags,
      )
    }
  }
}

///|
test "mixed coverage retains both opaque call and known-port condition" {
  for edge in ["-j", "-g"] {
    let rules = "*filter\n:INPUT DROP\n:LEAF -\n" +
      "-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -m limit --limit 5/s -j ACCEPT\n" +
      "-A INPUT -s 64.0.0.0/2 -m limit --limit 1/min \{edge} LEAF\n" +
      "-A LEAF -j ACCEPT\nCOMMIT\n"
    let parsed = parse_iptables_v4(rules)
    assert_eq(parsed.diagnostics, [])
    let diags = analyze_policy(parsed.policy)
    assert_eq(diags.length(), 1)
    assert_unknown_scope(diags[0], 4, Some(6))
    assert_true(diags[0].message.contains("INPUT:line 4 (ACCEPT)"))
    assert_true(diags[0].message.contains("INPUT:line 5"))
  }
}

///|
test "a mixed review can depend on the default policy and survives an incomplete table" {
  let rules =
    #|*filter
    #|:INPUT ACCEPT
    #|-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j RETURN
    #|-A INPUT -s 64.0.0.0/2 -m limit --limit 1/min -j ACCEPT
    #|-A INPUT -j DROP
  let diags = analyze_policy(parse_iptables_v4(rules + "\nCOMMIT\n").policy)
  assert_eq(diags.length(), 1)
  assert_unknown_scope(diags[0], 2, Some(4))
  let incomplete = analyze_policy(parse_iptables_v4(rules).policy)
  assert_eq(incomplete.length(), 2)
  assert_eq(incomplete[0], diags[0])
  assert_true(incomplete[1].message.contains("missing COMMIT"))
}

///|
test "narrow, overlapping, disjoint protocol and different hook evidence stay below threshold" {
  let head = "*filter\n:INPUT DROP\n:FORWARD DROP\n" +
    "-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j ACCEPT\n"
  for
    path in [
      "INPUT -s 64.0.0.0/3", "INPUT -s 0.0.0.0/2", "INPUT -s 64.0.0.0/2 -p udp",
      "FORWARD -s 64.0.0.0/2",
    ] {
    let parsed = parse_iptables_v4(
      head + "-A \{path} -m limit --limit 1/min -j ACCEPT\nCOMMIT\n",
    )
    assert_eq(parsed.diagnostics, [])
    assert_eq(analyze_policy(parsed.policy), [])
  }
}

///|
test "independently broad findings keep their own scope and source lines" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -s 0.0.0.0/1 -p tcp --dport 22 -i eth0 -j ACCEPT
    #|-A INPUT -s 128.0.0.0/2 -m limit --limit 1/min -j ACCEPT
    #|COMMIT
  let named = analyze_policy(parse_iptables_v4(rules).policy)
  assert_eq(named.map(d => (d.code, d.line, d.related_line)), [
    ("FW008", 3, None),
  ])
  assert_true(named[0].message.contains("[22/SSH]"))
  let reversed = rules
    .replace(old="0.0.0.0/1", new="0.0.0.0/2")
    .replace(old="128.0.0.0/2", new="128.0.0.0/1")
  let generic = analyze_policy(parse_iptables_v4(reversed).policy)
  assert_eq(generic.length(), 1)
  assert_unknown_scope(generic[0], 4, None)
}

///|
test "a mixed review does not suppress the budget notice for the same channel" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 64.0.0.0/2 -m limit --limit 1/min -j ACCEPT
    #|-A INPUT -j DROP
    #|COMMIT
  let table = parse_iptables_v4(rules).policy.tables[0]
  let budget = new_flow_eval_budget(2)
  let diags = []
  audit_entry_hook_policy(
    "filter",
    Some(table),
    table.chains[0],
    budget,
    ReportedFindings::new(),
    [],
    diags,
  )
  assert_eq(budget.steps_used, 2)
  assert_true(budget.budget_exhausted)
  assert_eq(diags.length(), 2)
  assert_unknown_scope(diags[0], 3, Some(4))
  assert_true(diags[1].message.contains("flow evaluation step budget exceeded"))
  assert_true(diags[1].message.contains("22/SSH"))
}
