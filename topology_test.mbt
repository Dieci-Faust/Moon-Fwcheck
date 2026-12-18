///|
test "topology detects self-loop, mutual cycle, and 3-hop cycle (FW004)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SELF_LOOP - [0:0]
    #|:MUTUAL_A - [0:0]
    #|:MUTUAL_B - [0:0]
    #|:RING_1 - [0:0]
    #|:RING_2 - [0:0]
    #|:RING_3 - [0:0]
    #|-A INPUT -j SELF_LOOP
    #|-A INPUT -j MUTUAL_A
    #|-A INPUT -j RING_1
    #|-A SELF_LOOP -j SELF_LOOP
    #|-A MUTUAL_A -j MUTUAL_B
    #|-A MUTUAL_B -j MUTUAL_A
    #|-A RING_1 -j RING_2
    #|-A RING_2 -j RING_3
    #|-A RING_3 -j RING_1
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  assert_eq(diags.length(), 3)
  assert_eq(diags[0].code, "FW004")
  assert_eq(diags[0].severity, Error)
  assert_eq(diags[0].chain, "SELF_LOOP")
  assert_eq(diags[0].line, 12)
  assert_eq(diags[0].related_line, Some(3))
  assert_true(diags[0].message.contains("SELF_LOOP -> SELF_LOOP"))
  assert_eq(diags[1].code, "FW004")
  assert_eq(diags[1].chain, "MUTUAL_B")
  assert_eq(diags[1].line, 14)
  assert_eq(diags[1].related_line, Some(4))
  assert_true(diags[1].message.contains("MUTUAL_A -> MUTUAL_B -> MUTUAL_A"))
  assert_eq(diags[2].code, "FW004")
  assert_eq(diags[2].chain, "RING_3")
  assert_eq(diags[2].line, 17)
  assert_eq(diags[2].related_line, Some(6))
  assert_true(diags[2].message.contains("RING_1 -> RING_2 -> RING_3 -> RING_1"))
}

///|
test "topology allows diamond DAG shared custom chain without false cycle" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:BRANCH_A - [0:0]
    #|:BRANCH_B - [0:0]
    #|:SHARED_LOG_DROP - [0:0]
    #|-A INPUT -p tcp --dport 80 -j BRANCH_A
    #|-A INPUT -p tcp --dport 443 -j BRANCH_B
    #|-A BRANCH_A -j SHARED_LOG_DROP
    #|-A BRANCH_B -j SHARED_LOG_DROP
    #|-A SHARED_LOG_DROP -j LOG --log-prefix "blocked: "
    #|-A SHARED_LOG_DROP -j DROP
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  assert_eq(diags.length(), 0)
}

///|
test "topology detects undefined custom chain (FW005) while allowing builtin target extensions" {
  let src =
    #|*nat
    #|:PREROUTING ACCEPT [0:0]
    #|:POSTROUTING ACCEPT [0:0]
    #|-A POSTROUTING -s 10.0.0.0/8 -o eth0 -j MASQUERADE
    #|-A PREROUTING -p tcp --dport 8080 -j DNAT --to-destination 10.0.0.2:80
    #|COMMIT
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 80 -j NFLOG
    #|-A INPUT -p tcp --dport 443 -j GHOST_CHAIN
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW005")
  assert_eq(diags[0].severity, Error)
  assert_eq(diags[0].table, "filter")
  assert_eq(diags[0].chain, "INPUT")
  assert_eq(diags[0].line, 10)
  assert_true(diags[0].message.contains("GHOST_CHAIN"))
}

///|
test "topology detects orphan chains (FW006) and disconnected cycles (FW004 + FW006)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:USED_CHAIN - [0:0]
    #|:ORPHAN_CHAIN - [0:0]
    #|:DEAD_LOOP_A - [0:0]
    #|:DEAD_LOOP_B - [0:0]
    #|-A INPUT -j USED_CHAIN
    #|-A USED_CHAIN -j ACCEPT
    #|-A ORPHAN_CHAIN -j DROP
    #|-A DEAD_LOOP_A -j DEAD_LOOP_B
    #|-A DEAD_LOOP_B -j DEAD_LOOP_A
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  // Expect 1 FW004 (DEAD_LOOP_A -> DEAD_LOOP_B -> DEAD_LOOP_A) + 3 FW006 (ORPHAN_CHAIN, DEAD_LOOP_A, DEAD_LOOP_B)
  assert_eq(diags.length(), 4)
  assert_eq(diags[0].code, "FW004")
  assert_eq(diags[0].chain, "DEAD_LOOP_B")
  assert_eq(diags[0].line, 11)
  assert_eq(diags[1].code, "FW006")
  assert_eq(diags[1].severity, Warning)
  assert_eq(diags[1].chain, "ORPHAN_CHAIN")
  assert_eq(diags[1].line, 4)
  assert_eq(diags[2].code, "FW006")
  assert_eq(diags[2].chain, "DEAD_LOOP_A")
  assert_eq(diags[3].code, "FW006")
  assert_eq(diags[3].chain, "DEAD_LOOP_B")
}

///|
test "topology isolates chain namespaces across different tables" {
  let src =
    #|*mangle
    #|:PREROUTING ACCEPT [0:0]
    #|:SHARED_NAME - [0:0]
    #|-A PREROUTING -j SHARED_NAME
    #|-A SHARED_NAME -j RETURN
    #|COMMIT
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -j SHARED_NAME
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  // SHARED_NAME exists only in *mangle, NOT in *filter!
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW005")
  assert_eq(diags[0].table, "filter")
  assert_eq(diags[0].chain, "INPUT")
  assert_eq(diags[0].line, 9)
}

///|
test "topology works identically on ip6tables-save policies" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:V6_ADMIN - [0:0]
    #|:V6_UNUSED - [0:0]
    #|-A INPUT -s 2001:db8::/32 -j V6_ADMIN
    #|-A V6_ADMIN -p tcp --dport 22 -j ACCEPT
    #|-A V6_ADMIN -j V6_MISSING
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v6(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  assert_eq(diags.length(), 2)
  assert_eq(diags[0].code, "FW005")
  assert_eq(diags[0].chain, "V6_ADMIN")
  assert_eq(diags[0].line, 7)
  assert_eq(diags[1].code, "FW006")
  assert_eq(diags[1].chain, "V6_UNUSED")
  assert_eq(diags[1].line, 4)
}

///|
test "diagnostic formatting and constructor" {
  let span = @moon_fwcheck.SourceSpan::new(10, 1, 20)
  let rel = @moon_fwcheck.SourceSpan::new(4, 1, 15)
  let diag = @moon_fwcheck.Diagnostic::new(
    "FW004",
    Error,
    "filter",
    "CHAIN_B",
    10,
    span,
    Some(4),
    Some(rel),
    "chain jump cycle detected: CHAIN_A -> CHAIN_B -> CHAIN_A",
  )
  assert_eq(
    diag.to_string(),
    "[FW004] error (*filter/CHAIN_B line 10): chain jump cycle detected: CHAIN_A -> CHAIN_B -> CHAIN_A (related: line 4)",
  )
  assert_eq(@moon_fwcheck.Severity::Info.to_string(), "info")
  assert_true(@moon_fwcheck.is_builtin_chain_in_table("nat", "PREROUTING"))
  assert_false(@moon_fwcheck.is_builtin_chain_in_table("filter", "PREROUTING"))
  assert_false(@moon_fwcheck.is_builtin_chain_in_table("filter", "MY_CUSTOM"))
}

///|
test "topology uses table-aware builtin entry hooks and follows -g/--goto edges" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:PREROUTING - [0:0]
    #|:GOTO_USED - [0:0]
    #|:GOTO_LOOP_A - [0:0]
    #|:GOTO_LOOP_B - [0:0]
    #|-A INPUT -g GOTO_USED
    #|-A GOTO_USED -g GOTO_LOOP_A
    #|-A GOTO_LOOP_A -g GOTO_LOOP_B
    #|-A GOTO_LOOP_B -g GOTO_LOOP_A
    #|-A GOTO_USED -g MISSING_GOTO
    #|-A PREROUTING -j DROP
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  // Expect:
  // - FW005: goto undefined chain MISSING_GOTO (line 11)
  // - FW004: cycle GOTO_LOOP_A -> GOTO_LOOP_B -> GOTO_LOOP_A (line 10)
  // - FW006: `:PREROUTING - [0:0]` in `*filter` is NOT a built-in entry hook => unreachable custom chain (line 3)!
  // - GOTO_USED / GOTO_LOOP_A / GOTO_LOOP_B ARE reachable via `-g` so NOT reported as FW006!
  assert_eq(diags.length(), 3)
  assert_eq(diags[0].code, "FW005")
  assert_eq(diags[0].line, 11)
  assert_true(diags[0].message.contains("MISSING_GOTO"))
  assert_eq(diags[1].code, "FW004")
  assert_eq(diags[1].line, 10)
  assert_true(
    diags[1].message.contains("GOTO_LOOP_A -> GOTO_LOOP_B -> GOTO_LOOP_A"),
  )
  assert_eq(diags[2].code, "FW006")
  assert_eq(diags[2].chain, "PREROUTING")
  assert_eq(diags[2].line, 3)
}

///|
test "topology Jump to built-in chain is FW005 Error on complete and incomplete tables" {
  let cases : Array[(String, Bool)] = [
    (
      "*filter\n:INPUT DROP [0:0]\n:OUTPUT DROP [0:0]\n-A INPUT -j OUTPUT\nCOMMIT\n",
      false,
    ),
    (
      "*filter\n:INPUT DROP [0:0]\n:OUTPUT DROP [0:0]\n-A INPUT -j OUTPUT\n-A INPUT -s broken -j DROP\nCOMMIT\n",
      true,
    ),
    ("*filter\n:INPUT DROP [0:0]\n-A INPUT -j OUTPUT\nCOMMIT\n", false),
    (
      "*filter\n:INPUT DROP [0:0]\n-A INPUT -j OUTPUT\n-A INPUT -s broken -j DROP\nCOMMIT\n",
      true,
    ),
  ]
  for item in cases {
    let source = item.0
    let incomplete = item.1
    let parsed = @moon_fwcheck.parse_iptables_v4(source)
    let table = parsed.policy.find_table("filter").unwrap()
    assert_eq(table.has_parse_errors, incomplete)
    let topo = @moon_fwcheck.analyze_table_topology(table)
    let policy = @moon_fwcheck.analyze_policy(parsed.policy)
    let topo_fw005 = topo.filter(d => d.code == "FW005")
    let policy_fw005 = policy.filter(d => d.code == "FW005")
    assert_eq(topo_fw005.length(), 1)
    assert_eq(policy_fw005.length(), 1)
    assert_eq(topo_fw005[0].severity, Error)
    assert_eq(policy_fw005[0], topo_fw005[0])
    assert_true(
      topo_fw005[0].message.contains(
        "jump cannot target built-in chain 'OUTPUT'",
      ),
    )
    assert_false(topo_fw005[0].message.contains("incomplete"))
    assert_eq(topo.filter(d => d.code == "FW004"), [])
    let notices = topo.filter(d => {
      d.code == "FW008" && d.chain == "" && d.message.contains("incomplete")
    })
    assert_eq(notices.length(), if incomplete { 1 } else { 0 })
  }
}

///|
test "topology excludes invalid built-in target edges from cycles and reachability" {
  let cycle_source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT DROP [0:0]
    #|-A INPUT -j OUTPUT
    #|-A OUTPUT -j INPUT
    #|COMMIT
  let cycle_parsed = @moon_fwcheck.parse_iptables_v4(cycle_source)
  let cycle_table = cycle_parsed.policy.find_table("filter").unwrap()
  let cycle_diags = @moon_fwcheck.analyze_table_topology(cycle_table)
  assert_eq(cycle_diags.filter(d => d.code == "FW004"), [])
  let fw005 = cycle_diags.filter(d => d.code == "FW005")
  assert_eq(fw005.length(), 2)
  assert_true(fw005.any(d => d.severity == Error))
  let reach_source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|:WEB - [0:0]
    #|-A INPUT -j OUTPUT
    #|-A OUTPUT -j WEB
    #|COMMIT
  let reach_parsed = @moon_fwcheck.parse_iptables_v4(reach_source)
  let reach_table = reach_parsed.policy.find_table("filter").unwrap()
  let reachable = @moon_fwcheck.inbound_reachable_chains(reach_table)
  assert_eq(reachable.get("INPUT"), Some(true))
  assert_eq(reachable.get("OUTPUT"), None)
  assert_eq(reachable.get("WEB"), None)
  let reach_diags = @moon_fwcheck.analyze_table_topology(reach_table)
  assert_eq(reach_diags.filter(d => d.code == "FW004"), [])
  assert_eq(reach_diags.filter(d => d.code == "FW005").length(), 1)
}
