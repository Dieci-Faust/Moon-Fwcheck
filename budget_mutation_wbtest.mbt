///|
fn budget_probe_child(
  table : Table,
  target : String,
  port : Int32,
  budget : FlowEvalBudget,
) -> ChainFlowResult {
  let incoming : ProbeBox = {
    src_ip: IpRange::any_v4(),
    dst_ip: IpRange::any_v4(),
    src_port: PortSet::any(),
    ifaces: [],
  }
  eval_named_chain_for_flow(
    Some(table),
    target,
    [incoming],
    Tcp,
    port,
    ["INPUT"],
    table.chains[0].rules[0].span,
    budget,
  )
}

///|
test "a full memo reuses the first summary but charges both calls beyond capacity" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:C -
    #|-A INPUT -j C
    #|-A C -j RETURN
    #|COMMIT
  let table = parse_iptables_v4(rules).policy.tables[0]
  let budget = new_flow_eval_budget(max_flow_memo_entries + 2)
  for port in 0..<max_flow_memo_entries {
    ignore(budget_probe_child(table, "C", port, budget))
  }
  for port in [max_flow_memo_entries, max_flow_memo_entries, 0] {
    let result = budget_probe_child(table, "C", port, budget)
    assert_false(result.aborted_by_budget)
  }
  assert_eq(budget.memo.length(), max_flow_memo_entries)
  assert_eq(budget.cache_hits, 1)
  assert_eq(budget.steps_used, max_flow_memo_entries + 2)
  assert_false(budget.budget_exhausted)
}

///|
test "a cyclic child is reevaluated even when the table budget still has room" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:C -
    #|-A INPUT -j C
    #|-A C -j C
    #|COMMIT
  let table = parse_iptables_v4(rules).policy.tables[0]
  let budget = new_flow_eval_budget(3)
  for steps in [1, 2] {
    let result = budget_probe_child(table, "C", 22, budget)
    assert_true(result.hit_cycle)
    assert_false(result.aborted_by_budget)
    assert_eq(budget.steps_used, steps)
    assert_true(budget.memo.is_empty())
    assert_eq(budget.cache_hits, 0)
  }
}

///|
test "unrelated FW008 does not hide the budget notice at the first inbound hook" {
  let rules =
    #|*filter
    #|:OUTPUT DROP
    #|:FORWARD DROP
    #|:INPUT DROP
    #|-A FORWARD -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 0.0.0.0/1 -j ACCEPT
    #|-A INPUT -s 128.0.0.0/1 -i eth0 -j ACCEPT
    #|COMMIT
  let table = parse_iptables_v4(rules).policy.tables[0]
  // Three rules across eight channels, first the prefixes and then both
  // entry audits. Once line 6 is proven, skipping the last step still needs
  // a table notice even though no particular service needs a new warning.
  let (full, exact, _) = analyze_table_rules_with_budget(table, 48)
  assert_false(exact.budget_exhausted)
  assert_eq(full.map(d => (d.code, d.chain, d.line)), [
    ("FW008", "FORWARD", 5),
    ("FW007", "INPUT", 6),
  ])
  let (limited, budget, _) = analyze_table_rules_with_budget(table, 47)
  assert_true(budget.budget_exhausted)
  assert_eq(limited.length(), 3)
  assert_eq([limited[0], limited[1]], full)
  let notice = limited[2]
  assert_eq(
    (notice.code, notice.severity, notice.chain),
    ("FW008", Info, "FORWARD"),
  )
  assert_eq(notice.span, table.chains[1].span)
  assert_eq(notice.related_line, None)
  assert_true(
    notice.message.contains(
      "flow evaluation step budget (47/47 steps, cache_hits=0, candidate_visits=0, occlusion_cmp=0, overlap_cmp=0)",
    ),
  )
}

///|
test "default ACCEPT keeps the earliest conditional span across distinct services" {
  let rules =
    #|*filter
    #|:INPUT ACCEPT
    #|-A INPUT -i eth0 -p tcp --dport 22 -j DROP
    #|-A INPUT -i eth1 -p tcp --dport 3306 -j DROP
    #|COMMIT
  let table = parse_iptables_v4(rules).policy.tables[0]
  let diags = analyze_table_rules(table)
  assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
    ("FW007", 2, None),
    ("FW008", 2, Some(3)),
  ])
  assert_eq(diags[1].related_span, Some(table.chains[0].rules[0].span))
  assert_true(diags[1].message.contains("[22/SSH, 3306/MySQL]"))
  assert_true(
    diags[1].message.contains("[INPUT:line 3 (DROP), INPUT:line 4 (DROP)]"),
  )
}

///|
test "seven confirmed TCP channels leave the unknown destination review for UDP" {
  // Neither quarter alone is broad. Together the opaque rules can still
  // cover half of IPv4, but cannot prove that the remaining channel is open.
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -p tcp -j ACCEPT
    #|-A INPUT -s 0.0.0.0/2 -m limit --limit 1/min -j ACCEPT
    #|-A INPUT -s 64.0.0.0/2 -m limit --limit 1/min -j ACCEPT
    #|COMMIT
  let diags = analyze_policy(parse_iptables_v4(rules).policy)
  assert_eq(diags.map(d => (d.code, d.severity, d.line, d.related_line)), [
    ("FW007", Warning, 3, None),
    ("FW008", Info, 4, Some(5)),
  ])
  assert_true(diags[0].message.contains("3389/RDP (tcp)"))
  assert_true(
    diags[1].message.contains("unknown effective destination port scope"),
  )
  assert_false(diags[1].message.contains("3389/RDP"))
}
