///|
test "adaptive indexes require a strict majority of disjoint neighbors" {
  for splits in [32, 33] {
    let text = StringBuilder::StringBuilder()
    text.write_string("*filter\n:OUTPUT DROP [0:0]\n")
    for i in 0..<64 {
      // Both secondary keys change together, then repeat through the tail.
      let k = if i < splits { i } else { splits }
      text.write_string(
        "-A OUTPUT -s 192.0.2.0/24 -d 198.51.100.\{k} -p tcp --sport \{1000+k} --dport 443 -j DROP\n",
      )
    }
    text.write_string("COMMIT\n")
    let parsed = parse_iptables_v4(text.to_string())
    assert_eq(parsed.diagnostics, [])
    let rules = parsed.policy.tables[0].chains[0].rules
    let axes = new_flow_eval_budget(0).candidate_axes(rules)
    assert_eq(
      (axes.source_ports, axes.destination_ip),
      (splits == 33, splits == 33),
    )
  }
}

///|
test "a switched chain still covers wildcard destinations and marks the entire table" {
  let text = StringBuilder::StringBuilder()
  text.write_string("*filter\n:OUTPUT DROP [0:0]\n:INPUT DROP [0:0]\n")
  for i in 0..<64 {
    text.write_string("-A OUTPUT -s 192.0.2.0/24 -d 198.51.100.\{i} -j DROP\n")
  }
  text.write_string(
    "-A OUTPUT -s 192.0.2.0/24 -j DROP\n-A OUTPUT -s 192.0.2.0/24 -p tcp -j ACCEPT\nCOMMIT\n",
  )
  let parsed = parse_iptables_v4(text.to_string())
  assert_eq(parsed.diagnostics, [])
  let (diags, budget, _) = analyze_table_rules_with_budget(
    parsed.policy.tables[0],
    10000,
  )
  assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
    ("FW001", 69, Some(68)),
  ])
  // The following empty INPUT chain uses default axes. Replaying the table
  // on budget exhaustion still depends on the earlier switch in OUTPUT.
  assert_true(budget.switched_axes)
}

///|
test "numeric protocols have distinct candidate buckets and Any is visited once" {
  let rules =
    #|*filter
    #|:OUTPUT DROP [0:0]
    #|-A OUTPUT -p 47 -j ACCEPT
    #|-A OUTPUT -p 89 -j DROP
    #|-A OUTPUT -s 192.0.2.0/24 -j DROP
    #|-A OUTPUT -s 192.0.2.12 -j ACCEPT
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let (diags, budget, _) = analyze_table_rules_with_budget(
    parsed.policy.tables[0],
    10000,
  )
  assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
    ("FW003", 5, Some(3)),
    ("FW001", 6, Some(5)),
  ])
  assert_eq(budget.occlusion_candidate_visits, 1)
  assert_eq(budget.occlusion_comparisons, 1)
  assert_eq(budget.overlap_comparisons, 1)
}

///|
test "a non-CIDR source query checks earlier CIDR prefixes too" {
  let rules =
    #|*filter
    #|:OUTPUT DROP [0:0]
    #|-A OUTPUT -s 192.0.2.0/24 -j DROP
    #|-A OUTPUT -j ACCEPT
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.tables[0]
  let entries = table.chains[0].rules
  let cur = entries[1]
  let src_ip : IpRange = V4({ start: 0xc000_0201U, end: 0xc000_0209U, })
  entries[1] = { ..cur, match_space: { ..cur.match_space, src_ip, }, }
  let diags = analyze_table_rules(table)
  assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
    ("FW001", 4, Some(3)),
  ])
}

///|
test "an IPv6 overlap query finds narrower destination prefixes in the trie" {
  let rules =
    #|*filter
    #|:OUTPUT DROP [0:0]
    #|-A OUTPUT -d 2001:db8::5 -j DROP
    #|-A OUTPUT -s 2001:db8:1::/64 -d 2001:db8::/64 -j ACCEPT
    #|COMMIT
  let parsed = parse_iptables_v6(rules)
  assert_eq(parsed.diagnostics, [])
  let diags = analyze_table_rules(parsed.policy.tables[0])
  assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
    ("FW003", 4, Some(3)),
  ])
}

///|
test "the source-port index rejects a narrower destination before full comparison" {
  let text = StringBuilder::StringBuilder()
  text.write_string("*filter\n:OUTPUT DROP [0:0]\n")
  for i in 0..<64 {
    text.write_string(
      "-A OUTPUT -p tcp --sport \{1000+i} --dport 443 -j DROP\n",
    )
  }
  text.write_string("-A OUTPUT -p tcp --sport 1000 -j DROP\nCOMMIT\n")
  let parsed = parse_iptables_v4(text.to_string())
  assert_eq(parsed.diagnostics, [])
  let (diags, budget, _) = analyze_table_rules_with_budget(
    parsed.policy.tables[0],
    10000,
  )
  assert_eq(diags, [])
  assert_true(budget.switched_axes)
  assert_eq(budget.occlusion_candidate_visits, 1)
  assert_eq(budget.occlusion_comparisons, 0)
}

///|
test "a positive destination port never shadows its complement" {
  let rules =
    #|*filter
    #|:OUTPUT DROP [0:0]
    #|-A OUTPUT -p tcp --dport 22 -j DROP
    #|-A OUTPUT -p tcp ! --dport 22 -j ACCEPT
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let (diags, budget, _) = analyze_table_rules_with_budget(
    parsed.policy.tables[0],
    10000,
  )
  assert_eq(diags, [])
  assert_eq(budget.occlusion_candidate_visits, 0)
}
