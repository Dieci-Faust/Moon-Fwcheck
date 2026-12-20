///|
test "adaptive candidate selection prunes shuffled disjoint sets at the size threshold" {
  for n in [63, 64, 65, 257] {
    for mode in ["sport", "dst", "both"] {
      let text = StringBuilder::StringBuilder()
      text.write_string("*filter\n:OUTPUT DROP [0:0]\n")
      for i in 0..<n {
        let k = i * 31 % n
        let dst = if mode == "sport" {
          ""
        } else {
          "-d 198.51.\{k/256}.\{k%256} "
        }
        let sport = if mode == "dst" { "" } else { "--sport \{2*k}:\{2*k+1} " }
        let action = if i % 2 == 0 { "ACCEPT" } else { "DROP" }
        text.write_string(
          "-A OUTPUT -s 192.0.2.0/24 \{dst}-p tcp \{sport}--dport 443 -j \{action}\n",
        )
      }
      text.write_string("COMMIT\n")
      let parsed = parse_iptables_v4(text.to_string())
      assert_eq(parsed.diagnostics, [])
      let table = parsed.policy.tables[0]
      let axes = new_flow_eval_budget(0).candidate_axes(table.chains[0].rules)
      assert_eq(axes.source_ports, n >= 64 && mode != "dst")
      assert_eq(axes.destination_ip, n >= 64 && mode != "sport")
      let (diags, budget, _) = analyze_table_rules_with_budget(table, 10000)
      let (reference, old, _) = analyze_table_rules_with_budget(
        table,
        10000,
        adaptive=false,
      )
      assert_eq(diags, reference)
      assert_eq(diags, [])
      assert_eq(old.occlusion_candidate_visits, n * (n - 1) / 2)
      if n >= 64 {
        assert_eq(budget.occlusion_candidate_visits, 0)
        assert_eq(budget.occlusion_comparisons, 0)
        assert_eq(budget.overlap_comparisons, 0)
      }
    }
  }
}

///|
test "keep the original IP trie when wide source ports would duplicate disjoint prefixes" {
  for prefix in ["-s", "-d"] {
    let text = StringBuilder::StringBuilder()
    text.write_string("*filter\n:OUTPUT DROP [0:0]\n")
    for i in 0..<64 {
      let ports = if i % 2 == 0 { "1:32766" } else { "32769:65534" }
      text.write_string(
        "-A OUTPUT \{prefix} 192.0.2.\{i} -p tcp --sport \{ports} --dport 443 -j ACCEPT\n",
      )
    }
    text.write_string("COMMIT\n")
    let parsed = parse_iptables_v4(text.to_string())
    assert_eq(parsed.diagnostics, [])
    let (ds, budget, _) = analyze_table_rules_with_budget(
      parsed.policy.tables[0],
      10000,
    )
    assert_eq(ds, [])
    assert_false(budget.switched_axes)
    assert_eq(budget.occlusion_candidate_visits, 0)
  }
}

///|
test "source-port index preserves closed endpoints, multiport gaps and ordered FW003 pairs" {
  let text = StringBuilder::StringBuilder()
  text.write_string("*filter\n:OUTPUT DROP [0:0]\n")
  for i in 0..<64 {
    text.write_string(
      "-A OUTPUT -p tcp --sport \{2000+i} --dport 80 -j ACCEPT\n",
    )
  }
  for
    item in [
      ("0,100:110,65535", "ACCEPT"),
      ("99,111", "DROP"),
      ("110,112,65535", "DROP"),
      ("110", "DROP"),
      ("112", "DROP"),
      ("100:120", "ACCEPT"),
    ] {
    let (ports, action) = item
    text.write_string(
      "-A OUTPUT -p tcp -m multiport --sports \{ports} --dport 80 -j \{action}\n",
    )
  }
  text.write_string("COMMIT\n")
  for parse in [parse_iptables_v4, parse_iptables_v6] {
    let parsed = parse(text.to_string())
    assert_eq(parsed.diagnostics, [])
    let table = parsed.policy.tables[0]
    let (actual, budget, _) = analyze_table_rules_with_budget(table, 10000)
    let (expected, _, _) = analyze_table_rules_with_budget(
      table,
      10000,
      adaptive=false,
    )
    assert_true(budget.switched_axes)
    assert_eq(actual, expected)
    assert_eq(actual.map(d => (d.code, d.line, d.related_line)), [
      ("FW003", 69, Some(67)),
      ("FW001", 70, Some(67)),
      ("FW002", 71, Some(69)),
      ("FW003", 72, Some(68)),
      ("FW003", 72, Some(69)),
    ])
  }
}

///|
test "destination indexing keeps wildcard fallback, non-CIDR library selectors and insert priority" {
  let text = StringBuilder::StringBuilder()
  text.write_string("*filter\n:OUTPUT DROP [0:0]\n")
  for i in 0..<80 {
    text.write_string(
      "-A OUTPUT -s 192.0.2.0/24 -d 198.51.100.\{i} -j ACCEPT\n",
    )
  }
  text.write_string(
    "-A OUTPUT -j DROP\n-I OUTPUT 1 -s 192.0.2.0/24 -d 203.0.113.0/24 -j ACCEPT\n-A OUTPUT -s 192.0.2.0/24 -d 203.0.113.4 -j DROP\nCOMMIT\n",
  )
  let parsed = parse_iptables_v4(text.to_string())
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.tables[0]
  let rules = table.chains[0].rules
  let first = rules[0]
  let non_cidr : IpRange = V4({ start: 0xcb00_7101U, end: 0xcb00_7109U, })
  rules[0] = {
    ..first,
    match_space: { ..first.match_space, dst_ip: non_cidr, },
  }
  let (diags, budget, _) = analyze_table_rules_with_budget(table, 10000)
  let (reference, _, _) = analyze_table_rules_with_budget(
    table,
    10000,
    adaptive=false,
  )
  assert_true(budget.switched_axes)
  assert_eq(diags, reference)
  assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
    ("FW001", 85, Some(84)),
  ])
}

///|
test "flow budget fallback keeps the original candidate counters in the public message" {
  let text = StringBuilder::StringBuilder()
  text.write_string(
    "*filter\n:INPUT DROP [0:0]\n:T - [0:0]\n:OUTPUT DROP [0:0]\n-A INPUT -s 0.0.0.0/1 -j ACCEPT\n",
  )
  for i in 0..<15 {
    text.write_string("-A INPUT -s 192.0.2.\{i} -j T\n")
  }
  for i in 0..<8 {
    let action = if i % 2 == 0 { "ACCEPT" } else { "DROP" }
    text.write_string(
      "-A INPUT -p tcp --sport \{1000+i} --dport 443 -j \{action}\n",
    )
  }
  text.write_string("-A T -j LOG\n".repeat(90))
  for i in 0..<239 {
    let action = if i % 2 == 0 { "ACCEPT" } else { "DROP" }
    text.write_string(
      "-A OUTPUT -p tcp --sport \{3000+i} --dport 443 -j \{action}\n",
    )
  }
  text.write_string("COMMIT\n")
  let parsed = parse_iptables_v4(text.to_string())
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.tables[0]
  let actual = analyze_table_rules(table)
  let (reference, _, _) = analyze_table_rules_with_budget(
    table,
    default_table_step_budget(table),
    adaptive=false,
  )
  assert_eq(actual, reference)
  assert_true(
    actual.any(d => {
      d.code == "FW008" &&
      d.message.contains(
        "candidate_visits=28469, occlusion_cmp=0, overlap_cmp=14300",
      )
    }),
  )
}
