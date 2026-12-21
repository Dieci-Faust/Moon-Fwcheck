///|
test "insertion priority selects the same evidence as the traced verdict" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 443 -j DROP
    #|-I INPUT 1 -s 192.0.2.0/24 -p tcp --dport 443 -j ACCEPT
    #|-A INPUT -s 192.0.2.10 -p tcp --dport 443 -j DROP
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let chain = parsed.policy.tables[0].chains[0]
  assert_eq(chain.rules.map(r => r.line), [4, 3, 5])
  let diags = analyze_policy(parsed.policy)
  assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
    ("FW001", 5, Some(4)),
  ])
  assert_eq(diags[0].span, chain.rules[2].span)
  assert_eq(diags[0].related_span, Some(chain.rules[0].span))
  let packet = Packet::new(
    IpAddr::parse("192.0.2.10").unwrap(),
    IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    42000,
    443,
  ).unwrap()
  let trace = trace_packet(parsed.policy, packet, "filter", "INPUT")
  assert_true(trace.outcome is RuleVerdict(Accept))
  assert_eq(trace.stop_span, diags[0].related_span)
}

///|
test "non-CIDR selectors survive wildcard, fallback and multiport lookups" {
  // Library callers can supply arbitrary closed intervals on either IP axis.
  for
    (parse, prefix, any) in [
      (parse_iptables_v4, "192.0.2.", "0.0.0.0/0"),
      (parse_iptables_v6, "2001:db8::", "::/0"),
    ] {
    for axis in ["-s", "-d"] {
      let rules = "*filter\n:OUTPUT DROP [0:0]\n" +
        "-A OUTPUT -p tcp -m multiport --dports 0,80:82,65535 -j ACCEPT\n" +
        "-A OUTPUT \{axis} \{prefix}2 -p tcp --dport 81 -j DROP\n" +
        "-A OUTPUT -p tcp -m multiport --dports 0,82,443,65535 -j REJECT\n" +
        "-A OUTPUT \{axis} \{any} -p tcp -m multiport --dports 0,81,65535 -j DROP\nCOMMIT\n"
      let parsed = parse(rules)
      assert_eq(parsed.diagnostics, [])
      let table = parsed.policy.tables[0]
      let entries = table.chains[0].rules
      for (i, start, end) in [(0, 1, 5), (2, 4, 9)] {
        let range : IpRange = if table.is_ipv6 {
          V6({
            start: Ipv6Addr::parse("\{prefix}\{start}").unwrap(),
            end: Ipv6Addr::parse("\{prefix}\{end}").unwrap(),
          })
        } else {
          V4({
            start: Ipv4Addr::parse("\{prefix}\{start}").unwrap().value,
            end: Ipv4Addr::parse("\{prefix}\{end}").unwrap().value,
          })
        }
        let rule = entries[i]
        let match_space = if axis == "-s" {
          { ..rule.match_space, src_ip: range, }
        } else {
          { ..rule.match_space, dst_ip: range, }
        }
        entries[i] = { ..rule, match_space, }
      }
      let (diags, budget, _) = analyze_table_rules_with_budget(table, 10000)
      assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
        ("FW001", 4, Some(3)),
        ("FW003", 5, Some(3)),
        ("FW003", 6, Some(3)),
      ])
      // The two DROP/REJECT queries share several buckets with the ACCEPT.
      assert_eq(budget.overlap_comparisons, 2)
    }
  }
}

///|
test "destination trie deduplicates equal prefixes across wildcard protocol queries" {
  for
    (parse, network, host, proto) in [
      (parse_iptables_v4, "192.0.2.0/24", "192.0.2.1", "icmp"),
      (parse_iptables_v6, "2001:db8::/64", "2001:db8::1", "ipv6-icmp"),
    ] {
    let rules = "*filter\n:OUTPUT DROP [0:0]\n" +
      "-A OUTPUT -d \{network} -p \{proto} -j ACCEPT\n" +
      "-A OUTPUT -d \{host} -p \{proto} -j DROP\n" +
      "-A OUTPUT -s \{host} -d \{network} -j DROP\nCOMMIT\n"
    let parsed = parse(rules)
    assert_eq(parsed.diagnostics, [])
    let (diags, budget, _) = analyze_table_rules_with_budget(
      parsed.policy.tables[0],
      10000,
    )
    assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
      ("FW001", 4, Some(3)),
      ("FW003", 5, Some(3)),
    ])
    assert_eq(budget.overlap_comparisons, 1)
  }
}

///|
test "mixed primary keys retain the default axes and separate protocol buckets" {
  let text = StringBuilder::StringBuilder()
  text.write_string("*filter\n:OUTPUT DROP [0:0]\n")
  for i in 0..<64 {
    text.write_string(
      "-A OUTPUT -s 192.0.2.\{i} -p tcp --dport \{1000+i} -j ACCEPT\n",
    )
  }
  text.write_string(
    "-A OUTPUT -p icmp -j DROP\n-A OUTPUT -p icmp -j ACCEPT\nCOMMIT\n",
  )
  let parsed = parse_iptables_v4(text.to_string())
  assert_eq(parsed.diagnostics, [])
  let (diags, budget, _) = analyze_table_rules_with_budget(
    parsed.policy.tables[0],
    10000,
  )
  assert_false(budget.switched_axes)
  assert_eq(budget.occlusion_comparisons, 1)
  assert_eq(diags.map(d => (d.code, d.line, d.related_line)), [
    ("FW001", 68, Some(67)),
  ])
}

///|
test "FW003 truncates midway through a row and keeps later diagnoses in order" {
  let text = StringBuilder::StringBuilder()
  text.write_string("*filter\n:OUTPUT DROP [0:0]\n:INPUT DROP [0:0]\n")
  for i in 0..<70 {
    text.write_string("-A OUTPUT -p tcp --sport \{1000+i} -j ACCEPT\n")
  }
  for i in 0..<60 {
    text.write_string("-A OUTPUT -p tcp -d 198.51.100.\{i} -j DROP\n")
  }
  text.write_string(
    "-A OUTPUT -p tcp -d 198.51.100.59 -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  let parsed = parse_iptables_v4(text.to_string())
  assert_eq(parsed.diagnostics, [])
  let (diags, budget, _) = analyze_table_rules_with_budget(
    parsed.policy.tables[0],
    10000,
  )
  assert_eq(budget.overlap_reports, 4096)
  assert_eq(budget.overlap_comparisons, 4097)
  assert_true(budget.overlap_truncated)
  // 58 full rows of 70 pairs leave room for 36 of line 132's conflicts.
  assert_eq(diags.length(), 4099)
  assert_eq(diags[4095:].map(d => (d.code, d.line, d.related_line)), [
    ("FW003", 132, Some(39)),
    ("FW008", 132, Some(40)),
    ("FW001", 134, Some(133)),
    ("FW007", 135, None),
  ])
  assert_true(diags[4096].message.contains("FW003 report limit (4096)"))
}
