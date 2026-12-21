///|
test "redteam H1 & M1: reject abbreviated jump/goto and attached or equals option spellings" {
  for
    bad in [
      "-A INPUT -p tcp --dport 22 --jum ACCEPT", "-A INPUT -p tcp --dport 22 --ju ACCEPT",
      "-A INPUT -p tcp --dport 22 --j ACCEPT", "-A INPUT -p tcp --dport 22 --jum=ACCEPT",
      "-A INPUT -p tcp --dport 22 --got C", "-A INPUT -p tcp --dport 22 --go C",
      "-A INPUT -s 10.0.0.0/8 --source=192.0.2.1 -j ACCEPT", "-A INPUT -ptcp --dport 22 -j ACCEPT",
    ] {
    let parsed = parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n:C - [0:0]\n\{bad}\nCOMMIT\n",
    )
    assert_true(parsed.diagnostics.any(d => d.code == "PARSE004"))
    assert_true(parsed.policy.tables[0].has_parse_errors)
  }
  let bad_port = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 99999 -j ACCEPT\nCOMMIT\n",
  )
  assert_true(bad_port.diagnostics.any(d => d.code == "PARSE006"))
  assert_true(bad_port.policy.tables[0].has_parse_errors)
}

///|
test "redteam H2: verdict-capable target extensions emit FW008 even under DROP" {
  for ext in ["NFQUEUE", "QUEUE", "SYNPROXY"] {
    let rules = "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j \{ext}\n-A INPUT -j DROP\nCOMMIT\n"
    let parsed = parse_iptables_v4(rules)
    assert_true(parsed.diagnostics.is_empty())
    let diags = analyze_policy(parsed.policy)
    assert_true(
      diags.any(d => {
        d.code == "FW008" &&
        d.message.contains("22/SSH") &&
        d.message.contains("unmodeled target '\{ext}'")
      }),
    )
  }
  let broad = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -j NFQUEUE\n-A INPUT -j DROP\nCOMMIT\n",
  )
  assert_true(
    analyze_policy(broad.policy).any(d => {
      d.code == "FW008" &&
      d.message.contains("unknown effective destination port scope") &&
      d.message.contains("unmodeled target 'NFQUEUE'")
    }),
  )
}

///|
test "redteam H3: mixed explicit_dst batch overflow preserves overflow_unknown" {
  let sb = StringBuilder::StringBuilder()
  sb.write_string(
    "*filter\n:INPUT DROP [0:0]\n:MID - [0:0]\n:SUB - [0:0]\n" +
    "-A INPUT -m limit --limit 1/min -j MID\n",
  )
  for i in 1..<=31 {
    sb.write_string(
      "-A MID -m limit --limit 2/min -p tcp --sport \{i} -m multiport --dports 22,2375,3306,3389,5432,6379,27017 -j ACCEPT\n",
    )
  }
  sb.write_string(
    "-A MID -i eth0 -j SUB\n" +
    "-A SUB -p tcp --sport 1 -m multiport --dports 22,2375,3306,3389,5432,6379,27017 -j ACCEPT\n" +
    "-A SUB -p tcp --sport 2 -j ACCEPT\nCOMMIT\n",
  )
  let parsed = parse_iptables_v4(sb.to_string())
  assert_true(parsed.diagnostics.is_empty())
  let diags = analyze_policy(parsed.policy)
  assert_true(
    diags.any(d => {
      d.chain == "INPUT" &&
      d.code == "FW008" &&
      d.message.contains("unknown effective destination port scope")
    }),
  )
  assert_false(
    diags.any(d => {
      d.chain == "INPUT" &&
      d.message.contains("combined ACCEPT rules") &&
      d.message.contains("sensitive port(s)")
    }),
  )
}

///|
test "redteam M2, M3, M4, M5 & unconditional overflow reason" {
  // M2: non-Jump include_opaque_skip overflow records provenance on returned.possible
  // Use --sport 1..33 so complement stays 1 PortSet box and note_split_overflow does not fire.
  let sb2 = StringBuilder::StringBuilder()
  sb2.write_string("*filter\n:INPUT ACCEPT [0:0]\n")
  for i in 1..<=33 {
    sb2.write_string(
      "-A INPUT -p tcp --sport \{i} -m limit --limit 1/s -j DROP\n",
    )
  }
  sb2.write_string("-A INPUT -j DROP\nCOMMIT\n")
  let d2 = analyze_policy(parse_iptables_v4(sb2.to_string()).policy)
  assert_true(
    d2.any(d => {
      d.code == "FW008" &&
      d.message.contains("default chain policy ACCEPT") &&
      d.message.contains("INPUT:line 35 (DROP)") &&
      d.related_line == Some(3)
    }),
  )
  // M3: cleared promoted channel does not leak stale default_reasons/span into another channel
  let d3 = analyze_policy(
    parse_iptables_v4(
      "*filter\n:INPUT ACCEPT [0:0]\n" +
      "-A INPUT -s 0.0.0.0/1 ! -i eth0 -p tcp --dport 22 -j ACCEPT\n" +
      "-A INPUT -s 128.0.0.0/1 -p tcp --dport 22 -j DROP\n" +
      "-A INPUT -p tcp --dport 3306 -m limit --limit 1/min -j DROP\nCOMMIT\n",
    ).policy,
  )
  let mysql = d3.filter(d => {
    d.code == "FW008" && d.message.contains("3306/MySQL")
  })
  assert_eq(mysql.length(), 1)
  assert_eq(mysql[0].related_line, Some(5))
  assert_false(mysql[0].message.contains("INPUT:line 3 (ACCEPT)"))
  // M4: merge_flow_reasons retains critical truncation reasons past max_flow_reasons
  let full : Array[String] = []
  for i in 0..<max_flow_reasons {
    full.push("A:line \{i} (DROP)")
  }
  full.push(omitted_flow_reasons)
  let merged = merge_flow_reasons(full, ["flow evaluation step budget exceeded"])
  assert_true(merged.contains("flow evaluation step budget exceeded"))
  assert_eq(merged[max_flow_reasons], omitted_flow_reasons)
  // M5: bare wildcard -i + is always true on INPUT; ! -i + is unsatisfiable
  let d5_pos = analyze_policy(
    parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -i + -j ACCEPT\nCOMMIT\n",
    ).policy,
  )
  assert_true(
    d5_pos.any(d => d.code == "FW007" && d.message.contains("22/SSH")),
  )
  let d5_neg = analyze_policy(
    parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 ! -i + -j DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
    ).policy,
  )
  assert_true(
    d5_neg.any(d => d.code == "FW007" && d.message.contains("22/SSH")),
  )
  let d5_dead = analyze_policy(
    parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 ! -i + -j ACCEPT\nCOMMIT\n",
    ).policy,
  )
  assert_eq(d5_dead, [])
  // Dynamic Finding 1: unconditional accepted.exact overflow never prints empty []
  let sb_ov = StringBuilder::StringBuilder()
  sb_ov.write_string("*filter\n:INPUT DROP [0:0]\n")
  for i in 0..<=32 {
    sb_ov.write_string(
      "-A INPUT -s 192.0.2.\{i}/32 -p tcp --dport 22 -j ACCEPT\n",
    )
  }
  sb_ov.write_string("COMMIT\n")
  let d_ov = analyze_policy(parse_iptables_v4(sb_ov.to_string()).policy)
  assert_false(d_ov.any(d => d.message.contains("under condition(s) []")))
  assert_true(d_ov.any(d => d.message.contains("flow region limit")))
}

///|
test "redteam M6, M7, M8 & M10: table scoping, EOF errors, FW004 dedup, and invisible controls" {
  // M6: malformed *nat header does not poison prior clean *filter or invent duplicate *filter
  for hdr in ["*nat \"unterminated", "*nat extra"] {
    let parsed = parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n" +
      "\{hdr}\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -j ACCEPT\nCOMMIT\n",
    )
    assert_eq(parsed.policy.tables.length(), 2)
    assert_eq(parsed.policy.tables[0].name, "filter")
    assert_false(parsed.policy.tables[0].has_parse_errors)
    assert_eq(parsed.policy.tables[1].name, "nat")
    assert_true(parsed.policy.tables[1].has_parse_errors)
  }
  // M7: trailing lex error after COMMIT taints last committed table
  let eof_err = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\nCOMMIT\n\"unterminated",
  )
  assert_true(eof_err.diagnostics.any(d => d.code == "PARSE001"))
  assert_true(eof_err.policy.tables[0].has_parse_errors)
  // M8: duplicate back edges between same chain pair emit one FW004
  let sb = StringBuilder::StringBuilder()
  sb.write_string(
    "*filter\n:INPUT DROP [0:0]\n:C0 - [0:0]\n:C1 - [0:0]\n-A INPUT -j C0\n-A C0 -j C1\n",
  )
  for _ in 0..<20 {
    sb.write_string("-A C1 -j C0\n")
  }
  sb.write_string("COMMIT\n")
  let fw004 = analyze_topology(parse_iptables_v4(sb.to_string()).policy).filter(d => {
      d.code == "FW004"
    },
  )
  assert_eq(fw004.length(), 1)
  // M10: invisible/format Unicode chars are classified as controls
  for
    ch in [
      '\u{00AD}', '\u{034F}', '\u{180E}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}',
      '\u{FEFF}', '\u{E0001}',
    ] {
    assert_true(@terminal.is_control(ch))
  }
}
