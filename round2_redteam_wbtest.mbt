///|
test "round2 R2-01 & M-A: reject short-option equals, long abbreviations, glued quotes, and whitespace args" {
  for
    bad in [
      "-A INPUT -p tcp --dport 22 -j=ACCEPT", "-A INPUT -p tcp --dport 22 -g=C",
      "-A INPUT -s=10.0.0.0/8 -j ACCEPT", "-A INPUT -d=10.0.0.0/8 -j ACCEPT", "-A INPUT -p=tcp --dport 22 -j ACCEPT",
      "-A INPUT -i=eth0 -j ACCEPT", "-A INPUT -o=eth0 -j ACCEPT", "-A INPUT -m=limit -j ACCEPT",
      "-A INPUT -p tcp --dport 22 --pro udp -j ACCEPT", "-A INPUT --sr 1.2.3.4 -j ACCEPT",
      "-A INPUT --sou=1.2.3.4 -j ACCEPT", "-A INPUT --de 1.2.3.4 -j ACCEPT", "-A INPUT -p tcp --sp 22 -j ACCEPT",
      "-A INPUT -p tcp --dp 22 -j ACCEPT", "-A INPUT -p tcp --dpo 22 -j ACCEPT",
      "-A INPUT --in eth0 -j ACCEPT", "-A INPUT --ou eth0 -j ACCEPT", "-A INPUT --mat limit -j ACCEPT",
      "-A INPUT -p tcp --dport 22 -j\"ACCEPT\"", "-A INPUT -j \" \"", "-A INPUT -m \" \" -j ACCEPT",
    ] {
    let parsed = parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n:C - [0:0]\n\{bad}\nCOMMIT\n",
    )
    assert_true(parsed.diagnostics.any(d => d.code == "PARSE004"))
    assert_true(parsed.policy.tables[0].has_parse_errors)
  }
  // Distinct xtables extension flags remain accepted (no false positives).
  for
    ok in [
      "-A INPUT -m mark --mark 0x1 -j ACCEPT", "-A INPUT -m mac --mac-source 00:11:22:33:44:55 -j ACCEPT",
      "-A INPUT -m set --match-set allowlist src -j ACCEPT", "-A INPUT -m connlimit --connlimit-above 10 -j DROP",
      "-A INPUT -m conntrack --ctstatus ASSURED -j ACCEPT", "-A INPUT -m statistic --mode random -j DROP",
      "-A INPUT -m string --string GET -j DROP",
    ] {
    let parsed = parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n\{ok}\nCOMMIT\n",
    )
    assert_true(parsed.diagnostics.is_empty())
  }
}

///|
test "round2 H-B, M-B & L-A: lexer word stops, known tables, counter spacing, inter-table errors, COMMIT extra" {
  let bad_inputs = [
    "*filter[0:0]\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
    "*filter\"unterminated\n:INPUT DROP [0:0]\nCOMMIT\n", "*bogus\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
    "*filter\n:INPUT DROP[0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
    "*filter\n:INPUT ACCEPT [0:0]\n[0:0]-A INPUT -p tcp --dport 22 -j DROP\nCOMMIT\n",
    "*filter\n:INPUT DROP [0:0]\nCOMMIT\n\"unterm\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n",
    "*filter\n:INPUT DROP [0:0]\nCOMMIT\ngarbage\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n",
    "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n*\n*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  ]
  for src in bad_inputs {
    let parsed = parse_iptables_v4(src)
    assert_false(parsed.diagnostics.is_empty())
    assert_true(parsed.policy.tables.any(t => t.has_parse_errors))
  }
  let commit_extra = parse_iptables_v4(
    "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT extra\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
  )
  assert_false(commit_extra.diagnostics.is_empty())
  assert_true(commit_extra.policy.tables.all(t => t.has_parse_errors))
}

///|
test "round2 H-A, H2-gap & M-C: QUEUE builtin, -g NFQUEUE, CLUSTERIP, and state heuristic pairing" {
  let queue_chain = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n:QUEUE - [0:0]\nCOMMIT\n",
  )
  assert_true(queue_chain.diagnostics.any(d => d.code == "PARSE003"))
  let goto_queue = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -g QUEUE\nCOMMIT\n",
  )
  assert_true(goto_queue.diagnostics.any(d => d.code == "PARSE004"))
  let goto_nfq = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -g NFQUEUE\nCOMMIT\n",
  )
  let goto_diags = analyze_policy(goto_nfq.policy)
  assert_true(goto_diags.any(d => d.code == "FW005"))
  assert_false(goto_diags.any(d => d.message.contains("unmodeled target")))
  let cip = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j CLUSTERIP\nCOMMIT\n",
  )
  let cip_diags = analyze_policy(cip.policy)
  assert_false(cip_diags.any(d => d.code == "FW005"))
  assert_true(
    cip_diags.any(d => d.code == "FW008" && d.message.contains("CLUSTERIP")),
  )
  // M-C: bare/mismatched --ctstate / --state must NOT be suppressed as ESTABLISHED heuristic
  for
    rule in [
      "-A INPUT --ctstate ESTABLISHED -j ACCEPT", "-A INPUT --state ESTABLISHED,RELATED -j ACCEPT",
      "-A INPUT -m state --ctstate ESTABLISHED -j ACCEPT", "-A INPUT -m conntrack --state ESTABLISHED -j ACCEPT",
      "-A INPUT -m conntrack --ctstate ESTABLISHED -m state -j ACCEPT",
    ] {
    let diags = analyze_policy(
      parse_iptables_v4("*filter\n:INPUT DROP [0:0]\n\{rule}\nCOMMIT\n").policy,
    )
    assert_true(diags.any(d => d.code == "FW008"))
  }
}

///|
test "round2 H3-gap, M2-gap, M3-gap, M4-gap, R2-02 & M5-gap" {
  // H3-gap: merge_sub_accept_exact unconditional overflow emits region limit reason (never [])
  let sb_h3 = StringBuilder::StringBuilder()
  sb_h3.write_string("*filter\n:INPUT DROP [0:0]\n:SUB - [0:0]\n")
  for i in 1..<=32 {
    sb_h3.write_string(
      "-A INPUT -s 192.0.2.\{i}/32 -p tcp --dport 22 -j ACCEPT\n",
    )
  }
  sb_h3.write_string(
    "-A INPUT -j SUB\n-A SUB -s 192.0.2.33/32 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  let d_h3 = analyze_policy(parse_iptables_v4(sb_h3.to_string()).policy)
  assert_false(d_h3.any(d => d.message.contains("under condition(s) []")))
  assert_true(
    d_h3.any(d => {
      d.message.contains("flow region limit (32 per bucket) exceeded") &&
      d.related_line is Some(_)
    }),
  )
  // M2-gap (2a GOTO, 2b end-of-chain, 2c return_matched): never emit []
  let sb_goto = StringBuilder::StringBuilder()
  sb_goto.write_string(
    "*filter\n:INPUT ACCEPT [0:0]\n:MID - [0:0]\n:S1 - [0:0]\n:S2 - [0:0]\n" +
    "-A INPUT -j MID\n-A INPUT -j DROP\n-A MID -s 10.0.0.0/8 -g S1\n-A MID -s 172.16.0.0/12 -g S2\n-A MID -j DROP\n",
  )
  for i in 0..<16 {
    sb_goto.write_string("-A S1 -s 10.0.0.\{i * 2 + 1}/32 -j DROP\n")
    sb_goto.write_string("-A S2 -s 172.16.0.\{i * 2 + 1}/32 -j DROP\n")
  }
  sb_goto.write_string("COMMIT\n")
  let d_goto = analyze_policy(parse_iptables_v4(sb_goto.to_string()).policy)
  assert_false(d_goto.any(d => d.message.contains("control flow []")))
  assert_true(d_goto.any(d => d.message.contains("flow region limit")))
  let sb_ret = StringBuilder::StringBuilder()
  sb_ret.write_string("*filter\n:INPUT DROP [0:0]\n")
  for i in 0..<=32 {
    sb_ret.write_string("-A INPUT -s 192.0.2.\{i}/32 -j RETURN\n")
  }
  sb_ret.write_string("-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
  let d_ret = analyze_policy(parse_iptables_v4(sb_ret.to_string()).policy)
  assert_false(d_ret.any(d => d.message.contains("unmodeled condition(s) []")))
  assert_true(d_ret.any(d => d.message.contains("flow region limit")))
  // M3-gap: rule-level FW007 clears stale default_uncertain / default_evidence
  let d_m3 = analyze_policy(
    parse_iptables_v4(
      "*filter\n:INPUT ACCEPT [0:0]\n" +
      "-A INPUT -s 0.0.0.0/1 -p tcp --dport 22 -j ACCEPT\n" +
      "-A INPUT -s 128.0.0.0/1 -p tcp --dport 22 -i eth0 -j DROP\n" +
      "-A INPUT -p tcp --dport 3306 -m limit --limit 1/min -j DROP\nCOMMIT\n",
    ).policy,
  )
  let mysql = d_m3.filter(d => {
    d.code == "FW008" && d.message.contains("3306/MySQL")
  })
  assert_eq(mysql.length(), 1)
  assert_eq(mysql[0].related_line, Some(5))
  assert_false(mysql[0].message.contains("INPUT:line 4 (DROP)"))
  // R2-02: built-in target extension (MARK) survives >64 normal flow reasons
  let sb_r202 = StringBuilder::StringBuilder()
  sb_r202.write_string("*filter\n:INPUT ACCEPT [0:0]\n")
  for i in 1..<=70 {
    sb_r202.write_string(
      "-A INPUT -p tcp --dport 22 -m limit --limit \{i}/s -j DROP\n",
    )
  }
  sb_r202.write_string("-A INPUT -p tcp --dport 22 -j MARK\nCOMMIT\n")
  let d_r202 = analyze_policy(parse_iptables_v4(sb_r202.to_string()).policy)
  assert_true(d_r202.any(d => d.code == "FW008" && d.message.contains("MARK")))
  // M5-gap: -o + / ! -o + hook-aware semantics in analyzer and trace
  let fwd_pos = parse_iptables_v4(
    "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -o + -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  assert_true(analyze_policy(fwd_pos.policy).any(d => d.code == "FW007"))
  let fwd_neg = parse_iptables_v4(
    "*filter\n:FORWARD DROP [0:0]\n-A FORWARD ! -o + -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  assert_eq(analyze_policy(fwd_neg.policy), [])
  let inp_pos = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -o + -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  assert_eq(analyze_policy(inp_pos.policy), [])
  let inp_neg = parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n-A INPUT ! -o + -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  assert_true(analyze_policy(inp_neg.policy).any(d => d.code == "FW007"))
  let pkt = Packet::new(
    IpAddr::parse("203.0.113.1").unwrap(),
    IpAddr::parse("198.51.100.1").unwrap(),
    Tcp,
    12345,
    22,
  ).unwrap()
  let tr_in = trace_packet(
    parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n-A INPUT -i + -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
    ).policy,
    pkt,
    "filter",
    "INPUT",
  )
  assert_true(tr_in.outcome is RuleVerdict(Accept))
  // M4-gap: max_flow_depth does not suppress region_truncated FW008
  let sb_depth = StringBuilder::StringBuilder()
  sb_depth.write_string("*filter\n:INPUT DROP [0:0]\n")
  for i in 0..<64 {
    sb_depth.write_string(":C\{i} - [0:0]\n")
  }
  for i in 1..<=33 {
    sb_depth.write_string(
      "-A INPUT -p tcp --sport \{i} -m limit --limit 1/s -j DROP\n",
    )
  }
  sb_depth.write_string("-A INPUT -s 198.51.100.1/32 -j C0\n")
  for i in 0..<63 {
    sb_depth.write_string("-A C\{i} -j C\{i + 1}\n")
  }
  sb_depth.write_string("COMMIT\n")
  let d_depth = analyze_policy(parse_iptables_v4(sb_depth.to_string()).policy)
  assert_true(d_depth.any(d => d.message.contains("depth limit")))
  assert_true(d_depth.any(d => d.message.contains("flow region limit")))
}

///|
test "round2 H1, H2 & M3: reason char cap, cycle report cap, and invisible Unicode controls" {
  // H2: dense clique caps FW004 at max_cycle_reports and emits one truncation FW008
  let sb = StringBuilder::StringBuilder()
  sb.write_string("*filter\n:INPUT DROP [0:0]\n")
  let k = 26
  for i in 0..<k {
    sb.write_string(":C\{i} - [0:0]\n")
  }
  sb.write_string("-A INPUT -j C0\n")
  for i in 0..<k {
    if i + 1 < k {
      sb.write_string("-A C\{i} -j C\{i + 1}\n")
    }
    for j in 0..<=i {
      sb.write_string("-A C\{i} -j C\{j}\n")
    }
  }
  sb.write_string("COMMIT\n")
  let diags = analyze_topology(parse_iptables_v4(sb.to_string()).policy)
  let fw004 = diags.filter(d => d.code == "FW004")
  assert_eq(fw004.length(), max_cycle_reports)
  assert_true(
    diags.any(d => {
      d.code == "FW008" && d.message.contains("cycle reporting limit")
    }),
  )
  // H1: merge_flow_reasons bounds total character count even below 64 items
  let long_flags : Array[String] = []
  for i in 0..<40 {
    let f = StringBuilder::StringBuilder()
    f.write_string("--f\{i}")
    while f.to_string().char_length() < 120 {
      f.write_char('x')
    }
    long_flags.push(f.to_string())
  }
  let capped = merge_flow_reasons([], long_flags)
  assert_true(capped.length() < long_flags.length())
  assert_eq(capped[capped.length() - 1], omitted_flow_reasons)
  // M3: expanded blank/filler/space/variation-selector Unicode chars are controls
  for
    ch in [
      '\u{00A0}', '\u{06DD}', '\u{115F}', '\u{1160}', '\u{1680}', '\u{2000}', '\u{200A}',
      '\u{202F}', '\u{205F}', '\u{2065}', '\u{2800}', '\u{3000}', '\u{3164}', '\u{FE0F}',
      '\u{FFA0}', '\u{E0100}',
    ] {
    assert_true(@terminal.is_control(ch))
  }
}
