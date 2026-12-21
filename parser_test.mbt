///|
test "parse full ipv4 iptables-save with comments, stateful modules, and custom chains" {
  let src =
    #|# Sample production iptables-save
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|:WEB_IN - [0:0]
    #|-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -m comment --comment "admin ssh" -j ACCEPT
    #|-A INPUT ! -s 192.168.0.0/16 -p 6 --dport 80:443 -j WEB_IN
    #|-A WEB_IN -j REJECT --reject-with icmp-port-unreachable
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(res.diagnostics.length(), 0)
  assert_false(res.policy.is_ipv6)
  let filter = res.policy.find_table("filter").unwrap()
  assert_true(filter.committed)
  assert_eq(filter.chains.length(), 4)
  let input_chain = filter.find_chain("INPUT").unwrap()
  assert_eq(input_chain.default_policy, Drop)
  assert_eq(input_chain.rules.length(), 3)
  // Rule 0: conntrack rule marked unmodeled so M3 won't falsely claim shadowing
  let r0 = input_chain.rules[0]
  assert_eq(r0.line, 7)
  assert_true(r0.has_unmodeled_match)
  assert_false(r0.is_exact_match_space())
  assert_eq(r0.action, Accept)
  // Rule 1: exact 5-tuple match space with comment
  let r1 = input_chain.rules[1]
  assert_eq(r1.line, 8)
  assert_true(r1.is_exact_match_space())
  assert_eq(r1.comment, Some("admin ssh"))
  assert_eq(r1.match_space.proto, Tcp)
  assert_eq(
    r1.match_space.dst_port,
    @moon_fwcheck.PortSet::from_range(
      @moon_fwcheck.PortRange::parse("22").unwrap(),
    ),
  )
  // Rule 2: negated source + numeric protocol "6" canonicalized to Tcp + jump
  let r2 = input_chain.rules[2]
  assert_true(r2.negate_src_ip)
  assert_false(r2.is_exact_match_space())
  assert_eq(r2.match_space.proto, Tcp)
  assert_eq(r2.action, Jump("WEB_IN"))
  // Custom chain
  let web = filter.find_chain("WEB_IN").unwrap()
  assert_eq(web.default_policy, None)
  assert_eq(web.rules[0].action, Reject)
}

///|
test "parse ip6tables-save and insert ordering (-I)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 2001:db8::/32 -p tcp --dport 443 -j ACCEPT
    #|-I INPUT 1 -s ::1 -j ACCEPT
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v6(src)
  assert_eq(res.diagnostics.length(), 0)
  assert_true(res.policy.is_ipv6)
  let input_chain = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap()
  assert_eq(input_chain.rules.length(), 2)
  // -I INPUT 1 inserted ::1 rule ahead of 2001:db8::/32
  assert_eq(input_chain.rules[0].line, 4)
  assert_eq(input_chain.rules[1].line, 3)
  assert_true(input_chain.rules[0].match_space.src_ip.is_v6())
}

///|
test "parse reports precise diagnostics and recovers across bad lines" {
  let src =
    #|*filter
    #|:INPUT INVALID [0:0]
    #|-A INPUT -s 2001:db8::/32 -j ACCEPT
    #|-A INPUT --dport 22 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -j
  let res = @moon_fwcheck.parse_iptables_v4(src)
  // Expect 5 diagnostics:
  // line 2: invalid chain policy (PARSE003)
  // line 3: IPv6 CIDR inside IPv4 iptables-save (PARSE005)
  // line 4: --dport without -p tcp/udp (PARSE006)
  // line 6: missing target argument after -j (PARSE004)
  // line 1: *filter missing COMMIT at EOF (PARSE002)
  assert_eq(res.diagnostics.length(), 5)
  assert_eq(res.diagnostics[0].code, "PARSE003")
  assert_eq(res.diagnostics[0].span.line, 2)
  assert_eq(res.diagnostics[1].code, "PARSE005")
  assert_eq(res.diagnostics[1].span.line, 3)
  assert_eq(res.diagnostics[2].code, "PARSE006")
  assert_eq(res.diagnostics[2].span.line, 4)
  assert_eq(res.diagnostics[3].code, "PARSE004")
  assert_eq(res.diagnostics[3].span.line, 6)
  assert_eq(res.diagnostics[4].code, "PARSE002")
  assert_eq(res.diagnostics[4].span.line, 1)
  // Parser recovered and still kept valid rule on line 5!
  let filter = res.policy.find_table("filter").unwrap()
  assert_false(filter.committed)
  let input_chain = filter.find_chain("INPUT").unwrap()
  assert_eq(input_chain.rules.length(), 1)
  assert_eq(input_chain.rules[0].line, 5)
}

///|
test "parse bare ACL snippet without explicit table or COMMIT" {
  let src =
    #|-A INPUT -s 0.0.0.0/0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j DROP
  let res = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(res.diagnostics.length(), 0)
  let input_chain = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap()
  assert_eq(input_chain.rules.length(), 2)
}

///|
test "parse iptables-save -c leading rule counters and reject malformed counters" {
  let src =
    #|*filter
    #|:INPUT DROP [10:640]
    #|[42:3500] -A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT
    #|[0:0] -I INPUT 1 -i lo -j ACCEPT
    #|[bad:cnt] -A INPUT -j DROP
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  // Line 5 malformed counter `[bad:cnt]` must fail closed with PARSE002
  assert_eq(res.diagnostics.length(), 1)
  assert_eq(res.diagnostics[0].code, "PARSE002")
  assert_eq(res.diagnostics[0].span.line, 5)
  let filter = res.policy.find_table("filter").unwrap()
  assert_true(filter.has_parse_errors)
  let input_chain = filter.find_chain("INPUT").unwrap()
  assert_eq(input_chain.rules.length(), 2)
  // `-I INPUT 1` on line 4 was inserted before `-A` on line 3
  assert_eq(input_chain.rules[0].line, 4)
  assert_eq(input_chain.rules[0].in_iface, Some("lo"))
  assert_eq(input_chain.rules[1].line, 3)
}

///|
test "parse stores raw state clauses without embedding analyzer suppression heuristics" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|-A INPUT -m conntrack --ctstate NEW -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -m limit --limit 1000/sec -j ACCEPT
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(res.diagnostics.length(), 0)
  let rules = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap().rules
  assert_eq(rules[0].unmodeled_modules, ["conntrack"])
  assert_eq(rules[0].state_clauses.length(), 1)
  assert_eq(rules[0].state_clauses[0].flag, "--ctstate")
  assert_eq(rules[0].state_clauses[0].states, ["ESTABLISHED", "RELATED"])
  assert_false(rules[0].state_clauses[0].negated)
  assert_eq(rules[0].unmodeled_flags, [])
  assert_eq(rules[1].state_clauses[0].states, ["NEW"])
  assert_eq(rules[2].unmodeled_modules, ["limit"])
  assert_eq(rules[2].unmodeled_flags, ["--limit"])
}

///|
test "parse collects modules, state clauses, and unmodeled flags completely and order-independently" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m tcp --dport 22 --tcp-flags SYN,ACK SYN --syn -j ACCEPT
    #|-A INPUT -p tcp -m tcp --dport 22 --syn --tcp-flags SYN,ACK SYN -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -m limit -m limit --limit 100/s --limit 100/s --state NEW -j ACCEPT
    #|-A INPUT -p tcp --dport 22 --state NEW -m limit --limit 100/s -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 8000,8001,9000:9010 -j ACCEPT
    #|-A INPUT -m multiport --dports 80,443 -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 80,99999 -j ACCEPT
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  // Line 8 missing -p tcp/udp, line 9 invalid port 99999 => 2 PARSE006 diagnostics
  assert_eq(res.diagnostics.length(), 2)
  assert_eq(res.diagnostics[0].code, "PARSE006")
  assert_eq(res.diagnostics[0].span.line, 8)
  assert_eq(res.diagnostics[1].code, "PARSE006")
  assert_eq(res.diagnostics[1].span.line, 9)
  let rules = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap().rules
  assert_eq(rules.length(), 5)
  // Swapping --tcp-flags and --syn produces identical sorted flag lists
  assert_eq(rules[0].unmodeled_flags, ["--syn", "--tcp-flags"])
  assert_eq(rules[1].unmodeled_flags, ["--syn", "--tcp-flags"])
  // Duplicate module/flag deduplicated; --state preserved alongside -m limit regardless of order
  assert_eq(rules[2].unmodeled_modules, ["limit"])
  assert_eq(rules[2].state_clauses[0].flag, "--state")
  assert_eq(rules[2].unmodeled_flags, ["--limit"])
  assert_eq(rules[3].unmodeled_modules, ["limit"])
  assert_eq(rules[3].state_clauses[0].flag, "--state")
  assert_eq(rules[3].unmodeled_flags, ["--limit"])
  // multiport --dports parsed as first-class exact PortSet (coalesces 8000,8001 -> 8000:8001)
  assert_true(rules[4].has_explicit_dst_port)
  assert_true(rules[4].is_exact_match_space())
  assert_eq(rules[4].match_space.dst_port.to_string(), "8000:8001,9000:9010")
  // Acceptance check (P1 #1): exact multiport rule yields identical result across Rule & MatchSpace
  let p_src = @moon_fwcheck.Ipv4Addr::parse("1.2.3.4").unwrap()
  let p_dst = @moon_fwcheck.Ipv4Addr::parse("5.6.7.8").unwrap()
  for port in [22, 80, 8000, 8001, 9005, 9999] {
    assert_eq(
      rules[4].matches_v4(p_src, p_dst, Tcp, 50000, port),
      rules[4].match_space.matches_v4(p_src, p_dst, Tcp, 50000, port),
    )
  }
}

///|
test "parse supports -g/--goto and counter-only rules, drops lex-corrupted lines, and rejects undeclared explicit-table chains" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:CUSTOM_NEXT - [0:0]
    #|-A INPUT -p tcp --dport 80
    #|-A INPUT -s 10.0.0.0/8 -g CUSTOM_NEXT
    #|-A INPUT -s 10.0.0.0/8 -g ACCEPT
    #|-A INPUT -j ACCEPT "unterminated quote
    #|-A UNDECLARED_CHAIN -j DROP
    #|-A INPUT -s 10.1.0.0/16 -j DROP
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  // Diagnostics:
  // line 7: PARSE001 (unterminated quote — truncated rule must NOT enter AST!)
  // line 6: PARSE004 (-g ACCEPT invalid built-in verdict target)
  // line 8: PARSE003 (undeclared custom chain in explicit *filter table)
  assert_eq(res.diagnostics.length(), 3)
  assert_eq(res.diagnostics[0].code, "PARSE001")
  assert_eq(res.diagnostics[0].span.line, 7)
  assert_eq(res.diagnostics[1].code, "PARSE004")
  assert_eq(res.diagnostics[1].span.line, 6)
  assert_eq(res.diagnostics[2].code, "PARSE003")
  assert_eq(res.diagnostics[2].span.line, 8)
  let filter = res.policy.find_table("filter").unwrap()
  assert_true(filter.find_chain("UNDECLARED_CHAIN") is None)
  let rules = filter.find_chain("INPUT").unwrap().rules
  // Only lines 4 (Count), 5 (Goto), and 9 (Drop) entered AST — lex-corrupted line 7 was dropped!
  assert_eq(rules.length(), 3)
  assert_eq(rules[0].line, 4)
  assert_eq(rules[0].action, Count)
  assert_eq(rules[1].line, 5)
  assert_eq(rules[1].action, Goto("CUSTOM_NEXT"))
  assert_eq(rules[2].line, 9)
  assert_eq(rules[2].action, Drop)
  // Unified Rule::matches_v4 handles multiport and negation accurately
  let src_multi =
    #|-A INPUT ! -s 192.168.0.0/16 -p tcp -m multiport --dports 80,443 -j ACCEPT
  let r_multi = @moon_fwcheck.parse_iptables_v4(src_multi).policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap().rules[0]
  let pub_ip = @moon_fwcheck.Ipv4Addr::parse("1.2.3.4").unwrap()
  let priv_ip = @moon_fwcheck.Ipv4Addr::parse("192.168.1.5").unwrap()
  let dst_ip = @moon_fwcheck.Ipv4Addr::parse("10.0.0.1").unwrap()
  assert_true(r_multi.matches_v4(pub_ip, dst_ip, Tcp, 50000, 443))
  assert_false(r_multi.matches_v4(pub_ip, dst_ip, Tcp, 50000, 22))
  assert_false(r_multi.matches_v4(priv_ip, dst_ip, Tcp, 50000, 443))
}

///|
test "parse preserves negated multiport on IPv4 & IPv6 and enforces strict iptables limits" {
  // 1. Negated multiport preserves discrete PortSet and negation flag on BOTH IPv4 and IPv6 (P1 #2)
  let r_v4 = @moon_fwcheck.parse_iptables_v4(
      "-A INPUT -p tcp -m multiport ! --dports 80,443 -j ACCEPT",
    ).policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap().rules[0]
  assert_true(r_v4.negate_dst_port)
  assert_false(r_v4.is_exact_match_space())
  assert_eq(r_v4.match_space.dst_port.to_string(), "80,443")
  let v4_s = @moon_fwcheck.Ipv4Addr::parse("1.2.3.4").unwrap()
  let v4_d = @moon_fwcheck.Ipv4Addr::parse("5.6.7.8").unwrap()
  assert_false(r_v4.matches_v4(v4_s, v4_d, Tcp, 50000, 80))
  assert_false(r_v4.matches_v4(v4_s, v4_d, Tcp, 50000, 443))
  assert_true(r_v4.matches_v4(v4_s, v4_d, Tcp, 50000, 22))
  let r_v6 = @moon_fwcheck.parse_iptables_v6(
      "-A INPUT -p tcp -m multiport ! --dports 80,443 -j ACCEPT",
    ).policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap().rules[0]
  assert_true(r_v6.negate_dst_port)
  assert_eq(r_v6.match_space.dst_port.to_string(), "80,443")
  let v6_s = @moon_fwcheck.Ipv6Addr::parse("2001:db8::1").unwrap()
  let v6_d = @moon_fwcheck.Ipv6Addr::parse("2001:db8::2").unwrap()
  assert_false(r_v6.matches_v6(v6_s, v6_d, Tcp, 50000, 80))
  assert_true(r_v6.matches_v6(v6_s, v6_d, Tcp, 50000, 22))
  // 2. Rejects out-of-bounds -I index, trailing COMMIT args, -g to built-in chain, and >15 multiport slots
  let bad =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 80 -j ACCEPT
    #|-I INPUT 3 -p tcp --dport 443 -j ACCEPT
    #|-A INPUT -g OUTPUT
    #|-A INPUT -p tcp -m multiport --dports 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 10:11,20:21,30:31,40:41,50:51,60:61,70:71,80:81 -j ACCEPT
    #|COMMIT trailing_junk
  let res = @moon_fwcheck.parse_iptables_v4(bad)
  // Expect 4 diagnostics:
  // line 5: -I INPUT 3 out of bounds (valid range 1..2) => PARSE004
  // line 6: -g OUTPUT built-in chain forbidden => PARSE004
  // line 7: 16 single ports > 15 slots (before coalescing!) => PARSE006
  // line 8: 8 ranges = 16 slots > 15 slots => PARSE006
  // line 9: trailing token after COMMIT => PARSE002
  assert_eq(res.diagnostics.length(), 5)
  assert_eq(res.diagnostics[0].code, "PARSE004")
  assert_eq(res.diagnostics[0].span.line, 5)
  assert_eq(res.diagnostics[1].code, "PARSE004")
  assert_eq(res.diagnostics[1].span.line, 6)
  assert_eq(res.diagnostics[2].code, "PARSE006")
  assert_eq(res.diagnostics[2].span.line, 7)
  assert_eq(res.diagnostics[3].code, "PARSE006")
  assert_eq(res.diagnostics[3].span.line, 8)
  assert_eq(res.diagnostics[4].code, "PARSE002")
  assert_eq(res.diagnostics[4].span.line, 9)
  let filter = res.policy.find_table("filter").unwrap()
  assert_false(filter.committed)
  assert_eq(filter.find_chain("INPUT").unwrap().rules.length(), 1)
}

///|
test "parse accepts valid -I and --insert positions with and without counters" {
  let cases : Array[(String, Array[Int32])] = [
    ("-I INPUT -p tcp --dport 80 -j ACCEPT", [5, 3, 4]),
    ("-I INPUT 1 -p tcp --dport 80 -j ACCEPT", [5, 3, 4]),
    ("--insert INPUT 2 -p tcp --dport 80 -j ACCEPT", [3, 5, 4]),
    ("-I INPUT 3 -p tcp --dport 80 -j ACCEPT", [3, 4, 5]),
    ("[7:9] -I INPUT 1 -p tcp --dport 80 -j ACCEPT", [5, 3, 4]),
    ("[7:9] --insert INPUT 3 -p tcp --dport 80 -j ACCEPT", [3, 4, 5]),
  ]
  for item in cases {
    let line = item.0
    let expected = item.1
    let source = "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp --dport 443 -j ACCEPT\n\{line}\nCOMMIT\n"
    let res = @moon_fwcheck.parse_iptables_v4(source)
    assert_eq(res.diagnostics, [])
    let rules = res.policy
      .find_table("filter")
      .unwrap()
      .find_chain("INPUT")
      .unwrap().rules
    assert_eq(rules.map(r => r.line), expected)
  }
}

///|
test "parse rejects invalid and overflowing -I insert indices without changing order" {
  let cases : Array[(String, String, String)] = [
    ("-I INPUT ", "0", "invalid insert index"),
    ("-I INPUT ", "-1", "invalid insert index"),
    ("-I INPUT ", "abc", "invalid insert index"),
    ("-I INPUT ", "2147483648", "invalid insert index"),
    ("--insert INPUT ", "4294967297", "invalid insert index"),
    ("[7:9] -I INPUT ", "4294967297", "invalid insert index"),
    ("[7:9] --insert INPUT ", "99999999999999999999", "invalid insert index"),
    ("-I INPUT ", "2147483647", "out of bounds"),
    ("--insert INPUT ", "2147483647", "out of bounds"),
  ]
  for item in cases {
    let prefix = item.0
    let bad = item.1
    let expected_message = item.2
    let line = "\{prefix}\{bad} -p tcp --dport 80 -j ACCEPT"
    let source = "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n\{line}\nCOMMIT\n"
    let res = @moon_fwcheck.parse_iptables_v4(source)
    assert_eq(res.diagnostics.length(), 1)
    assert_eq(res.diagnostics[0].code, "PARSE004")
    assert_eq(res.diagnostics[0].span.line, 4)
    assert_eq(res.diagnostics[0].span.col, prefix.length() + 1)
    assert_true(res.diagnostics[0].message.contains(expected_message))
    let filter = res.policy.find_table("filter").unwrap()
    assert_true(filter.has_parse_errors)
    let rules = filter.find_chain("INPUT").unwrap().rules
    assert_eq(rules.map(r => r.line), [3])
  }
}

///|
test "explicit tables cannot invent ACCEPT for an undeclared hook" {
  let rule = "-A INPUT -p tcp --dport 443 -j DROP\n"
  let parsed = @moon_fwcheck.parse_iptables_v4("*filter\n" + rule + "COMMIT")
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE003"])
  assert_eq(parsed.diagnostics[0].span.line, 2)
  assert_eq(
    @moon_fwcheck.trace_packet(
      parsed.policy,
      trace_test_packet(22),
      "filter",
      "INPUT",
    ).outcome,
    IncompletePolicy(ParseErrors),
  )
  assert_false(
    @moon_fwcheck.analyze_policy(parsed.policy).any(d => d.code == "FW007"),
  )
  let bare = @moon_fwcheck.parse_iptables_v4(rule)
  assert_eq(bare.diagnostics, [])
  assert_eq(
    @moon_fwcheck.trace_packet(
      bare.policy,
      trace_test_packet(22),
      "filter",
      "INPUT",
    ).outcome,
    DefaultPolicy(Accept),
  )
}

///|
test "a chain cannot mask an action and syntax errors recover at the next line" {
  for name in ["ACCEPT", "REJECT", "DROP", "LOG", "RETURN"] {
    for text in [":\{name} -", "-A \{name} -j DROP"] {
      let parsed = @moon_fwcheck.parse_iptables_v4(
        ":INPUT DROP\n\{text}\n-A INPUT -j \{name}",
      )
      assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE003"])
      assert_true(parsed.policy.tables[0].has_parse_errors)
    }
  }
  let parsed = @moon_fwcheck.parse_iptables_v4(
    ":INPUT DROP\n-A INPUT " +
    "! ".repeat(4000) +
    "-j ACCEPT\n-A INPUT -j DROP\n",
  )
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE004"])
  assert_eq(parsed.policy.tables[0].chains[0].rules.map(r => r.line), [3])
}

///|
test "duplicate table names preserve both snapshots and forbid a definitive trace" {
  for initial in ["*filter\n:INPUT ACCEPT\nCOMMIT\n", "-A INPUT -j ACCEPT\n"] {
    let parsed = @moon_fwcheck.parse_iptables_v4(
      initial + "*nat\n:INPUT ACCEPT\nCOMMIT\n*filter\n:INPUT DROP\nCOMMIT\n",
    )
    assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE002"])
    assert_eq(parsed.policy.tables.map(t => t.has_parse_errors), [
      true, false, true,
    ])
    let trace = @moon_fwcheck.trace_packet(
      parsed.policy,
      trace_test_packet(22),
      "filter",
      "INPUT",
    )
    assert_eq(trace.outcome, IncompletePolicy(ParseErrors))
    assert_eq(trace.steps, [])
  }
}

///|
test "a rejected directive before an implicit table belongs to that fragment only" {
  for broken in ["-P INPUT DROP", "[bad] -A INPUT -j DROP", "\""] {
    let parsed = @moon_fwcheck.parse_iptables_v6(
      "*nat\n:INPUT DROP\nCOMMIT\n\{broken}\n-A INPUT -j ACCEPT\n*raw\n:OUTPUT DROP\nCOMMIT\n",
    )
    assert_eq(parsed.diagnostics.length(), 1)
    assert_eq(parsed.policy.tables.map(t => t.has_parse_errors), [
      false, true, false,
    ])
  }
}

///|
test "malformed chain declarations cannot replace defaults or hide trailing rules" {
  for
    bad in [
      ":INPUT ACCEPT [oops]", ":INPUT ACCEPT [0:0] -A INPUT -j DROP", ":INPUT DROP garbage",
      ":INPUT - [0:0]", ":CUSTOM ACCEPT", ":INPUT ACCEPT",
    ] {
    let parsed = @moon_fwcheck.parse_iptables_v4(
      "*filter\n:INPUT DROP\n\{bad}\n-A INPUT -j DROP\nCOMMIT\n",
    )
    assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE003"])
    assert_eq(parsed.diagnostics[0].span.line, 3)
    let table = parsed.policy.tables[0]
    assert_true(table.has_parse_errors)
    assert_eq(table.chains.length(), 1)
    assert_eq(table.chains[0].default_policy, Drop)
    assert_eq(table.chains[0].rules.map(r => r.line), [4])
  }
  let fragment = @moon_fwcheck.parse_iptables_v4(
    "-I MISSING 2 -j DROP\n-A INPUT -j DROP\n:INPUT DROP",
  )
  assert_eq(fragment.diagnostics.map(d => d.code), ["PARSE004"])
  assert_true(fragment.policy.tables[0].find_chain("MISSING") is None)
  let chain = fragment.policy.tables[0].find_chain("INPUT").unwrap()
  assert_eq(chain.default_policy, Drop)
  assert_eq(chain.rules.map(r => r.line), [2])
}

///|
test "reject ignored negations, duplicate interfaces, and contradictory transport selectors" {
  for
    (args, code) in [
      ("! -j ACCEPT", "PARSE004"),
      ("-p tcp --dport 22 -jACCEPT", "PARSE004"),
      ("--jump=ACCEPT", "PARSE004"),
      ("-gNEXT", "PARSE004"),
      ("--goto=NEXT", "PARSE004"),
      ("--goto ! NEXT", "PARSE004"),
      ("-i eth0 ! --in-interface lo", "PARSE004"),
      ("--out-interface wan -o eth0", "PARSE004"),
      ("-i \"\"", "PARSE004"),
      ("-j \"\"", "PARSE004"),
      ("-j ACCEPT --reject-with tcp-reset", "PARSE004"),
      ("--log-level 4 -j DROP", "PARSE004"),
      ("-m conntrack --ctstate ESTABLISHED,,RELATED", "PARSE004"),
      ("-m tcp -p udp", "PARSE006"),
      ("-m udp", "PARSE006"),
      ("-p tcp -p udp -m tcp", "PARSE006"),
      ("-p udp -p tcp -m tcp", "PARSE006"),
      ("! -p tcp --dport 22", "PARSE006"),
      ("-p udp -m multiport --ports 70000", "PARSE006"),
      (
        "-p tcp -m multiport --dports 1:1,2:2,3:3,4:4,5:5,6:6,7:7,8:8", "PARSE006",
      ),
    ] {
    let parsed = @moon_fwcheck.parse_iptables_v4(
      ":INPUT DROP\n-A INPUT \{args}\n-A INPUT -p udp -m udp -j ACCEPT\n",
    )
    assert_eq(parsed.diagnostics.map(d => d.code), [code])
    let table = parsed.policy.tables[0]
    assert_true(table.has_parse_errors)
    assert_eq(table.chains[0].rules.map(r => r.line), [3])
  }
}

///|
test "opaque switches do not consume the negation of the following selector" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    ":INPUT DROP\n-A INPUT -p tcp --syn ! -s 192.0.2.0/24 -j ACCEPT\n",
  )
  assert_eq(parsed.diagnostics, [])
  assert_true(parsed.policy.tables[0].chains[0].rules[0].negate_src_ip)
  let trace = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(22),
    "filter",
    "INPUT",
  )
  assert_eq(trace.outcome, DefaultPolicy(Drop))
}

///|
test "an ambiguous selector cannot silently narrow static exposure or decide the trace" {
  for
    args in [
      "-s 0.0.0.0/0 --src 192.0.2.0/24 -p tcp --dport 22", "-d 192.0.2.1 ! --dst 0.0.0.0/0 -p tcp --dport 22",
      "-p tcp --protocol icmp", "-p tcp --protocol udp --dport 22", "-p tcp ! --sport 22 --sport 80 --dport 22",
      "-p tcp ! --dport 80 --dport 22",
    ] {
    let parsed = @moon_fwcheck.parse_iptables_v4(
      ":INPUT DROP\n-A INPUT \{args} -j ACCEPT\n",
    )
    assert_eq(parsed.diagnostics, [])
    assert_eq(@moon_fwcheck.analyze_policy(parsed.policy).map(d => d.code), [
      "FW008",
    ])
    let trace = @moon_fwcheck.trace_packet(
      parsed.policy,
      trace_test_packet(22),
      "filter",
      "INPUT",
    )
    assert_eq(trace.outcome, UncertainMatch)
  }
}

///|
test "a rejected insertion leaves the next rule and the other table intact" {
  let bad = "[1:40] -I INPUT 1 -p tcp --dport "
  let text = "*filter\r\n:INPUT DROP [0:0]\r\n" +
    bad +
    "70000 -j ACCEPT\r\n" +
    "-A INPUT -p tcp --dport 443 -j DROP\r\nCOMMIT\r\n" +
    "*mangle\r\n:INPUT DROP [0:0]\r\n-A INPUT -p tcp --dport 443 -j ACCEPT\r\nCOMMIT\r\n"
  let parsed = @moon_fwcheck.parse_iptables_v4(text)
  assert_eq(parsed.diagnostics.map(d => (d.code, d.span)), [
    ("PARSE006", @moon_fwcheck.SourceSpan::new(3, bad.length() + 1, 5)),
  ])
  let filter = parsed.policy.find_table("filter").unwrap()
  assert_true(filter.committed && filter.has_parse_errors)
  assert_eq(
    filter.find_chain("INPUT").unwrap().rules.map(r => (r.line, r.action)),
    [(4, Drop)],
  )
  let packet = trace_test_packet(443)
  let incomplete = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet,
    "filter",
    "INPUT",
  )
  assert_eq(incomplete.outcome, IncompletePolicy(ParseErrors))
  assert_eq(incomplete.steps, [])
  let complete = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet,
    "mangle",
    "INPUT",
  )
  assert_eq(complete.outcome, RuleVerdict(Accept))
  assert_eq(complete.stop_span.unwrap().line, 8)
}

///|
test "consecutive inserts keep the original spans, opaque flags and negations" {
  for
    (parse, address) in [
      (@moon_fwcheck.parse_iptables_v4, "192.0.2.0/24"),
      (@moon_fwcheck.parse_iptables_v6, "2001:db8::/32"),
    ] {
    let parsed = parse(
      "-A INPUT -p tcp --dport 22\r\n" +
      "[9:81] -I INPUT 1 -m comment --comment \"月 test\" -p tcp -m multiport --dports ! 80,443 -j ACCEPT\r\n" +
      "--insert INPUT -m scope --unknown x y ! -s \{address} -p tcp --sport 5 --sports 7,9 -j DROP\r\n" +
      "-I INPUT\r\n",
    )
    assert_eq(parsed.diagnostics, [])
    let rules = parsed.policy.tables[0].chains[0].rules
    assert_eq(rules.map(r => (r.line, r.action)), [
      (4, Count),
      (3, Drop),
      (2, Accept),
      (1, Count),
    ])
    assert_true(rules[1].negate_src_ip)
    assert_eq(rules[1].unmodeled_modules, ["scope"])
    assert_eq(rules[1].unmodeled_flags, ["--sports", "--unknown"])
    assert_eq(rules[1].match_space.src_port, @moon_fwcheck.PortSet::any())
    assert_eq(rules[2].span, @moon_fwcheck.SourceSpan::new(2, 8, 2))
    assert_eq(rules[2].comment, Some("月 test"))
    assert_true(rules[2].negate_dst_port)
    assert_eq(rules[2].match_space.dst_port.to_string(), "80,443")
  }
}

///|
test "rule errors keep the first offending span and never create a chain" {
  for
    (bad, code, col, len) in [
      ("-A", "PARSE004", 1, 2),
      ("-I --append", "PARSE004", 4, 8),
      ("-I TEMP -1 -j ACCEPT", "PARSE004", 9, 2),
      ("-A TEMP -s 2001:db8::1 -j", "PARSE005", 12, 11),
      ("-A TEMP !", "PARSE004", 1, 2),
      ("-A TEMP unexpected", "PARSE004", 9, 10),
      ("-A TEMP ! --dst ! 1.2.3.4", "PARSE004", 17, 1),
      ("-A TEMP -p bad", "PARSE006", 12, 3),
      ("-A TEMP -p -j ACCEPT", "PARSE004", 12, 2),
      ("-A TEMP -j", "PARSE004", 9, 2),
      ("-A TEMP -j ACCEPT -g OTHER", "PARSE004", 22, 5),
      ("-A TEMP -g INPUT", "PARSE004", 12, 5),
      ("-A TEMP --state NEW,,RELATED", "PARSE004", 17, 12),
      ("-A TEMP -p tcp -m multiport --sports 22,", "PARSE006", 38, 3),
      ("-A TEMP --reject-with tcp-reset -j ACCEPT", "PARSE004", 1, 2),
      ("-A TEMP --dport 22 -j ACCEPT", "PARSE006", 1, 2),
    ] {
    let parsed = @moon_fwcheck.parse_iptables_v4("\{bad}\n-A INPUT -j DROP")
    assert_eq(parsed.diagnostics.map(d => (d.code, d.span)), [
      (code, @moon_fwcheck.SourceSpan::new(1, col, len)),
    ])
    let table = parsed.policy.tables[0]
    assert_eq(table.chains.map(c => c.name), ["INPUT"])
    assert_eq(table.chains[0].rules.map(r => r.line), [2])
  }
  let v6 = @moon_fwcheck.parse_iptables_v6(
    "-A TEMP -d 192.0.2.1\n-I INPUT -d ::1",
  )
  assert_eq(v6.diagnostics.map(d => (d.code, d.span)), [
    ("PARSE005", @moon_fwcheck.SourceSpan::new(1, 12, 9)),
  ])
  assert_eq(v6.policy.tables[0].chains.map(c => c.name), ["INPUT"])
}

///|
test "ambiguous port bounds keep the module evidence from the original option order" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    (
      #|-A SITE -p tcp -m multiport --dports 80,443 ! --dport 22
      #|-A SITE -p tcp -m multiport --dport 22 ! --dports 80,443
    ),
  )
  assert_eq(parsed.diagnostics, [])
  let site = parsed.policy.tables[0].find_chain("SITE").unwrap()
  assert_eq(site.default_policy, None)
  let rules = site.rules
  for rule in rules {
    assert_true(rule.has_unmodeled_match)
    assert_false(rule.has_explicit_dst_port)
    assert_false(rule.negate_dst_port)
    assert_eq(rule.match_space.dst_port, @moon_fwcheck.PortSet::any())
  }
  assert_eq(rules[0].unmodeled_flags, ["--dport"])
  assert_eq(rules[0].unmodeled_modules, [])
  assert_eq(rules[1].unmodeled_flags, ["--dports"])
  assert_eq(rules[1].unmodeled_modules, ["multiport"])
}
