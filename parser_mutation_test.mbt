///|
test "a tokenless lexical error at EOF invalidates the preceding bare fragment" {
  let parsed = @moon_fwcheck.parse_iptables_v4("-A INPUT -j ACCEPT\r\n\"")
  assert_eq(parsed.diagnostics.map(d => (d.code, d.span)), [
    ("PARSE001", @moon_fwcheck.SourceSpan::new(2, 1, 1)),
  ])
  let table = parsed.policy.tables[0]
  assert_true(table.has_parse_errors)
  assert_eq(table.chains[0].rules.map(r => r.line), [1])
  let trace = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(trace.outcome, IncompletePolicy(ParseErrors))
  assert_eq(trace.steps, [])
}

///|
test "rule counters require both packets and bytes before an insertion" {
  for bad in ["[1:x]", "[x:1]", "[:1]", "[1:]"] {
    let parsed = @moon_fwcheck.parse_iptables_v4(
      "-A INPUT -j DROP\n\{bad} -I INPUT 1 -j ACCEPT\n[0:0] -I INPUT 1 -j LOG",
    )
    assert_eq(parsed.diagnostics.map(d => (d.code, d.span)), [
      ("PARSE002", @moon_fwcheck.SourceSpan::new(2, 1, bad.length())),
    ])
    let table = parsed.policy.tables[0]
    assert_true(table.has_parse_errors)
    assert_eq(table.chains[0].rules.map(r => r.line), [3, 1])
  }
}

///|
test "a late hook declaration supplies the default verdict and evidence span" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    (
      #|*filter
      #|-A INPUT -p tcp --dport 22 -j ACCEPT
      #|:INPUT DROP [0:0]
      #|COMMIT
    ),
  )
  assert_eq(parsed.diagnostics, [])
  let input = parsed.policy.tables[0].find_chain("INPUT").unwrap()
  let declaration = @moon_fwcheck.SourceSpan::new(3, 1, 6)
  assert_eq(input.span, declaration)
  assert_eq(input.rules.map(r => r.line), [2])
  let miss = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(miss.outcome, DefaultPolicy(Drop))
  assert_eq(miss.stop_span, Some(declaration))
}

///|
test "port validation remembers a missing or negated transport selector" {
  for
    invalid in [
      "-m multiport --ports 22,80", "! -p tcp -p tcp --dport 22", "! -p udp -p udp -m udp",
    ] {
    let parsed = @moon_fwcheck.parse_iptables_v4(
      "-A INPUT \{invalid} -j ACCEPT\n-A INPUT -p udp --dport 53 -j DROP",
    )
    assert_eq(parsed.diagnostics.map(d => (d.code, d.span)), [
      ("PARSE006", @moon_fwcheck.SourceSpan::new(1, 1, 2)),
    ])
    assert_eq(parsed.policy.tables[0].chains[0].rules.map(r => r.line), [2])
  }
}

///|
test "state clauses stay opaque without -m and preserve normalized spellings" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    (
      #|-A INPUT ! --state new,Related -j ACCEPT
      #|-A INPUT -m ConnTrack --ctstate established -j DROP
    ),
  )
  assert_eq(parsed.diagnostics, [])
  let rules = parsed.policy.tables[0].chains[0].rules
  assert_true(rules[0].has_unmodeled_match)
  assert_false(rules[0].is_exact_match_space())
  assert_eq(rules[0].unmodeled_modules, [])
  let state = rules[0].state_clauses[0]
  assert_true(state.negated)
  assert_eq(state.states, ["NEW", "RELATED"])
  assert_eq(rules[1].unmodeled_modules, ["conntrack"])
  assert_eq(rules[1].state_clauses[0].states, ["ESTABLISHED"])
  let trace = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(trace.outcome, UncertainMatch)
}

///|
test "empty quoted log prefixes consume one argument and still require LOG" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    (
      #|-A INPUT --log-prefix "" -j LOG
      #|-A INPUT --log-prefix "" -j ACCEPT
      #|-A INPUT -m comment --comment "" -j DROP
    ),
  )
  assert_eq(parsed.diagnostics.map(d => (d.code, d.span)), [
    ("PARSE004", @moon_fwcheck.SourceSpan::new(2, 1, 2)),
  ])
  let rules = parsed.policy.tables[0].chains[0].rules
  assert_eq(rules.map(r => (r.line, r.action)), [(1, Log), (3, Drop)])
  assert_eq(rules[1].comment, Some(""))
}

///|
test "multiport accepts exactly fifteen slots before merging adjacent ranges" {
  let slots = "1:2,3:4,5:6,7:8,9:10,11:12,13:14,15"
  let prefix = "-A INPUT -p tcp -m multiport --dports "
  let parsed = @moon_fwcheck.parse_iptables_v4(
    "\{prefix}\{slots} -j ACCEPT\n\{prefix}\{slots},16 -j DROP",
  )
  assert_eq(parsed.diagnostics.map(d => (d.code, d.span)), [
    (
      "PARSE006",
      @moon_fwcheck.SourceSpan::new(2, prefix.length() + 1, slots.length() + 3),
    ),
  ])
  let rules = parsed.policy.tables[0].chains[0].rules
  assert_eq(rules.map(r => r.line), [1])
  assert_eq(rules[0].match_space.dst_port.to_string(), "1:15")
}

///|
test "a negated port range never matches a port outside the transport domain" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    "-A INPUT -p tcp ! --sport 1:65534 -j ACCEPT",
  )
  assert_eq(parsed.diagnostics, [])
  let rule = parsed.policy.tables[0].chains[0].rules[0]
  let src = @moon_fwcheck.Ipv4Addr::parse("192.0.2.1").unwrap()
  let dst = @moon_fwcheck.Ipv4Addr::parse("198.51.100.1").unwrap()
  for port in [-1, 0, 1, 65534, 65535, 65536] {
    assert_eq(
      rule.matches_v4(src, dst, Tcp, port, 443),
      port == 0 || port == 65535,
    )
  }
}

///|
test "IPv6 destination negation excludes both endpoints independently of source" {
  let parsed = @moon_fwcheck.parse_iptables_v6(
    "-A INPUT -s 2001:db8::/32 ! -d 2001:db8:1::/127 -j DROP",
  )
  assert_eq(parsed.diagnostics, [])
  let rule = parsed.policy.tables[0].chains[0].rules[0]
  let src = @moon_fwcheck.Ipv6Addr::parse("2001:db8::1").unwrap()
  for (suffix, matches) in [("0", false), ("1", false), ("2", true)] {
    let dst = @moon_fwcheck.Ipv6Addr::parse("2001:db8:1::\{suffix}").unwrap()
    assert_eq(rule.matches_v6(src, dst, Tcp, 49152, 443), matches)
  }
}
