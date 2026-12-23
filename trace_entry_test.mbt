///|
test "a bare interface wildcard needs no device even when starting in a custom chain" {
  let unknown = trace_test_packet(22)
  for
    (option, negate) in [
      ("-i", false),
      ("-i", true),
      ("-o", false),
      ("-o", true),
    ] {
    let prefix = if negate { "! " } else { "" }
    let input = "*filter\n:INPUT DROP\n:PREROUTING -\n-A PREROUTING " +
      prefix +
      option +
      " + -j ACCEPT\nCOMMIT\n"
    let parsed = @moon_fwcheck.parse_iptables_v4(input)
    assert_eq(parsed.diagnostics, [])
    let trace = @moon_fwcheck.trace_packet(
      parsed.policy,
      unknown,
      "filter",
      "PREROUTING",
    )
    assert_eq(
      trace.outcome,
      if negate {
        NoDefaultPolicy
      } else {
        RuleVerdict(Accept)
      },
    )
    let explicit = @moon_fwcheck.Packet::new(
      unknown.src_ip,
      unknown.dst_ip,
      Tcp,
      49152,
      22,
      in_iface="eth0",
      out_iface="eth1",
    ).unwrap()
    let result = @moon_fwcheck.trace_packet(
      parsed.policy,
      explicit,
      "filter",
      "PREROUTING",
    )
    assert_eq(
      result.outcome,
      if negate {
        NoDefaultPolicy
      } else {
        RuleVerdict(Accept)
      },
    )
  }
}

///|
test "empty output prefix matches in a PREROUTING child before its next rule" {
  for call in ["-j", "-g"] {
    let parsed = @moon_fwcheck.parse_iptables_v4(
      "*nat\n:PREROUTING DROP\n:C -\n-A PREROUTING \{call} C\n" +
      "-A C -o + -j DROP\n-A C -i + -j ACCEPT\nCOMMIT\n",
    )
    assert_eq(parsed.diagnostics, [])
    let result = @moon_fwcheck.trace_packet(
      parsed.policy,
      trace_test_packet(22),
      "nat",
      "PREROUTING",
    )
    assert_eq(result.outcome, RuleVerdict(Drop))
    assert_eq(result.stop_chain, "C")
    assert_eq(result.stop_span.map(s => s.line), Some(5))
  }
}

///|
test "trace uses the first matching entry and last jump target on each call" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    "*filter\n:INPUT DROP\n:A -\n-A INPUT -j A\n-A A -j DROP\nCOMMIT\n",
  )
  let extra = @moon_fwcheck.parse_iptables_v4(
    "*filter\n:A -\n-A A -j ACCEPT\nCOMMIT\n",
  )
  assert_eq(parsed.diagnostics, [])
  assert_eq(extra.diagnostics, [])
  let trace = fn(entry) {
    @moon_fwcheck.trace_packet(
      parsed.policy,
      trace_test_packet(22),
      "filter",
      entry,
    )
  }
  assert_eq(trace("INPUT").outcome, RuleVerdict(Drop))
  // The parser rejects duplicate declarations, but callers can edit the array.
  parsed.policy.tables[0].chains.push(extra.policy.tables[0].chains[0])
  assert_eq(trace("A").outcome, RuleVerdict(Drop))
  let jumped = trace("INPUT")
  assert_eq(jumped.outcome, RuleVerdict(Accept))
  assert_eq(jumped.steps.map(step => step.span.line), [4, 3])
}

///|
test "deep goto paths keep the last target and stop precisely at the step limit" {
  let text = StringBuilder::StringBuilder()
  text.write_string("*filter\n:INPUT DROP\n")
  for i in 0..<65 {
    text.write_string(":C\{i} -\n")
  }
  text.write_string("-A INPUT -j C0\n")
  for i in 0..<64 {
    text.write_string("-A C\{i} -g C\{i + 1}\n")
  }
  text.write_string("-A C64 -j DROP\nCOMMIT\n")
  let parsed = @moon_fwcheck.parse_iptables_v4(text.to_string())
  let extra = @moon_fwcheck.parse_iptables_v4(
    "*filter\n:C64 -\n-A C64 -g ABSENT\nCOMMIT\n",
  )
  assert_eq(parsed.diagnostics, [])
  assert_eq(extra.diagnostics, [])
  parsed.policy.tables[0].chains.push(extra.policy.tables[0].chains[0])
  for limit in [65, 66] {
    let result = @moon_fwcheck.trace_packet(
      parsed.policy,
      trace_test_packet(22),
      "filter",
      "INPUT",
      max_steps=limit,
    )
    assert_eq(result.steps.length(), limit)
    assert_eq(result.stop_chain, "C64")
    assert_eq(result.stop_span.map(s => s.line), Some(3))
    assert_eq(
      result.outcome,
      if limit == 65 {
        StepLimit
      } else {
        MissingTarget("ABSENT")
      },
    )
  }
}
