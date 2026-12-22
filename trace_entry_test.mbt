///|
test "a custom chain called PREROUTING cannot imply which interfaces exist" {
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
    assert_eq(trace.outcome, UncertainMatch)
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
test "nat PREROUTING supplies the real interface context to both kinds of child call" {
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
    assert_eq(result.outcome, RuleVerdict(Accept))
    assert_eq(result.stop_chain, "C")
    assert_eq(result.stop_span.map(s => s.line), Some(6))
  }
}
