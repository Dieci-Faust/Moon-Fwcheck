///|
test "REJECT satisfies NoAccept but violates Exact(Drop); default DROP satisfies both" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 22 -j REJECT
    #|COMMIT
  let policy = @lib.parse_iptables_v4(rules).policy
  for port in [22, 23] {
    let packet = @lib.Packet::new(
      @lib.IpAddr::parse("203.0.113.9").unwrap(),
      @lib.IpAddr::parse("198.51.100.20").unwrap(),
      Tcp,
      42000,
      port,
    ).unwrap()
    let query : @compare.Query = { packet, chain: "INPUT", max_steps: 10000, }
    let checks = verify(policy, [
      { query, expected: NoAccept, },
      { query, expected: Exact(Drop), },
    ])
    assert_eq(checks[0].status, Satisfied)
    assert_eq(checks[1].status, if port == 22 { Violated } else { Satisfied })
    let trace = @lib.trace_packet(policy, packet, "filter", "INPUT")
    for check in checks {
      assert_eq(check.trace, trace)
      assert_eq(
        check.actual,
        if port == 22 {
          Some(Reject)
        } else {
          Some(Drop)
        },
      )
      assert_eq(
        check.trace.stop_span.unwrap().line,
        if port == 22 {
          3
        } else {
          2
        },
      )
    }
    assert_eq(
      trace.outcome,
      if port == 22 {
        RuleVerdict(Reject)
      } else {
        DefaultPolicy(Drop)
      },
    )
  }
}
