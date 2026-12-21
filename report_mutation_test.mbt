///|
test "report distinguishes defaultPolicy trace kind in SARIF and missingCommit reason in JSON" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
  )
  assert_true(parsed.diagnostics.is_empty())
  let pkt = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.1").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
    @moon_fwcheck.Protocol::Tcp,
    40000,
    80,
  ).unwrap()
  let tr = @moon_fwcheck.trace_packet(parsed.policy, pkt, "filter", "INPUT")
  assert_eq(tr.outcome, @moon_fwcheck.DefaultPolicy(@moon_fwcheck.Drop))
  let sarif = @moon_fwcheck.render_report(@moon_fwcheck.ReportFormat::Sarif, traces=[
    tr,
  ])
  assert_true(sarif.contains("\"kind\":\"informational\""))
  assert_false(sarif.contains("\"kind\":\"review\""))
  let uncommitted = @moon_fwcheck.parse_iptables_v4(
    "*filter\n:INPUT DROP [0:0]\n",
  )
  let utr = @moon_fwcheck.trace_packet(
    uncommitted.policy,
    pkt,
    "filter",
    "INPUT",
  )
  assert_eq(
    utr.outcome,
    @moon_fwcheck.IncompletePolicy(@moon_fwcheck.MissingCommit),
  )
  let js = @moon_fwcheck.render_report(@moon_fwcheck.ReportFormat::Json, traces=[
    utr,
  ])
  assert_true(js.contains("\"reason\":\"missingCommit\""))
  assert_false(js.contains("\"reason\":\"parseErrors\""))
}

///|
test "lexer keeps mid-line hashes intact" {
  let res = @moon_fwcheck.lex_iptables(
    ":CHAIN#1 - [0:0]\n-A INPUT #notacomment -j foo#bar\n",
  )
  assert_true(res.errors.is_empty())
  assert_true(res.tokens[0].kind is @moon_fwcheck.ChainDecl("CHAIN#1"))
  assert_true(res.tokens.any(t => t.kind is @moon_fwcheck.Word("#notacomment")))
  assert_true(res.tokens.any(t => t.kind is @moon_fwcheck.Word("foo#bar")))
}
