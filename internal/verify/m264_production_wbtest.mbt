///|
test "M26.4 production local groups scattered conditions and stays conservative" {
  let q = comparison_query(
    "2001:db8::/125",
    "2001:db8:1::1",
    (7, 7),
    (0, 65535),
    128,
    50000,
    100,
    ipv6=true,
  )
  let body = StringBuilder()
  body.write_string("*filter\n:INPUT DROP [0:0]\n")
  for i in 1..<=33 {
    body.write_string(
      "-A INPUT ! -s 2001:db8::2 -p tcp --dport \{i} -j ACCEPT\n",
    )
  }
  body.write_string("COMMIT\n")
  let policy = @utf8.encode(body.to_string())
  guard q.preflight(policy, policy, left_uri="a", right_uri="b") is Ready(pair) else {
    fail("scattered IPv6 exclusions must admit")
  }
  let mut grouped = false
  let adaptive = pair.trace_adaptive_regions(on_group=() => grouped = true)
  let legacy = pair.trace_local_regions()
  assert_true(grouped)
  assert_true(adaptive.length() > 0)
  assert_true(legacy.length() > 0)
  guard q.compare_adaptive_bytes(policy, policy, left_uri="a", right_uri="b")
    is Ok(report) else {
    fail("adaptive production comparison must admit")
  }
  assert_eq(report.verdict, Equivalent)
}

///|
test "M26.4 production local keeps the four-axis witness budgets" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.0/30",
    (10, 12),
    (80, 87),
    256,
    50000,
    16,
  )
  let left = "*filter\n:INPUT DROP [0:0]\n-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 81 -j ACCEPT\nCOMMIT\n"
  let right = "*filter\n:INPUT DROP [0:0]\n-A INPUT ! -s 192.0.2.2/31 -p tcp --dport 85 -j ACCEPT\nCOMMIT\n"
  guard q.compare_local_bytes(
      @utf8.encode(left),
      @utf8.encode(right),
      left_uri="a",
      right_uri="b",
    )
    is Ok(report) else {
    fail("four-axis local comparison must admit")
  }
  assert_true(report.cells.length() > 0)
}
