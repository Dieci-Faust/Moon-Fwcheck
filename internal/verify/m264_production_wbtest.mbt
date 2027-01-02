///|
test "M26.4 production adaptive groups scattered conditions and stays conservative" {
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
fn m264_prod_policy(rules : String) -> Bytes {
  @utf8.encode("*filter\n:INPUT DROP [0:0]\n" + rules + "\nCOMMIT\n")
}

///|
test "M26.4 production adaptive covers shared cuts, IPv4 grouping and fallbacks" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.0/30",
    (10, 12),
    (80, 87),
    256,
    50000,
    16,
  )
  let left = m264_prod_policy(
    "-A INPUT ! -s 192.0.2.2/31 -p tcp -m multiport --dports 81:82,85:86 -j ACCEPT",
  )
  let right = m264_prod_policy(
    "-A INPUT ! -s 192.0.2.4/31 -p tcp -m multiport --dports 79:80,83:84,87:90 -j DROP",
  )
  guard q.preflight(left, right, left_uri="a", right_uri="b") is Ready(pair) else {
    fail("complementary exclusions must admit")
  }
  let mut shared = false
  ignore(pair.trace_adaptive_regions(on_choice=c => shared = c))
  assert_true(shared)
  let grouped_left = m264_prod_policy(
    "-A INPUT ! -s 192.0.2.2 -p tcp --dport 81 -j ACCEPT\n-A INPUT ! -s 192.0.2.2 -p tcp --dport 81 -j ACCEPT\n-A INPUT ! -s 192.0.2.4 -p tcp --dport 83 -j DROP",
  )
  guard q.compare_adaptive_bytes(
      grouped_left,
      grouped_left,
      left_uri="a",
      right_uri="b",
    )
    is Ok(grouped) else {
    fail("IPv4 grouping must admit")
  }
  assert_eq(grouped.verdict, Equivalent)
  let fallback = m264_prod_policy(
    "-A INPUT ! -s 192.0.2.2/31 ! -d 198.51.100.1 -p tcp --dport 81 -j ACCEPT",
  )
  guard q.compare_adaptive_bytes(
      fallback,
      fallback,
      left_uri="a",
      right_uri="b",
    )
    is Ok(report) else {
    fail("destination exclusion must still admit")
  }
  assert_eq(report.verdict, Equivalent)
  let edge = m264_prod_policy(
    "-A INPUT ! -s 192.0.2.0/31 -p tcp --dport 81 -j ACCEPT",
  )
  guard q.preflight(edge, edge, left_uri="a", right_uri="b") is Ready(edge_pair) else {
    fail("edge exclusion must admit")
  }
  assert_true(edge_pair.trace_adaptive_regions(scan_limit=1).length() > 0)
}

///|
test "M26.4 production adaptive covers any-port cuts and unique-key fallback" {
  let q = comparison_query(
    "192.0.2.0/29",
    "198.51.100.0/30",
    (10, 12),
    (80, 87),
    256,
    50000,
    16,
  )
  let mixed = m264_prod_policy(
    "-A INPUT ! -s 192.0.2.2/31 -p tcp -j ACCEPT\n-A INPUT ! -s 192.0.2.4/31 -p tcp --dport 81 -j DROP",
  )
  guard q.preflight(mixed, mixed, left_uri="a", right_uri="b") is Ready(pair) else {
    fail("mixed any-port exclusions must admit")
  }
  ignore(pair.trace_adaptive_regions())
  guard q.compare_adaptive_bytes(mixed, mixed, left_uri="a", right_uri="b")
    is Ok(report) else {
    fail("mixed any-port comparison must admit")
  }
  assert_eq(report.verdict, Equivalent)
  let unique = m264_prod_policy(
    "-A INPUT ! -s 192.0.2.2 -p tcp --dport 81 -j ACCEPT\n-A INPUT ! -s 192.0.2.3 -p tcp --dport 82 -j DROP\n-A INPUT ! -s 192.0.2.4 -p tcp --dport 83 -j ACCEPT",
  )
  guard q.compare_adaptive_bytes(unique, unique, left_uri="a", right_uri="b")
    is Ok(unique_report) else {
    fail("unique-key exclusions must still admit")
  }
  assert_eq(unique_report.verdict, Equivalent)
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
