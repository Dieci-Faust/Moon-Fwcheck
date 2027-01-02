///|
let previous : Bytes = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 192.0.2.1 -j ACCEPT\nCOMMIT\n"

///|
let proposed : Bytes = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 192.0.2.0 -j ACCEPT\nCOMMIT\n"

///|
let query : Bytes = b"{\"src\":\"192.0.2.0/31\",\"dst\":\"198.51.100.2\",\"sport\":1000,\"dport\":22,\"proto\":\"tcp\"}"

///|
test "the local grid can prove a loss before the global grid reaches it" {
  let left = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 192.0.2.0 -p tcp --dport 80 -j DROP\n-A INPUT -s 192.0.2.2/31 -p tcp -j ACCEPT\nCOMMIT\n"
  let right = b"*filter\n:INPUT DROP [0:0]\nCOMMIT\n"
  let eight = b"{\"src\":\"192.0.2.0/30\",\"dst\":\"198.51.100.20\",\"sport\":42000,\"dport\":[80,81],\"proto\":\"tcp\",\"maxRegions\":4,\"maxTotalSteps\":20}"
  let global = @range.compare(left, right, eight).unwrap()
  assert_true(global.verdict is Unknown)
  assert_eq(global.steps_used, 14)
  assert_false(global.complete())
  let result = @range.compare(left, right, eight, partition=Local).unwrap()
  assert_true(result.verdict is Different(3))
  assert_eq(result.steps_used, 13)
  assert_true(result.complete())
  assert_true(
    result.cells[3].outcome is Compared(p, Accept, Drop) &&
    p.src_ip.to_string() == "192.0.2.2" &&
    p.dst_port == 80,
  )
}

///|
test "a first gain cannot hide a later loss" {
  for partition in [@range.Global, @range.Local] {
    let report = @range.compare(previous, proposed, query, partition~).unwrap()
    assert_true(report.complete())
    assert_true(report.verdict is Different(0))
    assert_eq(report.steps_used, 6)
    assert_eq(report.cells.length(), 2)
    let first = report.cells[0]
    assert_true(
      first.outcome is Compared(p, Drop, Accept) &&
      p.src_ip.to_string() == "192.0.2.0",
    )
    assert_true(
      report.cells[1].outcome is Compared(p, Accept, Drop) &&
      p.src_ip.to_string() == "192.0.2.1",
    )
    assert_eq(first.sport.start, 1000)
    assert_eq(first.dport.end, 22)
  }
  let same = @range.compare(previous, previous, query).unwrap()
  assert_true(same.complete())
  assert_true(same.verdict is Equivalent)
}

///|
test "partial difference, no region slots and per-side cuts stay distinct" {
  let partial = @range.compare(
    previous, proposed, b"{\"src\":\"192.0.2.0/31\",\"dst\":\"198.51.100.2\",\"sport\":1000,\"dport\":22,\"proto\":\"tcp\",\"maxTotalSteps\":4}",
  ).unwrap()
  assert_true(partial.verdict is Different(0))
  assert_false(partial.complete())
  assert_eq(partial.steps_used, 4)
  assert_true(partial.cells[1].outcome is StepBudget(Right, None))
  let none = @range.compare(
    previous, proposed, b"{\"src\":\"192.0.2.0/31\",\"dst\":\"198.51.100.2\",\"sport\":1000,\"dport\":22,\"proto\":\"tcp\",\"maxRegions\":0}",
  ).unwrap()
  assert_true(none.verdict is Unknown)
  assert_eq(none.steps_used, 0)
  assert_true(none.cells[0].outcome is RegionLimit)
  let one = @range.compare(
    previous, proposed, b"{\"src\":\"192.0.2.0/31\",\"dst\":\"198.51.100.2\",\"sport\":1000,\"dport\":22,\"proto\":\"tcp\",\"maxSteps\":1}",
  ).unwrap()
  assert_true(one.verdict is Unknown)
  assert_true(one.cells[0].outcome is StepLimit(Left, { line: 2, .. }))
  assert_true(one.cells[1].outcome is StepLimit(Right, { line: 2, .. }))
}

///|
test "a missing state is unsupported, not an invalid file" {
  let policy = b"*filter\n:INPUT DROP [0:0]\n:C - [0:0]\n-A INPUT -j C\n-A C -m conntrack --ctstate RELATED -j ACCEPT\nCOMMIT\n"
  let missing = @range.compare(policy, policy, query).unwrap()
  assert_true(missing.verdict is Unknown)
  assert_false(missing.complete())
  assert_true(
    missing.cells[0].outcome is Unsupported(ds) &&
    ds.length() == 2 &&
    ds[0].side is Left &&
    ds[1].side is Right &&
    ds[0].code == "state" &&
    ds[0].span is Some({ line: 5, .. }),
  )
  let invalid = @range.compare(policy, b"\xff", query)
  assert_true(
    invalid is Err(InvalidPolicies(ds)) &&
    ds.length() == 1 &&
    ds[0].side is Right &&
    ds[0].code == "encoding",
  )
}

///|
test "query transport and family match compare-range" {
  for
    bad in [
      b"\xff",
      b"{}",
      Bytes::make(1048577, b' '),
      b"{\"src\":\"a\",\"src\":\"b\"}",
    ] {
    assert_true(@range.compare(previous, proposed, bad) is Err(InvalidQuery(_)))
  }
  let wide = b"\xef\xbb\xbf{\"src\":\"::/0\",\"dst\":\"2001:db8::2\",\"sport\":42,\"dport\":53,\"proto\":\"udp\"}"
  let allow = b"*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"
  let deny = b"*filter\n:INPUT DROP [0:0]\nCOMMIT\n"
  assert_true(@range.compare(allow, deny, wide) is Err(InvalidQuery(_)))
  let report = @range.compare(allow, deny, wide, ipv6=true).unwrap()
  assert_true(report.verdict is Different(0))
  assert_true(report.cells[0].src.is_any() && report.cells[0].src.is_v6())
  assert_true(
    report.cells[0].outcome is Compared(p, Accept, Drop) && p.proto is Udp,
  )
}

///|
test "completed cells expose typed stop positions" {
  let report = @range.compare(previous, proposed, query).unwrap()
  let cell = report.cells[0]
  assert_true(cell.outcome is Compared(_, Drop, Accept))
  guard cell.left_stop is Some(left) && cell.right_stop is Some(right) else {
    fail("missing stop positions")
  }
  assert_eq((left.chain, right.chain), ("INPUT", "INPUT"))
  assert_eq(
    (left.span.map(s => s.line), right.span.map(s => s.line)),
    (Some(2), Some(3)),
  )
}

///|
test "a reusable pair batches independent queries" {
  let pair = @range.PolicyPair::new(previous, proposed)
  let ssh = @range.Query::new(
    src="192.0.2.0/31",
    dst="198.51.100.2",
    sport=@fw.PortRange::single(1000).unwrap(),
    dport=@fw.PortRange::single(22).unwrap(),
  ).unwrap()
  let other = @range.Query::new(
    src="192.0.2.0/31",
    dst="198.51.100.2",
    sport=@fw.PortRange::single(1000).unwrap(),
    dport=@fw.PortRange::single(80).unwrap(),
  ).unwrap()
  let batch = pair.compare_batch([ssh, other])
  assert_eq(batch.length(), 2)
  guard batch[0] is Ok(first) && batch[1] is Ok(second) else {
    fail("batch comparison failed")
  }
  check_report(first, pair.compare(ssh).unwrap())
  assert_true(first.verdict is Different(0))
  assert_true(second.complete())
  let adaptive = pair.compare(ssh, partition=Adaptive).unwrap()
  assert_true(adaptive.verdict is Different(0))
}
