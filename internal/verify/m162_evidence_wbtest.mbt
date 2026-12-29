///|
fn m162_rejected(pair : PreparedComparison, cell : ComparisonCell) -> Bool {
  try {
    ignore(summarize_comparison(cell.region, [cell], prepared=pair))
    false
  } catch {
    Invalid(_) => true
  }
}

///|
fn m162_pair(a : String, b : String) -> PreparedComparison raise {
  let q = parse_comparison_query(m162_mapped, ipv6=true)
  guard q.preflight(
      @utf8.encode(a),
      @utf8.encode(b),
      left_uri="same",
      right_uri="same",
    )
    is Ready(pair) else {
    fail("expected flat IPv6 policies")
  }
  pair
}

///|
test "M16.2.4 flat paths are bound to each side even at identical coordinates" {
  let allow = empty_input.replace(old="DROP", new="ACCEPT")
  let hit = m11_text("-A INPUT -s ::ffff:c000:200 -j ACCEPT")
  let miss = m11_text("-A INPUT -s 2001:db8::1 -j ACCEPT")
  for
    (a, b) in [
      (empty_input, allow),
      (hit, hit.replace(old="-j ACCEPT", new="-j DROP")),
      (miss, miss.replace(old="-j ACCEPT", new="-j DROP")),
    ] {
    let pair = m162_pair(a, b)
    let cells = pair.trace_regions()
    let c = cells[0]
    guard c.evidence is Both(l, r) else { fail("expected two flat paths") }
    assert_eq(l.stop_span, r.stop_span)
    assert_eq(l.steps.length(), r.steps.length())
    assert_true(l != r)
    assert_false(m162_rejected(pair, c))
    assert_true(m162_rejected(pair, { ..c, evidence: Both(l, l), }))
    assert_true(m162_rejected(pair, { ..c, evidence: Both(r, l), }))
  }
}

///|
test "M16.2.4 an unchanged end-of-chain event cannot authorize an opposite default at render" {
  let q = parse_comparison_query(m162_mapped, ipv6=true)
  let a = @utf8.encode(empty_input)
  let b = @utf8.encode(empty_input.replace(old="DROP", new="ACCEPT"))
  guard q.compare_bytes(a, b, left_uri="same", right_uri="same") is Ok(report) &&
    report.cells[0].evidence is Both(l, r) else {
    fail("expected two default verdicts")
  }
  assert_eq(report.verdict, Different(0))
  assert_eq(l.steps, r.steps)
  for evidence in [Both(l, l), Both(r, l)] {
    let cell = { ..report.cells[0], evidence, }
    let bad = { ..report, cells: ReadOnlyArray::from_array([cell]), }
    assert_true(
      (Some(render_comparison(Ok(bad), max_bytes=10000)) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
}

///|
test "M16.2.4 allow subranges but refuse same-family evidence escaping any admitted axis" {
  let pair = m162_pair(empty_input, empty_input)
  let r = pair.region
  let lower = @lib.IpRange::parse_cidr("::ffff:c000:200").unwrap()
  let whole = @lib.IpRange::any_v6()
  let ports = @lib.PortRange::any()
  let narrow = { ..pair, region: { ..r, src: lower, }, }
  assert_false(m162_rejected(pair, narrow.trace_regions()[0]))
  for
    outside in [
      { ..r, src: whole, },
      { ..r, dst: whole, },
      { ..r, sport: ports, },
      { ..r, dport: ports, },
    ] {
    let other = { ..pair, region: outside, }
    assert_true(m162_rejected(pair, other.trace_regions()[0]))
  }
}

///|
test "M16.2.4 summary keeps the original region, step and pending-side limits" {
  let pair = m162_pair(
    empty_input,
    m11_text("-A INPUT -p tcp --dport 80 -j ACCEPT"),
  )
  let c = pair.trace_regions()[0]
  assert_eq((c.left_steps, c.right_steps), (1, 2))
  for
    limited in [
      { ..pair, max_regions: 0, },
      { ..pair, max_steps: 1, },
      { ..pair, max_total_steps: 2, },
    ] {
    assert_true(m162_rejected(limited, c))
    let short = limited.trace_regions()[0]
    assert_false(m162_rejected(limited, short))
    assert_true(m162_rejected(pair, short))
  }
}

///|
test "M16.2.4 an earlier side or interface selection cannot silently disappear" {
  let base = parse_comparison_query(m162_mapped, ipv6=true)
  let q = { ..base, in_iface: Some("eth0"), }
  let a = @utf8.encode(empty_input)
  let b = @utf8.encode(m11_text("-A INPUT -i eth0 -j ACCEPT"))
  guard q.preflight(a, b, left_uri="same", right_uri="same") is Ready(pair) else {
    fail("expected two admitted policies")
  }
  let packet = q.region.comparison_packet(Tcp, q.in_iface)
  assert_eq(pair.evaluate_packet(Right, packet).outcome, RuleVerdict(Accept))
  let missing = { ..pair, in_iface: None, }
  let unnamed = q.region.comparison_packet(Tcp, None)
  assert_true(
    (Some(missing.evaluate_packet(Right, unnamed)) catch { Invalid(_) => None })
    is None,
  )
  for bad in [{ ..pair, right: pair.left, }, { ..pair, left: pair.right, }] {
    let zero = { ..bad, max_regions: 0, max_total_steps: 0, }
    assert_true(
      (Some(zero.trace_regions()) catch { Invalid(_) => None }) is None,
    )
  }
}
