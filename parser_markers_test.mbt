///|
test "markers come from real declarations and adjacent fields in source order" {
  let text =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT --comment "🌙!-s" !-s 192.0.2.1 -d !"198.51.100.1" -j ACCEPT
    #|-I INPUT !-s 192.0.2.2 -j DROP
    #|-A INPUT ! -s 192.0.2.3 -j ACCEPT
    #|COMMIT
  let parse : (String) -> @moon_fwcheck.ParseResult = @moon_fwcheck.parse_iptables_v4
  let reference = parse(text)
  assert_eq(reference.diagnostics, [])
  let (parsed, markers) = @moon_fwcheck.parse_iptables_with_markers(
    text,
    ipv6=false,
  )
  assert_eq(parsed, reference)
  assert_eq(markers.map(t => (t.kind, t.span.line, t.span.col)), [
    (TableHeader("filter"), 1, 1),
    (ChainDecl("INPUT"), 2, 1),
    (Bang, 3, 27),
    (Bang, 3, 44),
    (Bang, 4, 10),
    (Word("COMMIT"), 6, 1),
  ])
  let (other, again) = @moon_fwcheck.parse_iptables_with_markers(
    text,
    ipv6=false,
  )
  markers.clear()
  parsed.policy.tables.clear()
  assert_eq(again.length(), 6)
  assert_eq(other, reference)
  assert_eq(parse(text), reference)
}

///|
test "markers distinguish late declarations from implicit scopes in both families" {
  let text = "[2:10] -A INPUT -j ACCEPT\r\n:INPUT DROP\r\nCOMMIT"
  for ipv6 in [false, true] {
    let (p, markers) = @moon_fwcheck.parse_iptables_with_markers(text, ipv6~)
    assert_eq(p.policy.is_ipv6, ipv6)
    assert_eq(p.diagnostics, [])
    assert_eq(markers.map(t => t.kind), [ChainDecl("INPUT"), Word("COMMIT")])
    assert_eq(markers[0].span, p.policy.tables[0].chains[0].span)
    assert_eq(markers[0].span.line, 2)
    assert_eq(p.policy.tables[0].span, @moon_fwcheck.SourceSpan::new(1, 8, 2))
  }
}

///|
test "only lexically intact leading COMMIT survives diagnostics" {
  let text = "*filter\n:INPUT DROP\n-A INPUT !-s 192.0.2.1 -j DROP\nCOMMIT \"bad\nCOMMIT extra\n*\n*nat\nCOMMIT"
  let (p, markers) = @moon_fwcheck.parse_iptables_with_markers(text, ipv6=false)
  assert_eq(p, @moon_fwcheck.parse_iptables_v4(text))
  assert_eq(p.diagnostics.map(d => d.span.line), [4, 6, 5])
  assert_eq(markers.map(t => (t.kind, t.span.line)), [
    (Word("COMMIT"), 5),
    (Word("COMMIT"), 8),
  ])
  for suffix in ["*raw", "*filter\nCOMMIT", "!", "["] {
    let (q, kept) = @moon_fwcheck.parse_iptables_with_markers(
      "*filter\nCOMMIT\n" + suffix,
      ipv6=true,
    )
    assert_eq(q, @moon_fwcheck.parse_iptables_v6("*filter\nCOMMIT\n" + suffix))
    assert_false(q.diagnostics.is_empty())
    assert_true(kept.all(t => t.kind is Word("COMMIT")))
  }
}

///|
test "tokenless lexical errors taint the right scope even at EOF" {
  let prefix = "*nat\nCOMMIT\n"
  for
    (tail, tainted) in [
      ("*\n-A INPUT -j ACCEPT", [false, true]),
      ("*\n*raw\nCOMMIT", [true, false]),
      ("*\n*raw \"\nCOMMIT", [true, true]),
      ("*raw \"\nCOMMIT", [false, true]),
      ("*", [true]),
    ] {
    let p = @moon_fwcheck.parse_iptables_v4(prefix + tail)
    assert_eq(p.policy.tables.map(t => t.has_parse_errors), tainted)
  }
  for (header, tainted) in [("*raw \"", [true, true]), ("*raw", [false, false])] {
    let p = @moon_fwcheck.parse_iptables_v4("*nat\n" + header + "\nCOMMIT")
    assert_eq(p.policy.tables.map(t => t.has_parse_errors), tainted)
    assert_false(p.policy.tables[0].committed)
  }
}
