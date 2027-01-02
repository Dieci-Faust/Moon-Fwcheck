///|
test "M18.1 reject malformed entries and misplaced interfaces before opening policies" {
  let q = parse_comparison_query(m12_json)
  assert_eq((q.chain, q.in_iface, q.out_iface), ("INPUT", None, None))
  for
    field in [
      "\"chain\":null", "\"chain\":6", "\"chain\":\"\"", "\"chain\":\"PREROUTING\"",
      "\"chain\":\"X\"", "\"chain\":\"OUTPUT \"", "\"chain\":\"forward\"", "\"chain\":\"OUTPUT\",\"chain\":\"INPUT\"",
      "\"chain\":\"OUTPUT\",\"inIface\":\"eth0\"", "\"chain\":\"FORWARD\",\"outIface\":true",
      "\"chain\":\"OUTPUT\",\"outIface\":\"a\",\"outIface\":\"b\"",
    ] {
    let text = m12_json.replace(old="{", new="{\{field},")
    assert_true(
      (Some(parse_comparison_query(text)) catch { Invalid(_) => None }) is None,
    )
  }
  let output = { ..q, chain: "OUTPUT", }
  let invalid = [
    { ..q, chain: "X", },
    { ..q, out_iface: Some("wan0"), },
    { ..output, in_iface: Some("lan0"), },
  ]
  let limit = "🌙".repeat(128)
  for name in ["", "wan 1", "wan\n1", "wan\u202e1", limit + "a"] {
    invalid.push({ ..output, out_iface: Some(name), })
  }
  for bad in invalid {
    let rejected = try {
      ignore(bad.preflight(b"\xff", b"", left_uri="a", right_uri="b"))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
  let data = b"*filter\n:OUTPUT DROP\n-A OUTPUT -o + -j ACCEPT\nCOMMIT"
  guard prepare_comparison(
      data,
      data,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.20",
      sport=(42000, 42000),
      dport=(22, 22),
      chain="OUTPUT",
      out_iface=limit,
      max_regions=1,
      max_total_steps=2,
    )
    is Ready(pair) else {
    fail("valid output name")
  }
  assert_eq((pair.chain, pair.out_iface), ("OUTPUT", Some(limit)))
  assert_true(pair.left.multi is Some(_))
  guard compare_policies(
      data,
      data,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.20",
      sport=(42000, 42000),
      dport=(22, 22),
      chain="OUTPUT",
      out_iface=limit,
      max_regions=1,
      max_total_steps=2,
    )
    is Ok(report) else {
    fail("valid output comparison")
  }
  assert_eq(
    (report.chain, report.out_iface, report.verdict),
    ("OUTPUT", Some(limit), Equivalent),
  )
}

///|
test "M18.1 each side must declare its selected built-in and a real default" {
  for entry in ["INPUT", "OUTPUT", "FORWARD"] {
    let q = {
      ..m18_isolation_query(chain=entry),
      max_regions: 0,
      max_total_steps: 0,
    }
    let missing = if entry == "INPUT" { "missingInput" } else { "missingChain" }
    let other = if entry == "INPUT" { "OUTPUT" } else { "INPUT" }
    let prefix = "*filter\n:\{other} DROP\n"
    let unsupported = @utf8.encode(
      prefix + ":\{entry} DROP\n-A \{entry} -j LOG\nCOMMIT",
    )
    for
      (line, code, at) in [
        ("", missing, None),
        ("-A \{entry} -j ACCEPT\n", "PARSE003", Some(3)),
        (":\{entry}\n", "PARSE003", Some(3)),
        (":\{entry} -\n", "PARSE003", Some(3)),
      ] {
      let bad = @utf8.encode(prefix + line + "COMMIT")
      for (side, a, b) in [(Left, bad, unsupported), (Right, unsupported, bad)] {
        guard q.compare_bytes(a, b, left_uri="x", right_uri="x") is Err([d]) else {
          fail("policy errors take precedence over unsupported rules")
        }
        assert_eq(
          (d.side, d.table_index, d.code, d.span.map(s => s.line)),
          (side, Some(0), code, at),
        )
        assert_true(d.message.contains(entry))
      }
    }
  }
}

///|
test "M18.3 preflight separates missing, inapplicable and nonmatching interface names" {
  let plain = @utf8.encode(m11_text(""))
  let base = m18_isolation_query(chain="FORWARD")
  for
    (entry, body, line, detail) in [
      ("FORWARD", "-A FORWARD -i + -j ACCEPT", 5, "inIface"),
      ("FORWARD", "-A FORWARD -o + -j ACCEPT", 5, "outIface"),
      ("OUTPUT", "-A OUTPUT -o wan+ -j ACCEPT", 5, "outIface"),
      ("OUTPUT", "-A OUTPUT -i lan0 -j ACCEPT", 5, "direction"),
      ("INPUT", "-A INPUT -o + -j ACCEPT", 5, "direction"),
      (
        "OUTPUT", ":X -\n-A FORWARD -j X\n-A OUTPUT -g X\n-A X -o + -j DROP", 8,
        "outIface",
      ),
    ] {
    let q = { ..base, chain: entry, max_total_steps: 0, }
    let data = @utf8.encode(m11_text(body))
    let r = m18_isolation_report(q, plain, data, true)
    assert_eq((r.verdict, r.steps_used), (Unknown, 0))
    guard r.cells[0].evidence is Unsupported([d]) else { fail(body) }
    assert_eq(
      (d.side, d.code, d.span.map(s => s.line)),
      (Right, "interface", Some(line)),
    )
    assert_true(d.message.contains(detail))
    assert_false(m163_bad_report(r))
    assert_true(
      m163_bad_report({
        ..r,
        chain: if entry == "INPUT" {
          "OUTPUT"
        } else {
          "INPUT"
        },
      }),
    )
  }
  // Interface problems on an unselected hook cannot force this query UNKNOWN.
  for
    (entry, body) in [
      ("INPUT", "-A OUTPUT -i lan+ -j ACCEPT"),
      ("INPUT", "-A OUTPUT ! -o wan+ -j DROP"),
      ("OUTPUT", ":X -\n-A INPUT -j X\n-A X -o wan+ -j DROP"),
    ] {
    let q = { ..base, chain: entry, }
    let data = @utf8.encode(m11_text(body))
    let r = m18_isolation_report(q, plain, data, true)
    assert_eq(r.verdict, Equivalent)
  }
  // A full-tuple mismatch on just one interface must not hide the next cut.
  let rules = @utf8.encode(
    m11_text(
      "-A FORWARD -i lan+ -o wan1 -j DROP\n-A FORWARD -i lan0 -o wan+ -p tcp --dport 8080 -j ACCEPT",
    ),
  )
  let q = { ..base, in_iface: Some("lan0"), out_iface: Some("wan0"), }
  for use_local in [false, true] {
    let r = m18_isolation_report(q, plain, rules, use_local)
    assert_eq((r.verdict, r.steps_used), (Different(1), 11))
    guard r.cells[1].evidence is Both(_, t) else {
      fail("missing forward path")
    }
    assert_eq(t.steps.map(s => s.span.line), [5, 6])
    assert_eq(t.outcome, RuleVerdict(Accept))
  }
}

///|
test "M18.4 zero budgets still bind both admissions and the report to one entry and egress" {
  let rules = b"*filter\n:OUTPUT DROP\n:FORWARD DROP\nCOMMIT"
  let q = { ..m18_isolation_query(chain="FORWARD"), out_iface: Some("wan0"), }
  guard q.preflight(rules, rules, left_uri="a", right_uri="b") is Ready(p) else {
    fail("expected flat policies")
  }
  let switched = {
    ..p.left.origin,
    chain: "OUTPUT",
    chain_span: @lib.SourceSpan::new(2, 1, 7),
  }
  for
    bad in [
      { ..p, chain: "OUTPUT", },
      { ..p, left: { ..p.left, origin: switched, }, },
      {
        ..p,
        chain: "OUTPUT",
        left: { ..p.left, origin: switched, },
        right: {
          ..p.right,
          origin: { ..switched, side: Right, source_uri: "b", },
        },
      },
      { ..p, out_iface: None, },
      { ..p, out_iface: Some("wan1"), },
    ] {
    m163_reject_origin(bad)
    let zero = { ..bad, max_regions: 0, }
    assert_true(
      (Some(zero.trace_local_regions()) catch { Invalid(_) => None }) is None,
    )
  }
  for request in [q, { ..q, max_regions: 0, }, { ..q, max_total_steps: 0, }] {
    let r = m18_isolation_report(request, rules, rules, false)
    assert_true(
      m12_report_json(Ok(r))
      is { "model": { "chain": "FORWARD", "outIface": "wan0", .. }, .. },
    )
    assert_true(m163_bad_report({ ..r, chain: "OUTPUT", }))
    assert_true(m163_bad_report({ ..r, out_iface: None, }))
  }
  let report = m18_isolation_report(q, rules, rules, false)
  let cell = report.cells[0]
  guard cell.evidence is Both(l, r) else { fail("missing complete traces") }
  let foreign = { ..q, chain: "OUTPUT", }
  let renamed = { ..q, out_iface: Some("wan1"), }
  for other in [foreign, renamed] {
    let swap = m18_isolation_report(other, rules, rules, false).cells[0]
    guard swap.evidence is Both(a, b) else { fail("missing replacement") }
    assert_eq((l.outcome, r.outcome), (a.outcome, b.outcome))
    for evidence in [Both(a, r), Both(l, b), Both(a, b)] {
      let bad = { ..cell, evidence, }
      assert_true(m162_rejected(p, bad))
      assert_true(
        m163_bad_report({ ..report, cells: ReadOnlyArray::from_array([bad]), }),
      )
    }
  }
  let bad_packet = q.region.comparison_packet(Tcp, None, out_iface="wan1")
  assert_true(
    (Some(p.evaluate_packet(Right, bad_packet)) catch { Invalid(_) => None })
    is None,
  )
}
