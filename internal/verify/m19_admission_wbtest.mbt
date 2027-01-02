///|
test "M19 strict single state for JSON, direct requests and concrete packets" {
  let q = parse_comparison_query(m12_json)
  assert_eq(q.ctstate, None)
  for
    value in [
      "null", "1", "false", "[]", "[\"NEW\"]", "{}", "\"NEW\",\"ctstate\":\"NEW\"",
    ] {
    let text = m12_json.replace(old="{", new="{\"ctstate\":\{value},")
    assert_true(
      (Some(parse_comparison_query(text)) catch { Invalid(_) => None }) is None,
    )
  }
  let ip = @lib.IpAddr::parse("192.0.2.1").unwrap()
  for
    value in [
      "", "new", "RELATED ", "ESTABLISHED,RELATED", "INVALID", "UNTRACKED", "DNAT",
    ] {
    let text = m12_json.replace(old="{", new="{\"ctstate\":\"\{value}\",")
    let bad = { ..q, ctstate: Some(value), }
    assert_true(
      (Some(parse_comparison_query(text)) catch { Invalid(_) => None }) is None,
    )
    assert_true(
      (Some(bad.preflight(b"\xff", b"", left_uri="a", right_uri="b")) catch {
        Invalid(_) => None
      })
      is None,
    )
    assert_true(@lib.Packet::new(ip, ip, Tcp, 1, 1, ctstate=value) is None)
  }
}

///|
test "M19 missing state follows static callers while unsupported extensions stay on reachable chains" {
  let q = m18_isolation_query()
  let plain = @utf8.encode(empty_input)
  let selector = "-m conntrack --ctstate NEW"
  let other = ":X -\n-A OUTPUT -j X\n-A X \{selector} -j ACCEPT"
  let rules = @utf8.encode(m11_text(other))
  assert_eq(m18_isolation_report(q, rules, plain, false).verdict, Equivalent)
  let shared = @utf8.encode(
    m11_text(other + "\n-A INPUT -j DROP\n-A INPUT -g X"),
  )
  for use_local in [false, true] {
    let r = m18_isolation_report(q, plain, shared, use_local)
    assert_eq((r.verdict, r.steps_used), (Unknown, 0))
    guard r.cells[0].evidence is Unsupported([d]) else { fail("missing state") }
    assert_eq((d.code, d.side, d.span.unwrap().line), ("state", Right, 7))
    assert_true(d.message.contains("ctstate"))
  }
  let fixed = { ..q, ctstate: Some("NEW"), }
  let packet = q.region.comparison_packet(Tcp, None, ctstate="NEW")
  for
    condition in [
      "--ctstate NEW",
      "-m state --state NEW",
      "-m conntrack --state NEW",
      "-m state --ctstate NEW",
      "-m conntrack",
      "--ctstate NEW -m conntrack",
      "-m conntrack ! --ctstate NEW",
      "-m conntrack --ctstate ! RELATED",
      "\{selector},INVALID",
      "\{selector} --ctstate NEW",
      "-m conntrack \{selector}",
      "\{selector} -m conntrack",
      "\{selector} --ctdir ORIGINAL",
      "\{selector} -m mark --mark 1",
      "-m conntrack --ctstate RELATED -m time --weekdays Mon",
      "-m conntrack --ctstate RELATED,UNTRACKED",
    ] {
    errdefer println(condition)
    let text = m11_text("-A INPUT \{condition} -j ACCEPT")
    let parsed = @lib.parse_iptables_v4(text)
    assert_true(parsed.diagnostics.is_empty())
    let t = @lib.trace_packet(parsed.policy, packet, "filter", "INPUT")
    assert_eq(t.outcome, UncertainMatch)
    let a = @utf8.encode(text)
    let b = @utf8.encode(m11_text("-A OUTPUT \{condition} -j ACCEPT"))
    let r = m18_isolation_report(fixed, a, b, false)
    assert_eq((r.verdict, r.steps_used), (Unknown, 0))
    guard r.cells[0].evidence is Unsupported([d]) else {
      fail("expected the reachable unsupported selector")
    }
    assert_eq((d.side, d.span.unwrap().line), (Left, 5))
    let isolated = m18_isolation_report(
      fixed,
      @utf8.encode(empty_input),
      b,
      false,
    )
    assert_eq(isolated.verdict, Equivalent)
  }
}

///|
test "M19 admitted state binds both policies, both witnesses and even an empty budget" {
  let a = @utf8.encode(
    m11_text("-A INPUT -m conntrack --ctstate NEW,RELATED -j ACCEPT"),
  )
  let b = @utf8.encode(empty_input)
  let q = { ..m18_isolation_query(), ctstate: Some("RELATED"), }
  guard prepare_comparison(
      a,
      b,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.20",
      sport=(42000, 42000),
      dport=(8079, 8081),
      ctstate="RELATED",
      max_regions=256,
      max_total_steps=50000,
    )
    is Ready(pair) else {
    fail("expected admitted policies")
  }
  guard compare_policies(
      a,
      b,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.20",
      sport=(42000, 42000),
      dport=(8079, 8081),
      ctstate="RELATED",
      max_regions=256,
      max_total_steps=50000,
    )
    is Ok(report) else {
    fail("expected report")
  }
  assert_eq((report.ctstate, report.verdict), (q.ctstate, Different(0)))
  let cell = report.cells[0]
  guard cell.evidence is Both(l, r) else { fail("expected original traces") }
  assert_eq(pair.evaluate_packet(Left, l.packet).outcome, RuleVerdict(Accept))
  assert_eq(pair.evaluate_packet(Right, r.packet).outcome, DefaultPolicy(Drop))
  for state in [None, Some("NEW")] {
    m163_reject_origin({ ..pair, ctstate: state, })
    for request in [q, { ..q, max_regions: 0, }, { ..q, max_total_steps: 0, }] {
      let result = m18_isolation_report(request, a, b, true)
      assert_true(m163_bad_report({ ..result, ctstate: state, }))
    }
    let packet = q.region.comparison_packet(Tcp, None, ctstate?=state)
    for side in [Left, Right] {
      assert_true(
        (Some(pair.evaluate_packet(side, packet)) catch { Invalid(_) => None })
        is None,
      )
    }
  }
  // NEW follows identical paths with identical charges. Replacing even
  // both traces must fail on the fixed packet, regardless of the verdict.
  let other = m18_isolation_report({ ..q, ctstate: Some("NEW"), }, a, b, false)
  guard other.cells[0].evidence is Both(x, y) else { fail("other state") }
  assert_eq((x.steps, y.steps), (l.steps, r.steps))
  for evidence in [Both(x, r), Both(l, y), Both(x, y)] {
    let bad = { ..cell, evidence, }
    assert_true(m162_rejected(pair, bad))
    let changed = { ..report, cells: ReadOnlyArray::from_array([bad]), }
    assert_true(m163_bad_report(changed))
    assert_true(
      (Some(render_comparison(Ok(changed), compact=true, max_bytes=100000)) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
}
