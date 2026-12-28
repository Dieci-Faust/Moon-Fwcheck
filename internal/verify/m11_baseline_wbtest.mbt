///|
// Handwritten M11 baselines for the existing parser, M8a and M8b.
// Only the input text is shared with the conversion tests.
fn m11_text(body : String) -> String {
  let header =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
  header + "\n" + body + "\nCOMMIT\n"
}

///|
fn m11_policy(text : String) -> @lib.PolicyFile raise {
  let parsed = @lib.parse_iptables_v4(text)
  assert_true(parsed.diagnostics.is_empty())
  parsed.policy
}

///|
fn m11_example_texts() -> (String, String, String) {
  let a =
    #|-A INPUT -s 192.0.2.10/31 -p tcp --dport 65534:65535 -j ACCEPT
  let b =
    #|-A INPUT -s 192.0.2.11/32 -p tcp --dport 65535 -j DROP
  let c =
    #|-A INPUT -s 192.0.2.10/32 -p tcp --dport 65534:65535 -j ACCEPT
    #|-A INPUT -s 192.0.2.11/32 -p tcp --dport 65534:65535 -j ACCEPT
  (m11_text(a), m11_text(b + "\n" + a), m11_text(c))
}

///|
fn m11_examples() -> (@lib.PolicyFile, @lib.PolicyFile, @lib.PolicyFile) raise {
  let (a, b, c) = m11_example_texts()
  (m11_policy(a), m11_policy(b), m11_policy(c))
}

///|
let inserted_input =
  #|*filter
  #|:INPUT DROP [0:0]
  #|:FORWARD DROP [0:0]
  #|:OUTPUT ACCEPT [0:0]
  #|-A INPUT -j DROP
  #|[0:0] -I INPUT 1 -p tcp --dport 65535 -j ACCEPT
  #|COMMIT

///|
fn m11_query(host : Int32, port : Int32) -> @compare.Query {
  let packet = @lib.Packet::new(
    @lib.IpAddr::parse("192.0.2.\{host}").unwrap(),
    @lib.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    42000,
    port,
  ).unwrap()
  { packet, chain: "INPUT", max_steps: 10000, }
}

///|
test "M11 six packets distinguish changed verdicts from changed paths" {
  let (a, b, c) = m11_examples()
  let queries = Array::makei(6, i => m11_query(10 + i / 3, 65533 + i % 3))
  let left = @compare.select_table(a, "filter", Some(0)).unwrap()
  let right = @compare.select_table(b, "filter", Some(0)).unwrap()
  let split = @compare.select_table(c, "filter", Some(0)).unwrap()
  let ab = @compare.compare(left, right, queries, max_total_steps=21).unwrap()
  let ba = @compare.compare(right, left, queries, max_total_steps=21).unwrap()
  let ac = @compare.compare(left, split, queries, max_total_steps=21).unwrap()
  assert_eq(ab.map(p => p.classification), [
    PathChanged,
    PathChanged,
    PathChanged,
    PathChanged,
    PathChanged,
    VerdictChanged,
  ])
  assert_eq(ac.map(p => p.classification), [
    PathChanged,
    Same,
    Same,
    PathChanged,
    PathChanged,
    PathChanged,
  ])
  let lines_a = [2, 5, 5, 2, 5, 5]
  let lines_b = [2, 6, 6, 2, 6, 5]
  let lines_c = [2, 5, 5, 2, 6, 6]
  let steps_a = [2, 1, 1, 2, 1, 1]
  let steps_b = [3, 2, 2, 3, 2, 1]
  let steps_c = [3, 1, 1, 3, 2, 2]
  let prefix_ab = [5, 8, 11, 16, 19, 21]
  let mut consumed = 0
  for i, query in queries {
    assert_eq(ba[i].left, ab[i].right)
    assert_eq(ba[i].right, ab[i].left)
    assert_eq(ba[i].classification, ab[i].classification)
    assert_eq(ac[i].left, ab[i].left)
    assert_eq(ab[i].left.steps.length(), steps_a[i])
    assert_eq(ab[i].right.steps.length(), steps_b[i])
    assert_eq(ac[i].right.steps.length(), steps_c[i])
    consumed += ab[i].left.steps.length() + ab[i].right.steps.length()
    assert_eq(consumed, prefix_ab[i])
    for
      (trace, line, exception) in [
        (ab[i].left, lines_a[i], false),
        (ab[i].right, lines_b[i], i == 5),
        (ac[i].right, lines_c[i], false),
      ] {
      assert_eq(trace.packet, query.packet)
      assert_eq(trace.stop_chain, "INPUT")
      let expected : @lib.TraceOutcome = if line == 2 {
        DefaultPolicy(Drop)
      } else if exception {
        RuleVerdict(Drop)
      } else {
        RuleVerdict(Accept)
      }
      assert_eq(trace.outcome, expected)
      assert_eq(
        trace.stop_span,
        Some(@lib.SourceSpan::new(line, 1, if line == 2 { 6 } else { 2 })),
      )
    }
  }
  // M8a discards a batch on overflow. A future range comparison must
  // preserve the unresolved area even if only the right side is missing.
  assert_true(
    @compare.compare(left, right, queries, max_total_steps=20) is None,
  )
}

///|
test "M11 neither uniform expectation describes the six-packet domain" {
  let (a, b, c) = m11_examples()
  let request = ssh_range(65533, 65535)
  let region = {
    ..request.region,
    src: @lib.IpRange::parse_cidr("192.0.2.10/31").unwrap(),
  }
  for (policy, count) in [(a, 2), (b, 6), (c, 4)] {
    let results = verify_ranges(policy, [
      { ..request, region, expected: Exact(Accept), },
      { ..request, region, expected: Exact(Drop), },
    ])
    assert_eq(results.length(), 2)
    for result in results {
      assert_eq(result.proof(), Violated)
      assert_eq(result.regions.length(), count)
      assert_true(
        result.regions.all(r => r.evidence is Traced({ actual: Some(_), .. })),
      )
    }
  }
}

///|
test "M11 a committed table need not have an explicit header" {
  let fragment = ":INPUT DROP [0:0]\nCOMMIT\n"
  for (source, explicit) in [(fragment, false), ("*filter\n" + fragment, true)] {
    let parsed = @lib.parse_iptables_v4(source)
    assert_true(parsed.diagnostics.is_empty())
    let table = parsed.policy.tables[0]
    assert_true(table.committed && !table.has_parse_errors)
    let tokens = @lib.lex_iptables(source).tokens
    assert_eq(
      tokens.any(t => t.span == table.span && t.kind is TableHeader("filter")),
      explicit,
    )
  }
}

///|
test "M11 insertion order and counters preserve the original action location" {
  let policy = m11_policy(inserted_input + "\n")
  let selected = @compare.select_table(policy, "filter", Some(0)).unwrap()
  let hit = selected.trace(m11_query(10, 65535))
  assert_eq(hit.outcome, RuleVerdict(Accept))
  assert_eq(hit.stop_span, Some(@lib.SourceSpan::new(6, 7, 2)))
  let miss = m11_query(10, 65534)
  let limited = selected.trace({ ..miss, max_steps: 1, })
  assert_eq(limited.outcome, StepLimit)
  assert_eq(limited.stop_span, Some(@lib.SourceSpan::new(5, 1, 2)))
  assert_eq(limited.steps.length(), 1)
  let complete = selected.trace({ ..miss, max_steps: 2, })
  assert_eq(complete.steps.length(), 2)
  assert_eq(complete.outcome, RuleVerdict(Drop))
  assert_eq(complete.stop_span, limited.stop_span)
}
