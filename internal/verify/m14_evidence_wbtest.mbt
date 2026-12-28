///|
// Reuse the exact formerly unsupported M13 pair in both orders.
test "M14 a flat policy and the two-packet child need eight steps" {
  let child = @utf8.encode(m13_child_rule)
  let flat = b"*filter\n:INPUT DROP\nCOMMIT"
  for (a, b, swapped) in [(child, flat, false), (flat, child, true)] {
    for total in [7, 8] {
      let q = { ..m13_chain_query(), max_total_steps: total, }
      guard q.compare_bytes(a, b, left_uri="same", right_uri="same")
        is Ok(report) else {
        fail("expected a valid mixed pair")
      }
      assert_eq(report.steps_used, total)
      assert_eq(report.cells.length(), 2)
      let last = report.cells[1]
      if total == 8 {
        assert_eq(report.verdict, Different(1))
        assert_true(m12_replay_differs(a, b, last, m13_chain_packet(101), 4))
      } else {
        assert_eq(report.verdict, Unknown)
        guard last.evidence is StepBudget(Right, pending) else {
          fail("expected shared step limit")
        }
        assert_eq(
          pending.map(s => s.line),
          if swapped {
            Some(5)
          } else {
            None
          },
        )
      }
    }
    let zero = { ..m13_chain_query(), max_total_steps: 0, max_regions: 0, }
    guard zero.compare_bytes(a, b, left_uri="a", right_uri="b") is Ok(r) else {
      fail("expected a valid domain")
    }
    assert_true(r.cells[0].evidence is RegionLimit)
    assert_eq(r.verdict, Unknown)
  }
}

///|
test "M14 stop origins distinguish a child insertion, pending rule and entry default" {
  let child =
    #|*filter
    #|:INPUT DROP
    #|:SSH -
    #|-A INPUT -p tcp -m multiport --dports 22,80 -g SSH
    #|-A INPUT -j RETURN
    #|-A SSH -j DROP
    #|-I SSH 1 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  guard prepare_sample(child, empty_input) is Ready(pair) else {
    fail("expected admitted chain")
  }
  let inserted = pair.evaluate_packet(Left, m11_query(10, 22).packet)
  assert_eq(inserted.outcome, RuleVerdict(Accept))
  assert_eq(inserted.origin.chain, "SSH")
  assert_eq(inserted.origin.chain_span.line, 3)
  assert_eq((inserted.rule_index, inserted.stop_span.line), (Some(0), 7))
  let other = pair.evaluate_packet(Left, m11_query(10, 80).packet)
  assert_eq(other.outcome, RuleVerdict(Drop))
  assert_eq((other.rule_index, other.stop_span.line), (Some(1), 6))
  let short = { ..pair, max_steps: 2, }
  let paused = short.evaluate_packet(Left, other.packet)
  assert_eq(paused.outcome, StepLimit)
  assert_eq(paused.origin.chain, "SSH")
  assert_eq((paused.rule_index, paused.stop_span.line), (None, 6))
  let fallback = short.evaluate_packet(Left, m11_query(10, 23).packet)
  assert_eq(fallback.outcome, DefaultPolicy(Drop))
  assert_eq(fallback.origin.chain, "INPUT")
  assert_eq((fallback.rule_index, fallback.stop_span.line), (None, 2))
  let report = m12_compare(
    child,
    empty_input,
    dport=(21, 81),
    witness=m11_query(10, 22).packet,
  )
  assert_eq(report.verdict, Different(1))
  assert_eq(report.cells.map(c => c.region.dport.to_string()), [
    "21", "22", "23:79", "80", "81",
  ])
}

///|
test "M14 same-length swaps, wrong defaults and incomplete paths fail validation" {
  let policy =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -g X
    #|-A X -p tcp --dport 80 -j DROP
    #|-A X -j RETURN
    #|COMMIT
  let other = policy.replace(old="INPUT DROP", new="INPUT ACCEPT")
  guard prepare_sample(policy, other) is Ready(pair) else {
    fail("expected two default policies")
  }
  let report = m12_compare(
    policy,
    other,
    dport=(22, 22),
    witness=m11_query(10, 22).packet,
  )
  let cell = report.cells[0]
  guard cell.evidence is Both(a, b) else { fail("missing evidence") }
  assert_eq(a.steps, b.steps)
  assert_eq(a.steps.map(s => s.span.line), [4, 5, 6])
  assert_eq(a.stop_span.map(s => s.line), Some(2))
  // The two real paths have identical instructions, but the INPUT
  // declaration differs. Reassigning one side must not prove equivalence.
  fn rejected(candidate : ComparisonCell) -> Bool {
    try {
      ignore(summarize_comparison(report.region, [candidate], prepared=pair))
      false
    } catch {
      Invalid(_) => true
    }
  }
  assert_false(rejected(cell))
  assert_true(rejected({ ..cell, evidence: Both(a, a), }))
  let snapshot = render_comparison(Ok(report), max_bytes=10000)
  for i in 0..<3 {
    let saved = b.steps[i]
    b.steps[i] = b.steps[(i + 1) % 3]
    assert_true(rejected(cell))
    let refused = try {
      ignore(render_comparison(Ok(report), max_bytes=10000))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(refused)
    b.steps[i] = saved
  }
  assert_eq(render_comparison(Ok(report), max_bytes=10000), snapshot)
  let paused = pair.right.original.trace({
    packet: b.packet,
    chain: "INPUT",
    max_steps: 2,
  })
  assert_true(rejected({ ..cell, evidence: Both(a, paused), right_steps: 2, }))
  let limited = { ..pair, max_steps: 2, }
  let exceeds = try {
    ignore(summarize_comparison(report.region, [cell], prepared=limited))
    false
  } catch {
    Invalid(_) => true
  }
  assert_true(exceeds)
}

///|
// Acyclic policies can still revisit a chain exponentially often. Stop
// at the original limits without expanding the call tree or proving a match.
test "M14 a repeated acyclic call tree respects shared and per-side limits" {
  let buf = StringBuilder::StringBuilder()
  buf.write_string("*filter\n:INPUT DROP\n")
  for i in 0..<30 {
    buf.write_string(":C\{i} -\n")
  }
  buf.write_string("-A INPUT -j C0\n")
  for i in 0..<29 {
    for _ in 0..<2 {
      buf.write_string("-A C\{i} -j C\{i+1}\n")
    }
  }
  buf.write_string("COMMIT")
  let calls = buf.to_string()
  for total in [2047, 2048] {
    let report = m12_compare(empty_input, calls, total~, steps=2047)
    assert_eq(report.verdict, Unknown)
    assert_eq(report.steps_used, total)
    assert_eq(report.cells.length(), 1)
    let cell = report.cells[0]
    assert_eq((cell.left_steps, cell.right_steps), (1, total - 1))
    if total == 2048 {
      assert_true(cell.evidence is StepLimit(Right, _))
    } else {
      assert_true(cell.evidence is StepBudget(Right, Some(_)))
    }
  }
}
