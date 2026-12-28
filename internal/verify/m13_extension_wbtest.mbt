///|
// A two-packet feasibility probe for M8b, outside the flat M13 corpus.
// Changing the location of the exception exercises two different cuts.
let m13_child_rule : String =
  #|*filter
  #|:INPUT DROP
  #|:X -
  #|-A INPUT -j X
  #|-A X -p tcp --dport 101 -j ACCEPT
  #|COMMIT

///|
fn m13_chain_query() -> ComparisonQuery raise {
  comparison_query(
    "192.0.2.1",
    "198.51.100.20",
    (42000, 42000),
    (100, 101),
    2,
    8,
    4,
  )
}

///|
test "M13.3 unsupported child actions, invalid policies and bad requests stay separate" {
  let query = m13_chain_query()
  // The original ACCEPT probe now runs in both directions in M14.
  let chain = @utf8.encode(m13_child_rule.replace(old="ACCEPT", new="REJECT"))
  let plain = b"*filter\n:INPUT DROP\nCOMMIT"
  let invalid = b"*filter\n:OUTPUT DROP\nCOMMIT"
  for q in [query, { ..query, max_regions: 0, max_total_steps: 0, }] {
    for side in [Left, Right] {
      fn compare(
        other : Bytes,
        request : ComparisonQuery,
      ) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
        let (a, b) = if side == Left { (chain, other) } else { (other, chain) }
        request.compare_bytes(a, b, left_uri="a", right_uri="b")
      }
      guard compare(plain, q) is Ok(report) else {
        fail("expected unsupported")
      }
      assert_eq(report.verdict, Unknown)
      assert_eq(report.steps_used, 0)
      assert_eq(report.cells.length(), 1)
      let cell = report.cells[0]
      assert_eq(cell.region, q.region)
      assert_eq((cell.left_steps, cell.right_steps), (0, 0))
      guard cell.evidence is Unsupported(ds) else {
        fail("expected a whole-domain diagnostic")
      }
      assert_eq(ds.length(), 1)
      assert_eq(ds[0].side, side)
      assert_eq(ds[0].code, "action")
      assert_eq(ds[0].span.map(s => s.line), Some(5))
      guard compare(invalid, q) is Err(errors) else { fail("missing INPUT") }
      assert_eq(errors.length(), 1)
      assert_eq(errors[0].side, if side == Left { Right } else { Left })
      assert_eq(errors[0].code, "missingInput")
      let rejected = try {
        ignore(compare(invalid, { ..q, max_steps: 0, }))
        false
      } catch {
        Invalid(message) => message == "maxSteps must be in 1..100000"
      }
      assert_true(rejected)
    }
  }
}

///|
fn m13_chain_check(
  text : String,
  steps~ : Int32 = 4,
  total~ : Int32 = 8,
) -> RangeCheck raise {
  let request : RangeRequirement = {
    region: m13_chain_query().region,
    proto: Tcp,
    chain: "INPUT",
    in_iface: None,
    out_iface: None,
    expected: Exact(Drop),
    max_steps: steps,
  }
  verify_ranges(
    m11_policy(text),
    [request],
    max_regions=2,
    max_total_steps=total,
  )[0]
}

///|
fn m13_chain_packet(dport : Int32) -> @lib.Packet raise {
  let point : M11Point = {
    src: 0xc0000201U,
    dst: 0xc6336414U,
    sport: 42000,
    dport,
  }
  point.packet()
}

///|
fn m13_chain_trace(
  check : RangeCheck,
  index : Int32,
  lines : Array[Int32],
) -> @lib.TraceResult raise {
  guard check.regions[index].evidence is Traced(result) else {
    fail("missing chain trace")
  }
  let trace = result.trace
  assert_eq(trace.steps.map(step => step.span.line), lines)
  assert_eq(trace.packet, m13_chain_packet(100 + index))
  let region = m13_chain_query().region
  if check.regions.length() == 2 {
    let dport = @lib.PortRange::single(100 + index).unwrap()
    assert_eq(check.regions[index].region, { ..region, dport, })
  } else {
    assert_eq(check.regions.length(), 1)
    assert_eq(check.regions[index].region, region)
  }
  trace
}

///|
test "M13.3 M8b finds a cut inside a called chain and charges its implicit return" {
  let full = m13_chain_check(m13_child_rule)
  assert_eq(full.regions.length(), 2)
  assert_eq(full.proof(), Violated)
  assert_eq(full.counterexample, Some(1))
  let first = m13_chain_trace(full, 0, [4, 5, 3, 2])
  assert_eq(first.outcome, DefaultPolicy(Drop))
  let second = m13_chain_trace(full, 1, [4, 5])
  assert_eq(second.outcome, RuleVerdict(Accept))
  assert_eq(second.stop_chain, "X")
  let clipped = m13_chain_check(m13_child_rule, total=5)
  assert_eq(clipped.proof(), Unknown)
  assert_true(clipped.regions[1].evidence is StepBudget)
  let exact = m13_chain_check(m13_child_rule, total=6)
  assert_eq(exact.counterexample, Some(1))
  assert_eq(m13_chain_trace(exact, 1, [4, 5]), second)
  let short = m13_chain_check(m13_child_rule, steps=2)
  let pending = m13_chain_trace(short, 0, [4, 5])
  assert_eq(pending.outcome, StepLimit)
  assert_eq(pending.stop_chain, "X")
  assert_eq(pending.stop_span.map(s => s.line), Some(3))
  assert_eq(short.counterexample, Some(1))
  assert_eq(m13_chain_trace(short, 1, [4, 5]), second)
  let limited = m13_chain_check(m13_child_rule, steps=1)
  assert_eq(limited.proof(), Unknown)
  assert_eq(limited.regions.length(), 2)
  for i in 0..<2 {
    let trace = m13_chain_trace(limited, i, [4])
    assert_eq(trace.outcome, StepLimit)
    assert_eq(trace.stop_span.map(s => s.line), Some(5))
  }
}

///|
test "M13.3 M8b retains the caller cut only when a return can resume INPUT" {
  let caller = m13_child_rule.replace(old="-A X -p", new="-A INPUT -p")
  for
    (text, line) in [
      (caller, 3),
      (caller.replace(old="COMMIT", new="-A X -j RETURN\nCOMMIT"), 6),
    ] {
    let jump = m13_chain_check(text)
    assert_eq(jump.regions.length(), 2)
    assert_eq(jump.counterexample, Some(1))
    let first = m13_chain_trace(jump, 0, [4, line, 5, 2])
    assert_eq(first.outcome, DefaultPolicy(Drop))
    let event : @lib.TraceEvent = if line == 3 {
      EndOfChain
    } else {
      Matched(Return)
    }
    assert_eq(first.steps[1].event, event)
    let second = m13_chain_trace(jump, 1, [4, line, 5])
    assert_eq(second.outcome, RuleVerdict(Accept))
    let goto_text = text.replace(old="-j X", new="-g X")
    let tail = m13_chain_check(goto_text)
    assert_eq(tail.proof(), Proven)
    assert_eq(tail.regions.length(), 1)
    let trace = m13_chain_trace(tail, 0, [4, line])
    assert_eq(trace.steps[1].event, event)
    assert_eq(trace.outcome, DefaultPolicy(Drop))
    assert_eq(trace.stop_chain, "INPUT")
    assert_eq(trace.stop_span.map(s => s.line), Some(2))
    // The single region uses 100 as representative. Probe the endpoint
    // that would be accepted if execution resumed in the caller.
    let other = @lib.trace_packet(
      m11_policy(goto_text),
      m13_chain_packet(101),
      "filter",
      "INPUT",
      max_steps=4,
    )
    assert_eq(other.outcome, DefaultPolicy(Drop))
    assert_eq(other.steps, trace.steps)
    assert_eq(other.stop_chain, trace.stop_chain)
    assert_eq(other.stop_span, trace.stop_span)
  }
}
