///|
// The expected path is a prefix of the handwritten, already ordered rules.
// A fall-through consumes one more step at the INPUT declaration.
fn m13_check_trace(
  trace : @lib.TraceResult,
  point : M11Point,
  action : M11Action,
  model : M11Model,
  expected : M11Expected,
) -> Unit raise {
  let packet = trace.packet
  guard packet.src_ip is V4(src) && packet.dst_ip is V4(dst) else {
    fail("expected an IPv4 representative")
  }
  assert_eq((src.value, dst.value), (point.src, point.dst))
  assert_eq((packet.src_port, packet.dst_port), (point.sport, point.dport))
  assert_eq(packet.proto, Tcp)
  assert_eq((packet.in_iface, packet.out_iface), (None, None))
  assert_eq(trace.table, "filter")
  assert_eq(trace.entry_chain, "INPUT")
  assert_eq(trace.stop_chain, "INPUT")
  assert_eq(trace.stop_span, Some(m11_span(expected.position)))
  let verdict : @lib.TraceVerdict = if action == Permit { Accept } else { Drop }
  match expected.stop {
    Hit(a, index) => {
      assert_eq(a, action)
      assert_eq(index + 1, expected.steps)
      assert_eq(trace.outcome, RuleVerdict(verdict))
    }
    Tail(a) => {
      assert_eq(a, action)
      assert_eq(trace.outcome, DefaultPolicy(verdict))
    }
    Pending => fail("a partial trace cannot provide a verdict")
  }
  assert_eq(trace.steps.length(), expected.steps)
  for i, step in trace.steps {
    assert_eq(step.chain, "INPUT")
    if i == model.rules.length() {
      assert_eq(step.span, m11_span(model.chain))
      assert_eq(step.event, EndOfChain)
    } else {
      let rule = model.rules[i]
      let target : @lib.PolicyAction = if rule.action == Permit {
        Accept
      } else {
        Drop
      }
      assert_eq(step.span, m11_span(rule.position))
      assert_eq(
        step.event,
        if i + 1 == expected.steps {
          Matched(target)
        } else {
          Skipped(target)
        },
      )
    }
  }
}

///|
// For a pending side the consumed steps identify the binding limit.
// A tie belongs to the per-packet limit. Zero fuel has no source span.
fn m13_check_pending(
  evidence : ComparisonEvidence,
  side : PolicySide,
  expected : M11Expected,
  max_steps : Int32,
) -> Unit raise {
  match evidence {
    StepLimit(actual, span) => {
      assert_eq(actual, side)
      assert_eq(expected.steps, max_steps)
      assert_eq(span, m11_span(expected.position))
    }
    StepBudget(actual, span) => {
      assert_eq(actual, side)
      assert_true(expected.steps < max_steps)
      assert_eq(
        span,
        if expected.steps == 0 {
          None
        } else {
          Some(m11_span(expected.position))
        },
      )
    }
    _ => fail("expected an interrupted side")
  }
}

///|
// Charge each allocated cell once. Never feed actual charges back into
// the reference budget, even when a side is unable to finish.
fn m13_check_evidence(
  sample : M13Case,
  row : M13Row,
  cell : ComparisonCell,
  max_steps : Int32,
  remaining : Int32,
) -> (Int32, Bool) raise {
  let left = sample.left.model.predict(row.point, remaining.min(max_steps))
  assert_eq(cell.left_steps, left.steps)
  if left.stop is Pending {
    assert_eq(cell.right_steps, 0)
    m13_check_pending(cell.evidence, Left, left, max_steps)
    return (left.steps, false)
  }
  let right = sample.right.model.predict(
    row.point,
    (remaining - left.steps).min(max_steps),
  )
  assert_eq(cell.right_steps, right.steps)
  let spent = left.steps + right.steps
  if right.stop is Pending {
    m13_check_pending(cell.evidence, Right, right, max_steps)
    return (spent, false)
  }
  guard cell.evidence is Both(l, r) else {
    fail("expected two complete traces")
  }
  m13_check_trace(l, row.point, row.left, sample.left.model, left)
  m13_check_trace(r, row.point, row.right, sample.right.model, right)
  (spent, true)
}
