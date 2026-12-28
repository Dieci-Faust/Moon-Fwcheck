///|
// Two independent descriptions of each policy. The recursive oracle only
// sees the handwritten port intervals, line numbers and control transfers.
fn m14_paths() -> Array[(Bytes, Array[ChainPath])] raise {
  let a =
    #|*filter
    #|:INPUT DROP
    #|:A -
    #|:B -
    #|:X -
    #|-A INPUT -p tcp --dport 0:5 -j A
    #|-A INPUT -p tcp --dport 6:15 -j B
    #|-A INPUT -p tcp --dport 4 -j ACCEPT
    #|-A A -g X
    #|-A B -j X
    #|-A X -p tcp --dport 1 -j ACCEPT
    #|-A X -p tcp --dport 8 -j ACCEPT
    #|-A X -p tcp --dport 3:4 -j RETURN
    #|COMMIT
  let first : OracleChains = {
    "INPUT": (
      2,
      [(6, 0, 5, Jump("A")), (7, 6, 15, Jump("B")), (8, 4, 4, Accept)],
    ),
    "A": (3, [(9, 0, 15, Goto("X"))]),
    "B": (4, [(10, 0, 15, Jump("X"))]),
    "X": (5, [(11, 1, 1, Accept), (12, 8, 8, Accept), (13, 3, 4, Return)]),
  }
  let b =
    #|*filter
    #|:INPUT DROP
    #|:C -
    #|-A INPUT -g C
    #|-A INPUT -p tcp --dport 14 -j ACCEPT
    #|-A C -p tcp --dport 1 -j ACCEPT
    #|-A C -p tcp --dport 6 -j RETURN
    #|-A C -p tcp --dport 10:11 -j ACCEPT
    #|COMMIT
  let second : OracleChains = {
    "INPUT": (2, [(4, 0, 15, Goto("C")), (5, 14, 14, Accept)]),
    "C": (3, [(6, 1, 1, Accept), (7, 6, 6, Return), (8, 10, 11, Accept)]),
  }
  let x = Array::makei(16, port => chain_path(first, port))
  let y = Array::makei(16, port => chain_path(second, port))
  assert_eq(x.map(p => p.steps.length()), [
    9, 3, 9, 8, 7, 9, 10, 10, 5, 10, 10, 10, 10, 10, 10, 10,
  ])
  assert_eq(y.map(p => p.steps.length()), [
    5, 2, 5, 5, 5, 5, 3, 5, 5, 5, 4, 4, 5, 5, 5, 5,
  ])
  for port in 0..<16 {
    assert_eq(x[port].outcome is RuleVerdict(Accept), [1, 4, 8].contains(port))
    assert_eq(
      y[port].outcome is RuleVerdict(Accept),
      [1, 10, 11].contains(port),
    )
  }
  [(@utf8.encode(a), x), (@utf8.encode(b), y)]
}

///|
// In these fixtures only :INPUT has a directive token longer than two.
fn m14_span(line : Int32) -> @lib.SourceSpan {
  @lib.SourceSpan::new(line, 1, if line == 2 { 6 } else { 2 })
}

///|
test "M14 each policy agrees with recursive paths at every stop" {
  let samples = m14_paths()
  for limit in 1..<=10 {
    guard prepare_comparison(
        samples[0].0,
        samples[1].0,
        left_uri="a",
        right_uri="b",
        src="192.0.2.1",
        dst="198.51.100.20",
        sport=(42000, 42000),
        dport=(0, 15),
        max_regions=0,
        max_total_steps=0,
        max_steps=limit,
      )
      is Ready(pair) else {
      fail("expected two acyclic policies")
    }
    for i, side in [Left, Right] {
      for port, path in samples[i].1 {
        errdefer println("i=\{i} port=\{port} limit=\{limit}")
        let actual = pair.evaluate_packet(side, m13_chain_packet(port))
        assert_eq(actual.origin.side, side)
        assert_eq(actual.steps, limit.min(path.steps.length()))
        if limit < path.steps.length() {
          assert_eq(actual.outcome, StepLimit)
          assert_eq(actual.origin.chain, path.steps[limit].0)
          assert_eq(actual.stop_span, m14_span(path.steps[limit].1))
          assert_eq(actual.rule_index, None)
        } else {
          assert_eq(actual.outcome, path.outcome)
          assert_eq(actual.origin.chain, path.stop.0)
          assert_eq(actual.stop_span, m14_span(path.stop.1))
          assert_eq(
            actual.rule_index,
            match path.stop.1 {
              2 => None
              6 | 11 => Some(0)
              12 => Some(1)
              8 => Some(2)
              _ => fail("unexpected terminal line")
            },
          )
        }
      }
    }
  }
}

///|
fn m14_trace(
  trace : @lib.TraceResult,
  path : ChainPath,
  packet : @lib.Packet,
) -> Unit raise {
  assert_eq(trace.packet, packet)
  assert_eq((trace.table, trace.entry_chain), ("filter", "INPUT"))
  assert_eq(trace.outcome, path.outcome)
  assert_eq(trace.stop_chain, path.stop.0)
  assert_eq(trace.stop_span, Some(m14_span(path.stop.1)))
  assert_eq(trace.steps.length(), path.steps.length())
  for i, step in trace.steps {
    let (chain, line, event) = path.steps[i]
    assert_eq(
      (step.chain, step.span, step.event),
      (chain, m14_span(line), event),
    )
  }
}

///|
// All costs come from the complete recursive paths, including skipped
// rules and chain tails. An exhausted left side never starts the right.
fn m14_charge(
  cell : ComparisonCell,
  packet : @lib.Packet,
  left : ChainPath,
  right : ChainPath,
  limit : Int32,
  fuel : Int32,
) -> (Int32, Bool) raise {
  let l = left.steps.length().min(limit).min(fuel)
  let r = if l == left.steps.length() {
    right.steps.length().min(limit).min(fuel - l)
  } else {
    0
  }
  assert_eq((cell.left_steps, cell.right_steps), (l, r))
  let (side, path, n) = if l < left.steps.length() {
    (Left, left, l)
  } else if r < right.steps.length() {
    (Right, right, r)
  } else {
    guard cell.evidence is Both(a, b) else { fail("expected both traces") }
    m14_trace(a, left, packet)
    m14_trace(b, right, packet)
    return (l + r, true)
  }
  let pending = m14_span(path.steps[n].1)
  if n == limit {
    guard cell.evidence is StepLimit(s, span) else {
      fail("expected per-packet stop")
    }
    assert_eq((s, span), (side, pending))
  } else {
    guard cell.evidence is StepBudget(s, span) else {
      fail("expected shared stop")
    }
    assert_eq(s, side)
    assert_eq(span, if n == 0 { None } else { Some(pending) })
  }
  (l + r, false)
}

///|
test "M14 dual cuts and budgets follow the two full paths in both orders" {
  fn final_action(path : ChainPath) -> @lib.TraceVerdict raise {
    match path.outcome {
      RuleVerdict(v) | DefaultPolicy(v) => v
      _ => fail("incomplete reference path")
    }
  }
  let samples = m14_paths()
  // X has two callers. Only B's call can expose 8. Only the return
  // to INPUT exposes 4. C supplies 7, 10 and 12. Goto hides 14.
  let starts = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16]
  let budgets = [(3, 2, 2), (5, 5, 9), (6, 9, 14)]
  for slots in 0..<12 {
    budgets.push((slots, 10, 154))
  }
  for limit in 1..<10 {
    budgets.push((12, limit, 154))
  }
  for fuel in 0..<=154 {
    budgets.push((12, 10, fuel))
  }
  for order in [0, 1] {
    let (a, left) = samples[order]
    let (b, right) = samples[1 - order]
    for (slots, limit, fuel) in budgets {
      errdefer println(
        "order=\{order} slots=\{slots} limit=\{limit} fuel=\{fuel}",
      )
      let q = comparison_query(
        "192.0.2.1",
        "198.51.100.20",
        (42000, 42000),
        (0, 15),
        slots,
        fuel,
        limit,
      )
      guard q.compare_bytes(a, b, left_uri="a", right_uri="b") is Ok(report) else {
        fail("unexpected policy error")
      }
      assert_eq(report.region, q.region)
      assert_eq(report.cells.length(), if slots < 12 { slots + 1 } else { 12 })
      let mut spent = 0
      let mut witness = None
      let mut unknown = slots < 12
      for i in 0..<slots {
        let lo = starts[i]
        let hi = starts[i + 1] - 1
        let cell = report.cells[i]
        errdefer println("cell=\{i} port=\{lo}")
        let dport = @lib.PortRange::new(lo, hi).unwrap()
        assert_eq(cell.region, { ..q.region, dport, })
        for port in lo..<=hi {
          assert_eq(left[port], left[lo])
          assert_eq(right[port], right[lo])
        }
        let (cost, complete) = m14_charge(
          cell,
          m13_chain_packet(lo),
          left[lo],
          right[lo],
          limit,
          fuel - spent,
        )
        spent += cost
        if !complete {
          unknown = true
        } else if final_action(left[lo]) != final_action(right[lo]) &&
          witness is None {
          witness = Some(i)
        }
      }
      if slots < 12 {
        let rest = report.cells[slots]
        let dport = @lib.PortRange::new(starts[slots], 15).unwrap()
        assert_eq(rest.region, { ..q.region, dport, })
        assert_true(rest.evidence is RegionLimit)
        assert_eq((rest.left_steps, rest.right_steps), (0, 0))
      }
      assert_eq(report.steps_used, spent)
      match witness {
        Some(i) => {
          assert_eq(report.verdict, Different(i))
          let packet = m13_chain_packet(starts[i])
          assert_true(m12_replay_differs(a, b, report.cells[i], packet, limit))
        }
        None =>
          assert_eq(report.verdict, if unknown { Unknown } else { Equivalent })
      }
      if limit == 10 && slots == 12 {
        assert_eq(
          report.verdict,
          if fuel < 58 {
            Unknown
          } else {
            Different(4)
          },
        )
      }
    }
  }
}

///|
test "M14 only one nested chain splits all four axes around an interior exception" {
  let a =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -j X
    #|-A INPUT -j RETURN
    #|-A X -j RETURN
    #|COMMIT
  let b =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|:Y -
    #|-A INPUT -j X
    #|-A X -g Y
    #|-A Y -s 192.0.2.1 -d 198.51.100.21 -p tcp --sport 42001 --dport 1 -j ACCEPT
    #|COMMIT
  let point : M11Point = {
    src: 0xc0000201U,
    dst: 0xc6336415U,
    sport: 42001,
    dport: 1,
  }
  for (x, y) in [(a, b), (b, a)] {
    for different in [true, false] {
      fn input(t : String) -> String {
        if different {
          t
        } else {
          t.replace(old="-j ACCEPT", new="-j DROP")
        }
      }
      let report = m12_compare(
        input(x),
        input(y),
        src="192.0.2.0/30",
        dst="198.51.100.20/30",
        sport=(42000, 42003),
        dport=(0, 3),
        regions=81,
        total=646,
        steps=5,
        witness?=if different { Some(point.packet()) } else { None },
      )
      assert_eq(report.cells.length(), 81)
      assert_eq(report.steps_used, 646)
      assert_eq(
        report.verdict,
        if different {
          Different(40)
        } else {
          Equivalent
        },
      )
    }
  }
}
