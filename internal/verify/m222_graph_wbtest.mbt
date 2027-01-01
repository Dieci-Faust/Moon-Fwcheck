///|
// The selected hook can reach A, B and S. The other hooks can reach U
// and V; these too can enter S. Only the U/V rules vary. Every added edge
// goes from U/V to W/S, neither of which calls another chain.
fn m222_policy(
  entry : String,
  side : PolicySide,
  changed : Bool,
  edits : Array[M22Edit],
) -> Bytes {
  let others = ["INPUT", "OUTPUT", "FORWARD"].filter(h => h != entry)
  let verdict = if changed && side == Right { "ACCEPT" } else { "DROP" }
  let fixed =
    $|*filter
    $|:INPUT DROP
    $|:OUTPUT DROP
    $|:FORWARD DROP
    $|:A -
    $|:B -
    $|:S -
    $|:U -
    $|:V -
    $|:W -
    $|-A \{entry} -s 192.0.2.0/31 -j A
    $|-A \{entry} -s 192.0.2.2/31 -j B
    $|-A \{entry} -p tcp --dport 8080 -j ACCEPT
    $|-A A -j S
    $|-A A -p tcp --dport 8083 -j ACCEPT
    $|-A B -g S
    $|-A B -j ACCEPT
    $|-A S -p tcp --dport 8081 -j \{verdict}
    $|-A S -p tcp --dport 8080 -j RETURN
    $|-A \{others[0]} -j U
    $|-A \{others[1]} -g V
    $|-A W -p tcp --dport 8084 -j ACCEPT
    $|-A W -j RETURN
  let policy = StringBuilder()
  policy.write_string(fixed + "\n")
  for e in edits {
    if e.side != side {
      continue
    }
    let chain = if e.second { "V" } else { "U" }
    let hook = others[if e.second { 1 } else { 0 }]
    let (selector, transfer) = match e.selector {
      Tcp => ("-p tcp", "-j W")
      Udp => ("-p udp", "-g W")
      Exclude => ("! -s 192.0.2.1 -p tcp", "-g S")
      Interface =>
        if hook == "OUTPUT" {
          ("-o wan0 -p tcp", "-j S")
        } else {
          ("-i lan0 -p tcp", "-j S")
        }
    }
    let port = 8080 + e.port % 5
    policy.write_string("-A \{chain} \{selector} --dport \{port} \{transfer}\n")
  }
  policy.write_string("-A U -j S\n-A V -j S\nCOMMIT\n")
  @utf8.encode(policy.to_string())
}

///|
// Signed instructions are hand-derived from the fixed prefix, independent
// of the parser, cut generator and tracer. A negative line is a skip.
// After goto from B both RETURN and the implicit end of S resume on 13,
// never 17. A's ordinary call instead resumes on 15.
fn m222_path(src : Int32, port : Int32, declaration : Int32) -> Array[Int32] {
  if src < 2 {
    match port {
      8080 => [11, 14, -18, 19, -15, 5, -12, 13]
      8081 => [11, 14, 18]
      8083 => [11, 14, -18, -19, 7, 15]
      _ => [11, 14, -18, -19, 7, -15, 5, -12, -13, declaration]
    }
  } else {
    match port {
      8080 => [-11, 12, 16, -18, 19, 13]
      8081 => [-11, 12, 16, 18]
      _ => [-11, 12, 16, -18, -19, 7, -13, declaration]
    }
  }
}

///|
fn m222_span(entry : String, line : Int32) -> @lib.SourceSpan {
  @lib.SourceSpan::new(
    line.abs(),
    1,
    if line.abs() <= 4 {
      entry.length() + 1
    } else {
      2
    },
  )
}

///|
fn m222_trace(
  entry : String,
  path : Array[Int32],
  packet : @lib.Packet,
  trace : @lib.TraceResult,
  changed : Bool,
) -> Unit raise {
  assert_eq(
    (trace.table, trace.entry_chain, trace.packet),
    ("filter", entry, packet),
  )
  assert_eq(trace.steps.length(), path.length())
  for i, n in path {
    let line = n.abs()
    let step = trace.steps[i]
    let chain = match line {
      5 | 14 | 15 => "A"
      16 => "B"
      7 | 18 | 19 => "S"
      _ => entry
    }
    let event : @lib.TraceEvent = if line <= 7 {
      EndOfChain
    } else {
      let action : @lib.PolicyAction = match line {
        11 => Jump("A")
        12 => Jump("B")
        13 | 15 => Accept
        14 => Jump("S")
        16 => Goto("S")
        18 => if changed { Accept } else { Drop }
        19 => Return
        _ => fail("unreachable oracle instruction")
      }
      if n < 0 {
        Skipped(action)
      } else {
        Matched(action)
      }
    }
    assert_eq(
      (step.chain, step.event, step.span),
      (chain, event, m222_span(entry, n)),
    )
  }
  let last = path.last().unwrap()
  assert_eq(trace.stop_span, Some(m222_span(entry, last)))
  assert_eq(
    trace.stop_chain,
    match last {
      18 => "S"
      15 => "A"
      _ => entry
    },
  )
  assert_eq(
    trace.outcome,
    match last {
      18 => if changed { RuleVerdict(Accept) } else { RuleVerdict(Drop) }
      13 | 15 => RuleVerdict(Accept)
      _ => DefaultPolicy(Drop)
    },
  )
}

///|
// A's 8083 split projects onto B only in the global grid. If five slots
// are available the rest is a single unassigned rectangle over B.
// M22.2 and M22.3 share this grid and charging rule, but have separate
// hand-derived paths, actions and stop instructions.
fn m22_check_grid(
  q : ComparisonQuery,
  use_local : Bool,
  changed : Bool,
  base : ComparisonReport,
  path_for : (Int32, Int32, Int32) -> Array[Int32],
  check_trace : (String, Array[Int32], @lib.Packet, @lib.TraceResult, Bool) -> Unit raise,
) -> Unit raise {
  let entry = q.chain
  let declaration = ["INPUT", "OUTPUT", "FORWARD"].search(entry).unwrap() + 2
  assert_eq((base.chain, base.left_uri, base.right_uri), (entry, "a", "b"))
  assert_eq(
    base.cells.length(),
    if q.max_regions == 5 {
      6
    } else if use_local {
      8
    } else {
      10
    },
  )
  let mut remaining = q.max_total_steps
  let mut first = None
  let mut incomplete = false
  for i, cell in base.cells {
    let src = if i < 5 { 0 } else { 2 }
    let port = 8080 + i % 5
    let tail = i >= q.max_regions
    let hi = if tail || (use_local && i == 7) { 8084 } else { port }
    let region = {
      ..q.region,
      src: @lib.IpRange::parse_cidr("192.0.2.\{src}/31").unwrap(),
      dport: @lib.PortRange::new(port, hi).unwrap(),
    }
    assert_eq(cell.region, region)
    if tail {
      assert_eq(
        (cell.left_steps, cell.right_steps, m22_stop(cell.evidence)),
        (0, 0, Unallocated),
      )
      incomplete = true
      continue
    }
    let path = path_for(src, port, declaration)
    for s in src..<(src + 2) {
      for p in port..<(hi + 1) {
        assert_eq(path_for(s, p, declaration), path)
      }
    }
    let cost = path.length()
    let left = cost.min(q.max_steps).min(remaining)
    remaining -= left
    let right = if left == cost {
      cost.min(q.max_steps).min(remaining)
    } else {
      0
    }
    remaining -= right
    assert_eq((cell.left_steps, cell.right_steps), (left, right))
    if right < cost {
      let (side, n) = if left < cost {
        (PolicySide::Left, left)
      } else {
        (Right, right)
      }
      let span = m222_span(entry, path[n])
      let stop : M22Stop = if n == q.max_steps {
        PerSide(side, span)
      } else {
        Shared(side, if n == 0 { None } else { Some(span) })
      }
      assert_eq(m22_stop(cell.evidence), stop)
      incomplete = true
      continue
    }
    guard cell.evidence is Both(l, r) else {
      fail("expected two complete traces")
    }
    let packet = @lib.Packet::new(
      @lib.IpAddr::parse("192.0.2.\{src}").unwrap(),
      @lib.IpAddr::parse("198.51.100.20").unwrap(),
      Tcp,
      42000,
      port,
    ).unwrap()
    check_trace(entry, path, packet, l, false)
    check_trace(entry, path, packet, r, changed)
    if changed && port == 8081 && first is None {
      first = Some(i)
    }
  }
  assert_eq(base.steps_used, q.max_total_steps - remaining)
  assert_eq(
    base.verdict,
    if first is Some(i) {
      Different(i)
    } else if incomplete {
      Unknown
    } else {
      Equivalent
    },
  )
}

///|
fn m222_report(
  q : ComparisonQuery,
  use_local : Bool,
  changed : Bool,
  edits : Array[M22Edit],
) -> ComparisonReport raise {
  m18_isolation_report(
    q,
    m222_policy(q.chain, Left, changed, edits),
    m222_policy(q.chain, Right, changed, edits),
    use_local,
  )
}

///|
fn m222_query(
  entry : String,
  slots : Int32,
  limit : Int32,
  fuel : Int32,
) -> ComparisonQuery raise {
  comparison_query(
    "192.0.2.0/30",
    "198.51.100.20",
    (42000, 42000),
    (8080, 8084),
    slots,
    fuel,
    limit,
    chain=entry,
  )
}

///|
// Check the input relation independently of report equality. An empty
// generator or an edit moving even a skipped instruction would invalidate it.
test "M22.2 edits only insert the expected U and V rules after line 23" {
  let samples = m22_inputs()
  // Pin the documented replay as policy text, including the mapped ports
  // and transfers. An edit record alone cannot catch a rendering mistake.
  assert_eq(samples[0], m22_seed_22_first())
  let tail = "-A U -j S\n-A V -j S\nCOMMIT\n"
  let left = @utf8.decode(m222_policy("OUTPUT", Left, true, samples[0]))
  let right = @utf8.decode(m222_policy("OUTPUT", Right, true, samples[0]))
  assert_true(
    left.has_suffix(
      "-A V -p udp --dport 8084 -g W\n-A V -p udp --dport 8082 -g W\n" + tail,
    ),
  )
  assert_true(
    right.has_suffix(
      "-A V ! -s 192.0.2.1 -p tcp --dport 8081 -g S\n-A U -p udp --dport 8083 -g W\n" +
      tail,
    ),
  )
  for entry in ["INPUT", "OUTPUT", "FORWARD"] {
    for changed in [false, true] {
      for side in [PolicySide::Left, Right] {
        let base = @utf8.decode(m222_policy(entry, side, changed, []))
        let prefix = base.strip_suffix(tail).unwrap().to_owned()
        for edits in samples {
          let actual = @utf8.decode(m222_policy(entry, side, changed, edits))
          let inserted = actual
            .strip_prefix(prefix)
            .unwrap()
            .strip_suffix(tail)
            .unwrap()
          let expected = edits.filter(e => e.side == side)
          let lines = inserted.split("\n").collect()
          assert_eq(lines.length(), expected.length() + 1)
          assert_eq(lines.last().unwrap(), "")
          for i, e in expected {
            let chain = if e.second { "V" } else { "U" }
            assert_true(lines[i].has_prefix("-A \{chain} "))
          }
        }
      }
    }
  }
}

///|
test "M22.2 generated unreachable DAG edits preserve traces and interruptions" {
  let samples = m22_inputs()
  let mut checked = 0
  for entry in ["INPUT", "OUTPUT", "FORWARD"] {
    for use_local in [false, true] {
      for changed in [false, true] {
        for
          (slots, limit, fuel) in [
            (10, 10, 0),
            (10, 10, 5),
            (10, 10, 11),
            (10, 10, 21),
            (10, 10, 22),
            (10, 10, 107),
            (10, 3, 142),
            (5, 10, 142),
            (10, 10, 142),
          ] {
          errdefer println(
            "seed=\{M22Seed} entry=\{entry} local=\{use_local} changed=\{changed} slots=\{slots} limit=\{limit} fuel=\{fuel}",
          )
          let q = m222_query(entry, slots, limit, fuel)
          let base = m222_report(q, use_local, changed, [])
          m22_check_grid(q, use_local, changed, base, m222_path, m222_trace)
          fn replay(edits : Array[M22Edit]) -> ComparisonReport raise {
            m222_report(q, use_local, changed, edits)
          }
          for index, edits in samples {
            m22_check_sample(base, index, edits, replay)
            checked += 1
          }
        }
      }
    }
  }
  assert_eq(checked, 1728)
}

///|
test "M22.2 reachable shared S changes both callers after jump and goto" {
  for entry in ["INPUT", "OUTPUT", "FORWARD"] {
    for use_local in [false, true] {
      let q = m222_query(entry, 10, 10, 142)
      let base = m222_report(q, use_local, false, [])
      let changed = m222_report(q, use_local, true, [])
      assert_eq(
        m22_difference(base, changed),
        Some(Verdict(Equivalent, Different(1))),
      )
      assert_eq(changed.steps_used, if use_local { 110 } else { 142 })
      for i in [1, 6] {
        guard changed.cells[i].evidence is Both(l, r) else {
          fail("expected S verdict")
        }
        assert_eq(
          (l.outcome, r.outcome),
          (RuleVerdict(Drop), RuleVerdict(Accept)),
        )
        assert_eq((l.stop_chain, r.stop_chain), ("S", "S"))
      }
    }
  }
  // Keep the same graph when selecting a different hook. This detects
  // a generator that silently discards every unreachable edit.
  let original = m222_policy("OUTPUT", Left, false, [])
  let edited = m222_policy("OUTPUT", Right, false, [
    { side: Right, second: false, selector: Tcp, port: 8084, },
  ])
  for use_local in [false, true] {
    let output = m222_query("OUTPUT", 10, 10, 142)
    assert_eq(
      m22_difference(
        m18_isolation_report(output, original, original, use_local),
        m18_isolation_report(output, original, edited, use_local),
      ),
      None,
    )
    let input = m222_query("INPUT", 10, 10, 142)
    let report = m18_isolation_report(input, original, edited, use_local)
    guard report.verdict is Different(i) &&
      report.cells[i].evidence is Both(l, r) else {
      fail("INPUT should reach the new rule in U")
    }
    assert_eq((l.packet.dst_port, r.packet.dst_port), (8084, 8084))
    assert_eq(
      (l.outcome, r.outcome),
      (DefaultPolicy(Drop), RuleVerdict(Accept)),
    )
    assert_eq(r.steps.map(s => s.chain), ["INPUT", "U", "W"])
    assert_eq(r.steps.map(s => s.span.line), [20, 24, 22])
  }
}

///|
test "M22.2 synthetic shared RETURN interruption shrinks without switching cause" {
  let original = m22_seed_22_first()
  let q = m222_query("OUTPUT", 10, 10, 11)
  let base = m222_report(q, true, true, [])
  let at = m222_span("OUTPUT", 19)
  let other = m222_span("OUTPUT", 18)
  assert_eq(m22_stop(base.cells[0].evidence), Shared(Right, Some(at)))
  fn synthetic(edits : Array[M22Edit]) -> ComparisonReport raise {
    let actual = m222_report(q, true, true, edits)
    assert_eq(m22_difference(base, actual), None)
    if edits.is_empty() {
      return actual
    }
    // Test doubles only. A different original edit alone gives a fault
    // in the very same cell, changing just the kind, side or location.
    let evidence : ComparisonEvidence = if edits.contains(original[2]) {
      StepLimit(Right, other)
    } else if edits.contains(original[0]) {
      StepBudget(Right, Some(other))
    } else if edits.contains(original[1]) {
      StepLimit(Left, other)
    } else {
      StepLimit(Right, at)
    }
    let cells = actual.cells[:].to_owned()
    cells[0] = { ..cells[0], evidence, }
    { ..actual, cells: ReadOnlyArray::from_array(cells), }
  }
  let cause = M22Difference::UnknownReason(
    0,
    Shared(Right, Some(at)),
    PerSide(Right, other),
  )
  let failed = synthetic(original)
  assert_eq(m22_difference(base, failed), Some(cause))
  assert_eq(m22_shrink(original, failed, synthetic), [original[2]])
  assert_eq(m22_difference(base, synthetic([original[2]])), Some(cause))
  assert_eq(
    m22_difference(base, synthetic([original[0]])),
    Some(UnknownReason(0, Shared(Right, Some(at)), Shared(Right, Some(other)))),
  )
  assert_eq(
    m22_difference(base, synthetic([original[1]])),
    Some(UnknownReason(0, Shared(Right, Some(at)), PerSide(Left, other))),
  )
  assert_eq(
    m22_difference(base, synthetic([original[3]])),
    Some(UnknownReason(0, Shared(Right, Some(at)), PerSide(Right, at))),
  )
  assert_eq(m22_difference(base, synthetic([])), None)
}

///|
// The reports come from real reachable changes. Only the mapping from
// unreachable edits to the two failure reports is synthetic. Comparing the
// first diagnostic alone would incorrectly shrink to the fourth edit.
fn m222_check_same_diagnostic(
  base : ComparisonReport,
  failed : ComparisonReport,
  alternate : ComparisonReport,
  cause : M22Difference,
) -> Unit raise {
  let original = m22_seed_22_first()
  fn synthetic(edits : Array[M22Edit]) -> ComparisonReport {
    if edits.is_empty() {
      base
    } else if edits.contains(original[2]) {
      failed
    } else {
      alternate
    }
  }
  assert_eq(m22_difference(base, synthetic(original)), Some(cause))
  assert_eq(m22_difference(base, synthetic([original[3]])), Some(cause))
  let reduced = m22_shrink(original, failed, edits => synthetic(edits))
  assert_eq(reduced, [original[2]])
  assert_eq(m22_difference(failed, synthetic(reduced)), None)
}

///|
test "M22.2 synthetic shrinking preserves the right stop behind a left charge" {
  let q = m222_query("OUTPUT", 10, 10, 11)
  let src = m222_policy("OUTPUT", Left, false, [])
  // Goto on 8080 skips the rest of A. The left now uses six steps,
  // leaving five on the right whether or not it also takes the goto.
  let go = @utf8.encode(
    @utf8.decode(src).replace(
      old="-A A -j S",
      new="-A A -p tcp --dport 8080 -g S",
    ),
  )
  let base = m18_isolation_report(q, src, src, false)
  let left = m18_isolation_report(q, go, src, false)
  let both = m18_isolation_report(q, go, go, false)
  for (report, line) in [(base, 19), (left, 5), (both, 13)] {
    assert_eq(
      m22_stop(report.cells[0].evidence),
      Shared(Right, Some(m222_span("OUTPUT", line))),
    )
  }
  m222_check_same_diagnostic(base, left, both, Charge(0, Left, 8, 6))
}

///|
test "M22.2 synthetic shrinking preserves the skipped instruction on the same side" {
  let q = m222_query("OUTPUT", 10, 10, 21)
  let src = m222_policy("OUTPUT", Left, false, [])
  let changed18 = m222_policy("OUTPUT", Right, true, [])
  let changed15 = @utf8.encode(
    @utf8.decode(src).replace(old="8083 -j ACCEPT", new="8083 -j DROP"),
  )
  let base = m18_isolation_report(q, src, src, false)
  let s = m18_isolation_report(q, src, changed18, false)
  let a = m18_isolation_report(q, src, changed15, false)
  for
    (report, index, line, action) in [
      (s, 2, 18, @lib.PolicyAction::Accept),
      (a, 4, 15, Drop),
    ] {
    guard report.cells[0].evidence is Both(_, r) else {
      fail("expected complete traces at 8080")
    }
    let step = r.steps[index]
    assert_eq((step.span.line, step.event), (line, Skipped(action)))
  }
  m222_check_same_diagnostic(base, s, a, Path(0, Right))
}
