///|
// The two source branches meet at B, S or T. A calls the merge point,
// B goes to S, and S calls T. U/V can enter S, W or T, never vice versa.
// Their rules come last so deletions cannot move reachable instructions.
fn m223_policy(
  entry : String,
  merge : String,
  side : PolicySide,
  changed : Bool,
  edits : Array[M22Edit],
) -> Bytes {
  let others = ["INPUT", "OUTPUT", "FORWARD"].filter(h => h != entry)
  let verdict = if changed && side == Right { "ACCEPT" } else { "DROP" }
  let prefix =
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
    $|:T -
    $|-A \{entry} -s 192.0.2.0/31 -j A
    $|-A \{entry} -s 192.0.2.2/31 -j B
    $|-A \{entry} -p tcp --dport 8080 -j ACCEPT
    $|-A A -j \{merge}
    $|-A A -p tcp --dport 8083 -j ACCEPT
    $|-A B -g S
    $|-A B -j DROP
    $|-A S -j T
    $|-A S -p tcp --dport 8080 -j RETURN
    $|-A T -p tcp --dport 8081 -j \{verdict}
    $|-A T -p tcp --dport 8080 -j RETURN
    $|-A \{others[0]} -j U
    $|-A \{others[1]} -g V
    $|-A W -p tcp --dport 8084 -j ACCEPT
    $|-A W -g T
  let text = StringBuilder()
  text.write_string(prefix + "\n")
  let own = edits.filter(e => e.side == side)
  for e in own {
    let chain = if e.second { "V" } else { "U" }
    let hook = others[if e.second { 1 } else { 0 }]
    let (selector, action) = match e.selector {
      Tcp => ("-p tcp", "-j S")
      Udp => ("-p udp", "-g W")
      Exclude => ("! -s 192.0.2.1 -p tcp", "-g T")
      Interface =>
        if hook == "OUTPUT" {
          ("-o wan0 -p tcp", "-j RETURN")
        } else {
          ("-i lan0 -p tcp", "-j RETURN")
        }
    }
    let port = 8080 + e.port % 5
    text.write_string("-A \{chain} \{selector} --dport \{port} \{action}\n")
  }
  // On each affected chain delete the guard and redirect the final edge.
  for (chain, second, call) in [("U", false, "-j"), ("V", true, "-g")] {
    if own.any(e => e.second == second) {
      text.write_string("-A \{chain} \{call} W\n")
    } else {
      text.write_string("-A \{chain} -p tcp --dport 8084 -j DROP\n")
      text.write_string("-A \{chain} \{call} S\n")
    }
  }
  text.write_string("COMMIT\n")
  @utf8.encode(text.to_string())
}

///|
// Signed line numbers, independently of partitioning and tracing. A jump
// into B pushes A's continuation at 16. B's goto must not push line 18.
fn m223_path(
  merge : String,
  src : Int32,
  port : Int32,
  declaration : Int32,
) -> Array[Int32] {
  let via_a = src < 2
  let path = if !via_a {
    [-12, 13, 17, 19]
  } else {
    match merge {
      "B" => [12, 15, 17, 19]
      "S" => [12, 15, 19]
      _ => [12, 15]
    }
  }
  if port == 8081 {
    return path + [21]
  }
  let explicit = port == 8080
  path.append(if explicit { [-21, 22] } else { [-21, -22, 11] })
  if !via_a || merge != "T" {
    path.append(if explicit { [20] } else { [-20, 7] })
  }
  if via_a {
    if port == 8083 {
      return path + [16]
    }
    path.append([-16, 5, -13])
  }
  path + (if explicit { [14] } else { [-14, declaration] })
}

///|
fn m223_trace(
  merge : String,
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
    let chain = match line {
      5 | 15 | 16 => "A"
      17 => "B"
      7 | 19 | 20 => "S"
      11 | 21 | 22 => "T"
      _ => entry
    }
    let event : @lib.TraceEvent = if line <= 11 {
      EndOfChain
    } else {
      let action : @lib.PolicyAction = match line {
        12 => Jump("A")
        13 => Jump("B")
        14 | 16 => Accept
        15 => Jump(merge)
        17 => Goto("S")
        19 => Jump("T")
        20 | 22 => Return
        21 => if changed { Accept } else { Drop }
        _ => fail("unexpected reachable instruction")
      }
      if n < 0 {
        Skipped(action)
      } else {
        Matched(action)
      }
    }
    let step = trace.steps[i]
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
      21 => "T"
      16 => "A"
      _ => entry
    },
  )
  assert_eq(
    trace.outcome,
    match last {
      21 => if changed { RuleVerdict(Accept) } else { RuleVerdict(Drop) }
      14 | 16 => RuleVerdict(Accept)
      _ => DefaultPolicy(Drop)
    },
  )
}

///|
test "M22.3 fixed prefixes and unreachable deletions, insertions and redirects" {
  let samples = m22_inputs()
  assert_eq(samples[0], m22_seed_22_first())
  let left = @utf8.decode(m223_policy("OUTPUT", "B", Left, false, samples[0]))
  let right = @utf8.decode(m223_policy("OUTPUT", "B", Right, false, samples[0]))
  assert_true(
    left.has_suffix(
      "-A V -p udp --dport 8084 -g W\n-A V -p udp --dport 8082 -g W\n" +
      "-A U -p tcp --dport 8084 -j DROP\n-A U -j S\n-A V -g W\nCOMMIT\n",
    ),
  )
  assert_true(
    right.has_suffix(
      "-A V ! -s 192.0.2.1 -p tcp --dport 8081 -g T\n" +
      "-A U -p udp --dport 8083 -g W\n-A U -j W\n-A V -g W\nCOMMIT\n",
    ),
  )
  // Specify the two alternate entries independently of the renderer.
  for
    (entry, via_u, via_v) in [
      ("INPUT", "OUTPUT", "FORWARD"),
      ("OUTPUT", "INPUT", "FORWARD"),
      ("FORWARD", "INPUT", "OUTPUT"),
    ] {
    for merge in ["B", "S", "T"] {
      for changed in [false, true] {
        // Port reduction modulo five must not collapse a pair of samples.
        let seen : Array[(Bytes, Bytes)] = []
        for edits in samples {
          let pair = (
            m223_policy(entry, merge, Left, changed, edits),
            m223_policy(entry, merge, Right, changed, edits),
          )
          assert_false(seen.contains(pair))
          seen.push(pair)
        }
        assert_eq(seen.length(), 16)
        for side in [PolicySide::Left, Right] {
          let base = @utf8.decode(m223_policy(entry, merge, side, changed, []))
          let prefix = base.split("\n").take(26).collect().join("\n") + "\n"
          assert_true(prefix.contains("-A A -j \{merge}\n"))
          let fixed = prefix.split("\n").collect()
          assert_eq(fixed[22], "-A \{via_u} -j U")
          assert_eq(fixed[23], "-A \{via_v} -g V")
          for edits in samples {
            let own = edits.filter(e => e.side == side)
            let policy = @utf8.decode(
              m223_policy(entry, merge, side, changed, edits),
            )
            let lines = policy
              .strip_prefix(prefix)
              .unwrap()
              .split("\n")
              .collect()
            for i, e in own {
              let chain = if e.second { "V" } else { "U" }
              let hook = if e.second { via_v } else { via_u }
              let port = 8080 + e.port % 5
              let rule = match e.selector {
                Tcp => "-p tcp --dport \{port} -j S"
                Udp => "-p udp --dport \{port} -g W"
                Exclude => "! -s 192.0.2.1 -p tcp --dport \{port} -g T"
                Interface => {
                  let iface = if hook == "OUTPUT" {
                    "-o wan0"
                  } else {
                    "-i lan0"
                  }
                  "\{iface} -p tcp --dport \{port} -j RETURN"
                }
              }
              assert_eq(lines[i], "-A \{chain} \{rule}")
            }
            let mut i = own.length()
            for (chain, second, op) in [("U", false, "-j"), ("V", true, "-g")] {
              if own.any(e => e.second == second) {
                assert_eq(lines[i], "-A \{chain} \{op} W")
              } else {
                assert_eq(lines[i], "-A \{chain} -p tcp --dport 8084 -j DROP")
                i += 1
                assert_eq(lines[i], "-A \{chain} \{op} S")
              }
              i += 1
            }
            assert_eq(
              (lines.length(), lines[i], lines[i + 1]),
              (i + 2, "COMMIT", ""),
            )
          }
        }
      }
    }
  }
}

///|
test "M22.3 generated DAG merges at B, S or T isolate unreachable transformations" {
  let samples = m22_inputs()
  let mut checked = 0
  // The first two paired ports end at 32/28/22. The first source half
  // costs 108/98/74. B adds 92 globally or 48 locally.
  for (merge, first, half) in [("B", 32, 108), ("S", 28, 98), ("T", 22, 74)] {
    for entry in ["INPUT", "OUTPUT", "FORWARD"] {
      for use_local in [false, true] {
        let full = half + (if use_local { 48 } else { 92 })
        for changed in [false, true] {
          let left = m223_policy(entry, merge, Left, changed, [])
          let right = m223_policy(entry, merge, Right, changed, [])
          let budgets : Array[(Int32, Int32, Int32)] = []
          for
            (slots, limit, fuel) in [
              (10, 14, 0),
              (10, 14, 5),
              (10, 14, first - 1),
              (10, 14, first),
              (10, 14, full - 1),
              (10, 5, full),
              (5, 14, full),
              (10, 14, full),
            ] {
            errdefer println(
              "seed=\{M22Seed} merge=\{merge} entry=\{entry} local=\{use_local} changed=\{changed} slots=\{slots} limit=\{limit} fuel=\{fuel}",
            )
            let q = m222_query(entry, slots, limit, fuel)
            fn replay(edits : Array[M22Edit]) -> ComparisonReport raise {
              let a = m223_policy(entry, merge, Left, changed, edits)
              let b = m223_policy(entry, merge, Right, changed, edits)
              assert_eq(a != left, edits.any(e => e.side == Left))
              assert_eq(b != right, edits.any(e => e.side == Right))
              m18_isolation_report(q, a, b, use_local)
            }
            let base = replay([])
            let budget = (
              base.max_regions,
              base.max_steps,
              base.max_total_steps,
            )
            assert_false(budgets.contains(budget))
            budgets.push(budget)
            m22_check_grid(
              q,
              use_local,
              changed,
              base,
              (s, p, d) => m223_path(merge, s, p, d),
              (h, path, packet, trace, c) => {
                m223_trace(merge, h, path, packet, trace, c)
              },
            )
            if slots == 5 {
              assert_eq(base.steps_used, half)
            } else if limit == 14 {
              assert_eq(base.steps_used, fuel)
              if changed {
                assert_eq(
                  base.verdict,
                  if fuel >= first {
                    Different(1)
                  } else {
                    Unknown
                  },
                )
              } else {
                assert_eq(
                  base.verdict,
                  if fuel == full {
                    Equivalent
                  } else {
                    Unknown
                  },
                )
              }
            }
            for index, edits in samples {
              m22_check_sample(base, index, edits, replay)
              checked += 1
            }
          }
        }
      }
    }
  }
  assert_eq(checked, 4608)
}

///|
test "M22.3 changing T affects both callers and changing hooks exposes U" {
  let edits = m22_seed_22_first()
  for merge in ["B", "S", "T"] {
    let left = m223_policy("OUTPUT", merge, Left, false, edits)
    let right = m223_policy("OUTPUT", merge, Right, false, edits)
    let changed = m223_policy("OUTPUT", merge, Right, true, edits)
    for use_local in [false, true] {
      let q = m222_query("OUTPUT", 10, 14, 200)
      let base = m18_isolation_report(q, left, right, use_local)
      let shared = m18_isolation_report(q, left, changed, use_local)
      assert_eq(
        m22_difference(base, shared),
        Some(Verdict(Equivalent, Different(1))),
      )
      for i in [1, 6] {
        guard shared.cells[i].evidence is Both(l, r) else {
          fail("missing T verdict")
        }
        assert_eq(
          (l.outcome, r.outcome),
          (RuleVerdict(Drop), RuleVerdict(Accept)),
        )
        assert_eq((l.stop_chain, r.stop_chain), ("T", "T"))
      }
      let input = comparison_query(
        "192.0.2.0",
        "198.51.100.20",
        (42000, 42000),
        (8084, 8084),
        1,
        6,
        4,
        chain="INPUT",
      )
      let redirected = m18_isolation_report(input, left, right, use_local)
      assert_eq((redirected.verdict, redirected.steps_used), (Different(0), 6))
      guard redirected.cells[0].evidence is Both(l, r) else {
        fail("expected INPUT to reach U")
      }
      assert_eq(
        (l.outcome, r.outcome),
        (RuleVerdict(Drop), RuleVerdict(Accept)),
      )
      assert_eq(l.steps.map(s => s.span.line), [23, 29])
      assert_eq(r.steps.map(s => s.span.line), [23, 28, 29, 25])
      assert_eq(r.steps.map(s => s.chain), ["INPUT", "U", "U", "W"])
      // On 8081 the edited U reaches the same T through W instead of S.
      let via_w = comparison_query(
        "192.0.2.0",
        "198.51.100.20",
        (42000, 42000),
        (8081, 8081),
        1,
        11,
        6,
        chain="INPUT",
      )
      let suffix = m18_isolation_report(via_w, left, changed, use_local)
      assert_eq((suffix.verdict, suffix.steps_used), (Different(0), 11))
      guard suffix.cells[0].evidence is Both(a, b) else {
        fail("expected two different routes to T")
      }
      assert_eq(a.steps.map(s => s.span.line), [23, 29, 30, 19, 21])
      assert_eq(b.steps.map(s => s.span.line), [23, 28, 29, 25, 26, 21])
      assert_eq(b.steps[4].event, Matched(Goto("T")))
      assert_eq((a.stop_chain, b.stop_chain), ("T", "T"))
      assert_eq(
        (a.outcome, b.outcome),
        (RuleVerdict(Drop), RuleVerdict(Accept)),
      )
    }
  }
}

///|
// Only the coupling of unreachable edits to reachable faults is synthetic.
// Both reports are computed from source. T's unconditional RETURN on line
// 23 costs exactly as much as its implicit return at the declaration (11).
fn m223_shrink(fuel : Int32, use_local : Bool) -> Unit raise {
  let original = m22_seed_22_first()
  let q = m222_query("OUTPUT", 10, 14, fuel)
  let src = m223_policy("OUTPUT", "B", Left, false, [])
  let base = m18_isolation_report(q, src, src, use_local)
  fn replay(edits : Array[M22Edit]) -> ComparisonReport raise {
    let left = m223_policy("OUTPUT", "B", Left, false, edits)
    let right = m223_policy("OUTPUT", "B", Right, false, edits)
    let actual = m18_isolation_report(q, left, right, use_local)
    assert_eq(m22_difference(base, actual), None)
    let faulty = m223_policy(
      "OUTPUT",
      "B",
      Right,
      edits.contains(original[0]),
      edits,
    )
    let altered = if edits.contains(original[2]) {
      @utf8.encode(
        @utf8.decode(faulty).replace(
          old="-A INPUT -j U\n",
          new="-A T -j RETURN\n-A INPUT -j U\n",
        ),
      )
    } else {
      faulty
    }
    m18_isolation_report(q, left, altered, use_local)
  }
  let failed = replay(original)
  let alternate = replay([original[0]])
  for report in [failed, alternate] {
    assert_eq(
      m22_difference(base, report),
      Some(Verdict(Unknown, Different(1))),
    )
    assert_eq(report.steps_used, fuel)
    assert_eq(report.cells.length(), base.cells.length())
    for i, cell in report.cells {
      let expected = base.cells[i]
      assert_eq(
        (cell.region, cell.left_steps, cell.right_steps),
        (expected.region, expected.left_steps, expected.right_steps),
      )
    }
  }
  if fuel == 52 {
    assert_eq(
      m22_difference(failed, alternate),
      Some(
        UnknownReason(
          2,
          Shared(Right, Some(m222_span("OUTPUT", 23))),
          Shared(Right, Some(m222_span("OUTPUT", 11))),
        ),
      ),
    )
  } else {
    assert_eq(m22_difference(failed, alternate), Some(Path(2, Right)))
    guard failed.cells[2].evidence is Both(_, a) &&
      alternate.cells[2].evidence is Both(_, b) else {
      fail("expected two complete right traces")
    }
    assert_eq(a.steps.length(), 14)
    assert_eq(b.steps.length(), 14)
    for i, step in a.steps {
      if i == 6 {
        assert_eq(
          (step.chain, step.span.line, step.event),
          ("T", 23, Matched(Return)),
        )
        let other = b.steps[i]
        assert_eq(
          (other.chain, other.span.line, other.event),
          ("T", 11, EndOfChain),
        )
      } else {
        assert_eq(step, b.steps[i])
      }
    }
    assert_eq((a.outcome, a.stop_span), (b.outcome, b.stop_span))
  }
  let reduced = m22_shrink(original, failed, replay)
  assert_eq(reduced, [original[0], original[2]])
  assert_eq(m22_difference(failed, replay(reduced)), None)
  for i in 0..<reduced.length() {
    let candidate = reduced.copy()
    ignore(candidate.remove(i))
    assert_true(m22_difference(failed, replay(candidate)) is Some(_))
  }
  assert_eq(m22_difference(base, replay([])), None)
}

///|
test "M22.3 synthetic equal charges do not hide a later interruption" {
  for use_local in [false, true] {
    m223_shrink(52, use_local)
  }
}

///|
test "M22.3 synthetic equal charges do not hide a later return trace" {
  for use_local in [false, true] {
    m223_shrink(60, use_local)
  }
}
