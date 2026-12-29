///|
fn m165_fixture(source : String, action : String) -> Bytes {
  let text =
    $|*filter
    $|:INPUT DROP [0:0]
    $|-A INPUT \{source} -d 198.51.100.1 -p tcp --sport 1001 --dport 2001 -j ACCEPT
    $|-A INPUT -s 192.0.2.6 -d 198.51.100.6 -p tcp --sport 1006 --dport 2006 -j \{action}
    $|COMMIT
  @utf8.encode(text)
}

///|
// Integer offsets in the 8 x 8 x 8 x 8 example from #24. In either
// spelling the first rule can only accept the four sources 0..3.
// For the local grid, a miss on any axis leaves all inner axes intact.
fn m165_owner(
  a : Int32,
  b : Int32,
  c : Int32,
  d : Int32,
  use_local : Bool,
) -> Int32 {
  if !use_local {
    let outer = [0, 0, 0, 0, 1, 1, 2, 3]
    let inner = [0, 1, 2, 2, 2, 2, 3, 4]
    return ((outer[a] * 5 + inner[b]) * 5 + inner[c]) * 5 + inner[d]
  }
  if a == 4 || a == 5 {
    return 7
  }
  if a == 7 {
    return 15
  }
  let (base, hit) = if a < 4 { (0, 1) } else { (8, 6) }
  if b < hit {
    base
  } else if b > hit {
    base + 6
  } else if c < hit {
    base + 1
  } else if c > hit {
    base + 5
  } else if d < hit {
    base + 2
  } else if d > hit {
    base + 4
  } else {
    base + 3
  }
}

///|
fn m165_path(
  trace : @lib.TraceResult,
  line : Int32,
  after : Bool,
) -> Unit raise {
  let second : @lib.PolicyAction = if after { Drop } else { Accept }
  let path : Array[(Int32, @lib.TraceEvent)] = match line {
    3 => [(3, Matched(Accept))]
    4 => [(3, Skipped(Accept)), (4, Matched(second))]
    _ => [(3, Skipped(Accept)), (4, Skipped(second)), (2, EndOfChain)]
  }
  assert_eq((trace.entry_chain, trace.stop_chain), ("INPUT", "INPUT"))
  assert_eq(trace.stop_span.unwrap().line, line)
  assert_eq(trace.steps.length(), path.length())
  for j, step in trace.steps {
    assert_eq(step.chain, "INPUT")
    assert_eq((step.span.line, step.event), path[j])
  }
  assert_eq(
    trace.outcome,
    match line {
      2 => DefaultPolicy(Drop)
      4 if after => RuleVerdict(Drop)
      _ => RuleVerdict(Accept)
    },
  )
}

///|
// Check every packet's membership, not just the sum of the cell volumes.
fn m165_check_grid(
  report : ComparisonReport,
  use_local : Bool,
  assigned : Int32,
  unknown : Int32,
) -> Unit raise {
  let seen = Array::make(4096, false)
  let mut pending = 0
  let mut witness_checked = false
  for i, cell in report.cells {
    let r = cell.region
    guard r.src is V4(src) && r.dst is V4(dst) else { fail("expected IPv4") }
    assert_true(0xc0000200U <= src.start && src.end <= 0xc0000207U)
    assert_true(0xc6336400U <= dst.start && dst.end <= 0xc6336407U)
    assert_true(1000 <= r.sport.start && r.sport.end <= 1007)
    assert_true(2000 <= r.dport.start && r.dport.end <= 2007)
    assert_eq(cell.evidence is RegionLimit, i >= assigned)
    let mut stop = None
    for
      a in (src.start - 0xc0000200U).reinterpret_as_int()..<=(src.end -
      0xc0000200U).reinterpret_as_int() {
      for
        b in (dst.start - 0xc6336400U).reinterpret_as_int()..<=(dst.end -
        0xc6336400U).reinterpret_as_int() {
        for c in (r.sport.start - 1000)..<=(r.sport.end - 1000) {
          for d in (r.dport.start - 2000)..<=(r.dport.end - 2000) {
            let j = ((a * 8 + b) * 8 + c) * 8 + d
            assert_false(seen[j])
            seen[j] = true
            let owner = m165_owner(a, b, c, d, use_local)
            if i < assigned {
              assert_eq(i, owner)
            } else {
              assert_true(owner >= assigned)
            }
            let line = if a < 4 && (b, c, d) == (1, 1, 1) {
              3
            } else if (a, b, c, d) == (6, 6, 6, 6) {
              4
            } else {
              2
            }
            if line == 4 {
              assert_false(witness_checked)
              witness_checked = true
              assert_eq(
                cell.evidence is Both(_, _),
                report.verdict is Different(i0) && i0 == i,
              )
            }
            if cell.evidence is Both(_, _) {
              assert_eq(stop.unwrap_or(line), line)
              stop = Some(line)
            } else {
              pending += 1
            }
          }
        }
      }
    }
    if cell.evidence is Both(l, r) {
      m165_path(l, stop.unwrap(), false)
      m165_path(r, stop.unwrap(), true)
    } else {
      assert_false(cell.evidence is Unsupported(_))
    }
  }
  assert_false(seen.contains(false))
  assert_true(witness_checked)
  assert_eq(pending, unknown)
}

///|
test "M16.5 unique #24 witness across both spellings and three budget boundaries" {
  let witness = @lib.Packet::new(
    @lib.IpAddr::parse("192.0.2.6").unwrap(),
    @lib.IpAddr::parse("198.51.100.6").unwrap(),
    Tcp,
    1006,
    2006,
  ).unwrap()
  let base = comparison_query(
    "192.0.2.0/29",
    "198.51.100.0/29",
    (1000, 1007),
    (2000, 2007),
    256,
    50000,
    10000,
  )
  for src in ["-s 192.0.2.0/30", "! -s 192.0.2.4/30"] {
    let a = m165_fixture(src, "ACCEPT")
    let b = m165_fixture(src, "DROP")
    let global = m18_isolation_report(base, a, b, false)
    assert_eq((global.verdict, global.steps_used), (Unknown, 1532))
    m165_check_grid(global, false, 256, 1015)
    // Local witness index 11. Ten default pairs cost 60, first rule 2,
    // changed rule 4. The suffix beyond it has 512 + 64 + 8 + 1 packets.
    for
      (slots, fuel, limit, spent, unknown) in [
        (256, 50000, 10000, 90, 0),
        (11, 50000, 10000, 62, 586),
        (12, 50000, 10000, 66, 585),
        (256, 65, 10000, 65, 586),
        (256, 66, 10000, 66, 585),
        (256, 50000, 1, 17, 4092),
        (256, 50000, 2, 34, 4091),
      ] {
      errdefer println("\{src}, slots=\{slots}, fuel=\{fuel}, limit=\{limit}")
      let q = {
        ..base,
        max_regions: slots,
        max_total_steps: fuel,
        max_steps: limit,
      }
      let result = m18_isolation_report(q, a, b, true)
      assert_eq(result.steps_used, spent)
      let reached = slots >= 12 && fuel >= 66 && limit >= 2
      assert_eq(result.verdict, if reached { Different(11) } else { Unknown })
      m165_check_grid(result, true, slots.min(16), unknown)
      if reached {
        assert_true(m12_replay_differs(a, b, result.cells[11], witness, limit))
      } else if fuel == 65 {
        guard result.cells[11].evidence is StepBudget(Right, Some(at)) else {
          fail("expected right interruption")
        }
        assert_eq(at.line, 4)
      } else if limit == 1 {
        assert_true(result.cells[11].evidence is StepLimit(Left, _))
      }
    }
  }
}
