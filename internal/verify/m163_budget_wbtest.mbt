///|
// Increasing one packet's allowance can leave less shared fuel for later
// cells. Only port 23 differs, and it costs one step on each side.
test "M16.3.3 a higher packet limit can delay the first proven difference" {
  let permit = m11_text("-A INPUT -p tcp --dport 23 -j ACCEPT")
  let deny = m11_text("-A INPUT -p tcp --dport 23 -j DROP")
  for
    (steps, total, first, last, expected) in [
      (1, 3, (1, 0), (1, 1), Different(1)),
      (2, 3, (2, 1), (0, 0), Unknown),
      (2, 5, (2, 2), (1, 0), Unknown),
      (2, 6, (2, 2), (1, 1), Different(1)),
    ] {
    let report = m12_compare(
      permit,
      deny,
      steps~,
      total~,
      dport=(22, 23),
      witness?=if expected is Different(_) {
        Some(m11_query(10, 23).packet)
      } else {
        None
      },
    )
    assert_eq((report.verdict, report.steps_used), (expected, total))
    assert_eq(report.cells.length(), 2)
    let a = report.cells[0]
    let b = report.cells[1]
    assert_eq((a.left_steps, a.right_steps), first)
    assert_eq((b.left_steps, b.right_steps), last)
    if steps == 1 {
      assert_true(a.evidence is StepLimit(Left, _))
    } else if total == 3 {
      assert_true(a.evidence is StepBudget(Right, Some(_)))
      assert_true(b.evidence is StepBudget(Left, None))
    } else if total == 5 {
      assert_true(b.evidence is StepBudget(Right, None))
    }
    ignore(m12_report_json(Ok(report)))
  }
}

///|
// Each axis has bands [0], [1], [2..3], [4], [5..7]. Compute membership
// and costs from the two rules, independently of the actual cut locations.
test "M16.3.3 two identical policies need 625 cells and never certify a prefix" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -s 192.0.2.1 -d 198.51.100.1 -p tcp --sport 1 --dport 1 -j ACCEPT
    #|-A INPUT -s 192.0.2.4 -d 198.51.100.4 -p tcp --sport 4 --dport 4 -j ACCEPT
    #|COMMIT
  let bands = [0, 1, 2, 2, 3, 4, 4, 4]
  for
    (regions, total, used) in [
      (256, 50000, 1532),
      (255, 50000, 1526),
      (256, 0, 0),
      (0, 50000, 0),
    ] {
    let report = m12_compare(
      rules,
      rules,
      regions~,
      total~,
      src="192.0.2.0/29",
      dst="198.51.100.0/29",
      sport=(0, 7),
      dport=(0, 7),
    )
    assert_eq((report.verdict, report.steps_used), (Unknown, used))
    assert_eq(report.cells.length(), if regions == 0 { 1 } else { regions + 4 })
    let seen = Array::make(4096, false)
    for i, cell in report.cells {
      let r = cell.region
      guard r.src is V4(src) && r.dst is V4(dst) else { fail("expected IPv4") }
      for
        a in (src.start - 0xc0000200U).reinterpret_as_int()..<=(src.end -
        0xc0000200U).reinterpret_as_int() {
        for
          b in (dst.start - 0xc6336400U).reinterpret_as_int()..<=(dst.end -
          0xc6336400U).reinterpret_as_int() {
          for c in r.sport.start..<=r.sport.end {
            for d in r.dport.start..<=r.dport.end {
              let point = ((a * 8 + b) * 8 + c) * 8 + d
              assert_false(seen[point])
              seen[point] = true
              let owner = ((bands[a] * 5 + bands[b]) * 5 + bands[c]) * 5 +
                bands[d]
              if owner >= regions {
                assert_true(i >= regions && cell.evidence is RegionLimit)
              } else {
                assert_eq(i, owner)
                if total == 0 {
                  assert_true(cell.evidence is StepBudget(Left, None))
                } else {
                  guard cell.evidence is Both(l, r) else {
                    fail("incomplete pair")
                  }
                  // The second hit (4,4,4,4) belongs to the unallocated suffix.
                  let cost = if (a, b, c, d) == (1, 1, 1, 1) { 1 } else { 3 }
                  assert_eq((cell.left_steps, cell.right_steps), (cost, cost))
                  assert_eq(l.outcome, r.outcome)
                  assert_eq(
                    l.outcome,
                    if cost == 1 {
                      RuleVerdict(Accept)
                    } else {
                      DefaultPolicy(Drop)
                    },
                  )
                }
              }
            }
          }
        }
      }
    }
    assert_false(seen.contains(false))
  }
}
