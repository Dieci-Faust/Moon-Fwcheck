///|
// The same two ports as the portable verifier. Keep the interrupted cases
// explicit: a side without a verdict has no trace to inspect or borrow.
test "M25.3 caller resumes after RETURN or a charged chain tail in either order" {
  let start =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:REVIEW - [0:0]
    #|-A INPUT -j REVIEW
    #|-A INPUT -j ACCEPT
    #|-A REVIEW -p tcp --dport 81 -j DROP
  let after = @utf8.encode(
    (
      #|*filter
      #|:INPUT DROP [0:0]
      #|-A INPUT -j ACCEPT
      #|COMMIT
    ),
  )
  for explicit in [true, false] {
    let suffix = if explicit { "\n-A REVIEW -j RETURN" } else { "" }
    let before = @utf8.encode(start + suffix + "\nCOMMIT")
    let back = if explicit {
      @lib.SourceSpan::new(7, 1, 2)
    } else {
      @lib.SourceSpan::new(3, 1, 7)
    }
    for reverse in [false, true] {
      let (l, r) = if reverse { (after, before) } else { (before, after) }
      for (fuel, cap) in [(7, 4), (8, 4), (8, 2), (8, 3)] {
        let q = comparison_query(
          "192.0.2.0/32",
          "198.51.100.20",
          (42000, 42000),
          (80, 81),
          2,
          fuel,
          cap,
          in_iface="eth1",
        )
        for use_local in [false, true] {
          errdefer println(
            "explicit=\{explicit} reverse=\{reverse} local=\{use_local} fuel=\{fuel} cap=\{cap}",
          )
          let result = if use_local {
            q.compare_local_bytes(
              l,
              r,
              left_uri="before.v4",
              right_uri="after.v4",
            )
          } else {
            q.compare_bytes(l, r, left_uri="before.v4", right_uri="after.v4")
          }
          guard result is Ok(report) else { fail("expected admitted chains") }
          assert_eq(report.cells.length(), 2)
          let a = report.cells[0]
          let b = report.cells[1]
          assert_eq(a.region.dport, @lib.PortRange::new(80, 80).unwrap())
          assert_eq(b.region.dport, @lib.PortRange::new(81, 81).unwrap())
          if cap < 4 {
            guard a.evidence is StepLimit(side, pending) else {
              fail("expected single-side interruption")
            }
            assert_eq(side, if reverse { Right } else { Left })
            assert_eq(pending, if cap == 2 { back } else { m14_span(5) })
            assert_eq(
              (a.left_steps, a.right_steps),
              if reverse {
                (1, cap)
              } else {
                (cap, 0)
              },
            )
            assert_eq(report.steps_used, cap + (if reverse { 4 } else { 3 }))
          } else {
            guard a.evidence is Both(x, y) else { fail("expected two accepts") }
            let old = if reverse { y } else { x }
            assert_eq(old.steps.map(s => s.chain), [
              "INPUT", "REVIEW", "REVIEW", "INPUT",
            ])
            assert_eq(old.steps.map(s => s.span), [
              m14_span(4),
              m14_span(6),
              back,
              m14_span(5),
            ])
            assert_eq(old.steps.map(s => s.event), [
              Matched(Jump("REVIEW")),
              Skipped(Drop),
              if explicit {
                Matched(Return)
              } else {
                EndOfChain
              },
              Matched(Accept),
            ])
            assert_eq(old.outcome, RuleVerdict(Accept))
            assert_eq(
              (old.stop_chain, old.stop_span),
              ("INPUT", Some(m14_span(5))),
            )
            assert_eq(report.steps_used, fuel)
          }
          if fuel == 7 {
            assert_eq(report.verdict, Unknown)
            guard b.evidence is StepBudget(Right, pos) else {
              fail("expected right-side budget stop")
            }
            assert_eq(pos, if reverse { Some(m14_span(6)) } else { None })
            assert_eq(
              (b.left_steps, b.right_steps),
              if reverse {
                (1, 1)
              } else {
                (2, 0)
              },
            )
          } else {
            assert_eq(report.verdict, Different(1))
            guard b.evidence is Both(x, y) else {
              fail("expected first difference")
            }
            let (old, new) = if reverse { (y, x) } else { (x, y) }
            assert_eq(old.steps.map(s => s.event), [
              Matched(Jump("REVIEW")),
              Matched(Drop),
            ])
            assert_eq(
              (old.stop_chain, old.stop_span),
              ("REVIEW", Some(m14_span(6))),
            )
            assert_eq(old.outcome, RuleVerdict(Drop))
            assert_eq(new.outcome, RuleVerdict(Accept))
            assert_eq(new.stop_span, Some(m14_span(3)))
          }
        }
      }
    }
  }
}
