///|
// The recursive test oracle only sees port intervals. Zero is outside
// 22..24, so a failed outer condition still incurs one skipped instruction.
fn m164_return_paths(
  src : Int32,
  sport : Int32,
  dport : Int32,
) -> (ChainPath, ChainPath) {
  let call = if src == 2 && (sport == 1 || sport == 2) { 24 } else { 0 }
  let transfer = if sport >= 2 { 24 } else { 0 }
  let ret = if dport == 23 { 0 } else { 24 }
  let chains : OracleChains = {
    "INPUT": (2, [(5, 0, call, Jump("X")), (6, 0, 24, Return)]),
    "X": (3, [(7, 0, transfer, Goto("Y")), (8, 0, 24, Accept)]),
    "Y": (4, [(9, 0, ret, Return)]),
  }
  let before = chain_path(chains, dport)
  chains["Y"].1.push((10, 0, 24, Accept))
  (before, chain_path(chains, dport))
}

///|
// The Jump and Goto source-port ranges intersect only at port 2.
// Both RETURN and falling off Y resume at INPUT line 6, bypassing X:8.
// Adding Y:10 changes exactly one packet, from default DROP to ACCEPT.
test "M16.4.3 both grids charge a nested return and expose the same singleton" {
  let prefix =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|:Y -
    #|-A INPUT -s 192.0.2.2 -p tcp --sport 1:2 -j X
    #|-A INPUT -j RETURN
    #|-A X -p tcp --sport 2:3 -g Y
    #|-A X -j ACCEPT
    #|-A Y -p tcp ! --dport 23 -j RETURN
  let before = @utf8.encode(prefix + "\nCOMMIT\n")
  let after = @utf8.encode(prefix + "\n-A Y -j ACCEPT\nCOMMIT\n")
  let first = m11_point(22, src=0, sport=0)
  let last = m11_point(24, src=3, sport=3)
  let witness = m11_point(23, src=2, sport=2).packet()
  for swapped in [false, true] {
    let (a, b) = if swapped { (after, before) } else { (before, after) }
    for
      (slots, limit, fuel) in [
        (8, 5, 500),
        (9, 5, 500),
        (19, 5, 500),
        (20, 5, 500),
        (36, 4, 500),
        (36, 5, 50),
        (36, 5, 51),
        (36, 5, 94),
        (36, 5, 95),
        (36, 5, 500),
      ] {
      let q = comparison_query(
        "192.0.2.0/30",
        "198.51.100.20",
        (0, 3),
        (22, 24),
        slots,
        fuel,
        limit,
      )
      // Global: 3 x 4 x 3 cells, 15 misses, 3 hits at X:8, then
      // a RETURN and the singleton (15*4 + 3*6 + 8 + 9 = 95).
      // Y:9 has no sport predicate. Its port cuts still apply to every
      // sport at .2. The other two source bands each cost one cell, so
      // the local prefix saves 11 misses (95 - 11*4 = 51).
      for
        (candidate, size, index, needed) in [
          (false, 36, 19, 95),
          (true, 14, 8, 51),
        ] {
        errdefer println(
          "candidate=\{candidate} swapped=\{swapped} slots=\{slots} limit=\{limit} fuel=\{fuel}",
        )
        let result = if candidate {
          q.compare_local_bytes(a, b, left_uri="a", right_uri="b")
        } else {
          q.compare_bytes(a, b, left_uri="a", right_uri="b")
        }
        guard result is Ok(report) else {
          fail("expected a supported chain pair")
        }
        let seen = Array::make(48, false)
        let mut spent = 0
        let mut differences = 0
        for i, cell in report.cells {
          let (lo, hi) = m13_box(cell.region, first, last)
          let packet = lo.packet()
          let mut cost = 0
          let start = (lo.src - first.src).reinterpret_as_int()
          let end = (hi.src - first.src).reinterpret_as_int()
          for s in start..<=end {
            for sp in lo.sport..<=hi.sport {
              for dp in lo.dport..<=hi.dport {
                let offset = sp * 3 + dp - 22
                let j = 12 * s + offset
                assert_false(seen[j])
                seen[j] = true
                let owner = if candidate {
                  if s < 2 {
                    0
                  } else if s == 2 {
                    1 + offset
                  } else {
                    13
                  }
                } else {
                  (s - 1).max(0) * 12 + offset
                }
                if i >= slots {
                  assert_true(owner >= slots)
                  assert_true(cell.evidence is RegionLimit)
                  assert_eq((cell.left_steps, cell.right_steps), (0, 0))
                  continue
                }
                assert_eq(i, owner)
                // Each member must predict the representative's evidence.
                // Charge the pair just once, even for a merged rectangle.
                let (old, new) = m164_return_paths(s, sp, dp)
                let (l, r) = if swapped { (new, old) } else { (old, new) }
                let (steps, complete) = m14_charge(
                  cell,
                  packet,
                  l,
                  r,
                  limit,
                  fuel - spent,
                )
                cost = steps
                if complete && l.outcome != r.outcome {
                  differences += 1
                  assert_eq((s, sp, dp, i), (2, 2, 23, index))
                }
              }
            }
          }
          spent += cost
        }
        assert_false(seen.contains(false))
        assert_eq(report.steps_used, spent)
        if slots >= size {
          assert_eq(report.cells.length(), size)
        }
        if slots > index && limit >= 5 && fuel >= needed {
          assert_eq(differences, 1)
          assert_eq(report.verdict, Different(index))
          assert_true(
            m12_replay_differs(a, b, report.cells[index], witness, limit),
          )
        } else {
          assert_eq(differences, 0)
          assert_eq(report.verdict, Unknown)
        }
      }
    }
  }
}
