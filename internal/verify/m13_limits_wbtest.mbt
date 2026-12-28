///|
// Derive the tight limits without consulting even a full-budget report.
fn m13_cost(sample : M13Case, grid : M13Grid) -> (Int32, Int32) {
  let mut peak = 0
  let mut total = 0
  for leader in grid.leaders {
    for model in [sample.left.model, sample.right.model] {
      let p = grid.rows[leader].point
      let cost = model.predict(p, model.rules.length() + 1).steps
      peak = peak.max(cost)
      total += cost
    }
  }
  (peak, total)
}

///|
test "M13.2 exact budgets and independent reductions cover every remaining packet" {
  let samples = m13_hand().map(pair => pair.0) + m13_generated()
  for sample in samples {
    errdefer println(sample.name)
    let grid = m13_grid(sample)
    let count = grid.leaders.length()
    let (peak, total) = m13_cost(sample, grid)
    let tight = m13_report(sample, grid, regions=count, steps=peak, total~)
    assert_eq(tight.steps_used, total)
    assert_true(tight.cells.all(c => c.evidence is Both(_, _)))
    for regions in [0, 1, count - 1] {
      ignore(m13_report(sample, grid, regions~))
    }
    for steps in 1..<peak {
      ignore(m13_report(sample, grid, steps~))
    }
    for fuel in [0, 1, total / 2, total - 1] {
      ignore(m13_report(sample, grid, total=fuel))
    }
    // A slot is assigned before consulting the shared step budget.
    ignore(m13_report(sample, grid, regions=1, total=0))
    ignore(
      m13_report(sample, grid, regions=count / 2, steps=2, total=total / 3),
    )
  }
}

///|
test "M13.2 unknowns can precede or follow the first confirmed difference" {
  let hand = m13_hand()
  let interior = hand[0].0
  let grid = m13_grid(interior)
  let reverse = m13_swap(interior)
  let reversed = m13_grid(reverse)
  // One remaining step ties the per-packet limit. A pending default
  // therefore hits StepLimit, whichever side runs the rule.
  let right_tie = m13_report(interior, grid, steps=1, total=2)
  let left_tie = m13_report(reverse, reversed, steps=1, total=1)
  assert_true(right_tie.cells[0].evidence is StepLimit(Right, _))
  assert_true(left_tie.cells[0].evidence is StepLimit(Left, _))
  let ab = m13_report(interior, grid, steps=1, total=3)
  let ba = m13_report(reverse, reversed, steps=1, total=3)
  assert_eq(ab.verdict, Unknown)
  assert_true(ab.cells[0].evidence is StepLimit(Right, _))
  assert_true(ab.cells[1].evidence is StepBudget(Right, None))
  assert_eq(ba.verdict, Different(1))
  assert_true(ba.cells[0].evidence is StepLimit(Left, _))
  assert_true(ba.cells[2].evidence is StepBudget(Left, None))
  assert_eq(m13_report(interior, grid, steps=2, total=4).verdict, Unknown)
  assert_eq(m13_report(interior, grid, steps=2, total=5).verdict, Different(1))

  let path = hand[1].0
  let limited = m13_report(path, m13_grid(path), steps=1)
  assert_eq(limited.verdict, Unknown)
  assert_true(limited.cells[0].evidence is StepLimit(Right, _))
  assert_true(limited.cells[1].evidence is Both(_, _))
  assert_true(limited.cells[2].evidence is StepLimit(Right, _))

  let sparse = hand[4].0
  let holes = m13_grid(sparse)
  assert_eq(m13_report(sparse, holes, regions=4).verdict, Unknown)
  let found = m13_report(sparse, holes, regions=5)
  assert_eq(found.verdict, Different(4))
  assert_true(found.cells[5].evidence is RegionLimit)

  // Port 100 actually differs, but with one step only 101 proves it.
  let order = hand[5].0
  let ordered = m13_grid(order)
  assert_eq(m13_report(order, ordered).verdict, Different(1))
  assert_eq(m13_report(order, ordered, steps=1).verdict, Different(2))
}

///|
test "M13.2 irrelevant cuts do not consume slots but skipped rules cost steps" {
  let left =
    #|-A INPUT -p tcp --sport 40002 --dport 100 -j ACCEPT
    #|-A INPUT -j DROP
    #|-A INPUT -p tcp --dport 101 -j ACCEPT
  let sample : M13Case = {
    name: "early-stop",
    domain: {
      src: (0xc0000201U, 32),
      dst: (0xc6336401U, 32),
      sport: (40001, 40001),
      dport: (100, 103),
    },
    left: m13_policy(m11_text(left), [
      m11_rule(Permit, TcpOnly, (5, 1, 2), sports=[(40002, 40002)], dports=[
        (100, 100),
      ]),
      m11_rule(Deny, Wildcard, (6, 1, 2)),
      m11_rule(Permit, TcpOnly, (7, 1, 2), dports=[(101, 101)]),
    ]),
    right: m13_policy(m11_text("-A INPUT -p tcp --dport 103 -j ACCEPT"), [
      m11_rule(Permit, TcpOnly, (5, 1, 2), dports=[(103, 103)]),
    ]),
  }
  let grid = m13_grid(sample)
  m13_check_inputs(sample)
  m13_check_members(sample, grid)
  assert_eq(grid.owners, [0, 0, 0, 1])
  assert_eq(m13_cost(sample, grid), (2, 7))
  let exact = m13_report(sample, grid, regions=2, steps=2, total=7)
  assert_eq(exact.verdict, Different(1))
  assert_eq(m13_report(sample, grid, regions=1).verdict, Unknown)
  assert_eq(m13_report(sample, grid, steps=1).verdict, Unknown)
  assert_eq(m13_report(sample, grid, total=6).verdict, Unknown)
}

///|
// Two ranges touch one endpoint each. Without the lower cut, 100 would
// hide the sole difference at 101 under an apparently equivalent cover.
test "M13.2 wide intervals touching only the domain endpoints on either port" {
  let edges = [(99, 100), (102, 103)]
  let base = {
    ..m13_hand()[0].0,
    left: m13_policy("*filter\n:INPUT ACCEPT\nCOMMIT", [], fallback=Permit),
  }
  let source = m13_policy(
    m11_text("-A INPUT -p tcp -m multiport --sports 99:100,102:103 -j ACCEPT"),
    [m11_rule(Permit, TcpOnly, (5, 1, 2), sports=edges)],
  )
  let dest = m13_policy(
    m11_text("-A INPUT -p tcp -m multiport --dports 99:100,102:103 -j ACCEPT"),
    [m11_rule(Permit, TcpOnly, (5, 1, 2), dports=edges)],
  )
  let ports = { ..base.domain, sport: (100, 102), dport: (443, 443), }
  for
    sample in [
      { ..base, name: "touch-sport", domain: ports, right: source, },
      { ..base, name: "touch-dport", right: dest, },
    ] {
    let grid = m13_grid(sample)
    m13_check_inputs(sample)
    assert_eq(grid.owners, [0, 1, 2])
    assert_eq(grid.rows.map(r => r.left), [Permit, Permit, Permit])
    assert_eq(grid.rows.map(r => r.right), [Permit, Deny, Permit])
    let report = m13_report(sample, grid, regions=3, steps=2, total=7)
    assert_eq(report.verdict, Different(1))
    assert_eq(report.steps_used, 7)
    let partial = m13_report(sample, grid, regions=2)
    assert_eq(partial.verdict, Different(1))
    assert_true(partial.cells[2].evidence is RegionLimit)
  }
}
