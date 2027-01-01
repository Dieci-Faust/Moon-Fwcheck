///|
test "ports: order reverses the first confirmed change; a partial cell never counts" {
  let input = samples()[0]
  let s = trial(input, false, Some(3))
  let p = trial(input, true, Some(4))
  for
    (plan, steps) in [
      (s, [4, 6, 10, 13, 17, 20, 24, 28, 30, 34, 37]),
      (p, [4, 6, 9, 11, 15, 18, 22, 25]),
    ] {
    assert_eq(plan.cells.length(), steps.length())
    for i, end in steps {
      assert_eq(plan.runs[end - 1].complete, i)
      assert_eq(plan.runs[end].complete, i + 1)
    }
    let full = plan.runs[37]
    assert_eq((full.same, full.added, full.lost, full.unknown), (24, 6, 2, 0))
    assert_eq((plan.runs[0].unknown, plan.runs[0].started), (32, 0))
  }
  let cut = s.runs[12]
  assert_eq((cut.unknown, cut.first_added, cut.first_lost), (26, None, None))
  assert_eq(cut.visits[3].0.result, Some((2, false)))
  assert_eq(cut.visits[3].1.steps, 0)
  assert_eq(s.runs[13].first_added, Some((3, 13)))
  assert_eq(s.runs[19].first_lost, None)
  assert_eq(s.runs[20].first_lost, Some((5, 20)))
  assert_eq(p.runs[8].first_lost, None)
  assert_eq(p.runs[9].first_lost, Some((2, 9)))
  assert_eq(p.runs[12].unknown, 16)
  assert_eq(p.runs[17].first_added, None)
  assert_eq(p.runs[18].first_added, Some((5, 18)))
  assert_eq(p.cells[4].bounds, [(0, 7), (23, 23)])
  assert_eq(p.cells[5].bounds, [(0, 1), (24, 24)])
}

///|
test "ports: overflow after a hit charges both builds but only replays S" {
  let plan = trial(samples()[0], true, Some(3))
  let waste = plan.discarded.unwrap()
  assert_eq(
    (waste.nodes, waste.scans, waste.leaves, waste.probes, waste.hits),
    (3, 10, 4, 5, 1),
  )
  assert_eq((plan.actual, plan.build.nodes, plan.build.scans), ("S", 4, 15))
  let cut = plan.runs[13]
  assert_eq((cut.added, cut.lost, cut.unknown), (2, 0, 24))
  assert_eq((cut.first_added, cut.first_lost), (Some((3, 13)), None))
}

///|
test "negated: ten nodes fit, equal trace costs despite different sharing" {
  for reverse in [false, true] {
    let plan = trial(samples()[1], reverse, Some(10))
    assert_eq((plan.cells.length(), plan.build.nodes), (16, 10))
    let counts = if reverse { (47, 6, 10) } else { (49, 7, 9) }
    assert_eq((plan.build.scans, plan.build.leaves, plan.build.hits), counts)
    let cut = plan.runs[65]
    assert_eq((cut.complete, cut.unknown, cut.first_lost), (11, 586, None))
    assert_eq(cut.visits[11].0.result, Some((4, true)))
    assert_eq((cut.visits[11].1.steps, cut.visits[11].1.result), (1, None))
    assert_eq(plan.cells[11].bounds, [
      (6, 6),
      (6, 6),
      (1006, 1006),
      (2006, 2006),
    ])
    assert_eq(plan.runs[66].first_lost, Some((11, 66)))
    assert_eq(plan.runs[66].unknown, 585)
    let full = plan.runs[91]
    assert_eq(
      (full.spent, full.same, full.lost, full.first_added),
      (90, 4095, 1, None),
    )
  }
}

///|
test "bands: more representatives and no hits; explicit and default drops differ" {
  let input = samples()[2]
  let s = trial(input, false, Some(3))
  let p = trial(input, true, Some(5))
  assert_eq((s.cells.length(), s.runs[59].spent, s.build.hits), (6, 23, 1))
  assert_eq((p.cells.length(), p.runs[59].spent, p.build.hits), (12, 59, 0))
  assert_eq(
    (s.runs[23].first_lost, p.runs[23].first_lost),
    (Some((2, 11)), Some((4, 23))),
  )
  assert_eq((s.runs[23].unknown, p.runs[23].unknown), (0, 20))
  let full = s.runs[23]
  assert_eq((full.same, full.added, full.lost), (28, 0, 4))
  assert_eq(full.visits[2].1.result, Some((4, false)))
  assert_eq(full.visits[4].1.result, Some((2, false)))
  assert_eq((s.cells[1].mask, s.cells[3].mask), (15, 13))
}

///|
test "every capacity through one above full preserves the selected baseline at every budget" {
  for sample in samples() {
    let source = trial(sample, false, None)
    for reverse in [false, true] {
      let baseline = trial(sample, reverse, None)
      let limit = if reverse { sample.slots.1 } else { sample.slots.0 }
      for cap in 0..<=(limit + 1) {
        let plan = trial(sample, reverse, Some(cap))
        let expected = if cap < limit { source } else { baseline }
        assert_eq(plan.actual, expected.actual)
        assert_eq(plan.discarded is Some(_), cap < limit)
        if plan.discarded is Some(waste) {
          assert_eq(waste.nodes, cap)
          assert_eq(plan.build.probes, 0)
        }
        assert_true(@json.to_json(plan.cells) == @json.to_json(expected.cells))
        assert_true(@json.to_json(plan.runs) == @json.to_json(expected.runs))
      }
    }
  }
}
