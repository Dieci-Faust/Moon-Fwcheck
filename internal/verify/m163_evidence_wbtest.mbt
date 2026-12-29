///|
fn m163_one(
  a : String,
  b : String,
  steps~ : Int32 = 1,
  total~ : Int32 = 2,
) -> PreparedComparison raise {
  guard prepare_sample(a, b, max_steps=steps) is Ready(pair) else {
    fail("expected supported rules")
  }
  {
    ..pair,
    region: { ..pair.region, dport: @lib.PortRange::single(22).unwrap(), },
    max_total_steps: total,
  }
}

///|
fn m163_bad_report(report : ComparisonReport) -> Bool {
  try {
    ignore(render_comparison(Ok(report), max_bytes=100000))
    false
  } catch {
    Invalid(_) => true
  }
}

///|
test "M16.3.2 zero slots require one unpartitioned unknown domain" {
  let split = m11_text("-A INPUT -p tcp --dport 65533 -j ACCEPT")
  guard prepare_sample(empty_input, split) is Ready(p) else {
    fail("expected supported rules")
  }
  let zero = { ..p, max_regions: 0, }
  let whole = zero.trace_regions()
  assert_eq(whole.length(), 1)
  assert_eq(
    summarize_comparison(zero.region, whole, prepared=zero),
    (Unknown, 0),
  )
  let parts = p
    .trace_regions()
    .map(c => { ..c, left_steps: 0, right_steps: 0, evidence: RegionLimit, })
  assert_true(parts.length() > 1)
  assert_true(
    (Some(summarize_comparison(zero.region, parts, prepared=zero)) catch {
      Invalid(_) => None
    })
    is None,
  )
}

///|
test "M16.3.2 pending stops require the actual next instruction on the charged side" {
  let miss = "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 23 -j ACCEPT\nCOMMIT"
  let end = @lib.SourceSpan::new(2, 1, 6)
  let wrong = @lib.SourceSpan::new(3, 1, 2)
  for steps in [1, 10] {
    for side in [Left, Right] {
      let pair = if side == Left {
        m163_one(miss, empty_input, steps~, total=1)
      } else {
        m163_one(empty_input, miss, steps~)
      }
      let c = pair.trace_regions()[0]
      assert_false(m162_rejected(pair, c))
      let wrong_stop : ComparisonEvidence = if steps == 1 {
        guard c.evidence is StepLimit(s, at) && s == side && at == end else {
          fail("tie must preserve the pending default")
        }
        StepLimit(side, wrong)
      } else {
        guard c.evidence is StepBudget(s, Some(at)) && s == side && at == end else {
          fail("shorter shared budget must preserve the pending default")
        }
        StepBudget(side, Some(wrong))
      }
      assert_true(m162_rejected(pair, { ..c, evidence: wrong_stop, }))
      if side == Right && steps == 1 {
        assert_true(
          m162_rejected(pair, {
            ..c,
            right_steps: 0,
            evidence: StepLimit(Left, end),
          }),
        )
      }
    }
  }
}

///|
test "M16.3.2 a finished default cannot be replaced by an interruption" {
  let allow = empty_input.replace(old="DROP", new="ACCEPT")
  for steps in [1, 10] {
    let p = m163_one(empty_input, allow, steps~)
    let c = p.trace_regions()[0]
    assert_eq(
      summarize_comparison(p.region, [c], prepared=p),
      (Different(0), 2),
    )
    let span = @lib.SourceSpan::new(2, 1, 6)
    let evidence : ComparisonEvidence = if steps == 1 {
      StepLimit(Right, span)
    } else {
      StepBudget(Right, Some(span))
    }
    assert_true(m162_rejected(p, { ..c, evidence, }))
  }
}

///|
test "M16.3.2 a right stop requires the exact cost of completing the left" {
  let miss = "*filter\n:INPUT DROP\n:X -\n-A INPUT -j X\n-A X -j RETURN\nCOMMIT"
  let p = m163_one(miss, empty_input, steps=4, total=3)
  let c = p.trace_regions()[0]
  assert_true(c.evidence is StepBudget(Right, None))
  assert_false(m162_rejected(p, c))
  // Left has not yet returned, or would have finished before the claimed charge.
  for fuel in [1, 2, 4] {
    let bad = { ..p, max_total_steps: fuel, }
    assert_true(m162_rejected(bad, { ..c, left_steps: fuel, }))
  }
}

///|
test "M16.3.2 render recomputes first difference and total steps" {
  let eq = m12_compare(empty_input, empty_input)
  let changed = m12_compare(
    empty_input,
    empty_input.replace(old="DROP", new="ACCEPT"),
    witness=m11_query(10, 65533).packet,
  )
  let unknown = m12_compare(empty_input, empty_input, total=1)
  for r in [eq, changed, unknown] {
    assert_false(m163_bad_report(r))
    for
      verdict in [
        Equivalent,
        Different(0),
        Different(1),
        Different(-1),
        Unknown,
      ] {
      if verdict != r.verdict {
        assert_true(m163_bad_report({ ..r, verdict, }))
      }
    }
    assert_true(m163_bad_report({ ..r, steps_used: 999, }))
  }
}

///|
test "M16.3.2 render binds the original model, source names, limits and cell bounds" {
  let r = m12_compare(empty_input, empty_input, dport=(22, 22))
  let expanded = { ..r.region, dport: @lib.PortRange::new(22, 23).unwrap(), }
  let cell = { ..r.cells[0], region: expanded, }
  let wide = ReadOnlyArray::from_array([cell])
  for
    bad in [
      { ..r, region: expanded, cells: wide, },
      { ..r, cells: wide, },
      { ..r, max_regions: 0, },
      { ..r, max_steps: 20, },
      { ..r, max_total_steps: 22, },
      { ..r, left_uri: r.right_uri, },
      { ..r, right_uri: r.left_uri, },
    ] {
    assert_true(m163_bad_report(bad))
  }
  let blank = m12_compare(empty_input, empty_input, regions=0)
  assert_true(m163_bad_report({ ..blank, proto: Udp, }))
  assert_true(m163_bad_report({ ..blank, in_iface: Some("eth1"), }))
  // Same domain and number of cells, different split, same representative of cell zero.
  let orig = m12_compare(
    empty_input,
    m11_text("-A INPUT -p tcp --dport 65533 -j DROP"),
    total=0,
  )
  let other = m12_compare(
    empty_input,
    m11_text("-A INPUT -p tcp --dport 65535 -j DROP"),
    total=0,
  )
  assert_eq(orig.cells.length(), 2)
  assert_eq(other.cells.length(), 2)
  assert_true(m163_bad_report({ ..orig, cells: other.cells, }))
}

///|
test "M16.3.2 unknown evidence cannot replace a complete pair or change a pending position" {
  let r = m12_compare(empty_input, empty_input, steps=1)
  let span = @lib.SourceSpan::new(2, 1, 6)
  let bad = { ..r.cells[0], evidence: StepLimit(Right, span), }
  assert_true(
    m163_bad_report({
      ..r,
      verdict: Unknown,
      cells: ReadOnlyArray::from_array([bad]),
    }),
  )
  let pending = m12_compare(
    empty_input,
    m11_text("-A INPUT -p tcp --dport 22 -j ACCEPT"),
    total=2,
  )
  let fake = {
    ..pending.cells[0],
    evidence: StepBudget(Right, Some(@lib.SourceSpan::new(99, 1, 1))),
  }
  assert_true(
    m163_bad_report({ ..pending, cells: ReadOnlyArray::from_array([fake]), }),
  )
}

///|
test "M16.3.2 unsupported and error branches require real diagnostics" {
  let unsupported = m12_compare(
    empty_input,
    m11_text("-A INPUT -i eth0 -j ACCEPT"),
  )
  let none : ReadOnlyArray[PolicyDiagnostic] = ReadOnlyArray::from_array([])
  let c = { ..unsupported.cells[0], evidence: Unsupported(none), }
  assert_true(
    (Some(summarize_comparison(c.region, [c])) catch { Invalid(_) => None })
    is None,
  )
  assert_true(
    m163_bad_report({ ..unsupported, cells: ReadOnlyArray::from_array([c]), }),
  )
  assert_true(
    (Some(render_comparison(Err(none), max_bytes=4096)) catch {
      Invalid(_) => None
    })
    is None,
  )
  guard unsupported.cells[0].evidence is Unsupported(ds) else {
    fail("unsupported rule")
  }
  assert_true(
    (Some(render_comparison(Err(ds), max_bytes=4096)) catch {
      Invalid(_) => None
    })
    is None,
  )
  let changed = { ..ds[0], message: "different reason", }
  let swapped = {
    ..c,
    evidence: Unsupported(ReadOnlyArray::from_array([changed])),
  }
  assert_true(
    m163_bad_report({
      ..unsupported,
      cells: ReadOnlyArray::from_array([swapped]),
    }),
  )
}

///|
test "M16.3.2 unsupported and region limit cannot be exchanged at zero cost" {
  let zero = m12_compare(empty_input, empty_input, regions=0)
  let unsupported = m12_compare(
    empty_input,
    m11_text("-A INPUT -i eth0 -j ACCEPT"),
    regions=0,
  )
  assert_true(zero.cells[0].evidence is RegionLimit)
  assert_true(unsupported.cells[0].evidence is Unsupported(_))
  for (a, b) in [(zero, unsupported), (unsupported, zero)] {
    assert_false(m163_bad_report(a))
    assert_true(m163_bad_report({ ..a, cells: b.cells, }))
  }
}
