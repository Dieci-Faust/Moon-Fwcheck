///|
// Reconstruct the old document on every MoonBit target. The Python reader
// additionally checks untrusted indices, table ordering and expansion size.
fn check_indexed(report : ComparisonReport) -> Json raise {
  let old = render_comparison(Ok(report), max_bytes=100000)
  let text = render_comparison(Ok(report), max_bytes=100000, compact=true)
  let wire = @json.parse(text, reject_duplicate_keys=true)
  // Do not let parsing normalize a noncanonical spelling before comparison.
  assert_eq(wire.stringify(), text)
  guard wire is Object(fields) &&
    fields["format"] is "fwcheck-range-steps-v1" &&
    fields["stepTables"] is Object(tables) &&
    fields["cells"] is Array(cells) else {
    fail("missing indexed report")
  }
  for tag, side in ["left", "right"] {
    guard tables[side] is Array(steps) else { fail("missing side") }
    let mut seen = 0
    for cell in cells {
      guard cell is Object(row) else { fail("missing cell") }
      if row["reason"] != Json::null() {
        assert_true(row[side] is Null)
        continue
      }
      guard row[side] is Object(trace) &&
        trace.remove_and_get("stepRefs") is Some(Array(refs)) else {
        fail("missing path")
      }
      let path = []
      for item in refs {
        guard item is Number(n, ..) else { fail("expected index") }
        let id = n.to_int()
        assert_eq(n, id.to_double())
        assert_eq(id % 2, tag)
        let i = id / 2
        assert_true(i >= 0 && i <= seen && i < steps.length())
        if i == seen {
          seen += 1
        }
        path.push(steps[i])
      }
      trace["steps"] = Json::array(path)
    }
    assert_eq(seen, steps.length())
  }
  fields.remove("format")
  fields.remove("stepTables")
  assert_eq(wire.stringify(), old)
  assert_eq(render_comparison(Ok(report), max_bytes=100000), old)
  @json.parse(text)
}

///|
test "Compact #25 distinguishes events at one rule and reuses later steps" {
  let (a, b, _) = m11_example_texts()
  let report = m12_compare(a, b, witness=m11_query(11, 65535).packet)
  guard check_indexed(report)
    is {
      "firstDifference": 5,
      "cells": Array(cells),
      "stepTables": {
        "left": [
          { "span": { "line": 5, .. }, "event": { "kind": "skipped", .. }, .. },
          { "event": { "kind": "endOfChain", .. }, .. },
          { "span": { "line": 5, .. }, "event": { "kind": "matched", .. }, .. },
        ],
        ..
      },
      ..
    } else {
    fail("coalesced different steps")
  }
  assert_eq(cells.length(), 6)
  assert_true(
    cells[0]
    is {
      "left": { "stepRefs": [0, 2], .. },
      "right": { "stepRefs": [1, 3, 5], .. },
      ..
    },
  )
  assert_true(
    cells[3]
    is {
      "left": { "stepRefs": [0, 2], .. },
      "right": { "stepRefs": [1, 3, 5], .. },
      ..
    },
  )
  assert_true(
    cells[5]
    is { "left": { "stepRefs": [4], .. }, "right": { "stepRefs": [9], .. }, .. },
  )
}

///|
test "Compact #25 preserves budget interruption, tail and unsupported diagnostics" {
  let (a, b, _) = m11_example_texts()
  for
    report in [
      m12_compare(a, b, regions=0),
      m12_compare(a, b, regions=1, total=3),
      m12_compare(a, b, steps=1, total=10, witness=m11_query(11, 65535).packet),
      m12_compare(m11_text("-A INPUT -j REJECT"), empty_input),
    ] {
    ignore(check_indexed(report))
  }
}

///|
test "Compact #25 validates the entire snapshot before indexing" {
  let a = m11_text("-A INPUT -p tcp --dport 65533 -j ACCEPT")
  let b = m11_text("-A INPUT -j DROP")
  let report = m12_compare(a, b, witness=m11_query(10, 65533).packet)
  fn rejected(bad : ComparisonReport) -> Bool {
    try {
      ignore(render_comparison(Ok(bad), max_bytes=100000, compact=true))
      false
    } catch {
      Invalid(_) => true
    }
  }
  assert_true(rejected({ ..report, left_uri: "elsewhere", }))
  assert_true(rejected({ ..report, steps_used: report.steps_used - 1, }))
  assert_true(rejected({ ..report, verdict: Equivalent, }))
  guard report.cells[0].evidence is Both(hit, _) &&
    report.cells[1].evidence is Both(miss, drop) else {
    fail("missing paths")
  }
  for trace in [miss, drop] {
    let saved = trace.steps[0]
    trace.steps[0] = hit.steps[0]
    assert_true(rejected(report))
    trace.steps[0] = saved
  }
  ignore(check_indexed(report))
}
