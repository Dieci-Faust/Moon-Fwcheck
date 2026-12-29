///|
// Test the document budget at the UTF-8 byte boundary, before the CLI's LF.
fn m12_report_json(
  result : Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]],
) -> Json raise {
  let text = render_comparison(result, max_bytes=100000)
  let bytes = @utf8.encode(text).length()
  assert_false(text.has_suffix("\n"))
  assert_eq(render_comparison(result, max_bytes=bytes), text)
  let rejected = try {
    ignore(render_comparison(result, max_bytes=bytes - 1))
    false
  } catch {
    Invalid(msg) => msg.contains("report too large")
  }
  assert_true(rejected)
  let value = @json.parse(text, reject_duplicate_keys=true)
  guard value is Object(fields) else { fail("expected a comparison report") }
  assert_eq(fields.length(), if result is Ok(_) { 9 } else { 1 })
  value
}

///|
test "M12.3 JSON binds the first difference to both original traces" {
  let (a, b, _) = m11_example_texts()
  let packet = m11_query(11, 65535).packet
  let report = m12_compare(a, b, witness=packet)
  guard m12_report_json(Ok(report))
    is {
      "verdict": "DIFFERENT",
      "firstDifference": 5,
      "model": model,
      "leftUri": "before",
      "rightUri": "after",
      "region": region,
      "budget": budget,
      "cells": Array(cells),
      "diagnostics": [],
      ..
    } else {
    fail("missing comparison metadata")
  }
  assert_eq(model, {
    "family": "ipv4",
    "proto": "tcp",
    "table": "filter",
    "chain": "INPUT",
  })
  assert_eq(region, {
    "src": ["192.0.2.10", "192.0.2.11"],
    "dst": ["198.51.100.20", "198.51.100.20"],
    "sport": [42000, 42000],
    "dport": [65533, 65535],
  })
  assert_eq(budget, {
    "maxSteps": 10000,
    "maxRegions": 6,
    "maxTotalSteps": 21,
    "stepsUsed": 21,
    "regionsUsed": 6,
  })
  assert_eq(cells.length(), 6)
  guard cells[5]
    is {
      "region": {
        "src": ["192.0.2.11", "192.0.2.11"],
        "dport": [65535, 65535],
        ..
      },
      "leftSteps": 1,
      "rightSteps": 1,
      "left": left,
      "right": right,
      "reason": Null,
      ..
    } else {
    fail("missing witness")
  }
  for (source, actual) in [(a, left), (b, right)] {
    let trace = @lib.trace_packet(m11_policy(source), packet, "filter", "INPUT")
    let fresh = @lib.render_report(Json, source_uri="", traces=[trace])
    guard @json.parse(fresh) is { "traces": [expected], .. } else {
      fail("missing reference trace")
    }
    assert_eq(actual, expected)
  }
}

///|
test "M12.3 JSON preserves equal actions across different kinds of stops" {
  let rule = m11_text("-A INPUT -j DROP")
  let report = m12_compare(rule, empty_input, regions=1, total=2, steps=1)
  assert_true(
    m12_report_json(Ok(report))
    is {
      "verdict": "EQUIVALENT",
      "firstDifference": Null,
      "cells": [
        {
          "left": {
            "stopSpan": { "line": 5, .. },
            "outcome": { "verdict": "DROP", .. },
            ..
          },
          "right": {
            "stopSpan": { "line": 2, .. },
            "outcome": { "verdict": "DROP", .. },
            ..
          },
          "reason": Null,
          ..
        },
      ],
      ..
    },
  )
}

///|
test "M12.3 JSON separates assigned, stopped and unallocated cells" {
  let (a, b, _) = m11_example_texts()
  let limited = m12_compare(a, b, regions=1, total=0)
  guard m12_report_json(Ok(limited))
    is {
      "verdict": "UNKNOWN",
      "firstDifference": Null,
      "budget": { "regionsUsed": 1, "stepsUsed": 0, .. },
      "cells": Array(cells),
      ..
    } else {
    fail("missing budget")
  }
  assert_eq(cells.length(), 3)
  for i, cell in cells {
    guard cell
      is {
        "leftSteps": 0,
        "rightSteps": 0,
        "left": Null,
        "right": Null,
        "reason": reason,
        ..
      } else {
      fail("partial evidence exposed as a trace")
    }
    if i == 0 {
      assert_true(
        reason is { "kind": "stepBudget", "side": "left", "span": Null, .. },
      )
    } else {
      assert_true(
        reason is { "kind": "regionLimit", "side": Null, "span": Null, .. },
      )
    }
  }
  let partial = m12_compare(a, b, regions=1, total=3)
  guard m12_report_json(Ok(partial)) is { "cells": Array(parts), .. } else {
    fail("missing incomplete cells")
  }
  assert_true(
    parts[0]
    is {
      "leftSteps": 2,
      "rightSteps": 1,
      "left": Null,
      "right": Null,
      "reason": {
        "kind": "stepBudget",
        "side": "right",
        "span": { "line": 6, "column": 1, "length": 2, .. },
        ..
      },
      ..
    },
  )
  let mixed = m12_compare(
    a,
    b,
    total=10,
    steps=1,
    witness=m11_query(11, 65535).packet,
  )
  guard m12_report_json(Ok(mixed))
    is {
      "verdict": "DIFFERENT",
      "firstDifference": 5,
      "budget": { "regionsUsed": 6, "stepsUsed": 10, .. },
      "cells": Array(parts),
      ..
    } else {
    fail("lost difference after step limit")
  }
  assert_true(
    parts[0]
    is {
      "reason": {
        "kind": "stepLimit",
        "side": "left",
        "span": { "line": 2, "column": 1, "length": 6, .. },
        ..
      },
      ..
    },
  )
}

///|
test "M12.3 JSON keeps unsupported diagnostics separate from input errors" {
  fn run(left : Bytes, right : Bytes) -> Json raise {
    m12_report_json(
      compare_policies(
        left,
        right,
        left_uri="月\"\\\n",
        right_uri="新",
        src="192.0.2.11/31",
        dst="198.51.100.20",
        sport=(0, 0),
        dport=(0, 65535),
        max_regions=0,
        max_total_steps=0,
      ),
    )
  }
  let reject = @utf8.encode(m11_text("-A INPUT -j REJECT\n-A INPUT -j LOG"))
  let state = @utf8.encode(m11_text("-A INPUT -m state --state NEW -j ACCEPT"))
  guard run(reject, state)
    is {
      "verdict": "UNKNOWN",
      "firstDifference": Null,
      "leftUri": "月\"\\\n",
      "rightUri": "新",
      "budget": { "regionsUsed": 0, "stepsUsed": 0, .. },
      "region": domain,
      "cells": [
        {
          "region": region,
          "reason": { "kind": "unsupported", "side": Null, "span": Null, .. },
          "left": Null,
          "right": Null,
          ..
        },
      ],
      "diagnostics": [first, next, last],
      ..
    } else {
    fail("unsupported evidence did not cover the whole domain")
  }
  assert_eq(region, domain)
  assert_true(
    first
    is {
      "code": "action",
      "side": "left",
      "sourceUri": "月\"\\\n",
      "tableIndex": 0,
      "span": { "line": 5, "column": 1, "length": 2, .. },
      "message": String(_),
      ..
    },
  )
  assert_true(
    next
    is {
      "code": "action",
      "side": "left",
      "sourceUri": "月\"\\\n",
      "span": { "line": 6, .. },
      ..
    },
  )
  assert_true(
    last is { "code": "state", "side": "right", "sourceUri": "新", .. },
  )
  let invalid = run(b"\xff", b"*filter\n:INPUT DROP\n")
  assert_true(
    invalid
    is {
      "diagnostics": [
        {
          "code": "encoding",
          "side": "left",
          "sourceUri": "月\"\\\n",
          "span": Null,
          "tableIndex": Null,
          "message": "expected a UTF-8 policy",
          ..
        },
        {
          "code": "PARSE002",
          "side": "right",
          "sourceUri": "新",
          "tableIndex": 0,
          "span": { "line": 1, "column": 1, "length": 7, .. },
          ..
        },
      ],
      ..
    },
  )
  assert_true(
    run(state, b"\xff")
    is { "diagnostics": [{ "side": "right", "code": "encoding", .. }], .. },
  )
}

///|
test "M12.4 JSON rejects missing and extra step snapshots without indexing past them" {
  let report = m12_compare(empty_input, empty_input)
  let original = report.original_traces[0]
  for snapshots in [[], [original, original]] {
    let bad = {
      ..report,
      original_traces: ReadOnlyArray::from_array(snapshots),
    }
    let rejected = try {
      ignore(render_comparison(Ok(bad), max_bytes=100000))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
}

///|
test "M12.3 JSON refuses a shortened replay trace" {
  let report = m12_compare(empty_input, empty_input)
  guard report.cells[0].evidence is Both(_, r) else { fail("no trace") }
  ignore(r.steps.pop())
  let rejected = try {
    ignore(render_comparison(Ok(report), max_bytes=100000))
    false
  } catch {
    Invalid(msg) => msg == "inconsistent comparison trace length"
  }
  assert_true(rejected)
}
