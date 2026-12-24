///|
fn m9_ranges(
  rules : String,
  requirements : String,
  exit~ : Int32,
  threshold~ : String = "error",
) -> Json raise {
  guard parse_args([
      "verify", "candidate.v4", "-", "--mode", "ranges", "--fail-on", threshold,
    ])
    is Verify(opts) else {
    fail("expected range verification")
  }
  let batch = parse_verification(opts, requirements)
  let (report, code) = evaluate_verification(opts, rules, batch)
  assert_eq(code, exit)
  @json.parse(report, reject_duplicate_keys=true)
}

///|
test "M9 verify covers exactly 256 regions and marks only the 257th unvisited" {
  // Alternate default and explicit DROP. Group odd ports to keep every trace
  // within 17 steps so neither step budget can account for UNKNOWN.
  let rules = StringBuilder::StringBuilder()
  rules.write_string("*filter\n:INPUT DROP\n")
  for group in 0..<16 {
    let ports = Array::makei(8, i => (16 * group + 2 * i + 1).to_string())
    rules.write_string(
      "-A INPUT -p udp -m multiport --dports \{ports.join(",")} -j DROP\n",
    )
  }
  rules.write_string("COMMIT\n")
  for (last, code) in [(255, 0), (256, 3)] {
    let request =
      $|[{"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"udp","sport":42000,"dport":[0,\{last}],"expect":"DROP"}]
    guard m9_ranges(rules.to_string(), request, exit=code)
      is {
        "summary": summary,
        "checks": [
          {
            "status": status,
            "counterexample": Null,
            "regions": Array(parts),
            ..
          },
        ],
        ..
      } else {
      fail("expected one range check without a violation")
    }
    assert_eq(parts.length(), last + 1)
    if last == 255 {
      assert_eq(status, "PROVEN")
      assert_eq(summary, { "proven": 1, "violated": 0, "unknown": 0 })
    } else {
      assert_eq(status, "UNKNOWN")
      assert_eq(summary, { "proven": 0, "violated": 0, "unknown": 1 })
      assert_true(
        parts[256]
        is {
          "dport": [256, 256],
          "reason": "regionLimit",
          "status": "undecided",
          "actual": Null,
          "trace": Null,
          ..
        },
      )
    }
    for port, part in parts {
      assert_true(
        part
        is {
          "src": ["192.0.2.0", "192.0.2.3"],
          "dst": ["198.51.100.20", "198.51.100.20"],
          "sport": [42000, 42000],
          "dport": bounds,
          ..
        } &&
        bounds == @json.to_json([port, port]),
      )
      if port == 256 {
        continue
      }
      guard part
        is {
          "status": "satisfied",
          "actual": "DROP",
          "trace": {
            "packet": { "sourceIp": "192.0.2.0", "destinationPort": p, .. },
            "stopSpan": { "line": line, .. },
            ..
          },
          ..
        } else {
        fail("expected a completed probe for UDP \{port}")
      }
      assert_eq(p, @json.to_json(port))
      assert_eq(
        line,
        @json.to_json(if port % 2 == 0 { 2 } else { port / 16 + 3 }),
      )
    }
  }
}

///|
test "M9 verify partitions the full source and port product and binds each representative" {
  let rules = m9_repaired.replace(old="192.0.2.0/24", new="192.0.2.2/31")
  let request =
    #|[{"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[22,23],"expect":"DROP"}]
  guard m9_ranges(rules, request, exit=4)
    is {
      "checks": [
        {
          "status": "VIOLATED",
          "counterexample": 2,
          "regions": Array(parts),
          ..
        },
      ],
      ..
    } else {
    fail("expected the third region to contain the counterexample")
  }
  // Four disjoint pairs cover all eight packets. Only .2 and .3 on port 22 are accepted.
  assert_eq(parts.length(), 4)
  for i, part in parts {
    let first = if i < 2 { 0 } else { 2 }
    let port = 22 + i % 2
    guard part
      is {
        "src": src,
        "dst": ["198.51.100.20", "198.51.100.20"],
        "sport": [42000, 42000],
        "dport": dport,
        "trace": trace,
        ..
      } else {
      fail("missing bounds or trace in region \{i}")
    }
    let source = "192.0.2.\{first}"
    assert_eq(src, @json.to_json([source, "192.0.2.\{first + 1}"]))
    assert_eq(dport, @json.to_json([port, port]))
    assert_true(
      trace is { "packet": { "sourceIp": ip, "destinationPort": p, .. }, .. } &&
      ip == Json::string(source) &&
      p == @json.to_json(port),
    )
    let destination_port = port.to_string()
    let replay = options([
      "trace", "candidate.v4", "--src", source, "--dst", "198.51.100.20", "--proto",
      "tcp", "--sport", "42000", "--dport", destination_port, "--format", "json",
    ])
    let (text, code) = evaluate(replay, rules)
    assert_eq(code, 0)
    assert_true(
      @json.parse(text) is { "traces": [result], .. } && result == trace,
    )
    if i == 2 {
      assert_true(part is { "actual": "ACCEPT", "status": "violated", .. })
      assert_true(trace is { "stopSpan": { "line": 8, .. }, .. })
    } else {
      assert_true(part is { "actual": "DROP", "status": "satisfied", .. })
    }
  }
}

///|
test "M9 verify retains FW007 outside a proven range at either threshold" {
  let rules = m9_repaired.replace(
    old="COMMIT",
    new="-A INPUT -p tcp --dport 5432 -j ACCEPT\nCOMMIT",
  )
  let request =
    #|[{"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22,"expect":"ACCEPT"}]
  let report = m9_ranges(rules, request, exit=0)
  assert_true(
    report
    is {
      "diagnostics": [{ "code": "FW007", "severity": "warning", "line": 9, .. }],
      "checks": [{ "status": "PROVEN", .. }],
      ..
    },
  )
  assert_eq(m9_ranges(rules, request, exit=1, threshold="warning"), report)
}
