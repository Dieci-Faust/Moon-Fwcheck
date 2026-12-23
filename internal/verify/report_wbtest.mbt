///|
/// Require the same closed set of top-level fields for both modes.
fn parse_verification_report(text : String) -> Json raise {
  let value = @json.parse(text, reject_duplicate_keys=true)
  guard value is Object(fields) else { fail("expected a verification report") }
  let expected = [
    "checks", "diagnostics", "family", "parseDiagnostics", "sourceUri", "summary",
    "tableIndex",
  ]
  assert_eq(fields.length(), expected.length())
  for key in expected {
    assert_true(fields.contains(key))
  }
  value
}

///|
test "one report keeps duplicate packets, exact verdicts and escaped undecided traces" {
  let parsed = @lib.parse_iptables_v4(
    "*nat\n:INPUT ACCEPT\nCOMMIT\n*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 22 -j REJECT\nCOMMIT",
  )
  let packet = input_packet(22)
  let reqs = [
    demand(packet, NoAccept),
    demand(packet, Exact(Drop), max_steps=7),
    demand(packet, Exact(Accept), chain="absent\"\\月"),
    demand(input_packet(23), Exact(Drop)),
  ]
  fn render(max_bytes : Int32) -> Report raise VerifyError {
    evaluate(
      parsed,
      reqs,
      source_uri="月.v4",
      table_index=Some(1),
      max_total_steps=4,
      max_bytes~,
    )
  }
  let report = render(100000)
  assert_true(report.violated && report.undecided)
  let batch = parse_verification_report(report.text)
  guard batch
    is {
      "family": "ipv4",
      "tableIndex": 1,
      "sourceUri": "月.v4",
      "summary": { "satisfied": 2, "violated": 1, "undecided": 1, .. },
      "checks": Array(items),
      ..
    } else {
    fail("bad verification summary")
  }
  assert_true(
    items
    is [
      { "expect": "NO_ACCEPT", "actual": "REJECT", "status": "satisfied", .. },
      {
        "expect": "DROP",
        "actual": "REJECT",
        "status": "violated",
        "maxSteps": 7,
        ..
      },
      { "expect": "ACCEPT", "actual": Null, "status": "undecided", .. },
      { "expect": "DROP", "actual": "DROP", "status": "satisfied", .. },
    ],
  )
  for i, item in items {
    guard item is { "index": index, "trace": trace, .. } else {
      fail("missing replay data")
    }
    assert_eq(index, @json.to_json(i))
    let query = reqs[i].query
    let replay = @lib.trace_packet(
      parsed.policy,
      query.packet,
      "filter",
      query.chain,
      max_steps=query.max_steps,
    )
    let single = @json.parse(
      @lib.render_report(Json, source_uri="", traces=[replay]),
    )
    guard single is { "traces": [expected], .. } else {
      fail("missing single trace")
    }
    assert_eq(trace, expected)
  }
  let bytes = @utf8.encode(report.text).length()
  assert_eq(render(bytes).text, report.text)
  assert_true((Some(render(bytes - 1)) catch { Invalid(_) => None }) is None)
}

///|
test "IPv6 reports keep diagnostics, adjacent endpoints and the portless replay context" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -s 2001:db8::/127 -j ACCEPT
    #|-A INPUT -j DROP
    #|-A INPUT -j ACCEPT
    #|COMMIT
  let parsed = @lib.parse_iptables_v6(rules)
  let input =
    #|[{"src":"2001:db8::/126","dst":"2001:db8:1::/127","proto":"58","maxSteps":7,"expect":"DROP"}]
  let report = evaluate_ranges(
    parsed,
    parse_ranges(input, true, max_ranges=1),
    source_uri="policy.v6",
    table_index=None,
    max_total_steps=50,
    max_bytes=10000,
  )
  let json = parse_verification_report(report.text)
  guard json
    is {
      "family": "ipv6",
      "parseDiagnostics": [],
      "diagnostics": Array(findings),
      "checks": [
        {
          "maxSteps": 7,
          "context": { "proto": "icmpv6", .. },
          "counterexample": 0,
          "regions": [
            {
              "src": ["2001:db8:0:0:0:0:0:0", "2001:db8:0:0:0:0:0:1"],
              "dst": ["2001:db8:1:0:0:0:0:0", "2001:db8:1:0:0:0:0:1"],
              "sport": Null,
              "dport": Null,
              "actual": "ACCEPT",
              ..
            },
            {
              "src": ["2001:db8:0:0:0:0:0:2", "2001:db8:0:0:0:0:0:3"],
              "actual": "DROP",
              ..
            },
          ],
          ..
        },
      ],
      ..
    } else {
    fail("unexpected IPv6 range report")
  }
  assert_true(
    findings.any(f => f is { "code": "FW001", "line": 5, "relatedLine": 4, .. }),
  )
}

///|
test "the report distinguishes an unvisited suffix from a depleted step budget" {
  // Keep the real 256-region limit while using short per-packet traces.
  let request = { ..ssh_range(0, 256), max_steps: 1, }
  let report = evaluate_ranges(
    odd_port_policy("INPUT", "tcp"),
    [request],
    source_uri="odd.v4",
    table_index=None,
    max_total_steps=1,
    max_bytes=100000,
  )
  guard parse_verification_report(report.text)
    is {
      "checks": [{ "status": "UNKNOWN", "regions": Array(regions), .. }],
      ..
    } else {
    fail("expected uncovered regions")
  }
  assert_eq(regions.length(), 257)
  assert_true(
    regions[0]
    is { "trace": { "outcome": { "kind": "stepLimit", .. }, .. }, .. },
  )
  assert_true(
    regions[255]
    is {
      "dport": [255, 255],
      "reason": "stepBudget",
      "trace": Null,
      "actual": Null,
      ..
    },
  )
  assert_true(
    regions[256]
    is {
      "dport": [256, 256],
      "reason": "regionLimit",
      "trace": Null,
      "actual": Null,
      ..
    },
  )
}
