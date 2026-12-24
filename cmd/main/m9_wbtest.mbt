///|
// Keep the CLI tests runnable in the source-only mutation checkouts.
let m9_repaired =
  #|# examples/compare/after.v4
  #|*filter
  #|:INPUT DROP [0:0]
  #|:FORWARD DROP [0:0]
  #|:OUTPUT ACCEPT [0:0]
  #|-A INPUT -p tcp --dport 443 -j ACCEPT
  #|-A INPUT -p tcp -m tcp --dport 6379 -j DROP
  #|-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -j ACCEPT
  #|COMMIT

///|
let m9_narrowed : String = m9_repaired.replace(
  old="192.0.2.0/24",
  new="192.0.2.10/32",
)

///|
fn m9_sarif(
  uri : String,
  rules : String,
  exit~ : Int32,
) -> Array[(String, Int32, Int32?)] raise {
  let opts = options([
    "analyze", uri, "--format", "sarif", "--fail-on", "warning",
  ])
  let (text, code) = evaluate(opts, rules)
  assert_eq(code, exit)
  guard @json.parse(text, reject_duplicate_keys=true)
    is { "runs": [{ "results": Array(results), .. }], .. } else {
    fail("expected one SARIF run")
  }
  fn line(location : Json) -> Int32 raise {
    guard location
      is {
        "physicalLocation": {
          "artifactLocation": { "uri": source, .. },
          "region": { "startLine": number, .. },
          ..
        },
        ..
      } else {
      fail("missing SARIF source location")
    }
    assert_eq(source, Json::string(uri))
    @json.from_json(number)
  }
  results.map(finding => {
    guard finding is { "ruleId": String(id), "locations": [primary], .. } else {
      fail("expected a single primary location")
    }
    let related = match finding {
      { "relatedLocations": [location], .. } => Some(line(location))
      { "relatedLocations": _, .. } => fail("unexpected related locations")
      _ => None
    }
    (id, line(primary), related)
  })
}

///|
test "M9 SARIF retains the relative URI and moves both ends of a finding" {
  let original = m9_repaired.replace(
    old="--dport 443",
    new="-m multiport --dports 22,443,6379",
  )
  for offset in [0, 1] {
    let rules = "\n".repeat(offset) + original
    assert_eq(m9_sarif("examples/ai-order.v4", rules, exit=1), [
      ("FW007", 6 + offset, None),
      ("FW001", 7 + offset, Some(6 + offset)),
      ("FW002", 8 + offset, Some(6 + offset)),
    ])
  }
}

///|
test "M9 SARIF keeps both bridge findings with the same rule ID" {
  // Preserve the two FORWARD source lines when omitting unrelated chains.
  let rules = "*filter\n:FORWARD DROP\n" +
    "\n".repeat(11) +
    "-A FORWARD -i br-app ! -o br-app -j ACCEPT\n\n\n" +
    "-A FORWARD -i br-db ! -o br-db -j ACCEPT\nCOMMIT"
  assert_eq(m9_sarif("examples/docker-bridges.v4", rules, exit=0), [
    ("FW008", 14, None),
    ("FW008", 17, None),
  ])
}

///|
test "M9 narrowing SSH to the sampled host leaves four packets unchanged" {
  let requirements =
    #|[
    #|  {"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":6379,"expect":"DROP"},
    #|  {"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":443,"expect":"ACCEPT"},
    #|  {"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22,"expect":"DROP"},
    #|  {"src":"192.0.2.10","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22,"expect":"ACCEPT"}
    #|]
  guard parse_args(["verify", "candidate.v4", "-", "--fail-on", "error"])
    is Verify(opts) else {
    fail("expected verify")
  }
  let batch = parse_verification(opts, requirements)
  guard batch is Concrete(items) else { fail("expected packet requirements") }
  guard parse_args(["compare", "after.v4", "candidate.v4", "-"])
    is Compare(diff) else {
    fail("expected compare")
  }
  let (text, code) = evaluate_comparison(
    diff,
    m9_repaired,
    m9_narrowed,
    items.map(item => item.query),
  )
  assert_eq(code, 0)
  assert_true(
    @json.parse(text, reject_duplicate_keys=true)
    is { "summary": { "same": 4, .. }, "packets": Array(pairs), .. } &&
    pairs.length() == 4 &&
    pairs.all(pair => {
      pair is { "classification": "same", "firstDifference": Null, .. }
    }),
  )
  for policy in [m9_narrowed, m9_repaired] {
    let (report, status) = evaluate_verification(opts, policy, batch)
    assert_eq(status, 0)
    assert_true(
      @json.parse(report)
      is {
        "diagnostics": [],
        "summary": { "satisfied": 4, "violated": 0, "undecided": 0, .. },
        "checks": [
          { "actual": "DROP", .. },
          { "actual": "ACCEPT", .. },
          { "actual": "DROP", .. },
          { "actual": "ACCEPT", .. },
        ],
        ..
      },
    )
  }
}

///|
test "M9 range gate fails with a replayable default DROP and passes after repair" {
  let requirements =
    #|[
    #|  {"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22,"expect":"ACCEPT"},
    #|  {"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":23,"expect":"DROP"},
    #|  {"src":"203.0.113.8/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[22,23],"expect":"DROP"}
    #|]
  guard parse_args([
      "verify", "candidate.v4", "-", "--mode", "ranges", "--fail-on", "error",
    ])
    is Verify(opts) else {
    fail("expected range verification")
  }
  let batch = parse_verification(opts, requirements)
  let (report, status) = evaluate_verification(opts, m9_narrowed, batch)
  assert_eq(status, 4)
  guard @json.parse(report, reject_duplicate_keys=true)
    is {
      "summary": { "proven": 2, "violated": 1, "unknown": 0, .. },
      "checks": [
        {
          "index": 0,
          "status": "VIOLATED",
          "counterexample": 0,
          "regions": [
            {
              "src": ["192.0.2.0", "192.0.2.3"],
              "actual": "DROP",
              "trace": witness,
              ..
            },
          ],
          ..
        },
        { "status": "PROVEN", .. },
        { "status": "PROVEN", .. },
      ],
      ..
    } else {
    fail("expected a single violating SSH region")
  }
  let replay = options([
    "trace", "candidate.v4", "--src", "192.0.2.0", "--dst", "198.51.100.20", "--proto",
    "tcp", "--sport", "42000", "--dport", "22", "--format", "json",
  ])
  let (result, code) = evaluate(replay, m9_narrowed)
  assert_eq(code, 0)
  guard @json.parse(result) is { "traces": [trace], .. } else {
    fail("expected one replay")
  }
  assert_eq(witness, trace)
  assert_true(
    trace
    is {
      "packet": {
        "sourceIp": "192.0.2.0",
        "destinationIp": "198.51.100.20",
        "protocol": "tcp",
        "sourcePort": 42000,
        "destinationPort": 22,
        ..
      },
      "outcome": { "kind": "defaultPolicy", "verdict": "DROP", .. },
      "stopSpan": { "line": 3, .. },
      ..
    },
  )
  let (fixed, success) = evaluate_verification(opts, m9_repaired, batch)
  assert_eq(success, 0)
  assert_true(
    @json.parse(fixed)
    is { "summary": { "proven": 3, "violated": 0, "unknown": 0, .. }, .. },
  )
}
