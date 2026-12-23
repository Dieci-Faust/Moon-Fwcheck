///|
test "trace-path accepts one policy and one JSON query with at most one stream" {
  assert_true(
    parse_args(["trace-path", "--help"]) is Display(help) &&
    help.contains("QUERY") &&
    help.contains("firstPacketOfNewConnection") &&
    help.contains("route"),
  )
  assert_true(parse_args(["trace-path", "-", "q"]) is TracePath("-", "q"))
  assert_true(
    parse_args(["trace-path", "p", "-", "--format", "json"])
    is TracePath("p", "-"),
  )
  for
    args in [
      ["trace-path", "p"],
      ["trace-path", "p", "q", "extra"],
      ["trace-path", "-", "-"],
      ["trace-path", "p", "q", "--family", "ipv6"],
      ["trace-path", "p", "q", "--chain", "FORWARD"],
      ["trace-path", "p", "q", "--table-index", "0"],
      ["trace-path", "p", "q", "--max-steps", "1"],
      ["trace-path", "p", "q", "--fail-on", "warning"],
      ["trace-path", "p", "q", "--format", "text"],
      ["trace-path", "p", "q", "--format", "sarif"],
      ["trace-path", "p", "q", "--format", "json", "--format", "json"],
    ] {
    assert_true((Some(parse_args(args)) catch { _ => None }) is None)
  }
}

///|
let path_query : String =
  #|{"firstPacketOfNewConnection":true,
  #| "packet":{"src":"192.0.2.1","sport":1,"dst":"198.51.100.20","dport":22,"proto":"6","inIface":"月"},
  #| "route":{"kind":"local","dst":"198.51.100.20"}}

///|
let path_policy : String =
  #|*nat
  #|:PREROUTING ACCEPT
  #|COMMIT
  #|*filter
  #|:INPUT DROP
  #|COMMIT

///|
test "trace-path query replays the exact report and the byte limit includes LF" {
  let file = "input #.v4"
  let (text, code) = evaluate_path(file, path_policy, path_query)
  assert_eq(code, 0)
  assert_false(text.contains("\n"))
  let json = @json.parse(text, reject_duplicate_keys=true)
  guard json is { "query": normalized, .. } else { fail("missing query") }
  assert_true(json is { "sourceUri": "input%20%23.v4", "verdict": "DROP", .. })
  assert_true(
    normalized
    is {
      "maxSteps": 10000,
      "packet": { "proto": "tcp", "outIface"? : None, .. },
      "route": { "outIface"? : None, .. },
      ..
    },
  )
  let replay = normalized.stringify()
  let bytes = @utf8.encode(text).length()
  assert_true(bytes > text.length())
  assert_eq(
    evaluate_path(file, path_policy, replay, max_output_bytes=bytes + 1).0,
    text,
  )
  assert_true(
    (Some(evaluate_path(file, path_policy, replay, max_output_bytes=bytes)) catch {
      Invalid(_) => None
      err => raise err
    })
    is None,
  )
}

///|
test "trace-path preserves reports for parse errors and unknowns with status 2 before 3" {
  let unknown = path_query.replace(old="true", new="false")
  let (text, code) = evaluate_path("-", path_policy, unknown)
  assert_eq(code, 3)
  assert_true(
    @json.parse(text)
    is {
      "sourceUri": "stdin.iptables",
      "verdict": Null,
      "stop": { "stage": "entry", "reason": "unsupportedConnection", .. },
      ..
    },
  )
  let broken = path_policy +
    "\n*mangle\n:INPUT DROP\n-A INPUT -p tcp --dport BAD -j DROP\nCOMMIT"
  for query in [path_query, unknown] {
    let (text, code) = evaluate_path("-", broken, query)
    assert_eq(code, 2)
    assert_true(@json.parse(text) is { "parseDiagnostics": [_, ..], .. })
  }
  let reject = path_policy.replace(
    old=":INPUT DROP",
    new=":INPUT DROP\n-A INPUT -j REJECT",
  )
  let (text, code) = evaluate_path("-", reject, path_query)
  assert_eq(code, 0)
  assert_true(@json.parse(text) is { "verdict": "REJECT", .. })
}

///|
test "trace-path reports a missing entry for a declared empty nat table" {
  let (text, code) = evaluate_path("-", "*nat\nCOMMIT\n", path_query) catch {
    Invalid(_) => fail("expected a report for a declared empty nat table")
    err => raise err
  }
  assert_eq(code, 3)
  let report = @json.parse(text, reject_duplicate_keys=true)
  assert_true(
    report
    is {
      "parseDiagnostics": [],
      "nat": { "tableIndex": 0, "result": "unknown", "steps": [], .. },
      "routing": Null,
      "filter": Null,
      "stepsUsed": 0,
      "verdict": Null,
      "stop": {
        "stage": "nat",
        "reason": "missingEntryChain",
        "chain": "PREROUTING",
        ..
      },
      ..
    },
  )
}

///|
test "trace-path rejects empty input, oversized symbols and malformed queries before reporting" {
  let oversized = path_policy + "\n*mangle\n:\{"x".repeat(129)} -\nCOMMIT"
  for
    (rules, query) in [
      ("", path_query),
      ("# no rules", path_query),
      (oversized, path_query),
      (path_policy, "[]"),
      (path_policy, "{\"packet\":null}"),
    ] {
    assert_true(
      (Some(evaluate_path("-", rules, query)) catch {
        Invalid(_) => None
        err => raise err
      })
      is None,
    )
  }
}
