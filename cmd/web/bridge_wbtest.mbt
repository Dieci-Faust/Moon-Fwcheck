///|
fn response(req : Json) -> Json raise {
  @json.parse(run(req.stringify()), reject_duplicate_keys=true)
}

///|
test "graph preserves source locations and invalid targets but excludes extensions" {
  let rules = "\u{feff}:INPUT DROP\r\n:A -\r\n-A INPUT -j A\r\n-A A -g MISSING\r\n-A A -j MASQUERADE"
  let result = response({ "family": "ipv4", "rules": Json::string(rules) })
  assert_true(
    result
    is {
      "report": { "traces": [], "parseDiagnostics": [], .. },
      "tables": [
        {
          "name": "filter",
          "chains": [
            {
              "name": "INPUT",
              "line": 1,
              "builtin": true,
              "policy": "DROP",
              "count": 1,
              ..
            },
            {
              "name": "A",
              "line": 2,
              "builtin": false,
              "policy": "-",
              "count": 2,
              ..
            },
          ],
          "edges": [
            { "from": "INPUT", "to": "A", "line": 3, "kind": "jump", .. },
            { "from": "A", "to": "MISSING", "line": 4, "kind": "goto", .. },
          ],
          ..
        },
      ],
      ..
    },
  )
}

///|
test "IPv6 probes use the requested chain and interface, SARIF stays structured" {
  let request : Json = {
    "family": "ipv6",
    "rules": ":FORWARD DROP\n-A FORWARD -i eth0 -o lan0 -p tcp --dport 443 -j ACCEPT",
    "packet": {
      "src": "2001:db8::1",
      "dst": "2001:db8::2",
      "proto": "6",
      "sport": 65535,
      "dport": 443,
      "chain": "FORWARD",
      "inIface": "eth0",
      "outIface": "lan0",
    },
  }
  assert_true(
    response(request)
    is {
      "report": {
        "traces": [{ "outcome": { "verdict": "ACCEPT", .. }, .. }],
        ..
      },
      ..
    },
  )
  guard request is Object(fields) else { fail("expected a request object") }
  fields["format"] = "sarif"
  assert_true(
    response(request)
    is {
      "report": {
        "version": "2.1.0",
        "runs": [{ "results": [{ "ruleId": "TRACE001", .. }], .. }],
        ..
      },
      ..
    },
  )
}

///|
test "broken policy returns parse diagnostics and no verdict" {
  let result = response({
    "family": "ipv4",
    "rules": ":INPUT DROP\n-A INPUT -s 010.0.0.1 -j DROP",
    "packet": { "src": "192.0.2.9", "dst": "198.51.100.1", "proto": "icmp" },
  })
  assert_true(
    result
    is {
      "report": {
        "parseDiagnostics": [{ "code": "PARSE005", .. }],
        "traces": [
          {
            "outcome": { "kind": "incompletePolicy", "verdict"? : None, .. },
            ..
          },
        ],
        ..
      },
      ..
    },
  )
}

///|
test "duplicate table probes keep source order and trace the selected occurrence" {
  let packet : Map[String, Json] = {
    "src": "192.0.2.9",
    "dst": "198.51.100.1",
    "proto": "icmp",
    "table": "filter",
  }
  let request : Map[String, Json] = {
    "family": "ipv4",
    "rules": "*filter\n:INPUT DROP\n*filter\n:INPUT DROP\nCOMMIT\n*filter\n:INPUT ACCEPT\nCOMMIT\n",
    "packet": Json::object(packet),
  }
  let first = response(Json::object(request))
  guard first
    is {
      "tables": tables,
      "report": {
        "parseDiagnostics": errors,
        "diagnostics": findings,
        "traces": [
          {
            "stopSpan": { "line": 1, .. },
            "outcome": { "reason": "missingCommit", .. },
            ..
          },
        ],
        ..
      },
      ..
    } else {
    fail("name-only probe should select the first table")
  }
  packet["tableIndex"] = 0
  assert_eq(response(Json::object(request)), first)
  packet["tableIndex"] = 2
  guard response(Json::object(request))
    is {
      "tables": traced_tables,
      "report": {
        "parseDiagnostics": traced_errors,
        "diagnostics": traced_findings,
        "traces": [
          {
            "stopSpan": { "line": 6, .. },
            "outcome": {
              "kind": "incompletePolicy",
              "reason": "parseErrors",
              "verdict"? : None,
              ..
            },
            ..
          },
        ],
        ..
      },
      ..
    } else {
    fail("expected a parse error on the third table")
  }
  assert_eq(traced_tables, tables)
  assert_eq(traced_errors, errors)
  assert_eq(traced_findings, findings)
  request["format"] = "sarif"
  guard response(Json::object(request))
    is { "report": { "runs": [{ "results": Array(results), .. }], .. }, .. } else {
    fail("expected SARIF results")
  }
  assert_true(
    results.last()
    is Some(
      {
        "ruleId": "TRACE001",
        "locations": [
          { "physicalLocation": { "region": { "startLine": 6, .. }, .. }, .. },
        ],
        "properties": {
          "stopSpan": { "line": 6, .. },
          "outcome": { "reason": "parseErrors", .. },
          ..
        },
        ..
      },
    ),
  )
}

///|
test "out-of-range and mismatched table indices never select a fallback table" {
  for index in ([-1, 1, 2] : Array[Json]) {
    let result = response({
      "family": "ipv4",
      "rules": "*filter\n:INPUT DROP\nCOMMIT\n*nat\n:INPUT ACCEPT\nCOMMIT\n",
      "packet": {
        "src": "192.0.2.9",
        "dst": "198.51.100.1",
        "proto": "icmp",
        "table": "filter",
        "tableIndex": index,
      },
    })
    assert_true(result is { "error": String(_), .. })
  }
}

///|
test "bad requests never fall back to a successful analysis" {
  for
    request in [
      "{", "{\"family\":\"ipv4\",\"family\":\"ipv6\",\"rules\":\":INPUT DROP\"}",
      "{\"family\":\"ipv4\",\"rules\":\"\"}", "{\"family\":\"ipv5\",\"rules\":\":INPUT DROP\"}",
      "{\"family\":\"ipv4\",\"rules\":\":INPUT DROP\",\"format\":\"text\"}",
    ] {
    assert_true(@json.parse(run(request)) is { "error": String(_), .. })
  }
  let packet : Map[String, Json] = {
    "src": "192.0.2.9",
    "dst": "198.51.100.1",
    "proto": "tcp",
    "sport": 0,
    "dport": 22,
  }
  for
    (name, bad) in (
      [
        ("src", "2001:db8::1"),
        ("dst", "bad"),
        ("proto", "any"),
        ("proto", "icmp"),
        ("proto", "sctp"),
        ("dport", 65536),
        ("sport", -1),
        ("sport", 22.5),
        ("dport", "80"),
        ("inIface", ""),
        ("outIface", "a\nb"),
      ] : Array[(String, Json)]) {
    let fields = packet.copy()
    fields[name] = bad
    let result = response({
      "family": "ipv4",
      "rules": ":INPUT DROP",
      "packet": Json::object(fields),
    })
    assert_true(result is { "error": String(_), .. })
  }
}

///|
test "browser limits count CRLF once and use UTF-8 bytes for files and lines" {
  let lines = ":INPUT DROP\r\n" + "#\r\n".repeat(1999)
  let wide = "#" + "🌙".repeat(2559) + " "
  let first = "#" + "月".repeat(3411) + " "
  let full = ("#" + "🌙".repeat(2047) + "  \n").repeat(32)
  for rules in [lines, wide, wide + "\r\n" + wide + "\n", full] {
    assert_eq(checked_rules(rules), rules)
  }
  assert_eq(checked_rules("\u{FEFF}" + first), first)
  for
    (rules, expected) in [
      (lines + "#", "规则不能超过 2000 行"),
      (lines + "\u0000", "规则不能超过 2000 行"),
      (wide + "a", "单行不能超过 10238 个 UTF-8 字节"),
      ("\u{FEFF}" + first + "x\n", "单行不能超过 10238 个 UTF-8 字节"),
      (
        "#\r-A INPUT -j DROP", "规则中含有单独的 CR，请改用 LF 或 CRLF 换行",
      ),
      ("#\r", "规则中含有单独的 CR，请改用 LF 或 CRLF 换行"),
      (full + "#", "规则文件不能超过 256 KiB"),
      ("\u{FEFF}" + full, "规则文件不能超过 256 KiB"),
      (":INPUT DROP\n#\u0000", "规则中不能包含 NUL 字符"),
      (wide + "\u0000", "规则中不能包含 NUL 字符"),
    ] {
    let message = checked_rules(rules) catch { Invalid(message) => message }
    assert_eq(message, expected)
  }
  check_name("🌙".repeat(128))
  for bad in ["🌙".repeat(129), "foo]", "eth 0", "eth\t0", "eth\u{200b}0"] {
    assert_true((Some(check_name(bad)) catch { _ => None }) is None)
  }
  for
    rules in [
      "-A INPUT -j " + "N".repeat(129),
      "-A INPUT -i bad\u{202e}name -j DROP",
    ] {
    let result = response({ "family": "ipv4", "rules": Json::string(rules) })
    assert_true(result is { "error": String(_), .. })
  }
}
