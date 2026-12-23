///|
fn comparison_input() -> Map[String, Json] {
  let rules = "*nat\n:INPUT ACCEPT\nCOMMIT\n*filter\n:INPUT DROP\nCOMMIT\n*filter\n:INPUT ACCEPT"
  {
    "operation": "compare",
    "family": "ipv4",
    "left": {
      "rules": Json::string(rules),
      "sourceUri": "same.v4",
      "tableIndex": 2,
    },
    "right": {
      "rules": Json::string(rules),
      "sourceUri": "same.v4",
      "tableIndex": 1,
    },
    "packets": [{ "src": "192.0.2.9", "dst": "198.51.100.1", "proto": "icmp" }],
  }
}

///|
test "same URI, different filter indices, distinct empty paths and stop reasons" {
  let request = comparison_input()
  assert_true(
    response(Json::object(request))
    is {
      "tables": [
        { "side": "left", "index": 1, "line": 4, .. },
        { "side": "left", "index": 2, "line": 7, .. },
        { "side": "right", "index": 1, "line": 4, .. },
        { "side": "right", "index": 2, "line": 7, .. },
      ],
      "report": {
        "left": { "tableIndex": 2, .. },
        "right": { "tableIndex": 1, .. },
        "summary": { "undecided": 1, .. },
        "packets": [
          {
            "firstDifference": {
              "index": 0,
              "left": { "kind": "stop", "span": { "line": 7, .. }, .. },
              "right": { "kind": "stop", "span": { "line": 4, .. }, .. },
              ..
            },
            "left": {
              "steps": [],
              "outcome": { "reason": "missingCommit", .. },
              ..
            },
            "right": {
              "steps": [],
              "outcome": { "reason": "parseErrors", .. },
              ..
            },
            ..
          },
        ],
        ..
      },
      ..
    },
  )
  request["format"] = "sarif"
  guard response(Json::object(request))
    is {
      "report": {
        "runs": [{ "results": Array(a), .. }, { "results": Array(b), .. }],
        ..
      },
      ..
    } else {
    fail("expected two SARIF runs")
  }
  assert_true(
    a.last()
    is Some(
      {
        "ruleId": "TRACE001",
        "codeFlows"? : None,
        "properties": {
          "side": "left",
          "sourceUri": "same.v4",
          "tableIndex": 2,
          "packetIndex": 0,
          "stopSpan": { "line": 7, .. },
          ..
        },
        ..
      },
    ),
  )
  assert_true(
    b.last()
    is Some(
      {
        "ruleId": "TRACE001",
        "codeFlows"? : None,
        "properties": {
          "side": "right",
          "sourceUri": "same.v4",
          "tableIndex": 1,
          "packetIndex": 0,
          "stopSpan": { "line": 4, .. },
          ..
        },
        ..
      },
    ),
  )
}

///|
test "invalid batch input or stale selection cannot silently use another table" {
  let input = Json::object(comparison_input()).stringify()
  for
    bad in [
      input.replace_all(old="\"tableIndex\":1", new="\"tableIndex\":0"),
      input.replace_all(old="\"tableIndex\":2", new="\"tableIndex\":3"),
      input.replace_all(
        old="\"tableIndex\":2",
        new="\"tableIndex\":1.99999999999999999",
      ),
      input.replace_all(old="\"icmp\"", new="\"icmp\",\"chain\":\"bad]\""),
      input.replace_all(
        old="\"icmp\"",
        new="\"icmp\",\"maxSteps\":0.99999999999999999",
      ),
      input.replace_all(old="\"compare\"", new="\"unknown\""),
      input.replace_all(old="\"compare\"", new="\"compare\",\"table\":\"nat\""),
    ] {
    assert_true(
      @json.parse(run(bad)) is { "error": String(_), "report"? : None, .. },
    )
  }
  let request = comparison_input()
  request["packets"] = "[{\"src\":\"a\",\"src\":\"b\"}]"
  assert_true(response(Json::object(request)) is { "error": String(_), .. })
  for side in ["left", "right"] {
    let request = comparison_input()
    guard request[side] is Object(fields) else { fail("expected source") }
    for
      (rules, reason) in [
        ("# note\r-A INPUT -j DROP", "单独的 CR"),
        ("#" + "x".repeat(10238), "10238 个 UTF-8 字节"),
      ] {
      fields["rules"] = Json::string(rules)
      assert_true(
        response(Json::object(request))
        is { "error": String(message), "report"? : None, .. } &&
        message.has_prefix(side) &&
        message.contains(reason),
      )
    }
  }
}

///|
test "editor packet arrays handle one leading BOM without masking duplicate keys" {
  let request = comparison_input()
  let expected = response(Json::object(request))
  let raw = request["packets"].stringify()
  request["packets"] = Json::string("\u{FEFF}" + raw)
  assert_eq(response(Json::object(request)), expected)
  for
    bad in [
      "\u{FEFF}\u{FEFF}" + raw,
      "\u{FEFF}" +
      raw.replace_all(old="\"icmp\"", new="\"icmp\",\"proto\":\"gre\""),
    ] {
    request["packets"] = Json::string(bad)
    assert_true(response(Json::object(request)) is { "error": String(_), .. })
  }
}

///|
test "compare accepts encoded source references and rejects invalid SARIF locations" {
  for
    uri in [
      "left.v4", "dir/100%25.v4", "file:///C:/rules.v4", "https://example.org:8443/dir/rules?v=2#L7",
      "a/b:c",
    ] {
    assert_true(valid_source_uri(uri))
  }
  for
    uri in [
      "",
      "a".repeat(129),
      "a b",
      "1:a",
      "a:%",
      "file://server:x/a",
      "//a@b@c",
    ] {
    assert_false(valid_source_uri(uri))
  }
  let request = comparison_input()
  for side in ["left", "right"] {
    guard request[side] is Object(fields) else { fail("expected source") }
    for uri in ["bad%.v4", "bad%0", "a%XY", "左侧.v4", "a\\b", "a#b#c", "a|b"] {
      fields["sourceUri"] = Json::string(uri)
      for format in ["json", "sarif"] {
        request["format"] = Json::string(format)
        assert_true(
          response(Json::object(request))
          is { "error": String(_), "report"? : None, .. },
        )
      }
    }
    fields["sourceUri"] = "dir/%E5%B7%A6%20a%25.v4"
    assert_true(
      response(Json::object(request))
      is { "report": { "runs": [_, _], .. }, .. },
    )
  }
}
