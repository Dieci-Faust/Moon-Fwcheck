///|
fn range_input(
  query : String,
  right : String,
  left~ : String = "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT",
) -> Json {
  {
    "operation": "range",
    "left": Json::string(left),
    "right": Json::string(right),
    "query": Json::string(query),
  }
}

///|
fn web_domain() -> Map[String, Json] {
  {
    "src": "203.0.113.88/30",
    "dst": "192.0.2.2",
    "sport": 0,
    "dport": [65534, 65535],
    "proto": "tcp",
  }
}

///|
test "range bridge keeps the first difference even when later packets are unknown" {
  let right = "*filter\n:INPUT ACCEPT\n-A INPUT -p tcp --dport 65534 -j DROP\nCOMMIT"
  // Four sources lose access on port 65534. On 65535 the right side
  // must charge a skipped rule before it reaches the default policy.
  for
    (key, limit, kind) in [
      ("maxTotalSteps", 4, "stepBudget"),
      ("maxSteps", 1, "stepLimit"),
      ("maxRegions", 1, "regionLimit"),
    ] {
    let fields = web_domain()
    fields[key] = @json.to_json(limit)
    let query = Json::object(fields).stringify()
    guard response(range_input(query, right))
      is {
        "report": {
          "verdict": "DIFFERENT",
          "firstDifference": 0,
          "budget": budget,
          "cells": [_, { "left": Null, "right": Null, "reason": reason, .. }],
          ..
        },
        "regions": [
          { "kind": "lost", "size": 4, .. },
          { "kind": "unknown", "size": 4, .. },
        ],
        ..
      } else {
      fail("expected an incomplete difference")
    }
    if kind == "regionLimit" {
      assert_true(budget is { "stepsUsed": 2, "regionsUsed": 1, .. })
      assert_true(
        reason is { "kind": "regionLimit", "side": Null, "span": Null, .. },
      )
    } else {
      assert_true(budget is { "stepsUsed": 4, "regionsUsed": 2, .. })
      guard reason
        is {
          "kind": String(actual),
          "side": "right",
          "span": { "line": 2, .. },
          ..
        } else {
        fail("expected a pending right instruction")
      }
      assert_eq(actual, kind)
    }
  }
}

///|
test "range bridge reports unsupported policies without attributing actions" {
  let fields = web_domain()
  let query = Json::object(fields).stringify()
  let header = "*filter\n:INPUT ACCEPT\n"
  let state = "-A INPUT -m conntrack --ctstate NEW -j DROP\nCOMMIT"
  for
    (rules, code) in [
      (state, "state"),
      ("-A INPUT -j REJECT\nCOMMIT", "action"),
      ("COMMIT\n*nat\n:OUTPUT ACCEPT\nCOMMIT", "table"),
    ] {
    guard response(range_input(query, header + rules))
      is {
        "report": {
          "verdict": "UNKNOWN",
          "firstDifference": Null,
          "budget": { "stepsUsed": 0, "regionsUsed": 0, .. },
          "diagnostics": [{ "side": "right", "code": String(actual), .. }],
          "cells": [
            {
              "left": Null,
              "right": Null,
              "reason": { "kind": "unsupported", .. },
              ..
            },
          ],
          ..
        },
        "regions": [{ "kind": "unknown", "size": 8, .. }],
        ..
      } else {
      fail("expected a whole-domain diagnostic")
    }
    assert_eq(actual, code)
  }
  fields["ctstate"] = "NEW"
  let fixed = Json::object(fields).stringify()
  assert_true(
    response(range_input(fixed, header + state))
    is {
      "report": {
        "verdict": "DIFFERENT",
        "model": { "ctstate": "NEW", .. },
        ..
      },
      "regions": [{ "kind": "lost", "size": 8, .. }],
      ..
    },
  )
}

///|
test "range input errors locate the broken side without echoing policy tokens" {
  let q = Json::object(web_domain()).stringify()
  let valid = "*filter\n:INPUT ACCEPT\nCOMMIT"
  let malformed = "*filter\n:INPUT ACCEPT\n-A INPUT -s private-token -j ACCEPT\nCOMMIT"
  for
    (req, prefix) in [
      (range_input(q, valid, left=malformed), "左版第 3 行 · PARSE005"),
      (range_input(q, valid + "\n" + valid), "右版第 4 行 · PARSE002"),
      (
        range_input(q, "*filter\n:OUTPUT DROP\nCOMMIT"),
        "右版 · missingInput",
      ),
      (range_input(q, ""), "右版 · missingFilter"),
      (range_input(q, valid, left="\u0000"), "左版 · "),
      (range_input(q, "a\rb"), "右版 · "),
    ] {
    guard response(req) is { "error": String(message), .. } else {
      fail("expected an input error")
    }
    assert_true(message.has_prefix(prefix))
    assert_false(message.contains("private-token"))
  }
}

///|
test "range bridge runs both policies, weighs rectangles and charges partial work" {
  let same = "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT"
  let drop = "*filter\n:INPUT DROP [0:0]\nCOMMIT"
  let q =
    #|{"src":"192.0.2.0/24","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[1,16]}
  assert_true(
    response(range_input(q, same))
    is {
      "report": { "verdict": "EQUIVALENT", .. },
      "regions": [{ "kind": "same", "size": 4096, .. }],
      ..
    },
  )
  assert_true(
    response(range_input(q, drop))
    is {
      "report": { "verdict": "DIFFERENT", "firstDifference": 0, .. },
      "regions": [{ "kind": "lost", "size": 4096, .. }],
      ..
    },
  )
  let limited = q.replace(old="}", new=",\"maxTotalSteps\":1}")
  assert_true(
    response(range_input(limited, drop))
    is {
      "report": { "verdict": "UNKNOWN", "budget": { "stepsUsed": 1, .. }, .. },
      "regions": [{ "kind": "unknown", "size": 4096, .. }],
      ..
    },
  )
}

///|
test "range bridge rejects unsupported domains, unknown fields and incomplete inputs" {
  let rule = "*filter\n:INPUT DROP [0:0]\nCOMMIT"
  let q =
    #|{"src":"192.0.2.0/24","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22}
  for
    invalid in [
      q.replace(old="/24", new="/23"),
      q.replace(old="100.20", new="100.20/30"),
      q.replace(old="42000", new="[1,2]"),
      q.replace(old=":22", new=":[1,17]"),
      q.replace(old="}", new=",\"dport\":23}"),
      q.replace(old="tcp", new="udp"),
    ] {
    assert_true(
      response(range_input(invalid, rule)) is { "error": String(_), .. },
    )
  }
  assert_true(response(range_input(q, "*filter")) is { "error": String(_), .. })
  assert_true(response(range_input(q, "a\rb")) is { "error": String(_), .. })
  guard range_input(q, rule) is Object(obj) else { fail("expected object") }
  obj["format"] = "sarif"
  assert_true(response(Json::object(obj)) is { "error": String(_), .. })
}

///|
test "range bridge strips at most one leading BOM from each input" {
  let rule = "*filter\n:INPUT DROP [0:0]\nCOMMIT"
  let q =
    #|{"src":"192.0.2.0/24","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22}
  let bom = "\u{FEFF}"
  let expected = response(range_input(q, rule))
  assert_true(expected is { "report": { "verdict": "DIFFERENT", .. }, .. })
  // Count the three-byte BOM before stripping it.
  let full = bom + q + " ".repeat(16384 - 3 - q.length())
  assert_eq(response(range_input(full, rule)), expected)
  assert_true(
    response(range_input(full + " ", rule)) is { "error": String(_), .. },
  )
  guard range_input(bom + q, bom + rule) is Object(obj) else {
    fail("expected object")
  }
  let lhs = "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT"
  obj["left"] = Json::string(bom + lhs)
  assert_eq(response(Json::object(obj)), expected)
  obj["left"] = Json::string(bom + bom + lhs)
  assert_true(response(Json::object(obj)) is { "error": String(_), .. })
  assert_true(
    response(range_input(q, bom + bom + rule)) is { "error": String(_), .. },
  )
  assert_true(
    response(range_input(bom + bom + q, rule)) is { "error": String(_), .. },
  )
}
