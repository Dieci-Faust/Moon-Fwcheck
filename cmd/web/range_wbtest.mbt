///|
fn range_input(query : String, right : String) -> Json {
  {
    "operation": "range",
    "left": "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT",
    "right": Json::string(right),
    "query": Json::string(query),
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
