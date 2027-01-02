///|
let review_before =
  #|*filter
  #|:INPUT DROP [0:0]
  #|-A INPUT -s 198.51.100.40/29 -p tcp --dport 8443 -j ACCEPT
  #|COMMIT

///|
let review_after : String = review_before.replace(old="40/29", new="44/30")

///|
fn review_example(
  options : Map[String, Json],
  left~ : String = review_before,
  right~ : String = review_after,
) -> Json {
  let query : Map[String, Json] = {
    "src": "198.51.100.40/29",
    "dst": "192.0.2.8",
    "proto": "tcp",
    "sport": 42000,
    "dport": 8443,
  }
  for key, value in options {
    query[key] = value
  }
  range_input(Json::object(query).stringify(), right, left~)
}

///|
let met : Json = { "status": "MET", "violations": 0, "first": Json::null() }

///|
let unknown : Json = {
  "status": "UNKNOWN",
  "violations": 0,
  "first": Json::null(),
}

///|
fn violated(count : Int32, index : Int32) -> Json {
  {
    "status": "VIOLATED",
    "violations": @json.to_json(count),
    "first": @json.to_json(index),
  }
}

///|
// Compare the entire response, including the original traces and budget.
fn check_review(
  input : Json,
  expect : String,
  pending : Int32,
  left : Json,
  right : Json,
) -> Unit raise {
  guard input is Object(fields) &&
    response(input) is Object(original) &&
    original.length() == 3 &&
    original.contains("report") &&
    original.contains("regions") &&
    original.get("tables") is Some([]) else {
    fail(
      "expected the four-field request to return only tables, report and regions",
    )
  }
  let request = fields.copy()
  request["expect"] = Json::string(expect)
  original["review"] = {
    "expect": Json::string(expect),
    "unknown": @json.to_json(pending),
    "left": left,
    "right": right,
  }
  assert_eq(response(Json::object(request)), Json::object(original))
}

///|
test "range review keeps a proven violation on 8443 when the next cell is unknown" {
  let partial = review_example({ "maxTotalSteps": 3 })
  assert_true(
    response(partial)
    is {
      "report": { "budget": { "stepsUsed": 3, .. }, .. },
      "regions": [
        { "kind": "lost", "size": 4, .. },
        { "kind": "unknown", "size": 4, .. },
      ],
      ..
    },
  )
  for req in [partial, review_example({ "maxRegions": 1 })] {
    check_review(req, "ACCEPT", 4, unknown, violated(4, 0))
    check_review(req, "DROP", 4, violated(4, 0), unknown)
    check_review(req, "PRESERVE", 4, Json::null(), violated(4, 0))
  }
  let full = review_example({ "maxTotalSteps": 5 })
  assert_true(
    response(full) is { "report": { "budget": { "stepsUsed": 5, .. }, .. }, .. },
  )
  check_review(full, "ACCEPT", 0, met, violated(4, 0))
  check_review(full, "DROP", 0, violated(8, 0), violated(4, 1))
  check_review(full, "PRESERVE", 0, Json::null(), violated(4, 0))
}

///|
test "range review never uses one-sided traces and keeps original cell indices" {
  let unsupported = "*filter\n:INPUT DROP\n-A INPUT -j REJECT\nCOMMIT"
  for
    req in [
      review_example({ "maxTotalSteps": 2 }),
      review_example({ "maxRegions": 0 }),
      review_example({}, right=unsupported),
    ] {
    check_review(req, "ACCEPT", 8, unknown, unknown)
    check_review(req, "DROP", 8, unknown, unknown)
    check_review(req, "PRESERVE", 8, Json::null(), unknown)
  }
  // The right side cannot reach its default in cell 0. Cell 1 still finishes.
  let limited = review_example({ "maxSteps": 1 })
  check_review(limited, "DROP", 4, violated(4, 1), violated(4, 1))
  check_review(limited, "PRESERVE", 4, Json::null(), unknown)
}

///|
test "range review distinguishes the first difference from each first violation" {
  let left = review_before.replace(old="40/29", new="40/30")
  let input = review_example({ "dport": [8443, 8445] }, left~)
  assert_true(
    response(input)
    is {
      "report": { "firstDifference": 0, .. },
      "regions": [
        { "kind": "lost", "size": 4, .. },
        { "kind": "same", "size": 8, .. },
        { "kind": "gained", "size": 4, .. },
        { "kind": "same", "size": 8, .. },
      ],
      ..
    },
  )
  check_review(input, "DROP", 0, violated(4, 0), violated(4, 2))
  check_review(input, "ACCEPT", 0, violated(20, 1), violated(20, 0))
  check_review(input, "PRESERVE", 0, Json::null(), violated(8, 0))
  // A gain alone also breaks preservation, after an unchanged first cell.
  let gained = review_example({}, left="*filter\n:INPUT DROP\nCOMMIT")
  check_review(gained, "PRESERVE", 0, Json::null(), violated(4, 1))
  check_review(gained, "DROP", 0, met, violated(4, 1))
}

///|
test "range review separates equivalence from satisfying a required action" {
  let allow = "*filter\n:INPUT ACCEPT\nCOMMIT"
  let deny = "*filter\n:INPUT DROP\nCOMMIT"
  // Same action via rule and default, despite different paths.
  let accepted = review_example({}, right=allow)
  assert_true(
    response(accepted) is { "report": { "verdict": "EQUIVALENT", .. }, .. },
  )
  check_review(accepted, "ACCEPT", 0, met, met)
  check_review(accepted, "DROP", 0, violated(8, 0), violated(8, 0))
  check_review(accepted, "PRESERVE", 0, Json::null(), met)
  let dropped = review_example(
    { "src": "198.51.100.0/24", "dport": [8443, 8458] },
    left=deny,
    right=deny,
  )
  check_review(dropped, "DROP", 0, met, met)
  check_review(dropped, "ACCEPT", 0, violated(4096, 0), violated(4096, 0))
}

///|
test "range review only admits a single optional exact expect string" {
  guard review_example({}) is Object(fields) else { fail("expected object") }
  let invalid : Array[Json] = [
    Json::null(),
    true,
    0,
    ["DROP"],
    {},
    "",
    "drop",
    "REJECT",
    "NO_ACCEPT",
    "PRESERVE ",
  ]
  for value in invalid {
    fields["expect"] = value
    assert_true(
      response(Json::object(fields))
      is { "error": String(_), "review"? : None, .. },
    )
  }
  fields["expect"] = "DROP"
  let duplicate = Json::object(fields)
    .stringify()
    .replace(
      old="\"expect\":\"DROP\"",
      new="\"expect\":\"DROP\",\"expect\":\"ACCEPT\"",
    )
  assert_true(@json.parse(run(duplicate)) is { "error": String(_), .. })
  fields["extra"] = "DROP"
  assert_true(response(Json::object(fields)) is { "error": String(_), .. })
  fields.remove("expect")
  assert_true(response(Json::object(fields)) is { "error": String(_), .. })
  fields.remove("extra")
  fields.remove("right")
  fields["expect"] = "ACCEPT"
  assert_true(response(Json::object(fields)) is { "error": String(_), .. })
}

///|
test "range review leaves policy and query errors unchanged" {
  for
    input in [
      review_example({}, right="*filter"),
      review_example({ "dport": [8443, 8459] }),
      review_example({ "expect": "ACCEPT" }),
    ] {
    let error = response(input)
    guard input is Object(fields) && error is { "error": String(_), .. } else {
      fail("expected a rejected range request")
    }
    fields["expect"] = "PRESERVE"
    assert_eq(response(Json::object(fields)), error)
  }
}
