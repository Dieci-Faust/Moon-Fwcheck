///|
test "unrelated hooks and unreachable helpers cannot force UNKNOWN" {
  let unrelated = "*filter\n:INPUT DROP\n:OUTPUT ACCEPT\n:FORWARD DROP\n:DEAD -\n-A OUTPUT -j LOG\n-A FORWARD -p tcp --syn -j DROP\n-A DEAD -j REJECT\n-A DEAD -j DEAD\nCOMMIT\n"
  guard prepare_sample(empty_input, unrelated) is Ready(_) else {
    fail("unrelated rules must not force UNKNOWN")
  }
  guard prepare_sample(unrelated, empty_input) is Ready(pair) else {
    fail("unrelated rules must not force UNKNOWN")
  }
  let cells = pair.trace_regions()
  assert_eq(
    summarize_comparison(pair.region, cells, prepared=pair),
    (Equivalent, 2),
  )
}

///|
test "reachable unsupported rules and syntax errors keep the conservative result" {
  let reachable = m11_text("-A INPUT -j LOG")
  guard prepare_sample(reachable, empty_input) is UnsupportedPolicies([d]) else {
    fail("reachable LOG must stay UNKNOWN")
  }
  assert_eq(d.code, "action")
  let broken = "*filter\n:INPUT DROP\n:OUTPUT ACCEPT\n-A OUTPUT -j LOG\n:OUTPUT ACCEPT\nCOMMIT\n"
  guard prepare_sample(broken, empty_input) is InvalidPolicies(_) else {
    fail("syntax errors on unrelated hooks must still fail")
  }
}

///|
test "a static call after a terminator still inspects the helper" {
  let text = m11_text(":X -\n-A INPUT -j ACCEPT\n-A INPUT -j X\n-A X -j LOG")
  guard prepare_sample(text, empty_input) is UnsupportedPolicies([d]) else {
    fail("static reachability must ignore earlier terminators")
  }
  assert_eq((d.code, d.span.map(s => s.line)), ("action", Some(8)))
}

///|
test "a nested helper remains reachable through an intermediate chain" {
  let nested = m11_text(":X -\n:Y -\n-A INPUT -j X\n-A X -j Y\n-A Y -j LOG")
  guard prepare_sample(nested, empty_input) is UnsupportedPolicies([d]) else {
    fail("nested reachable LOG must stay UNKNOWN")
  }
  assert_eq((d.code, d.span.map(s => s.line)), ("action", Some(9)))
  let isolated = m11_text(":X -\n:Y -\n-A OUTPUT -j X\n-A X -j Y\n-A Y -j LOG")
  guard prepare_sample(isolated, empty_input) is Ready(_) else {
    fail("nested helper reachable only from OUTPUT must not poison INPUT")
  }
}
