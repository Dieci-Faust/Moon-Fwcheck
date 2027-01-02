///|
test "M14 declared extension names resolve as chains without flattening INPUT" {
  // MARK names a real chain on one side only. A return allows a later call
  // to the same chain, including through a different parent.
  let calls = m11_text(
    (
      #|:A -
      #|:MARK -
      #|-A INPUT -j A
      #|-A INPUT -g MARK
      #|-A INPUT -j ACCEPT
      #|-A A -j MARK
      #|-A MARK -j RETURN
    ),
  )
  let flat = m11_text("-A INPUT -j ACCEPT")
  guard prepare_sample(calls, flat) is Ready(pair) else {
    fail("declared MARK must resolve")
  }
  assert_eq(pair.left.rules.length(), 0)
  assert_true(pair.left.multi is Some(index) && index.contains("MARK"))
  assert_eq(pair.right.rules.length(), 1)
  assert_true(pair.right.multi is None)
  let trace = pair.left.original.trace(m11_query(10, 22))
  assert_eq(trace.steps.map(s => s.span.line), [7, 10, 11, 5, 8, 11])
  assert_eq(trace.outcome, DefaultPolicy(Drop))
  // A disconnected declaration is still inspected, but it no longer
  // changes how a flat entry is partitioned.
  guard prepare_sample(flat, m11_text(":UNUSED -")) is Ready(unused) else {
    fail("expected an admissible disconnected chain")
  }
  assert_true(unused.right.multi is None)
  for body in [":X -\n-A INPUT -j X", "-A INPUT -j ACCEPT\n-A INPUT -j RETURN"] {
    guard prepare_sample(flat, m11_text(body)) is Ready(other) else {
      fail("expected support for \{body}")
    }
    assert_true(other.right.multi is Some(_))
    assert_eq(other.right.rules.length(), 0)
  }
}

///|
test "M14 undeclared or built-in targets cannot authorize an action" {
  for
    target in [
      "-j INPUT", "-j FORWARD", "-j OUTPUT", "-j MISSING", "-g MISSING", "-j MARK",
      "-g MARK", "-j QUEUE",
    ] {
    check_m11_diagnostic(
      m11_text(":X -\n-A INPUT -j X\n-A X \{target}"),
      "action",
      @lib.SourceSpan::new(7, 1, 2),
      invalid=false,
    )
  }
  for target in ["INPUT", "OUTPUT", "FORWARD", "RETURN", "DROP", "QUEUE"] {
    check_m11_diagnostic(
      m11_text("-A INPUT -g \{target}"),
      "PARSE004",
      @lib.SourceSpan::new(5, 13, target.length()),
      invalid=true,
    )
  }
}

///|
test "M14 duplicate, reserved and undeclared chains retain parser errors" {
  for name in ["ACCEPT", "DROP", "RETURN", "REJECT", "LOG", "QUEUE"] {
    check_m11_diagnostic(
      m11_text(":\{name} -"),
      "PARSE003",
      @lib.SourceSpan::new(5, 1, name.length() + 1),
      invalid=true,
    )
  }
  for (body, line) in [(":X -\n:X -", 6), ("-A X -j ACCEPT", 5)] {
    check_m11_diagnostic(
      m11_text(body),
      "PARSE003",
      @lib.SourceSpan::new(line, 1, 2),
      invalid=true,
    )
  }
}

///|
test "M14 cycle rejection includes reachable disjoint calls" {
  // An unreachable self-loop cannot affect the selected INPUT query.
  guard prepare_sample(m11_text(":X -\n-A X -j X"), empty_input) is Ready(_) else {
    fail("unreachable cycle must not poison the query")
  }
  for
    (body, line) in [
      (":X -\n:Y -\n-A INPUT -j X\n-A X -g Y\n-A Y -j X", 9),
      (
        ":X -\n:Y -\n-A INPUT -j X\n-A X -p tcp --dport 22 -j Y\n-A Y -p tcp --dport 80 -g X",
        9,
      ),
    ] {
    check_m11_diagnostic(
      m11_text(body),
      "chain",
      @lib.SourceSpan::new(line, 1, 2),
      invalid=false,
    )
  }
}

///|
test "M14 cycle diagnostics disclose truncation" {
  let body = StringBuilder::StringBuilder()
  for i in 0..<257 {
    body.write_string(":C\{i} -\n-A C\{i} -j C\{i}\n")
  }
  // Unreachable self-loops are omitted, but a truncated cycle report
  // still keeps the conservative UNKNOWN fallback.
  guard prepare_sample(empty_input, m11_text(body.to_string()))
    is UnsupportedPolicies(ds) else {
    fail("truncated cycle reports must not be admitted")
  }
  assert_eq(ds.length(), 1)
  let notice = ds[0]
  assert_eq((notice.side, notice.code), (Right, "chain"))
  assert_true(notice.message.contains("cycle reporting limit"))
  assert_eq(notice.span.map(s => s.line), Some(518))
}

///|
test "M14 preflight inspects both complete policies even with no fuel" {
  // The call is statically present even though ACCEPT always stops first.
  let left = @utf8.encode(
    m11_text(":X -\n-A INPUT -j ACCEPT\n-A X -i + -j DROP\n-A INPUT -j X"),
  )
  let right = @utf8.encode(
    m11_text(":Y -\n-A INPUT -j Y\n-A Y -j RETURN\n-A Y -j LOG\n-A Y -g Y"),
  )
  guard m11_preflight(left, other=right) is UnsupportedPolicies(ds) else {
    fail("statically reachable rules and a cycle")
  }
  assert_eq(ds.length(), 3)
  for
    (i, side, code, line) in [
      (0, Left, "interface", 7),
      (1, Right, "action", 8),
      (2, Right, "chain", 9),
    ] {
    assert_eq(ds[i].side, side)
    assert_eq(ds[i].code, code)
    assert_eq(ds[i].span, Some(@lib.SourceSpan::new(line, 1, 2)))
  }
  let broken = @utf8.encode(m11_text(":Y -\n:Y -"))
  for side in [Left, Right] {
    let (a, b) = if side == Left { (broken, right) } else { (right, broken) }
    guard m11_preflight(a, other=b) is InvalidPolicies(errors) else {
      fail("parser errors must precede unsupported calls")
    }
    assert_eq(errors.length(), 1)
    assert_eq(errors[0].side, side)
    assert_eq(errors[0].code, "PARSE003")
  }
}
