///|
test "M21.5 lexical errors precede recovery and retain table ownership" {
  let raw = @utf8.encode(
    "*filter\n:INPUT ERROR\n*nat \"\n:INPUT ACCEPT\nCOMMIT extra\nbad\n*filter\n:INPUT DROP\n* [",
  )
  guard m11_preflight(raw) is InvalidPolicies(ds) else {
    fail("expected damaged policies")
  }
  let expected = [
    ("PARSE001", 3, 6, 1, Some(1)),
    ("PARSE001", 9, 1, 1, Some(2)),
    ("PARSE001", 9, 3, 1, Some(2)),
    ("PARSE003", 2, 8, 5, Some(0)),
    ("PARSE002", 1, 1, 7, Some(0)),
    ("PARSE002", 5, 8, 5, Some(1)),
    ("PARSE002", 6, 1, 3, None),
    ("PARSE002", 7, 1, 7, Some(2)),
    ("PARSE002", 7, 1, 7, Some(2)),
  ]
  assert_eq(ds.length(), expected.length())
  for i, d in ds {
    let (code, line, col, len, owner) = expected[i]
    assert_eq(d.side, Left)
    assert_eq(d.code, code)
    assert_eq(d.table_index, owner)
    assert_eq(d.span, Some(@lib.SourceSpan::new(line, col, len)))
  }
  assert_true(ds[7].message.contains("end of file"))
  assert_true(ds[8].message.contains("ambiguous"))
}

///|
test "M21.5 symbol checks precede adjacent negations despite insertion order" {
  let text =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT --comment "🌙!-s" !-s 192.0.2.1 -d !"198.51.100.1" -j ACCEPT
    #|-I INPUT !-s 192.0.2.2 -j "bad name"
    #|COMMIT
  guard m11_preflight(@utf8.encode(text)) is InvalidPolicies(ds) else {
    fail("expected name and separator diagnostics")
  }
  assert_eq(ds.length(), 4)
  for i, span in [(4, 1, 2), (3, 27, 1), (3, 44, 1), (4, 10, 1)] {
    let (line, col, len) = span
    assert_eq(
      ds[i].code,
      if i == 0 {
        "invalidName"
      } else {
        "missingSeparator"
      },
    )
    assert_eq(ds[i].span, Some(@lib.SourceSpan::new(line, col, len)))
    assert_eq(ds[i].table_index, Some(0))
  }
  guard m11_preflight(@utf8.encode(text + "\n[")) is InvalidPolicies(errors) else {
    fail("expected lexer diagnostics")
  }
  assert_eq(errors.length(), 1)
  assert_eq(errors[0].code, "PARSE001")
  assert_eq(errors[0].table_index, None)
}
