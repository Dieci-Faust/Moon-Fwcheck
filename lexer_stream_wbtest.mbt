///|
test "line lexer yields error-only lines, including the last one at EOF" {
  let input = "* \"x\\\r\n  # q\n:\r\n\t \r["
  let lexer = IptablesLexer::new(input)
  assert_true(lexer.next_line())
  assert_eq(lexer.tokens, [])
  assert_eq(lexer.errors.map(e => e.span), [
    SourceSpan::new(1, 1, 1),
    SourceSpan::new(1, 3, 3),
  ])
  assert_eq(lexer.newline, Some(SourceSpan::new(1, 6, 1)))
  assert_true(lexer.next_line())
  assert_eq(lexer.tokens, [])
  assert_eq(lexer.errors.map(e => e.span), [SourceSpan::new(3, 1, 1)])
  assert_eq(lexer.newline, Some(SourceSpan::new(3, 2, 1)))
  assert_true(lexer.next_line())
  assert_eq(lexer.tokens, [])
  assert_eq(lexer.errors.map(e => e.span), [SourceSpan::new(5, 1, 1)])
  assert_eq(lexer.newline, None)
  assert_false(lexer.next_line())
  assert_eq(lexer.errors, [])
  assert_eq(lexer.tokens, [])
  assert_eq(lexer.newline, None)
  assert_false(lexer.next_line())
  let full = lex_iptables(input)
  assert_eq(full.tokens, [
    { kind: Newline, span: SourceSpan::new(1, 6, 1), },
    { kind: Newline, span: SourceSpan::new(3, 2, 1), },
  ])
  assert_eq(full.errors.map(e => e.message), [
    "empty table name after '*'", "unterminated quoted string", "empty chain name after ':'",
    "unterminated packet/byte counter starting with '['",
  ])
}

///|
test "line lexer counts original Unicode characters across escapes and recovery" {
  let input = "*🌙\r\n:鏈🌍 [💡:0]\r\"a\\🌐\\\"e\u{301}\" !\n-🌟 \"🌍\\\r\nCOMMIT"
  let result = lex_iptables(input)
  assert_eq(
    result.tokens.map(t => (t.kind, t.span.line, t.span.col, t.span.len)),
    [
      (TableHeader("🌙"), 1, 1, 2),
      (Newline, 1, 3, 1),
      (ChainDecl("鏈🌍"), 2, 1, 3),
      (Counter("💡:0"), 2, 5, 5),
      (Newline, 2, 10, 1),
      (Quoted("a🌐\"e\u{301}"), 3, 1, 9),
      (Bang, 3, 11, 1),
      (Newline, 3, 12, 1),
      (Flag("-🌟"), 4, 1, 2),
      (Newline, 4, 7, 1),
      (Word("COMMIT"), 5, 1, 6),
    ],
  )
  assert_eq(result.errors, [
    { message: "unterminated quoted string", span: SourceSpan::new(4, 4, 3), },
  ])
}

///|
test "line lexer leaves line-start mode after a rejected header" {
  let lexer = IptablesLexer::new("* #a :B !c a!b \"!\"\n*filter\n# tail")
  assert_true(lexer.next_line())
  assert_eq(lexer.errors.map(e => e.span), [SourceSpan::new(1, 1, 1)])
  assert_eq(lexer.tokens.map(t => t.kind), [
    Word("#a"),
    Word(":B"),
    Bang,
    Word("c"),
    Word("a!b"),
    Quoted("!"),
  ])
  assert_true(lexer.next_line())
  assert_eq(lexer.errors, [])
  assert_eq(lexer.tokens.map(t => t.kind), [TableHeader("filter")])
  assert_false(lexer.next_line())
  assert_eq(lexer.newline, None)
  assert_eq(lexer.tokens, [])
}

///|
test "line cursors consume just one result at a time and own independent state" {
  for input in ["", " \t\r\n#🌐", "#a\n\r\n\t"] {
    assert_false(IptablesLexer::new(input).next_line())
  }
  let first = "  # header\r\n-A INPUT -j 🌐\n"
  let a = IptablesLexer::new(first + "COMMIT")
  let b = IptablesLexer::new(":\n*nat\r")
  assert_true(a.next_line())
  assert_eq(a.cursor, first.length())
  assert_true(b.next_line())
  assert_eq(a.tokens.map(t => t.kind), [
    Flag("-A"),
    Word("INPUT"),
    Flag("-j"),
    Word("🌐"),
  ])
  assert_true(a.next_line())
  assert_eq(a.tokens.map(t => t.kind), [Word("COMMIT")])
  assert_eq(a.newline, None)
  assert_eq(b.errors.map(e => e.span), [SourceSpan::new(1, 1, 1)])
  assert_true(b.next_line())
  assert_eq(b.tokens.map(t => t.kind), [TableHeader("nat")])
  assert_eq(b.newline, Some(SourceSpan::new(2, 5, 1)))
  assert_false(a.next_line())
  assert_false(b.next_line())
}
