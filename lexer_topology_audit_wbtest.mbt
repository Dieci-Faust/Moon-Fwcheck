///|
let audit_separators : Array[String] = [" ", "\t"]

///|
/// Every separator occupies one column, so a policy must parse to the same
/// spans and diagnostics as its space-separated form.
fn respace(input : String, separator : String) -> String {
  input.split("~").map(part => part.to_owned()).collect().join(separator)
}

///|
test "all inline separators advance one column on LF and CRLF lines" {
  for separator in audit_separators {
    let res = lex_iptables(
      respace(
        "~*filter~\r\n:INPUT~DROP~[0:0]\r\n-A~INPUT~~-j~ACCEPT\n~# note~*\nCOMMIT",
        separator,
      ),
    )
    assert_eq(res.errors, [])
    assert_eq(
      res.tokens.map(t => (t.kind, t.span.line, t.span.col, t.span.len)),
      [
        (TableHeader("filter"), 1, 2, 7),
        (Newline, 1, 10, 1),
        (ChainDecl("INPUT"), 2, 1, 6),
        (Word("DROP"), 2, 8, 4),
        (Counter("0:0"), 2, 13, 5),
        (Newline, 2, 18, 1),
        (Flag("-A"), 3, 1, 2),
        (Word("INPUT"), 3, 4, 5),
        (Flag("-j"), 3, 11, 2),
        (Word("ACCEPT"), 3, 14, 6),
        (Newline, 3, 20, 1),
        (Word("COMMIT"), 5, 1, 6),
      ],
    )
  }
}

///|
test "vertical tab and form feed stay literal in unquoted and quoted arguments" {
  for c in ["\u{000B}", "\u{000C}"] {
    let word = "ok\{c}-s\{c}10.0.0.1"
    let tokens = lex_iptables("--comment \{word} -j DROP").tokens
    assert_eq(tokens.map(t => t.kind), [
      Flag("--comment"),
      Word(word),
      Flag("-j"),
      Word("DROP"),
    ])
    assert_eq(tokens[1].span, SourceSpan::new(1, 11, 14))
    assert_eq(tokens[2].span.col, 26)
  }
  let res = lex_iptables(
    "-m \"a\u{000B}b\u{000C}c\" -j\r\n\"open\u{000B}\u{000C}\r\nCOMMIT\n",
  )
  assert_eq(
    res.tokens.map(t => (t.kind, t.span.line, t.span.col, t.span.len)),
    [
      (Flag("-m"), 1, 1, 2),
      (Quoted("a\u{000B}b\u{000C}c"), 1, 4, 7),
      (Flag("-j"), 1, 12, 2),
      (Newline, 1, 14, 1),
      (Newline, 2, 8, 1),
      (Word("COMMIT"), 3, 1, 6),
      (Newline, 3, 7, 1),
    ],
  )
  assert_eq(res.errors, [
    {
      message: "unterminated quoted string",
      span: { line: 2, col: 1, len: 7, },
    },
  ])
}

///|
test "quoted escapes consume one character and preserve the original span" {
  let src =
    #|-i "et\h0" -o "et\\h0" -m "a\"b" et\h0 "\月\🌙"
  let result = lex_iptables(src)
  assert_eq(result.errors, [])
  assert_eq(result.tokens.map(t => t.kind), [
    Flag("-i"),
    Quoted("eth0"),
    Flag("-o"),
    Quoted("et\\h0"),
    Flag("-m"),
    Quoted("a\"b"),
    Word("et\\h0"),
    Quoted("月🌙"),
  ])
  assert_eq(result.tokens[1].span, SourceSpan::new(1, 4, 7))
  assert_eq(result.tokens[2].span.col, 12)
  for eol in ["\r\n", "\n", "\r"] {
    let broken = lex_iptables("\"bad\\" + eol + "COMMIT")
    assert_eq(broken.errors.length(), 1)
    assert_eq(broken.errors[0].span, SourceSpan::new(1, 1, 5))
    assert_true(
      broken.tokens.last()
      is Some({ kind: Word("COMMIT"), span: { line: 2, .. }, }),
    )
  }
}

///|
test "each word boundary makes progress and leaves the next line intact" {
  // Cover every character is_word_stop recognizes, plus the line-start markers.
  for
    stop in [
      " ", "\t", "\u{000B}", "\u{000C}", "\r", "\n", "\r\n", "\"", "[", "]", "!",
      "*", ":", "#", "-",
    ] {
    for
      prefix in ["", "*", ":", "*filter", ":INPUT", "-A", "word", "!", "[0:0]"] {
      let input = prefix + stop + stop + "tail\nCOMMIT"
      let res = lex_iptables(input)
      // No token or error may be empty. Otherwise the cursor did not move.
      assert_true(res.tokens.all(t => t.span.len > 0))
      assert_true(res.errors.all(e => e.span.len > 0))
      assert_true(
        res.tokens.length() + res.errors.length() <= input.char_length(),
      )
      let last = res.tokens[res.tokens.length() - 1]
      assert_eq(last.kind, Word("COMMIT"))
      assert_eq(last.span.col, 1)
      let lines = if stop is ("\r" | "\n" | "\r\n") { 4 } else { 2 }
      assert_eq(last.span.line, lines)
    }
  }
}

///|
test "separator choice changes neither the policy nor error recovery" {
  let rules = "*filter~\r\n:INPUT~DROP~[0:0]\r\n:C~-~[0:0]\r\n~-A~INPUT~-j~C\r\n-A~C~-p~tcp~--dport~bad~-j~ACCEPT\r\n-A~C~-p~tcp~--dport~22~-j~ACCEPT~\r\nCOMMIT~\r\n"
  let expected = parse_iptables_v4(respace(rules, " "))
  assert_eq(expected.diagnostics.map(d => (d.code, d.span.line)), [
    ("PARSE006", 5),
  ])
  let table = expected.policy.tables[0]
  assert_eq(table.chains.map(c => (c.name, c.rules.length())), [
    ("INPUT", 1),
    ("C", 1),
  ])
  assert_eq(table.chains[1].rules[0].line, 6)
  for separator in audit_separators {
    assert_true(parse_iptables_v4(respace(rules, separator)) == expected)
  }
  // An empty header or chain name is rejected at its marker, then skipped.
  for separator in audit_separators {
    let res = parse_iptables_v4(
      respace("*~filter\n:~DROP\n*filter\n:INPUT~DROP\nCOMMIT\n", separator),
    )
    assert_eq(
      res.diagnostics
      .filter(d => d.code == "PARSE001")
      .map(d => (d.message, d.span.line, d.span.col, d.span.len)),
      [
        ("empty table name after '*'", 1, 1, 1),
        ("empty chain name after ':'", 2, 1, 1),
      ],
    )
    assert_eq(res.policy.tables.map(t => (t.name, t.chains.length())), [
      ("filter", 1),
    ])
  }
}

///|
/// Formats the cycle that closes from the last name back to `target`.
fn audit_cycle_path(names : Array[String], target : Int32) -> String {
  let span = SourceSpan::new(1, 1, 1)
  let chains : Array[Chain] = []
  let stack : Array[(Int32, Int32)] = []
  for i in 0..<names.length() {
    chains.push({
      name: names[i],
      is_ipv6: false,
      default_policy: ChainPolicy::None,
      span,
      rules: [],
    })
    stack.push((i, 0))
  }
  let table : Table = {
    name: "filter",
    is_ipv6: false,
    span,
    chains,
    committed: true,
    has_parse_errors: false,
  }
  format_cycle_path(table, stack, target)
}

///|
fn padded_name(prefix : String, length : Int32) -> String {
  prefix + "x".repeat(length - prefix.length())
}

///|
test "cycle paths use the character limit exactly" {
  let a = padded_name("A", 300)
  let b = padded_name("B", 416)
  // 2 * 300 + 416 + two arrows. The whole path fits without an ellipsis.
  let complete = audit_cycle_path([a, b], 0)
  assert_eq(complete.char_length(), 1024)
  assert_eq(complete, "\{a} -> \{b} -> \{a}")
  // One more character shortens B, never the endpoint.
  let over = audit_cycle_path([a, b + "y"], 0)
  assert_eq(over.char_length(), 1024)
  assert_true(over.has_prefix(a + " -> Bx"))
  assert_true(over.contains("..."))
  assert_true(over.has_suffix("xy -> " + a))
  // With several hops, reaching the limit must not drop a name that fits.
  let c = padded_name("C", 200)
  let d = padded_name("D", 212)
  let three = audit_cycle_path([a, c, d], 0)
  assert_eq(three.char_length(), 1024)
  assert_eq(three, "\{a} -> \{c} -> \{d} -> \{a}")
  // The same applies to the names kept after an ellipsis.
  let e = padded_name("E", 205)
  let shortened = audit_cycle_path([a, padded_name("B", 500), c, e], 0)
  assert_eq(shortened.char_length(), 1024)
  assert_eq(shortened, "\{a} -> ... -> \{c} -> \{e} -> \{a}")
}

///|
test "twelve 100-character chains keep a bounded path with both endpoints" {
  let names : Array[String] = []
  for i in 0..<12 {
    names.push(padded_name("C\{i}_", 100))
  }
  let expected = names[0] +
    " -> ... -> " +
    names[5:].to_owned().join(" -> ") +
    " -> " +
    names[0]
  assert_eq(expected.char_length(), 939)
  assert_eq(audit_cycle_path(names, 0), expected)
  let sb = StringBuilder::StringBuilder()
  sb.write_string("*filter\n:INPUT DROP [0:0]\n")
  for name in names {
    sb.write_string(":\{name} - [0:0]\n")
  }
  sb.write_string("-A INPUT -j \{names[0]}\n")
  for i in 0..<12 {
    sb.write_string("-A \{names[i]} -j \{names[(i + 1) % 12]}\n")
  }
  sb.write_string("COMMIT\n")
  let parsed = parse_iptables_v4(sb.to_string())
  assert_eq(parsed.diagnostics, [])
  let cycles = analyze_topology(parsed.policy).filter(d => d.code == "FW004")
  assert_eq(cycles.map(d => (d.chain, d.message)), [
    (names[11], "chain jump cycle detected: " + expected),
  ])
}

///|
test "oversized Unicode endpoints are shortened between whole characters" {
  let target = "首" + "😀".repeat(2000) + "尾"
  let source = "始" + "🧱".repeat(2000) + "终"
  for
    (names, separator) in [
      ([target], " -> "),
      ([target, source], " -> "),
      ([target, "M", source], " -> ... -> "),
      ([target, "S"], " -> S -> "),
    ] {
    let path = audit_cycle_path(names, 0)
    let length = path.char_length()
    assert_true(length <= 1024 && length >= 1023)
    assert_true(path.has_prefix("首😀"))
    assert_true(path.has_suffix("😀尾"))
    assert_true(path.contains("😀...😀"))
    assert_true(path.contains("😀尾" + separator))
    assert_true(path.contains(" -> 首😀"))
    if names[names.length() - 1] == source {
      assert_true(path.contains(separator + "始🧱"))
      assert_true(path.contains("🧱...🧱"))
      assert_true(path.contains("🧱终 -> 首"))
    }
    // A split surrogate pair would appear as some other character.
    assert_true(
      path.iter().all(c => "首尾始终😀🧱MS.-> ".contains_char(c)),
    )
  }
}

///|
test "self-loops name the same chain twice at any depth" {
  assert_eq(audit_cycle_path(["A"], 0), "A -> A")
  assert_eq(audit_cycle_path(["INPUT", "B", "A"], 2), "A -> A")
  let fits = padded_name("A", 510)
  assert_eq(audit_cycle_path([fits], 0), "\{fits} -> \{fits}")
  let path = audit_cycle_path(["INPUT", fits + "z"], 1)
  let ends = path.split(" -> ").map(part => part.to_owned()).collect()
  assert_eq(path.char_length(), 1024)
  assert_eq(ends.length(), 2)
  assert_eq(ends[0], ends[1])
  assert_true(ends[0].has_prefix("Ax"))
  assert_true(ends[0].contains("x...x"))
  assert_true(ends[0].has_suffix("xz"))
}
