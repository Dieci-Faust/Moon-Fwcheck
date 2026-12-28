///|
test "compare requires three inputs and at most one stream" {
  assert_true(
    parse_args(["compare", "--help"]) is Display(text) &&
    text.contains("PACKETS"),
  )
  assert_true(
    parse_args([
      "compare", "old", "-", "queries", "--family", "ipv6", "--format", "sarif",
    ])
    is Compare(
      {
        left: "old",
        right: "-",
        packets: "queries",
        ipv6: true,
        format: Sarif,
        ..
      },
    ),
  )
  for
    args in [
      ["compare", "old", "new"],
      ["compare", "old", "new", "queries", "extra"],
      ["compare", "-", "-", "queries"],
      ["compare", "old", "-", "-"],
      ["compare", "-", "new", "-"],
      ["compare", "old", "new", "-", "--format", "text"],
      ["compare", "old", "new", "-", "--chain", "OUTPUT"],
      ["compare", "old", "new", "-", "--left-table-index", "-1"],
      ["compare", "old", "new", "-", "--right-table-index", "2147483648"],
      ["compare", "old", "new", "-", "--left-table-index", "0x1"],
    ] {
    assert_true((Some(parse_args(args)) catch { _ => None }) is None)
  }
}

///|
async test "JSON input streams count the BOM toward the byte limit" {
  let full = @utf8.encode("\u{feff}[]" + " ".repeat(1024 * 1024 - 5))
  for
    (kind, label) in [
      (Packets, "packet list"),
      (Requirements, "requirement list"),
      (PathQuery, "path query"),
      (ComparisonRange, "comparison range"),
    ] {
    let ok = @io.MemoryReader() <| writer => { writer.write(full) }
    defer ok.close()
    assert_true(read_input(ok, kind).has_prefix("[]"))
    let over = @io.MemoryReader() <| writer => {
      writer.write(full)
      writer.write(b" ")
    }
    defer over.close()
    let result = read_input(over, kind) catch {
      Invalid(message) => message
      error => raise error
    }
    assert_eq(result, "\{label} exceeds 1 MiB")
  }
}

///|
fn sample_queries() -> Array[@compare.Query] raise {
  let packets =
    #|[{"src":"192.0.2.1","dst":"198.51.100.1","proto":"tcp","sport":42000,"dport":22}]
  @compare.parse_queries(packets, false, max_packets=256)
}

///|
test "compare byte limit includes the final stdout newline" {
  let rules = ":INPUT DROP\n:月 -\n-A INPUT -j 月\n-A 月 -j ACCEPT"
  let queries = sample_queries()
  for format in ["json", "sarif"] {
    guard parse_args(["compare", "a", "b", "-", "--format", format])
      is Compare(opts) else {
      fail("expected compare")
    }
    let (text, _) = evaluate_comparison(opts, rules, rules, queries)
    let bytes = @utf8.encode(text).length()
    assert_true(bytes > text.length())
    assert_eq(
      evaluate_comparison(
        opts,
        rules,
        rules,
        queries,
        max_output_bytes=bytes + 1,
      ).0,
      text,
    )
    assert_true(
      (Some(
        evaluate_comparison(opts, rules, rules, queries, max_output_bytes=bytes),
      ) catch {
        _ => None
      })
      is None,
    )
  }
}

///|
test "compare keeps filter indexes and file URIs on the correct sides" {
  guard parse_args([
      "compare", "old #.v4", "-", "packets", "--left-table-index", "1", "--right-table-index",
      "0",
    ])
    is Compare(opts) else {
    fail("expected compare")
  }
  let left = "*mangle\n:INPUT DROP\nCOMMIT\n*filter\n:INPUT ACCEPT\nCOMMIT"
  let right = "*filter\n:INPUT DROP\nCOMMIT"
  let queries = sample_queries()
  let (text, code) = evaluate_comparison(opts, left, right, queries)
  assert_eq(code, 0)
  assert_true(
    @json.parse(text, reject_duplicate_keys=true)
    is {
      "left": { "sourceUri": "old%20%23.v4", "tableIndex": 1, .. },
      "right": { "sourceUri": "stdin.iptables", "tableIndex": 0, .. },
      "packets": [
        {
          "classification": "verdictChanged",
          "left": { "outcome": { "verdict": "ACCEPT", .. }, .. },
          "right": { "outcome": { "verdict": "DROP", .. }, .. },
          ..
        },
      ],
      ..
    },
  )
  for
    bad in [{ ..opts, left_index: Some(0), }, { ..opts, right_index: Some(1), }] {
    assert_true(
      (Some(evaluate_comparison(bad, left, right, queries)) catch { _ => None })
      is None,
    )
  }
}

///|
test "compare preserves both outcomes and applies status precedence across files" {
  guard parse_args(["compare", "old", "new", "-", "--fail-on", "warning"])
    is Compare(opts) else {
    fail("expected compare")
  }
  let queries = sample_queries()
  let clean = "*filter\n:INPUT DROP\nCOMMIT"
  let warning = "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT"
  let incomplete = "*filter\n:INPUT DROP"
  let missing = "*mangle\n:INPUT DROP\nCOMMIT"
  assert_eq(evaluate_comparison(opts, clean, clean, queries).1, 0)
  for
    (other, status) in [
      (clean, 1),
      ("*filter\nCOMMIT", 3),
      (missing, 3),
      (incomplete, 2),
    ] {
    assert_eq(evaluate_comparison(opts, warning, other, queries).1, status)
    assert_eq(evaluate_comparison(opts, other, warning, queries).1, status)
  }
  let (text, code) = evaluate_comparison(opts, missing, incomplete, queries)
  assert_eq(code, 2)
  assert_true(
    @json.parse(text)
    is {
      "left": { "tableIndex": Null, .. },
      "right": { "tableIndex": 0, .. },
      "packets": [
        {
          "classification": "undecided",
          "left": { "outcome": { "kind": "missingTable", .. }, .. },
          "right": { "outcome": { "reason": "missingCommit", .. }, .. },
          ..
        },
      ],
      ..
    },
  )
  for invalid in ["# no policy", ":INPUT DROP\n-A INPUT -j " + "x".repeat(129)] {
    assert_true(
      (Some(evaluate_comparison(opts, clean, invalid, queries)) catch {
        _ => None
      })
      is None,
    )
    assert_true(
      (Some(evaluate_comparison(opts, invalid, clean, queries)) catch {
        _ => None
      })
      is None,
    )
  }
}
