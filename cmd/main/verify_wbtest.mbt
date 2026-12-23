///|
test "verify help describes the two inputs and expected verdicts" {
  assert_true(
    parse_args(["verify", "--help"]) is Display(text) &&
    text.contains("REQUIREMENTS") &&
    text.contains("NO_ACCEPT") &&
    text.contains("--table-index"),
  )
}

///|
test "range verification requires an explicit mode" {
  assert_true(
    parse_args(["verify", "--help"]) is Display(text) &&
    text.contains("--mode") &&
    text.contains("ranges"),
  )
  for mode in ["packets", "ranges"] {
    assert_true(parse_args(["verify", "a", "-", "--mode", mode]) is Verify(_))
  }
  for
    args in [
      ["verify", "a", "-", "--mode", "range"],
      ["verify", "a", "-", "--mode", "packets", "--mode", "ranges"],
      ["compare", "a", "b", "-", "--mode", "ranges"],
    ] {
    assert_true((Some(parse_args(args)) catch { _ => None }) is None)
  }
}

///|
test "range requests preserve a violation on the final port and reject item 17" {
  guard parse_args(["verify", "f", "-", "--mode", "ranges"]) is Verify(opts) else {
    fail("expected verify")
  }
  let item =
    #|{"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[22,23],"expect":"DROP"}
  let input = "[\{item}]"
  guard parse_args(["verify", "f", "-", "--mode", "packets"]) is Verify(packets) else {
    fail("expected verify")
  }
  assert_true(
    (Some(parse_verification(packets, input)) catch { _ => None }) is None,
  )
  let full = item + ("," + item).repeat(15)
  assert_true(
    (parse_verification(opts, "[\{full}]") catch {
      Invalid(_) => fail("rejected 16 valid ranges")
      err => raise err
    })
    is Ranges(items) &&
    items.length() == 16,
  )
  assert_true(
    (Some(parse_verification(opts, "[\{full},\{item}]")) catch { _ => None })
    is None,
  )
  let rules = "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 23 -j ACCEPT\nCOMMIT"
  let batch = parse_verification(opts, input)
  let (report, code) = evaluate_verification(opts, rules, batch)
  assert_eq(code, 4)
  assert_true(
    @json.parse(report)
    is {
      "checks": [
        {
          "status": "VIOLATED",
          "counterexample": 1,
          "regions": [
            {
              "dport": [22, 22],
              "actual": "DROP",
              "trace": {
                "steps": [
                  { "event": { "kind": "skipped", .. }, .. },
                  { "event": { "kind": "endOfChain", .. }, .. },
                ],
                ..
              },
              ..
            },
            { "dport": [23, 23], "actual": "ACCEPT", .. },
          ],
          ..
        },
      ],
      ..
    },
  )
  assert_eq(
    evaluate_verification(opts, "*filter\n:INPUT DROP\nCOMMIT", batch).1,
    0,
  )
  assert_eq(evaluate_verification(opts, "*filter\nCOMMIT", batch).1, 3)
}

///|
test "range verification uses FORWARD in the selected filter and keeps errors in nat" {
  guard parse_args([
      "verify", "f", "-", "--mode", "ranges", "--table-index", "1",
    ])
    is Verify(opts) else {
    fail("expected verify")
  }
  let input =
    #|[{"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"icmp","chain":"FORWARD","inIface":"eth0","outIface":"br0","expect":"DROP"}]
  let batch = parse_verification(opts, input)
  let nat = "*nat\n:INPUT DROP\n"
  let rest = "COMMIT\n*filter\n:INPUT DROP\n:FORWARD ACCEPT\nCOMMIT"
  let (report, code) = evaluate_verification(opts, nat + rest, batch)
  assert_eq(code, 4)
  assert_true(
    @json.parse(report)
    is {
      "tableIndex": 1,
      "checks": [
        {
          "context": { "chain": "FORWARD", .. },
          "status": "VIOLATED",
          "counterexample": 0,
          "regions": [
            {
              "actual": "ACCEPT",
              "trace": {
                "entryChain": "FORWARD",
                "packet": { "inIface": "eth0", "outIface": "br0", .. },
                ..
              },
              ..
            },
          ],
          ..
        },
      ],
      ..
    },
  )
  let wrong = { ..opts, table_index: Some(0), }
  assert_true(
    (Some(evaluate_verification(wrong, nat + rest, batch)) catch {
      Invalid(_) => None
      err => raise err
    })
    is None,
  )
  let broken = nat + "-A INPUT -p tcp --dport BAD -j DROP\n" + rest
  let (text, status) = evaluate_verification(opts, broken, batch)
  assert_eq(status, 2)
  assert_true(
    @json.parse(text)
    is { "parseDiagnostics": [{ "span": { "line": 3, .. }, .. }], .. },
  )
}

///|
test "verify reports all 256 packets and rejects item 257" {
  guard parse_args(["verify", "f", "-"]) is Verify(opts) else {
    fail("expected verify")
  }
  let item =
    #|{"src":"192.0.2.1","dst":"198.51.100.20","proto":"icmp","expect":"DROP"}
  let full = item + ("," + item).repeat(255)
  let batch = parse_verification(opts, "[\{full}]") catch {
    Invalid(_) => fail("rejected 256 valid packets")
    err => raise err
  }
  let (text, code) = evaluate_verification(
    opts, "*filter\n:INPUT DROP\nCOMMIT", batch,
  )
  assert_eq(code, 0)
  assert_true(
    @json.parse(text)
    is { "summary": { "satisfied": 256, .. }, "checks": Array(items), .. } &&
    items.length() == 256,
  )
  assert_true(
    (Some(parse_verification(opts, "[\{full},\{item}]")) catch {
      Invalid(_) => None
      err => raise err
    })
    is None,
  )
}

///|
test "verify accepts 50000 concrete steps and rejects the 50001st step" {
  guard parse_args(["verify", "f", "-"]) is Verify(opts) else {
    fail("expected verify")
  }
  // INPUT visits 199 rules and the chain end. FORWARD takes just one step.
  let rules = "*filter\n:INPUT DROP\n:FORWARD DROP\n" +
    "-A INPUT -j LOG\n".repeat(199) +
    "COMMIT"
  let query = { ..sample_queries()[0], max_steps: 100000, }
  let item : @verify.Requirement = { query, expected: Exact(Drop), }
  let items = Array::make(250, item)
  let (_, code) = evaluate_verification(opts, rules, Concrete(items)) catch {
    Invalid(message) => fail("rejected 50000 steps: \{message}")
    err => raise err
  }
  assert_eq(code, 0)
  items.push({ ..item, query: { ..query, chain: "FORWARD", }, })
  let error = try {
    ignore(evaluate_verification(opts, rules, Concrete(items)))
    ""
  } catch {
    Invalid(message) => message
    err => raise err
  }
  assert_true(error.contains("50000 total steps"))
}

///|
test "verify accepts one stream, JSON only and a filter table index" {
  for zeros in ["00", "0".repeat(25)] {
    assert_true(
      parse_args(["verify", "-", "q", "--table-index", zeros])
      is Verify({ table_index: Some(0), .. }),
    )
  }
  assert_true(
    parse_args(["verify", "-", "q", "--table-index", "0010"])
    is Verify({ table_index: Some(10), .. }),
  )
  assert_true(
    parse_args(["verify", "a", "-"])
    is Verify(
      {
        file: "a",
        requirements: "-",
        ranges: false,
        ipv6: false,
        table_index: None,
        fail_on: None,
      },
    ),
  )
  assert_true(
    parse_args([
      "verify", "-", "q", "--family", "ipv6", "--format", "json", "--fail-on", "warning",
      "--table-index", "0",
    ])
    is Verify(
      {
        file: "-",
        requirements: "q",
        ranges: false,
        ipv6: true,
        table_index: Some(0),
        fail_on: Some(Warning),
      },
    ),
  )
  for
    args in [
      ["verify", "rules"],
      ["verify", "rules", "-", "extra"],
      ["verify", "-", "-"],
      ["verify", "rules", "-", "--format", "text"],
      ["verify", "rules", "-", "--format", "sarif"],
      ["verify", "rules", "-", "--table-index", "-1"],
      ["verify", "rules", "-", "--table-index", "0x1"],
      ["verify", "rules", "-", "--table-index", "2147483648"],
      ["verify", "rules", "-", "--left-table-index", "0"],
      ["verify", "rules", "-", "--chain", "INPUT"],
      ["compare", "a", "b", "-", "--table-index", "1"],
      ["trace", "-", "--table-index", "0", ..tcp_args[2:]],
      ["analyze", "-", "--table-index", "0"],
    ] {
    assert_true((Some(parse_args(args)) catch { _ => None }) is None)
  }
}

///|
test "verify keeps duplicate probes in order and counts the final LF" {
  guard parse_args(["verify", "rules #1", "-", "--table-index", "1"])
    is Verify(opts) else {
    fail("expected verify")
  }
  let input =
    #|[{"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22,"expect":"NO_ACCEPT"},
    #| {"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22,"expect":"DROP"}]
  let batch = parse_verification(opts, input)
  let rules =
    #|*mangle
    #|:INPUT ACCEPT
    #|COMMIT
    #|*filter
    #|:INPUT DROP
    #|:月 -
    #|-A INPUT -j 月
    #|-A 月 -j REJECT
    #|COMMIT
  let (text, code) = evaluate_verification(opts, rules, batch)
  assert_eq(code, 4)
  assert_true(
    @json.parse(text, reject_duplicate_keys=true)
    is {
      "sourceUri": "rules%20%231",
      "tableIndex": 1,
      "summary": { "satisfied": 1, "violated": 1, "undecided": 0, .. },
      "checks": [
        { "index": 0, "expect": "NO_ACCEPT", "actual": "REJECT", .. },
        { "index": 1, "expect": "DROP", "actual": "REJECT", .. },
      ],
      ..
    },
  )
  let bytes = @utf8.encode(text).length()
  assert_true(bytes > text.length())
  assert_eq(
    evaluate_verification(opts, rules, batch, max_output_bytes=bytes + 1).0,
    text,
  )
  assert_true(
    (Some(evaluate_verification(opts, rules, batch, max_output_bytes=bytes)) catch {
      _ => None
    })
    is None,
  )
  for bad_index in [0, 2] {
    let bad = { ..opts, table_index: Some(bad_index), }
    assert_true(
      (Some(evaluate_verification(bad, rules, batch)) catch { _ => None })
      is None,
    )
  }
}

///|
test "verify prioritizes parse errors, violations, unknowns and thresholds" {
  guard parse_args(["verify", "-", "q", "--fail-on", "warning"]) is Verify(opts) else {
    fail("expected verify")
  }
  let query = sample_queries()[0]
  let good : @verify.Requirement = { query, expected: Exact(Accept), }
  let bad = { ..good, expected: NoAccept, }
  let unknown = { ..good, query: { ..query, chain: "FORWARD", }, }
  let warning = "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"
  assert_eq(evaluate_verification(opts, warning, Concrete([good])).1, 1)
  assert_eq(
    evaluate_verification({ ..opts, fail_on: None, }, warning, Concrete([good])).1,
    0,
  )
  assert_eq(
    evaluate_verification(opts, warning, Concrete([good, unknown])).1,
    3,
  )
  assert_eq(evaluate_verification(opts, warning, Concrete([unknown, bad])).1, 4)
  let (text, status) = evaluate_verification(
    opts,
    warning + "*nat\n:OUTPUT DROP\n",
    Concrete([unknown, bad]),
  )
  assert_eq(status, 2)
  assert_true(
    @json.parse(text)
    is {
      "sourceUri": "stdin.iptables",
      "parseDiagnostics": [_, ..],
      "summary": { "violated": 1, "undecided": 1, .. },
      ..
    },
  )
  assert_eq(
    evaluate_verification(opts, "*filter\nCOMMIT", Concrete([good])).1,
    3,
  )
}
