///|
let range_request =
  #|{"src":"192.0.2.11/31","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[65533,65535]}

///|
test "compare-range uses one range file and at most one stream" {
  assert_true(
    parse_args(["compare-range", "--help"]) is Display(help) &&
    help.contains("maxTotalSteps") &&
    help.contains("inIface") &&
    help.contains("IPv4 TCP or UDP") &&
    help.contains("4 if different"),
  )
  assert_true(
    parse_args(["compare-range", "old", "new", "-", "--format", "json"])
    is CompareRange("old", "new", "-"),
  )
  for
    args in [
      ["compare-range", "a", "b"],
      ["compare-range", "a", "b", "q", "extra"],
      ["compare-range", "-", "-", "q"],
      ["compare-range", "a", "-", "-"],
      ["compare-range", "-", "b", "-"],
      ["compare-range", "a", "b", "q", "--format", "sarif"],
      ["compare-range", "a", "b", "q", "--left-table-index", "0"],
      ["compare-range", "a", "b", "q", "--family", "ipv6"],
      ["compare-range", "a", "b", "q", "--fail-on", "error"],
    ] {
    assert_true((Some(parse_args(args)) catch { _ => None }) is None)
  }
}

///|
test "compare-range reserves the final LF for each exit including policy errors" {
  let allow = b"*filter\n:INPUT ACCEPT\nCOMMIT\n"
  let deny = b"*filter\n:INPUT DROP\nCOMMIT\n"
  let unknown = b"*filter\n:INPUT DROP\n-A INPUT -j REJECT\nCOMMIT\n"
  let query = @verify.parse_comparison_query(range_request)
  for (right, status) in [(allow, 0), (deny, 4), (unknown, 3), (b"\xff", 2)] {
    fn render(limit : Int32) -> (String, Int32) raise CliError {
      evaluate_range_comparison(
        query,
        allow,
        right,
        left_path="old #",
        right_path="-",
        max_output_bytes=limit,
      )
    }
    let (text, actual) = render(100000)
    assert_eq(actual, status)
    let n = @utf8.encode(text).length()
    assert_eq(render(n + 1), (text, status))
    let rejected = try {
      ignore(render(n))
      false
    } catch {
      Invalid(msg) => msg.contains("report too large")
      Usage(_) => false
    }
    assert_true(rejected)
    let json = @json.parse(text, reject_duplicate_keys=true)
    if status == 2 {
      assert_true(
        json
        is {
          "diagnostics": [
            {
              "side": "right",
              "code": "encoding",
              "sourceUri": "stdin.iptables",
              ..
            },
          ],
          ..
        },
      )
    } else {
      assert_true(
        json is { "leftUri": "old%20%23", "rightUri": "stdin.iptables", .. },
      )
    }
  }
}

///|
async test "compare-range cannot return a successful write to a closed pipe" {
  let policy = b"*filter\n:INPUT DROP\nCOMMIT\n"
  let (text, status) = evaluate_range_comparison(
    @verify.parse_comparison_query(range_request),
    policy,
    policy,
    left_path="a",
    right_path="b",
  )
  assert_eq(status, 0)
  let (reader, writer) = @io.memory_pipe()
  reader.close()
  defer writer.close()
  let rejected = try {
    write_output(@io.Utf8Writer(writer), text)
    false
  } catch {
    @io.WriterError::TransportError(@io.PipeClosed, ..) => true
    err => raise err
  }
  assert_true(rejected)
}

///|
async test "compare-range keeps both errors and stops reading after the size limit" {
  let limit = 4 * 1024 * 1024
  let data = @io.MemoryReader() <| writer => {
    writer.write(@utf8.encode(" ".repeat(limit)))
    writer.write(b"excess")
  }
  defer data.close()
  let raw = read_bounded(data, limit)
  assert_eq(raw.length(), limit + 1)
  let (text, status) = evaluate_range_comparison(
    @verify.parse_comparison_query(range_request),
    raw,
    b"\xff",
    left_path="bad",
    right_path="bad",
  )
  assert_eq(status, 2)
  assert_true(
    @json.parse(text)
    is {
      "diagnostics": [
        { "side": "left", "code": "size", .. },
        { "side": "right", "code": "encoding", .. },
      ],
      ..
    },
  )
}
