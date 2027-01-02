///|
let range_request =
  #|{"src":"192.0.2.11/31","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[65533,65535]}

///|
test "compare-range uses one range file and at most one stream" {
  assert_true(
    parse_args(["compare-range", "--help"]) is Display(help) &&
    help.contains("maxTotalSteps") &&
    help.contains("inIface") &&
    help.contains("outIface") &&
    help.contains("ctstate") &&
    help.contains("RELATED") &&
    help.contains("INPUT") &&
    help.contains("OUTPUT") &&
    help.contains("FORWARD") &&
    help.contains("TCP or UDP") &&
    help.contains("IPv6") &&
    help.contains("--family") &&
    help.contains("--partition") &&
    help.contains("compact-json") &&
    help.contains("4 if different"),
  )
  assert_true(
    parse_args(["compare-range", "old", "new", "-", "--format", "json"])
    is CompareRange("old", "new", "-", false, mode, false) &&
    (
      (mode is Global && DefaultRangePartition == "global") ||
      (mode is Local && DefaultRangePartition == "local")
    ),
  )
  assert_true(
    parse_args(["compare-range", "old", "new", "q", "--family", "ipv4"])
    is CompareRange("old", "new", "q", false, _, false),
  )
  assert_true(
    parse_args(["compare-range", "old", "new", "q", "--family", "ipv6"])
    is CompareRange("old", "new", "q", true, _, false),
  )
  assert_true(
    parse_args([
      "compare-range", "old", "new", "q", "--family=ipv6", "--partition=local",
    ])
    is CompareRange("old", "new", "q", true, Local, false),
  )
  assert_true(
    parse_args(["compare-range", "old", "new", "q", "--partition", "global"])
    is CompareRange("old", "new", "q", false, Global, false),
  )
  assert_true(
    parse_args(["compare-range", "old", "new", "q", "--partition", "adaptive"])
    is CompareRange("old", "new", "q", false, Adaptive, false),
  )
  for
    args in [
      ["compare-range", "a", "b"],
      ["compare-range", "a", "b", "q", "extra"],
      ["compare-range", "-", "-", "q"],
      ["compare-range", "a", "-", "-"],
      ["compare-range", "-", "b", "-"],
      ["compare-range", "a", "b", "q", "--format", "sarif"],
      ["compare-range", "a", "b", "q", "--format=json", "--format=compact-json"],
      ["compare", "a", "b", "q", "--format=compact-json"],
      ["verify", "a", "q", "--format=compact-json"],
      ["compare-range", "a", "b", "q", "--left-table-index", "0"],
      ["compare-range", "a", "b", "q", "--family", "both"],
      ["compare-range", "a", "b", "q", "--family"],
      ["compare-range", "a", "b", "q", "--family=ipv4", "--family=ipv6"],
      ["compare-range", "a", "b", "q", "--partition"],
      ["compare-range", "a", "b", "q", "--partition=auto"],
      [
        "compare-range", "a", "b", "q", "--partition=global", "--partition=local",
      ],
      ["compare", "a", "b", "q", "--partition=local"],
      ["compare-range", "a", "b", "q", "--family", "ipv6", "--chain", "OUTPUT"],
      ["compare-range", "a", "b", "q", "--ctstate", "NEW"],
      ["compare-range", "a", "b", "q", "--fail-on", "error"],
    ] {
    assert_true((Some(parse_args(args)) catch { _ => None }) is None)
  }
}

///|
test "M16.2.2 compare-range binds both policies to IPv6 even with zero regions" {
  guard parse_args(["compare-range", "old", "new", "-", "--family=ipv6"])
    is CompareRange(left_path, right_path, "-", ipv6, _, false) else {
    fail("expected a range comparison")
  }
  let input =
    #|{"src":"::ffff:192.0.2.1","dst":"::1","proto":"udp","sport":42000,"dport":53,"maxRegions":0}
  let query = @verify.parse_comparison_query(input, ipv6~)
  let plain = b"*filter\n:INPUT DROP\nCOMMIT\n"
  let (text, status) = evaluate_range_comparison(
    query,
    plain,
    plain,
    left_path~,
    right_path~,
  )
  assert_eq(status, 3)
  assert_true(
    @json.parse(text)
    is {
      "model": { "family": "ipv6", "proto": "udp", .. },
      "verdict": "UNKNOWN",
      "cells": [{ "reason": { "kind": "regionLimit", .. }, .. }],
      ..
    },
  )
  let wrong = b"*filter\n:INPUT DROP\n-A INPUT -s 192.0.2.1 -j ACCEPT\nCOMMIT\n"
  let (text, status) = evaluate_range_comparison(
    query,
    plain,
    wrong,
    left_path~,
    right_path~,
  )
  assert_eq(status, 2)
  assert_true(
    @json.parse(text)
    is {
      "diagnostics": [
        { "side": "right", "code": "PARSE005", "span": { "line": 3, .. }, .. },
      ],
      ..
    },
  )
}

///|
test "M16.4.4 opt-in local grid reaches a difference outside the global prefix" {
  let input =
    #|{"src":"192.0.2.0/29","dst":"198.51.100.0/29","proto":"tcp","sport":[0,7],"dport":[0,7]}
  let query = @verify.parse_comparison_query(input)
  let policy =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -s 192.0.2.1 -d 198.51.100.1 -p tcp --sport 1 --dport 1 -j ACCEPT
    #|-A INPUT -s 192.0.2.4 -d 198.51.100.4 -p tcp --sport 4 --dport 4 -j ACCEPT
    #|COMMIT
  let left = @utf8.encode(policy)
  let right = @utf8.encode(policy.replace(old="4 -j ACCEPT", new="4 -j DROP"))
  for (name, expected) in [("global", 3), ("local", 4)] {
    guard parse_args(["compare-range", "a", "b", "q", "--partition", name])
      is CompareRange(_, _, _, false, partition, false) else {
      fail("expected a partition mode")
    }
    let (text, status) = evaluate_range_comparison(
      query,
      left,
      right,
      left_path="a",
      right_path="b",
      partition~,
    )
    assert_eq(status, expected)
    let report = @json.parse(text)
    if name == "local" {
      assert_true(
        report
        is {
          "verdict": "DIFFERENT",
          "firstDifference": 12,
          "budget": { "regionsUsed": 17, "stepsUsed": 96, .. },
          ..
        },
      )
    } else {
      assert_true(
        report
        is {
          "verdict": "UNKNOWN",
          "firstDifference": Null,
          "budget": { "regionsUsed": 256, "stepsUsed": 1532, .. },
          ..
        },
      )
    }
  }
}

///|
test "Compact #25 only uses indexed traces by explicit request" {
  assert_true(
    parse_args([
      "compare-range", "a", "b", "q", "--partition=global", "--format=compact-json",
    ])
    is CompareRange("a", "b", "q", false, Global, true),
  )
  assert_true(
    parse_args([
      "compare-range", "a", "b", "q", "--partition=local", "--family=ipv6", "--format",
      "compact-json",
    ])
    is CompareRange("a", "b", "q", true, Local, true),
  )
}

///|
test "compare-range reserves the final LF for each exit including policy errors" {
  let allow = b"*filter\n:INPUT ACCEPT\nCOMMIT\n"
  let deny = b"*filter\n:INPUT DROP\nCOMMIT\n"
  let unknown = b"*filter\n:INPUT DROP\n-A INPUT -j REJECT\nCOMMIT\n"
  let query = @verify.parse_comparison_query(range_request)
  for (right, status) in [(allow, 0), (deny, 4), (unknown, 3), (b"\xff", 2)] {
    for compact in [false, true] {
      fn render(limit : Int32) -> (String, Int32) raise CliError {
        evaluate_range_comparison(
          query,
          allow,
          right,
          left_path="old #",
          right_path="-",
          compact~,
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
      assert_eq(
        json
        is { "format": "fwcheck-range-steps-v1", "stepTables": Object(_), .. },
        compact && status != 2,
      )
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
