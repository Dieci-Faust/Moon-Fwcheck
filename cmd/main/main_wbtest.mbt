///|
fn options(args : ArrayView[String]) -> Options raise {
  guard parse_args(args) is Run(opts) else { fail("expected a command") }
  opts
}

///|
let tcp_args : Array[String] = [
  "trace", "-", "--src", "192.0.2.2", "--dst", "198.51.100.3", "--proto", "tcp",
  "--sport", "65535", "--dport", "0",
]

///|
test "help and version do not require policy input" {
  for args in [[], ["--help"], ["help", "analyze"], ["trace", "-h"]] {
    assert_true(parse_args(args) is Display(text) && text.contains("Usage:"))
  }
  assert_true(
    parse_args(["--version"]) is Display(text) && text == @lib.version(),
  )
}

///|
async test "stdout writes a single final LF" {
  for text in ["{\"value\":\"月\"}", "{\"value\":\"月\"}\n"] {
    let output = @io.MemoryReader() <| writer => {
      write_output(@io.Utf8Writer(writer), text)
    }
    defer output.close()
    assert_eq(output.read_all(), @utf8.encode("{\"value\":\"月\"}\n"))
  }
}

///|
async test "long writes preserve Unicode at successive chunk boundaries and a single LF" {
  for n in [32766, 32767, 32768] {
    let text = "a".repeat(n) + "🌙" + "月".repeat(32765) + "🌐"
    for suffix in ["", "\n"] {
      let output = @io.MemoryReader() <| writer => {
        write_output(@io.Utf8Writer(writer), text + suffix)
      }
      defer output.close()
      assert_eq(output.read_all(), @utf8.encode(text + "\n"))
    }
  }
}

///|
test "usage preserves argparse line breaks and escapes untrusted diagnostics" {
  for args in [["verify", "f"], ["verify", "f", "q", "--wrong"]] {
    let message = try {
      ignore(parse_args(args))
      ""
    } catch {
      err => cli_message(err)
    }
    assert_true(message.contains("\n\nUsage: moon-fwcheck verify "))
    assert_true(message.contains("\nOptions:\n"))
    assert_false(message.has_suffix("\n"))
  }
  for arg in ["a\nb", "a\rb", "a\u{1b}b", "a\u{202e}b"] {
    let message = try {
      ignore(parse_args(["verify", arg]))
      ""
    } catch {
      err => cli_message(err)
    }
    assert_eq(message, "control characters in arguments are not supported")
  }
  assert_eq(
    cli_message(Invalid("field\n\r\u{1b}\u{202e}月")),
    "field\\u{a}\\u{d}\\u{1b}\\u{202e}月",
  )
}

///|
test "reject missing, conflicting, invalid and ignored CLI arguments" {
  let prefix = tcp_args[:6]
  for
    args in [
      ["analyze"],
      ["trace", "-"],
      ["nothing"],
      ["analyze", "-", "extra"],
      ["analyze", "-", "--chain", "OUTPUT"],
      ["analyze", "-", "--family", "wrong"],
      ["analyze", "-", "--format", "json", "--format", "text"],
      ["analyze", "-", "--fail-on", "critical"],
      ["analyze", "--format", "xml", "-"],
      ["analyze", "bad\u{1b}"],
      [..prefix, "--proto", "tcp", "--dport", "80"],
      [..prefix, "--proto", "udp", "--sport", "53"],
      [..prefix, "--proto", "icmp", "--sport", "0"],
      [..prefix, "--proto", "sctp", "--sport", "80", "--dport", "443"],
      [..prefix, "--proto", "icmpv6"],
      [..prefix, "--proto", "all"],
      [..prefix, "--proto", "256"],
      [..tcp_args, "--family", "ipv6"],
      [..tcp_args, "--max-steps", "0"],
      [..tcp_args, "--max-steps", "100001"],
      [..tcp_args, "--in-iface="],
      [..tcp_args, "--chain="],
    ] {
    assert_true((Some(parse_args(args)) catch { _ => None }) is None)
  }
  for
    value in [
      "+1", "-1", "1:1", "0x50", "1_0", "65536", "4294967297", "999999999999999999999",
    ] {
    assert_true(
      (Some(parse_args([..tcp_args[:11], value])) catch { _ => None }) is None,
    )
  }
}

///|
test "valid packet boundaries and optional interface and chain arguments" {
  let dashed = options([..tcp_args, "--in-iface=-eth0", "--out-iface=-br0"])
  assert_eq(dashed.query.unwrap().packet.in_iface, Some("-eth0"))
  assert_eq(dashed.query.unwrap().packet.out_iface, Some("-br0"))
  let opts = options(
    [
      ..tcp_args, "--in-iface", "lan0", "--out-iface", "eth0", "--chain", "FORWARD",
      "--table", "mangle",
    ],
  )
  let query = opts.query.unwrap()
  assert_eq(query.table, "mangle")
  assert_eq(query.chain, "FORWARD")
  assert_eq(query.packet.in_iface, Some("lan0"))
  assert_eq(query.packet.out_iface, Some("eth0"))
  assert_eq(query.packet.src_port, 65535)
  assert_eq(query.packet.dst_port, 0)
  let opts = options([
    "trace", "file", "--proto", "58", "--family", "ipv6", "--src", "::1", "--dst",
    "2001:db8::1",
  ])
  assert_true(opts.ipv6)
  assert_eq(opts.query.unwrap().packet.proto, Icmpv6)
  assert_eq(evaluate(opts, ":INPUT DROP\n-A INPUT -p ipv6-icmp -j ACCEPT").1, 0)
}

///|
test "M19 trace accepts one explicit ctstate and replays the selected entry" {
  assert_true(
    parse_args(["trace", "--help"]) is Display(help) &&
    help.contains("--ctstate") &&
    help.contains("ESTABLISHED"),
  )
  for
    args in [
      ["--ctstate"],
      ["--ctstate="],
      ["--ctstate", "new"],
      ["--ctstate", " RELATED"],
      ["--ctstate", "INVALID"],
      ["--ctstate", "ESTABLISHED,RELATED"],
      ["--ctstate=NEW", "--ctstate", "RELATED"],
    ] {
    assert_true(
      (Some(parse_args([..tcp_args, ..args])) catch { _ => None }) is None,
    )
  }
  let rules =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:FORWARD DROP [0:0]
    #|-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|COMMIT
  let args = [..tcp_args, "--chain", "FORWARD", "--format", "json"]
  let (unknown, status) = evaluate(options(args), rules)
  assert_eq(status, 3)
  assert_true(
    @json.parse(unknown)
    is {
      "traces": [
        {
          "packet": { "ctstate"? : None, .. },
          "outcome": { "kind": "uncertainMatch", .. },
          ..
        },
      ],
      ..
    },
  )
  for
    (state, verdict) in [
      ("NEW", "DROP"),
      ("ESTABLISHED", "ACCEPT"),
      ("RELATED", "ACCEPT"),
    ] {
    let opts = options([..args, "--ctstate", state])
    let (text, status) = evaluate(opts, rules)
    assert_eq(status, 0)
    assert_true(
      @json.parse(text)
      is {
        "traces": [
          {
            "entryChain": "FORWARD",
            "packet": { "ctstate": String(actual), .. },
            "outcome": { "verdict": String(result), .. },
            ..
          },
        ],
        ..
      } &&
      actual == state &&
      result == verdict,
    )
  }
}

///|
test "status precedence keeps malformed and uncertain reports available" {
  let opts = options([..tcp_args, "--format", "json", "--fail-on", "info"])
  let rules = "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"
  let (malformed, parse_status) = evaluate(opts, rules)
  assert_eq(parse_status, 2)
  assert_true(malformed.contains("incompletePolicy"))
  let (uncertain, trace_status) = evaluate(
    opts,
    rules + "-A INPUT -i eth0 -j DROP\nCOMMIT\n",
  )
  assert_eq(trace_status, 3)
  assert_true(uncertain.contains("uncertainMatch"))
  let (limited, limited_status) = evaluate(
    options([..tcp_args, "--max-steps", "1"]),
    rules + "COMMIT\n",
  )
  assert_eq(limited_status, 3)
  assert_true(limited.contains("step limit reached"))
  for
    (fail_on, code) in [("none", 0), ("error", 0), ("warning", 1), ("info", 1)] {
    let check = options(["analyze", "file", "--fail-on", fail_on])
    assert_eq(evaluate(check, rules + "COMMIT\n").1, code)
  }
  let check = options(["analyze", "file", "--fail-on", "error"])
  assert_eq(
    evaluate(check, rules + "-A INPUT -p tcp --dport 22 -j DROP\nCOMMIT\n").1,
    1,
  )
  for source in ["", "# comment only", "*filter\nCOMMIT\n"] {
    assert_true((Some(evaluate(check, source)) catch { _ => None }) is None)
  }
}

///|
test "policy input counts physical lines and UTF-8 bytes" {
  let full = "x".repeat(10238)
  let chinese = "#" + "月".repeat(3412) + "x"
  let emoji = "#🧱".repeat(2047) + "   "
  let long = "policy line exceeds 10238 UTF-8 bytes"
  let bare = "policy contains a bare CR. Use LF or CRLF."
  for line in [full, chinese, emoji] {
    assert_eq(@utf8.encode(line).length(), 10238)
    validate_input(@utf8.encode(line + "\r\n" + line + "\n" + line))
  }
  validate_input(@utf8.encode("A\r\n".repeat(20000)))
  validate_input(@utf8.encode("\r\n".repeat(20000)))
  for
    (bad, expected) in [
      ("\u0000", "policy contains NUL"),
      (full + "\u0000", "policy contains NUL"),
      (full + "x", long),
      ("\n" + chinese + "x\r\n", long),
      (emoji + "x\n", long),
      ("# note\r-A INPUT -j DROP\n", bare),
      ("\r\r\n", bare),
      (full + "\r", bare),
      ("\n".repeat(20001), "policy exceeds 20000 lines"),
      ("\r\n".repeat(20000) + "\u0000", "policy exceeds 20000 lines"),
    ] {
    let message = try {
      validate_input(@utf8.encode(bad))
      ""
    } catch {
      Invalid(message) => message
      err => raise err
    }
    assert_eq(message, expected)
  }
}

///|
async test "rule reads include BOM bytes in the first line before stripping one BOM" {
  let first = "#" + "月".repeat(3411) + "x"
  let rules = "\r\n*filter\r\n:INPUT DROP\r\nCOMMIT"
  for extra in ["", "x"] {
    let input = @io.MemoryReader() <| writer => {
      writer.write(@utf8.encode("\u{FEFF}" + first + extra + rules))
    }
    defer input.close()
    let result = read_input(input, Rules) catch {
      Invalid(message) => message
      err => raise err
    }
    if extra.is_empty() {
      assert_eq(result, first + rules)
    } else {
      assert_eq(result, "policy line exceeds 10238 UTF-8 bytes")
    }
  }
}

///|
test "report paths are safe URI references" {
  assert_eq(file_uri("-"), "stdin.iptables")
  assert_eq(
    file_uri("fixtures/测试 #?.v4"),
    "fixtures/%E6%B5%8B%E8%AF%95%20%23%3F.v4",
  )
  assert_eq(
    file_uri("C:\\lab\\foo%20.v6", windows=true),
    "file:///C:/lab/foo%2520.v6",
  )
  assert_eq(file_uri("https:local"), "https%3Alocal")
}

///|
test "report paths use the host separator and preserve distinct POSIX names" {
  assert_eq(file_uri("a/b.v4"), "a/b.v4")
  assert_eq(
    file_uri("a\\b.v4"),
    if @path.sep == '\\' {
      "a/b.v4"
    } else {
      "a%5Cb.v4"
    },
  )
  assert_eq(file_uri("a\\b.v4", windows=false), "a%5Cb.v4")
  assert_eq(file_uri("C:/a.v4", windows=false), "C%3A/a.v4")
  assert_eq(file_uri("//a/b", windows=false), "file:////a/b")
  assert_eq(
    file_uri("\\\\?\\C:\\lab\\月 #%.v4", windows=true),
    "file:///C:/lab/%E6%9C%88%20%23%25.v4",
  )
  for prefix in ["\\\\", "\\\\?\\UNC\\", "\\\\?\\unc\\"] {
    assert_eq(
      file_uri(prefix + "server\\share\\a %.v4", windows=true),
      "file://server/share/a%20%25.v4",
    )
  }
}

///|
test "oversized identifiers and repeated SARIF paths fail before rendering" {
  let opts = options(["analyze", "-"])
  let name = "A".repeat(129)
  let policy = @lib.parse_iptables_v4(":INPUT DROP").policy
  let valid = options([..tcp_args, "--chain", "🌙".repeat(127) + "]"])
  validate_symbols(policy, valid.query)
  let both = options([..tcp_args, "--chain", " " + "🌙".repeat(128)])
  let message = try {
    validate_symbols(policy, both.query)
    ""
  } catch {
    Invalid(message) => message
    err => raise err
  }
  assert_true(message.contains("limited to 128 characters"))
  for
    source in [
      "*\{name}\n:INPUT DROP\nCOMMIT",
      ":\{name} -",
      "-A INPUT -j \{name}",
      "-A INPUT -i \{name} -j DROP",
    ] {
    assert_true((Some(evaluate(opts, source)) catch { _ => None }) is None)
  }
  let rules = ":INPUT DROP\n" + "-A INPUT -j DROP\n".repeat(140)
  let sarif = options(["analyze", "x".repeat(65536), "--format", "sarif"])
  assert_true((Some(evaluate(sarif, rules)) catch { _ => None }) is None)
}
