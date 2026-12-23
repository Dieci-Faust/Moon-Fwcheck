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
test "policy input counts physical lines and Unicode characters" {
  validate_input("🧱".repeat(16384))
  validate_input("A\r\n".repeat(20000))
  for
    (bad, expected) in [
      ("\u0000", "policy contains NUL"),
      ("x".repeat(16384) + "\u0000", "policy contains NUL"),
      ("x".repeat(16385), "policy line exceeds 16384 characters"),
      ("🧱".repeat(16385), "policy line exceeds 16384 characters"),
      ("\n".repeat(20001), "policy exceeds 20000 lines"),
      ("\r".repeat(20001), "policy exceeds 20000 lines"),
      ("\r\n".repeat(20000) + "\u0000", "policy exceeds 20000 lines"),
    ] {
    let message = try {
      validate_input(bad)
      ""
    } catch {
      Invalid(message) => message
    }
    assert_eq(message, expected)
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
