///|
// M11.3–4: this is the admission boundary and the ordered single-packet IR.
// No test here assumes that checking a list of packets proves equivalence.
fn prepare_sample(
  left : String,
  right : String,
  max_steps~ : Int32 = 10000,
) -> ComparisonPreparation raise VerifyError {
  prepare_comparison(
    @utf8.encode(left),
    @utf8.encode(right),
    left_uri="same.v4",
    right_uri="same.v4",
    src="192.0.2.11/31",
    dst="198.51.100.20",
    sport=(42000, 42000),
    dport=(0, 65535),
    max_regions=256,
    max_total_steps=50000,
    max_steps~,
  )
}

///|
let empty_input = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"

///|
test "M11 IR preserves insertion order, independent sources and exact fuel" {
  let moved = "\r\n" +
    inserted_input
    .replace(old="-I ", new="--insert ")
    .replace_all(old="\n", new="\r\n")
  guard prepare_sample(inserted_input, moved, max_steps=2) is Ready(pair) else {
    fail("valid pair")
  }
  assert_eq(pair.region.src, @lib.IpRange::parse_cidr("192.0.2.10/31").unwrap())
  assert_eq(pair.left.rules.length(), 2)
  assert_eq(pair.left.rules[0].span, @lib.SourceSpan::new(6, 7, 2))
  assert_eq(pair.left.rules[1].span, @lib.SourceSpan::new(5, 1, 2))
  assert_eq(pair.right.text, moved)
  assert_eq(pair.right.origin.table_span, @lib.SourceSpan::new(2, 1, 7))
  let packet = m11_query(10, 65535).packet
  let a = pair.evaluate_packet(Left, packet)
  let b = pair.evaluate_packet(Right, packet)
  assert_eq(a.origin.side, Left)
  assert_eq(b.origin.side, Right)
  assert_eq(a.origin.source_uri, b.origin.source_uri)
  assert_eq(a.origin.table_index, 0)
  assert_eq(a.origin.table, "filter")
  assert_eq(a.origin.chain, "INPUT")
  assert_eq(a.outcome, RuleVerdict(Accept))
  assert_eq(b.outcome, a.outcome)
  assert_eq(a.rule_index, Some(0))
  assert_eq(a.stop_span, @lib.SourceSpan::new(6, 7, 2))
  assert_eq(b.stop_span, @lib.SourceSpan::new(7, 7, 8))
  assert_eq(b.packet, packet)
  assert_eq(b.steps, 1)
  let miss = m11_query(10, 65534).packet
  let full = pair.evaluate_packet(Left, miss)
  assert_eq(full.outcome, RuleVerdict(Drop))
  assert_eq(full.rule_index, Some(1))
  assert_eq(full.steps, 2)
  guard prepare_sample(inserted_input, moved, max_steps=1) is Ready(short) else {
    fail("valid budget")
  }
  let paused = short.evaluate_packet(Left, miss)
  assert_eq(paused.outcome, StepLimit)
  assert_eq(paused.steps, 1)
  assert_eq(paused.rule_index, None)
  assert_eq(paused.stop_span, full.stop_span)
}

///|
test "M11 IR distinguishes a rule from an explicit default and its pending step" {
  let late = "*filter\n-A INPUT -p tcp --dport 22 -j ACCEPT\n:INPUT ACCEPT [0:0]\nCOMMIT\n"
  guard prepare_sample(empty_input, late, max_steps=2) is Ready(pair) else {
    fail("valid declaration")
  }
  let q = m11_query(11, 23)
  let deny = pair.evaluate_packet(Left, q.packet)
  assert_eq(deny.outcome, DefaultPolicy(Drop))
  assert_eq(deny.stop_span, @lib.SourceSpan::new(2, 1, 6))
  assert_eq(deny.steps, 1)
  let permit = pair.evaluate_packet(Right, q.packet)
  assert_eq(permit.outcome, DefaultPolicy(Accept))
  assert_eq(permit.steps, 2)
  assert_eq(permit.rule_index, None)
  assert_eq(permit.stop_span, @lib.SourceSpan::new(3, 1, 6))
  let original = pair.right.original.trace({ ..q, max_steps: pair.max_steps, })
  assert_eq(original.outcome, permit.outcome)
  assert_eq(original.steps.length(), permit.steps)
  assert_eq(original.stop_span, Some(permit.stop_span))
  assert_eq(
    pair.evaluate_packet(Right, m11_query(11, 22).packet).outcome,
    RuleVerdict(Accept),
  )
  guard prepare_sample(empty_input, late, max_steps=1) is Ready(short) else {
    fail("valid budget")
  }
  let pending = short.evaluate_packet(Right, q.packet)
  assert_eq(pending.outcome, StepLimit)
  assert_eq(pending.steps, 1)
  assert_eq(pending.rule_index, None)
  assert_eq(pending.stop_span, permit.stop_span)
}

///|
test "M11 IR retains every positive selector and the gaps in a port set" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -s 192.0.2.10 -d 198.51.100.20 -p 6 -m multiport --dports 0,65535 -j ACCEPT
    #|-A INPUT -p tcp -m multiport --sports 41999,42001 -j ACCEPT
    #|-A INPUT -p any -j DROP
    #|COMMIT
  guard prepare_sample(rules, empty_input) is Ready(pair) else {
    fail("modeled port lists")
  }
  assert_eq(pair.left.rules[0].space.proto, Tcp)
  assert_eq(pair.left.rules[2].space.proto, Any)
  for port in [0, 1, 65534, 65535] {
    for host in [10, 11] {
      let hit = host == 10 && (port == 0 || port == 65535)
      let d = pair.evaluate_packet(Left, m11_query(host, port).packet)
      assert_eq(
        d.outcome,
        if hit {
          RuleVerdict(Accept)
        } else {
          RuleVerdict(Drop)
        },
      )
      assert_eq(d.steps, if hit { 1 } else { 3 })
    }
  }
}

///|
test "M11 adapter rejects implicit or broken tables before checking capability" {
  let unsupported = "*filter\n:INPUT DROP\n-A INPUT -j ACCEPT\n-A INPUT -i + -j DROP\nCOMMIT"
  for
    bad in [
      "",
      "# *filter\n:INPUT DROP\nCOMMIT",
      "-A INPUT -j DROP",
      "*filter\n:INPUT DROP",
      "*filter\nCOMMIT",
      "*filter\n-A INPUT -j ACCEPT\nCOMMIT",
      "*filter\n:INPUT -\nCOMMIT",
      "*filter\n:INPUT DROP\n:INPUT ACCEPT\nCOMMIT",
      empty_input + empty_input,
      "*raw\n:OUTPUT ACCEPT\nCOMMIT",
      "*raw\n:OUTPUT ACCEPT\nCOMMIT\n*filter\nCOMMIT",
      "*filter\n:INPUT DROP\n-A INPUT -j ACCEPT\n-A INPUT -p tcp --dport xxx -j DROP\nCOMMIT",
      "*filter\n:INPUT DROP\n-A INPUT -i eth0 -i eth0 -j DROP\nCOMMIT",
      empty_input + "\"unfinished",
    ] {
    for side in [Left, Right] {
      let prep = if side == Left {
        prepare_sample(bad, unsupported)
      } else {
        prepare_sample(unsupported, bad)
      }
      guard prep is InvalidPolicies(errors) else {
        fail("expected invalid input \{bad}")
      }
      assert_true(errors.length() > 0)
      assert_eq(errors[0].side, side)
      assert_eq(errors[0].source_uri, "same.v4")
    }
  }
  guard prepare_sample(empty_input, "") is InvalidPolicies(missing) else {
    fail("missing filter")
  }
  assert_eq(missing[0].code, "missingFilter")
  assert_eq(missing[0].table_index, None)
  assert_eq(missing[0].span, None)
  guard prepare_sample(empty_input, ":INPUT DROP\nCOMMIT")
    is InvalidPolicies(implicit) else {
    fail("implicit filter")
  }
  assert_eq(implicit[0].code, "implicitFilter")
  assert_eq(implicit[0].table_index, Some(0))
  assert_eq(implicit[0].span, Some(@lib.SourceSpan::new(1, 1, 6)))
}

///|
test "M11 adapter preserves parser diagnostics and original table indices" {
  let raw = "*raw\n:OUTPUT ACCEPT\nCOMMIT\n"
  let bad = raw +
    "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 65536 -j DROP\nCOMMIT\n"
  let errors = @lib.parse_iptables_v4(bad).diagnostics
  guard prepare_sample(bad, bad) is InvalidPolicies(both) else {
    fail("malformed on both sides")
  }
  assert_eq(both.length(), 2 * errors.length())
  for i, diag in both {
    let original = errors[i % errors.length()]
    assert_eq(diag.side, if i < errors.length() { Left } else { Right })
    assert_eq(diag.code, original.code)
    assert_eq(diag.message, original.message)
    assert_eq(diag.span, Some(original.span))
    assert_eq(diag.table_index, Some(1))
  }
  guard prepare_sample(empty_input, raw + empty_input)
    is UnsupportedPolicies(extra) else {
    fail("unsupported second table")
  }
  assert_eq(extra[0].side, Right)
  assert_eq(extra[0].table_index, Some(1))
  assert_eq(extra[0].span, Some(@lib.SourceSpan::new(4, 1, 7)))
  let nat = "*nat\n:OUTPUT ACCEPT\nCOMMIT\n"
  guard prepare_sample(raw + nat + empty_input, empty_input + raw)
    is UnsupportedPolicies(multi) else {
    fail("additional tables on either side")
  }
  assert_eq(multi.length(), 2)
  assert_eq(multi[0].table_index, Some(2))
  assert_eq(multi[0].span, Some(@lib.SourceSpan::new(7, 1, 7)))
  assert_eq(multi[1].table_index, Some(1))
  assert_eq(multi[1].span, Some(@lib.SourceSpan::new(4, 1, 4)))
}

///|
test "M11 table diagnostics follow parser recovery after a malformed COMMIT" {
  let broken = "*filter\n:INPUT DROP\nCOMMIT \"unfinished\nbad\nCOMMIT\nbad\n"
  guard prepare_sample(broken, empty_input) is InvalidPolicies(diags) else {
    fail("malformed COMMIT")
  }
  assert_eq(diags.length(), 3)
  assert_eq(diags[0].table_index, Some(0))
  assert_eq(diags[1].table_index, Some(0))
  assert_eq(diags[2].table_index, None)
  assert_eq(diags[2].span, Some(@lib.SourceSpan::new(6, 1, 3)))
}

///|
test "M11 adapter checks unsupported predicates and actions even after ACCEPT" {
  let prefix = "*filter\n:INPUT ACCEPT\n-A INPUT -j ACCEPT\n-A INPUT "
  for
    (suffix, code) in [
      ("-i + -j DROP", "interface"),
      ("-o + -j DROP", "interface"),
      ("-p icmp -j DROP", "protocol"),
      ("-s ! 192.0.2.10 -j REJECT", "action"),
      ("! -p tcp -j DROP", "negation"),
      ("-p tcp -m multiport ! --ports 22,80 -j DROP", "unmodeled"),
      ("-m state --state NEW -j DROP", "state"),
      ("--state NEW -j DROP", "state"),
      ("-p tcp --syn -j DROP", "unmodeled"),
      ("-m conntrack --ctstate ESTABLISHED -j ACCEPT", "state"),
      ("-p tcp -p 6 -j DROP", "unmodeled"),
      ("-m limit -j ACCEPT", "unmodeled"),
      ("-p tcp -m multiport --ports 22,80 -j DROP", "unmodeled"),
      ("-p tcp -m multiport --dports 80,443 ! --dport 22 -j DROP", "unmodeled"),
      ("-j REJECT", "action"),
      ("-j LOG", "action"),
      ("-p tcp", "action"),
      ("-j INPUT", "action"),
      ("-j SUB", "action"),
      ("-g SUB", "action"),
    ] {
    let input = prefix + suffix + "\nCOMMIT"
    guard prepare_sample(input, input) is UnsupportedPolicies(problems) else {
      fail("unexpected admission for \{suffix}")
    }
    assert_eq(problems.length(), 2)
    for i, p in problems {
      assert_eq(p.side, if i == 0 { Left } else { Right })
      assert_eq(p.code, code)
      assert_eq(p.table_index, Some(0))
      assert_eq(p.span, Some(@lib.SourceSpan::new(4, 1, 2)))
    }
  }
  for
    extra in [
      ":FORWARD DROP\n-A FORWARD -j ACCEPT", ":OUTPUT ACCEPT\n-A OUTPUT -j DROP",
    ] {
    let input = "*filter\n:INPUT ACCEPT\n" + extra + "\nCOMMIT"
    guard prepare_sample(input, empty_input) is Ready(pair) else {
      fail("independent built-in chain")
    }
    assert_eq(pair.left.rules.length(), 0)
    let cells = pair.trace_regions()
    assert_eq(
      summarize_comparison(pair.region, cells, prepared=pair),
      (Different(0), 2),
    )
  }
}

///|
fn m11_preflight(
  bytes : Bytes,
  other~ : Bytes = @utf8.encode(empty_input),
  src~ : String = "0.0.0.0/0",
  dst~ : String = "255.255.255.255",
  sport~ : (Int32, Int32) = (0, 65535),
  dport~ : (Int32, Int32) = (0, 65535),
  regions~ : Int32 = 0,
  total~ : Int32 = 0,
  steps~ : Int32 = 1,
) -> ComparisonPreparation raise VerifyError {
  prepare_comparison(
    bytes,
    other,
    left_uri="a",
    right_uri="b",
    src~,
    dst~,
    sport~,
    dport~,
    max_regions=regions,
    max_total_steps=total,
    max_steps=steps,
  )
}

///|
// Keep both aggregate budgets at zero. An input error must still displace
// the other side's unsupported condition, regardless of argument order.
fn check_m11_diagnostic(
  text : String,
  code : String,
  span : @lib.SourceSpan,
  invalid~ : Bool,
  table~ : Int32 = 0,
) -> Unit raise {
  let sample = @utf8.encode(text)
  let other = @utf8.encode(
    if invalid {
      m11_text("-A INPUT -j REJECT")
    } else {
      empty_input
    },
  )
  for side in [Left, Right] {
    let result = if side == Left {
      m11_preflight(sample, other~)
    } else {
      m11_preflight(other, other=sample)
    }
    let diagnostics = match result {
      InvalidPolicies(ds) if invalid => ds
      UnsupportedPolicies(ds) if !invalid => ds
      _ => fail("wrong classification for \{code}")
    }
    assert_eq(diagnostics.length(), 1)
    let d = diagnostics[0]
    assert_eq(d.side, side)
    assert_eq(d.source_uri, if side == Left { "a" } else { "b" })
    assert_eq(d.code, code)
    assert_eq(d.table_index, Some(table))
    assert_eq(d.span, Some(span))
    if invalid {
      assert_false(d.message.any(@terminal.is_control))
    }
  }
}

///|
test "M11 counts Unicode name characters and checks all chains before support" {
  let limit = "🌙".repeat(128)
  let valid = m11_text(":\{limit} -\n-A INPUT -j \{limit}")
  guard prepare_sample(valid, valid) is Ready(pair) else {
    fail("128-character user chain must be admitted")
  }
  for input in [pair.left, pair.right] {
    guard input.multi is Some(chains) else { fail("missing user chain") }
    assert_eq(chains[limit][0].span, @lib.SourceSpan::new(5, 1, 129))
  }
  for bad in [limit + "x", "\u{b}" + limit] {
    check_m11_diagnostic(
      m11_text(":\{bad} -"),
      "nameTooLong",
      @lib.SourceSpan::new(5, 1, 130),
      invalid=true,
    )
  }
  check_m11_diagnostic(
    empty_input + "*raw\n:bad\u{202e}name -\nCOMMIT",
    "invalidName",
    @lib.SourceSpan::new(5, 1, 9),
    invalid=true,
    table=1,
  )
  check_m11_diagnostic(
    "*\{limit}x\nCOMMIT\n" + empty_input,
    "PARSE002",
    @lib.SourceSpan::new(1, 1, 130),
    invalid=true,
  )
}

///|
test "M11 validates rule symbols without restricting comment text" {
  let long = "x".repeat(129)
  for
    (option, code) in [
      ("-j \{long}", "nameTooLong"),
      ("-g \"bad name\"", "invalidName"),
      ("-i eth\u{b}0 -j DROP", "invalidName"),
      ("-o \"eth\t0\" -j DROP", "invalidName"),
      ("-m opaque\u{7f} -j DROP", "invalidName"),
      ("--unknown\u{c}flag -j DROP", "invalidName"),
    ] {
    check_m11_diagnostic(
      m11_text("-A INPUT -j ACCEPT\n[0:0] -A INPUT \{option}"),
      code,
      @lib.SourceSpan::new(6, 7, 2),
      invalid=true,
    )
  }
  let comment = m11_text(
    "-A INPUT -m comment --comment \"\{long}\u{b}!-s\" -j ACCEPT",
  )
  assert_true(prepare_sample(empty_input, comment) is Ready(_))
  let other_chain = m11_text("-A OUTPUT -o \{long} -j DROP")
  let invalid = m11_text("-A INPUT -j \"bad name\"")
  guard prepare_sample(other_chain, invalid) is InvalidPolicies(ds) else {
    fail("check rule symbols on both sides")
  }
  assert_eq(ds.length(), 2)
  assert_eq(ds[0].side, Left)
  assert_eq(ds[0].code, "nameTooLong")
  assert_eq(ds[1].side, Right)
  assert_eq(ds[1].code, "invalidName")
}

///|
test "M11 rejects a joined bang and preserves separated negation" {
  for (args, col) in [("!-s 192.0.2.10", 10), ("-s !192.0.2.10", 13)] {
    check_m11_diagnostic(
      m11_text("-A INPUT \{args} -j DROP"),
      "missingSeparator",
      @lib.SourceSpan::new(5, col, 1),
      invalid=true,
    )
  }
  for args in ["! -s 192.0.2.10", "!\t-s 192.0.2.10", "-s ! 192.0.2.10"] {
    let text = m11_text("-A INPUT \{args} -j ACCEPT")
    guard prepare_sample(empty_input, text) is Ready(pair) else {
      fail("separated exclusion: \{args}")
    }
    let excluded = pair.evaluate_packet(Right, m11_query(10, 22).packet)
    let allowed = pair.evaluate_packet(Right, m11_query(11, 22).packet)
    assert_eq(excluded.outcome, DefaultPolicy(Drop))
    assert_eq(allowed.outcome, RuleVerdict(Accept))
    assert_eq(allowed.stop_span, @lib.SourceSpan::new(5, 1, 2))
  }
  let joined = m11_text(
    "-A INPUT -j ACCEPT\n[0:0] -A INPUT !-s 192.0.2.10 -j DROP",
  )
  let bad = m11_text("-A INPUT -p tcp --dport xxx -j DROP")
  guard prepare_sample(bad, "*raw\nCOMMIT\n" + joined) is InvalidPolicies(ds) else {
    fail("both sides must be checked")
  }
  assert_eq(ds.length(), 2)
  assert_eq(ds[0].side, Left)
  assert_eq(ds[0].code, "PARSE006")
  assert_eq(ds[1].side, Right)
  assert_eq(ds[1].code, "missingSeparator")
  assert_eq(ds[1].table_index, Some(1))
  assert_eq(ds[1].span, Some(@lib.SourceSpan::new(8, 16, 1)))
}

///|
test "M11 replays adjacent and separated options after a closing quote" {
  for separator in ["", " ", "\t"] {
    for
      args in [
        "-p \"tcp\"\{separator}--dport 443 -j ACCEPT",
        "-p tcp --dport 443 -m comment --comment \"ok\"\{separator}-j ACCEPT",
        "-p tcp --dport 443 --comment \"ok\"\{separator}-j ACCEPT",
      ] {
      let text = m11_text("-A INPUT \{args}").replace_all(old="\n", new="\r\n")
      for side in [Left, Right] {
        let prep = if side == Left {
          prepare_sample(text, empty_input)
        } else {
          prepare_sample(empty_input, text)
        }
        guard prep is Ready(pair) else { fail("expected replay for \{args}") }
        let policy = if side == Left { pair.left } else { pair.right }
        for port in [443, 444] {
          let q = m11_query(10, port)
          let expected : @lib.TraceOutcome = if port == 443 {
            RuleVerdict(Accept)
          } else {
            DefaultPolicy(Drop)
          }
          let decision = pair.evaluate_packet(side, q.packet)
          let original = policy.original.trace(q)
          assert_eq(decision.outcome, expected)
          assert_eq(original.outcome, expected)
          assert_eq(decision.stop_span.line, if port == 443 { 5 } else { 2 })
          assert_eq(original.stop_span, Some(decision.stop_span))
        }
      }
    }
  }
}

///|
test "M11 request errors precede malformed rules and allow exact budget bounds" {
  let bad = b"\xff"
  for field in 0..<12 {
    let rejected = try {
      let _ = match field {
        0 => m11_preflight(bad, src="")
        1 => m11_preflight(bad, dst="::1")
        2 => m11_preflight(bad, sport=(5, 4))
        3 => m11_preflight(bad, dport=(-1, 1))
        4 => m11_preflight(bad, sport=(0, 65536))
        5 => m11_preflight(bad, dport=(1, 0))
        6 => m11_preflight(bad, regions=-1)
        7 => m11_preflight(bad, regions=257)
        8 => m11_preflight(bad, total=-1)
        9 => m11_preflight(bad, total=50001)
        10 => m11_preflight(bad, steps=0)
        _ => m11_preflight(bad, steps=100001)
      }
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
  let data = @utf8.encode(empty_input)
  guard m11_preflight(data) is Ready(zero) else {
    fail("zero aggregate budgets")
  }
  assert_eq(zero.max_regions, 0)
  assert_eq(zero.max_total_steps, 0)
  guard m11_preflight(bad) is InvalidPolicies(invalid) else {
    fail("validate even with no fuel")
  }
  assert_eq(invalid[0].code, "encoding")
  let unsupported = b"*filter\n:INPUT DROP\n-A INPUT -j REJECT\nCOMMIT\n"
  guard m11_preflight(unsupported) is UnsupportedPolicies(unknown) else {
    fail("capability even with no fuel")
  }
  assert_eq(unknown[0].code, "action")
  guard m11_preflight(data, regions=256, total=50000, steps=100000)
    is Ready(high) else {
    fail("upper limits")
  }
  assert_eq(high.max_steps, 100000)
  assert_eq(high.max_total_steps, 50000)
  assert_eq(high.max_regions, 256)
}

///|
test "M11 validates original file bytes before admission including the BOM" {
  let bom = "\u{feff}"
  let crlf = empty_input.replace_all(old="\n", new="\r\n")
  guard m11_preflight(@utf8.encode(bom + crlf)) is Ready(pair) else {
    fail("BOM and CRLF")
  }
  assert_eq(pair.left.text, crlf)
  assert_eq(pair.left.origin.table_span, @lib.SourceSpan::new(1, 1, 7))
  for
    bytes in [
      b"\xff",
      b"*filter\r:INPUT DROP\nCOMMIT",
      @utf8.encode(empty_input + "#\u{0}"),
      @utf8.encode(bom + "#" + "x".repeat(10235) + "\n" + empty_input),
      @utf8.encode("\n".repeat(19998) + empty_input),
    ] {
    guard m11_preflight(bytes) is InvalidPolicies(errors) else {
      fail("invalid file bytes")
    }
    assert_eq(errors[0].side, Left)
    assert_eq(errors[0].table_index, None)
  }
  assert_true(
    m11_preflight(
      @utf8.encode(bom + "#" + "x".repeat(10234) + "\n" + empty_input),
    )
    is Ready(_),
  )
  assert_true(
    m11_preflight(@utf8.encode("\n".repeat(19997) + empty_input)) is Ready(_),
  )
  // Exactly 4 MiB passes the byte limit and reaches line validation.
  let limit = Bytes::make(4 * 1024 * 1024, b' ')
  guard m11_preflight(limit) is InvalidPolicies(line) else {
    fail("overlong line at the file size limit")
  }
  assert_eq(line[0].code, "input")
  let oversized = Bytes::make(4 * 1024 * 1024 + 1, b' ')
  guard m11_preflight(oversized) is InvalidPolicies(errors) else {
    fail("oversized policy")
  }
  assert_eq(errors[0].code, "size")
}

///|
test "M11 positive protocol aliases and comments keep the same rule" {
  for proto in ["", "-p all", "-p any", "-p 0", "-p tcp", "-p 6"] {
    let text = "*filter\n:INPUT DROP\n-A INPUT " +
      proto +
      " -m comment --comment \"*filter :INPUT\" -j ACCEPT\nCOMMIT"
    guard prepare_sample(text, empty_input) is Ready(pair) else {
      fail("protocol alias \{proto}")
    }
    let q = m11_query(11, 65535)
    let hit = pair.evaluate_packet(Left, q.packet)
    assert_eq(hit.outcome, RuleVerdict(Accept))
    assert_eq(hit.stop_span, @lib.SourceSpan::new(3, 1, 2))
  }
}

///|
test "M11 IR refuses mismatched packets and packets outside its domain" {
  guard prepare_sample(empty_input, empty_input) is Ready(pair) else {
    fail("valid input")
  }
  let q = m11_query(10, 22).packet
  let ipv6 = @lib.IpAddr::parse("::1").unwrap()
  for
    packet in [
      m11_query(12, 22).packet,
      @lib.Packet::new(q.src_ip, q.src_ip, Tcp, 42000, 22).unwrap(),
      @lib.Packet::new(q.src_ip, q.dst_ip, Udp, 42000, 22).unwrap(),
      @lib.Packet::new(ipv6, ipv6, Tcp, 42000, 22).unwrap(),
      @lib.Packet::new(q.src_ip, q.dst_ip, Tcp, 41999, 22).unwrap(),
      @lib.Packet::new(q.src_ip, q.dst_ip, Tcp, 42000, 22, in_iface="eth0").unwrap(),
      @lib.Packet::new(q.src_ip, q.dst_ip, Tcp, 42000, 22, out_iface="eth1").unwrap(),
    ] {
    let invalid = try {
      let _ = pair.evaluate_packet(Left, packet)
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(invalid)
  }
}

///|
test "M11 same coordinates keep separate actions and all four axes" {
  let left = "*filter\n:INPUT DROP\n-A INPUT -d 255.255.255.255 -p tcp -m multiport --sports 0,65535 -j ACCEPT\nCOMMIT\n"
  let right = left.replace(old="-j ACCEPT", new="-j DROP")
  guard prepare_comparison(
      @utf8.encode(left),
      @utf8.encode(right),
      left_uri="old",
      right_uri="new",
      src="0.0.0.0/0",
      dst="255.255.255.255/31",
      sport=(0, 65535),
      dport=(1, 2),
      max_regions=1,
      max_total_steps=10,
    )
    is Ready(pair) else {
    fail("four-axis domain")
  }
  for host in [254, 255] {
    for sport in [0, 1, 65535] {
      let packet = @lib.Packet::new(
        @lib.IpAddr::parse("0.0.0.0").unwrap(),
        @lib.IpAddr::parse("255.255.255.\{host}").unwrap(),
        Tcp,
        sport,
        2,
      ).unwrap()
      let a = pair.evaluate_packet(Left, packet)
      let b = pair.evaluate_packet(Right, packet)
      let hit = host == 255 && sport != 1
      assert_eq(a.origin.source_uri, "old")
      assert_eq(b.origin.source_uri, "new")
      assert_eq(a.stop_span, b.stop_span)
      assert_eq(
        a.outcome,
        if hit {
          RuleVerdict(Accept)
        } else {
          DefaultPolicy(Drop)
        },
      )
      assert_eq(
        b.outcome,
        if hit {
          RuleVerdict(Drop)
        } else {
          DefaultPolicy(Drop)
        },
      )
    }
  }
  for port in [0, 3] {
    let packet = @lib.Packet::new(
      @lib.IpAddr::parse("0.0.0.0").unwrap(),
      @lib.IpAddr::parse("255.255.255.255").unwrap(),
      Tcp,
      0,
      port,
    ).unwrap()
    let rejected = try {
      let _ = pair.evaluate_packet(Left, packet)
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
}
