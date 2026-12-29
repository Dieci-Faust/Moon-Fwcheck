///|
fn m15_packet(port : Int32, name : String) -> @lib.Packet {
  @lib.Packet::new(
    @lib.IpAddr::parse("192.0.2.1").unwrap(),
    @lib.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    42000,
    port,
    in_iface=name,
  ).unwrap()
}

///|
test "M15.1 one literal inIface uses the packet name limits before policy errors" {
  fn raw(field : String) -> String {
    m12_json.replace(old="{", new="{\"inIface\":\{field},")
  }
  let base = parse_comparison_query(m12_json)
  assert_eq(base.in_iface, None)
  let limit = "🌙".repeat(128)
  for name in ["eth1", "eth+", "-i", limit] {
    let q = parse_comparison_query(raw(Json::string(name).stringify()))
    assert_eq(q.region, base.region)
    assert_eq(q.in_iface, Some(name))
  }
  let bad = ["null", "1", "true", "[\"eth0\"]", "\"eth0\",\"inIface\":\"eth1\""]
  for name in ["", "eth 0", "a\nb", "eth\u202e0", limit + "a"] {
    bad.push(Json::string(name).stringify())
    let q = { ..base, in_iface: Some(name), }
    let rejected = try {
      ignore(q.compare_bytes(b"", b"\xff", left_uri="a", right_uri="b"))
      false
    } catch {
      Invalid(message) => message.contains("inIface")
    }
    assert_true(rejected)
  }
  for value in bad {
    assert_true(
      (Some(parse_comparison_query(raw(value))) catch { Invalid(_) => None })
      is None,
    )
  }
}

///|
test "M15.1 admission checks unsupported selectors even on other interfaces" {
  let q = { ..m13_chain_query(), in_iface: Some("eth0"), }
  let plain = @utf8.encode(empty_input)
  for
    (condition, code) in [
      ("! -i eth0", "interface"),
      ("-o eth0", "interface"),
      ("-i eth1 -o +", "interface"),
      ("-i eth1 ! -s 192.0.2.1 -s 192.0.2.2", "unmodeled"),
      ("-i eth1 ! -d 198.51.100.20 -d 198.51.100.21", "unmodeled"),
      ("-i eth1 ! -p tcp", "negation"),
      ("-i eth1 -p tcp ! --sport 42 --sport 43", "unmodeled"),
      ("-i eth1 -p tcp ! --dport 100 --dport 101", "unmodeled"),
      ("-i eth1 -p tcp --syn", "unmodeled"),
      ("-i eth1 -m state --state NEW", "state"),
      ("-i eth1 -p icmp", "protocol"),
    ] {
    errdefer println(condition)
    let text = m11_text(
      ":X -\n-A INPUT -j ACCEPT\n-A X \{condition} -j DROP\n-A INPUT -j X",
    )
    let other = @utf8.encode(text)
    guard q.compare_bytes(plain, other, left_uri="a", right_uri="b")
      is Ok(report) else {
      fail("expected whole-domain unknown")
    }
    assert_eq(report.verdict, Unknown)
    assert_eq(report.steps_used, 0)
    guard report.cells[0].evidence is Unsupported(ds) else {
      fail("missing unsupported diagnostic")
    }
    assert_eq(ds.length(), 1)
    assert_eq(
      (ds[0].side, ds[0].code, ds[0].span),
      (Right, code, Some(m14_span(7))),
    )
    assert_true(
      m12_report_json(Ok(report)) is { "model": { "inIface": "eth0", .. }, .. },
    )
    guard q.compare_bytes(other, b"\xff", left_uri="a", right_uri="b")
      is Err(errors) else {
      fail("missing input error")
    }
    assert_eq((errors[0].side, errors[0].code), (Right, "encoding"))
  }
}

///|
test "M15.1 missing names stay unknown and an empty rule prefix accepts any supplied name" {
  let plain = @utf8.encode(empty_input)
  let base = m13_chain_query()
  for pattern in ["eth0", "eth+", "+"] {
    let other = @utf8.encode(m11_text("-A INPUT -i \{pattern} -j ACCEPT"))
    guard base.preflight(other, plain, left_uri="a", right_uri="b")
      is UnsupportedPolicies(ds) else {
      fail("missing name")
    }
    assert_eq(
      (ds[0].side, ds[0].code, ds[0].span),
      (Left, "interface", Some(m14_span(5))),
    )
    let q = { ..base, in_iface: Some("lo"), }
    guard q.compare_bytes(other, plain, left_uri="a", right_uri="b")
      is Ok(report) else {
      fail("valid interface")
    }
    assert_eq(report.cells.length(), 1)
    assert_eq(
      report.verdict,
      if pattern == "+" {
        Different(0)
      } else {
        Equivalent
      },
    )
    assert_eq(report.steps_used, if pattern == "+" { 2 } else { 3 })
  }
}

///|
test "M15.1 an interface on Goto distinguishes a child DROP from the INPUT default" {
  let rules =
    #|*filter
    #|:INPUT ACCEPT
    #|:G -
    #|-A INPUT -i eth+ -g G
    #|-A INPUT -j DROP
    #|-A G -i eth0 -j DROP
    #|-A G -j RETURN
    #|COMMIT
  let a = @utf8.encode(rules)
  let b = @utf8.encode(empty_input)
  for
    (name, lines, chain, stop) in [
      ("eth0", [4, 6], "G", 6),
      ("eth1", [4, 6, 7], "INPUT", 2),
      ("lo", [4, 5], "INPUT", 5),
    ] {
    let q = { ..m13_chain_query(), in_iface: Some(name), }
    guard q.compare_bytes(a, b, left_uri="a", right_uri="b") is Ok(report) else {
      fail("unexpected policy error")
    }
    let cell = report.cells[0]
    guard cell.evidence is Both(trace, _) else { fail("missing trace") }
    assert_eq(trace.steps.map(s => s.span.line), lines)
    assert_eq(
      (trace.stop_chain, trace.stop_span),
      (chain, Some(m14_span(stop))),
    )
    assert_eq(report.verdict, if stop == 2 { Different(0) } else { Equivalent })
    assert_eq(
      m12_replay_differs(a, b, cell, m15_packet(100, name), 4),
      stop == 2,
    )
  }
}

///|
test "M15.1 paired traces must belong to the named interface even on flat policies" {
  let plain = @utf8.encode(empty_input)
  guard prepare_comparison(
      plain,
      plain,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.20",
      sport=(42000, 42000),
      dport=(100, 101),
      in_iface="eth0",
      max_regions=1,
      max_total_steps=2,
    )
    is Ready(pair) else {
    fail("expected flat policies")
  }
  let good = m15_packet(100, "eth0")
  for side in [Left, Right] {
    assert_eq(pair.evaluate_packet(side, good).packet, good)
    for bad in [m13_chain_packet(100), m15_packet(100, "eth1")] {
      assert_true(
        (Some(pair.evaluate_packet(side, bad)) catch { Invalid(_) => None })
        is None,
      )
    }
  }
  let cells = pair.trace_regions()
  assert_eq(
    summarize_comparison(pair.region, cells, prepared=pair),
    (Equivalent, 2),
  )
  let wrong = { ..pair, in_iface: Some("eth1"), }
  let rejected = try {
    ignore(summarize_comparison(pair.region, cells, prepared=wrong))
    false
  } catch {
    Invalid(_) => true
  }
  assert_true(rejected)
  guard compare_policies(
      plain,
      plain,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.20",
      sport=(42000, 42000),
      dport=(100, 101),
      in_iface="eth0",
      max_regions=1,
      max_total_steps=2,
    )
    is Ok(report) else {
    fail("expected an equivalent pair")
  }
  assert_true(
    m12_report_json(Ok(report))
    is {
      "model": { "inIface": "eth0", .. },
      "cells": [
        {
          "left": { "packet": { "inIface": "eth0", .. }, .. },
          "right": { "packet": { "inIface": "eth0", .. }, .. },
          ..
        },
      ],
      ..
    },
  )
  let changed = { ..report, in_iface: None, }
  let refused = try {
    ignore(render_comparison(Ok(changed), max_bytes=10000))
    false
  } catch {
    Invalid(_) => true
  }
  assert_true(refused)
}
