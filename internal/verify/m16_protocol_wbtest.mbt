///|
test "M16.1 explicit TCP and UDP query aliases normalize to a single transport" {
  let plain = @utf8.encode(empty_input)
  for
    (spelling, proto) in [
      ("TcP", @lib.Protocol::Tcp),
      ("6", Tcp),
      ("udp", Udp),
      ("UdP", Udp),
      ("17", Udp),
    ] {
    let query = parse_comparison_query(
      m12_json.replace(old="tcp", new=spelling),
    )
    assert_eq(query.proto, proto)
    let zero = { ..query, max_regions: 0, }
    guard zero.compare_bytes(plain, plain, left_uri="a", right_uri="b")
      is Ok(report) else {
      fail("valid transport")
    }
    assert_eq(report.proto, proto)
    assert_eq(report.verdict, Unknown)
    assert_true(report.cells[0].evidence is RegionLimit)
    guard m12_report_json(Ok(report)) is { "model": { "proto": p, .. }, .. } else {
      fail("missing protocol on an unassigned region")
    }
    assert_eq(p, Json::string(if proto is Udp { "udp" } else { "tcp" }))
  }
  for
    invalid in [
      "17", "6", "null", "\"\"", "\"017\"", "\"udp \"", "\"any\"", "\"0\"", "\"udplite\"",
      "\"sctp\"", "\"udp\",\"proto\":\"tcp\"",
    ] {
    let text = m12_json.replace(old="\"tcp\"", new=invalid)
    assert_true(
      (Some(parse_comparison_query(text)) catch { Invalid(_) => None }) is None,
    )
  }
}

///|
test "M16.1 a protocol outside the model fails before reading either policy" {
  let base = m13_chain_query()
  // The typed API requires canonical variants. JSON "6" and "17" have
  // already been normalized by Protocol::parse before reaching this point.
  for
    proto in [@lib.Protocol::Any, Icmp, Icmpv6, Other(6), Other(17), Other(132)] {
    let q = { ..base, proto, }
    let error = try {
      ignore(q.compare_bytes(b"\xff", b"", left_uri="a", right_uri="b"))
      ""
    } catch {
      Invalid(message) => message
    }
    assert_eq(error, "compare-range requires proto tcp or udp")
  }
  let q = { ..base, proto: Udp, }
  for
    (rule, code) in [
      ("-p udp -j REJECT", "action"),
      ("-p tcp --syn -j DROP", "unmodeled"),
      ("-p icmp -j ACCEPT", "protocol"),
      ("! -p 17 -j ACCEPT", "negation"),
    ] {
    let other = @utf8.encode(m11_text("-A INPUT -j DROP\n-A INPUT " + rule))
    guard q.compare_bytes(
        other,
        @utf8.encode(empty_input),
        left_uri="a",
        right_uri="b",
      )
      is Ok(report) else {
      fail("expected whole-domain unknown")
    }
    assert_eq((report.verdict, report.steps_used), (Unknown, 0))
    guard report.cells[0].evidence is Unsupported([d]) else {
      fail("missing diagnostic")
    }
    assert_eq((d.side, d.code, d.span), (Left, code, Some(m14_span(6))))
    assert_true(
      m12_report_json(Ok(report)) is { "model": { "proto": "udp", .. }, .. },
    )
    guard q.compare_bytes(other, b"\xff", left_uri="a", right_uri="b")
      is Err([error]) else {
      fail("input error must take priority")
    }
    assert_eq((error.side, error.code), (Right, "encoding"))
  }
}

///|
test "M16.1 a pair of matching traces for the wrong protocol cannot certify equivalence" {
  let plain = @utf8.encode(empty_input)
  guard prepare_comparison(
      plain,
      plain,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.20",
      sport=(42000, 42000),
      dport=(53, 53),
      max_regions=1,
      max_total_steps=2,
      proto=Udp,
    )
    is Ready(pair) else {
    fail("valid UDP pair")
  }
  let tcp = m13_chain_packet(53)
  assert_eq(pair.proto, Udp)
  assert_true(
    (Some(pair.evaluate_packet(Left, tcp)) catch { Invalid(_) => None }) is None,
  )
  let cells = pair.trace_regions()
  guard cells[0].evidence is Both(left, right) else {
    fail("missing UDP traces")
  }
  assert_eq((left.packet.proto, right.packet.proto), (Udp, Udp))
  let wrong = { ..pair, proto: Tcp, }
  let refused = try {
    ignore(summarize_comparison(pair.region, cells, prepared=wrong))
    false
  } catch {
    Invalid(_) => true
  }
  assert_true(refused)
  let invalid = { ..pair, proto: Any, }
  assert_true(
    (Some(invalid.trace_regions()) catch { Invalid(_) => None }) is None,
  )
  guard compare_policies(
      plain,
      plain,
      left_uri="a",
      right_uri="b",
      src="192.0.2.1",
      dst="198.51.100.20",
      sport=(42000, 42000),
      dport=(53, 53),
      max_regions=1,
      max_total_steps=2,
      proto=Udp,
    )
    is Ok(report) else {
    fail("valid UDP comparison")
  }
  assert_eq(report.verdict, Equivalent)
  assert_true(
    m12_report_json(Ok(report))
    is {
      "model": { "proto": "udp", .. },
      "cells": [
        {
          "left": { "packet": { "protocol": "udp", .. }, .. },
          "right": { "packet": { "protocol": "udp", .. }, .. },
          ..
        },
      ],
      ..
    },
  )
  for proto in [@lib.Protocol::Tcp, Any] {
    let bad = { ..report, proto, }
    assert_true(
      (Some(render_comparison(Ok(bad), max_bytes=10000)) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
}
