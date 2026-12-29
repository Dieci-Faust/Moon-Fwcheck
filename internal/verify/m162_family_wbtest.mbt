///|
let m162_mapped =
  #|{"src":"::ffff:192.0.2.1/127","dst":"::1","proto":"tcp","sport":42000,"dport":53}

///|
test "M16.2.2 the selected family covers both CIDRs and cannot be overridden in JSON" {
  let q = parse_comparison_query(m162_mapped, ipv6=true)
  assert_true(q.ipv6)
  assert_eq(
    q.region.src,
    @lib.IpRange::parse_cidr("::ffff:c000:200/127").unwrap(),
  )
  for
    bad in [
      m12_json,
      m162_mapped.replace(old="::1", new="192.0.2.2"),
      m162_mapped.replace(old="::ffff:192.0.2.1/127", new="192.0.2.1"),
      m162_mapped.replace(old="/127", new="/129"),
      m162_mapped.replace(old="::1", new="::1/-1"),
      m162_mapped.replace(old="\"::1\"", new="null"),
      m162_mapped.replace(old="{", new="{\"family\":\"ipv6\","),
      m162_mapped.replace(old="tcp", new="icmpv6"),
    ] {
    errdefer println(bad)
    assert_true(
      (Some(parse_comparison_query(bad, ipv6=true)) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
  assert_true(
    (Some(parse_comparison_query(m162_mapped)) catch { Invalid(_) => None })
    is None,
  )
  let v4 = parse_comparison_query(m12_json)
  assert_false(v4.ipv6)
  for bad in [{ ..q, region: v4.region, }, { ..v4, region: q.region, }] {
    // The query error must take precedence over policy decoding.
    assert_true(
      (Some(bad.preflight(b"\xff", b"", left_uri="a", right_uri="b")) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
}

///|
test "M16.2.2 original PARSE005 positions survive both sides and zero budgets" {
  for
    (request, addr) in [
      (parse_comparison_query(m162_mapped, ipv6=true), "192.0.2.9"),
      (parse_comparison_query(m12_json), "2001:db8::1"),
    ] {
    let q = { ..request, max_regions: 0, max_total_steps: 0, }
    let a = @utf8.encode(m11_text("-A INPUT -s \{addr} -j ACCEPT"))
    let b = @utf8.encode(
      m11_text("-A INPUT -j DROP\n-A INPUT -d \{addr} -j DROP"),
    )
    guard q.compare_bytes(a, b, left_uri="old", right_uri="new") is Err([l, r]) else {
      fail("expected two policy errors")
    }
    for (d, side, uri, line) in [(l, Left, "old", 5), (r, Right, "new", 6)] {
      assert_eq((d.side, d.source_uri, d.table_index), (side, uri, Some(0)))
      assert_eq(d.code, "PARSE005")
      assert_eq(d.span, Some(@lib.SourceSpan::new(line, 13, addr.length())))
      assert_true(d.message.contains(addr))
    }
  }
}

///|
test "M16.2.2 a prepared policy retains its family even without selectors or budget" {
  let empty = @utf8.encode(empty_input)
  let q = parse_comparison_query(m162_mapped, ipv6=true)
  guard q.preflight(empty, empty, left_uri="a", right_uri="b") is Ready(v6) &&
    prepare_sample(empty_input, empty_input) is Ready(v4) else {
    fail("missing empty defaults")
  }
  for (pair, other) in [(v6, v4), (v4, v6)] {
    let zero = { ..pair, max_regions: 0, max_total_steps: 0, }
    let cells = zero.trace_regions()
    assert_true(cells is [{ evidence: RegionLimit, .. }])
    let mismatch = try {
      ignore(summarize_comparison(zero.region, cells, prepared=other))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(mismatch)
    for
      bad in [
        { ..zero, region: other.region, },
        { ..zero, left: other.left, },
        { ..zero, right: other.right, },
      ] {
      let packet = bad.region.comparison_packet(Tcp, None)
      assert_true(
        (Some(bad.trace_regions()) catch { Invalid(_) => None }) is None,
      )
      assert_true(
        (Some(bad.evaluate_packet(Left, packet)) catch { Invalid(_) => None })
        is None,
      )
    }
  }
  for
    (src, dst) in [
      ("::ffff:192.0.2.2", "::1"),
      ("0:0:0:1:0:ffff:c000:200", "::1"),
      ("::ffff:192.0.2.1", "::"),
      ("192.0.2.0", "0.0.0.1"),
    ] {
    let packet = @lib.Packet::new(
      @lib.IpAddr::parse(src).unwrap(),
      @lib.IpAddr::parse(dst).unwrap(),
      Tcp,
      42000,
      53,
    ).unwrap()
    assert_true(
      (Some(v6.evaluate_packet(Right, packet)) catch { Invalid(_) => None })
      is None,
    )
  }
}

///|
test "M16.2.2 IPv6 report binds the family to the range and both representatives" {
  let q = parse_comparison_query(m162_mapped, ipv6=true)
  let empty = @utf8.encode(empty_input)
  let allow = @utf8.encode(
    m11_text("-A INPUT -s ::ffff:192.0.2.0/127 -j ACCEPT"),
  )
  guard q.compare_bytes(empty, allow, left_uri="a", right_uri="b") is Ok(report) else {
    fail("valid mapped IPv6 selector")
  }
  assert_true(
    m12_report_json(Ok(report))
    is {
      "verdict": "DIFFERENT",
      "model": { "family": "ipv6", "proto": "tcp", .. },
      "region": {
        "src": ["0:0:0:0:0:ffff:c000:200", "0:0:0:0:0:ffff:c000:201"],
        ..
      },
      "cells": [
        {
          "left": {
            "packet": { "sourceIp": "0:0:0:0:0:ffff:c000:200", .. },
            ..
          },
          "right": { "packet": { "destinationIp": "0:0:0:0:0:0:0:1", .. }, .. },
          ..
        },
      ],
      ..
    },
  )
  let unsupported = @utf8.encode(m11_text("-A INPUT -i eth0 -j ACCEPT"))
  let unknown = q.compare_bytes(empty, unsupported, left_uri="a", right_uri="b")
  assert_true(
    m12_report_json(unknown)
    is {
      "verdict": "UNKNOWN",
      "model": { "family": "ipv6", .. },
      "cells": [{ "reason": { "kind": "unsupported", .. }, .. }],
      ..
    },
  )
  // Keep the original steps identical so the snapshot comparison cannot
  // mask a missing check on the representative's address or family.
  guard q.compare_bytes(empty, empty, left_uri="a", right_uri="b") is Ok(equal) else {
    fail("expected two identical default policies")
  }
  let cell = equal.cells[0]
  guard cell.evidence is Both(l, r) else { fail("missing original traces") }
  let v4 = parse_comparison_query(m12_json).region
  let other = @lib.Packet::new(
    last_ip(q.region.src),
    last_ip(q.region.dst),
    Tcp,
    42000,
    53,
  ).unwrap()
  let policy = @lib.parse_iptables_v6(empty_input).policy
  let high = @lib.trace_packet(policy, other, "filter", "INPUT")
  let ipv4 = @lib.Packet::new(
    @lib.IpAddr::parse("192.0.2.0").unwrap(),
    @lib.IpAddr::parse("0.0.0.1").unwrap(),
    Tcp,
    42000,
    53,
  ).unwrap()
  let foreign = @lib.trace_packet(
    m11_policy(empty_input),
    ipv4,
    "filter",
    "INPUT",
  )
  assert_eq(l.steps, high.steps)
  assert_eq(l.steps, foreign.steps)
  for
    bad in [
      { ..cell, evidence: Both(high, high), },
      { ..cell, evidence: Both(l, foreign), },
      { ..cell, evidence: Both(foreign, r), },
      { ..cell, region: v4, },
    ] {
    let forged = { ..equal, cells: ReadOnlyArray::from_array([bad]), }
    assert_true(
      (Some(render_comparison(Ok(forged), max_bytes=10000)) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
}
