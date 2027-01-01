///|
test "M21.6 strings incur the exact UTF-8 budget in their original view" {
  for
    text in [
      "",
      "ascii",
      "\u{0}\u{7f}\u{80}\u{7ff}\u{800}\u{ffff}",
      "甲\u{10000}\u{10ffff}😀",
      "月🌘".repeat(16385),
    ] {
    let wrapped = "x" + text + "y"
    let part = wrapped[1:wrapped.length() - 1]
    let n = @utf8.encode(part).length()
    assert_eq(after_utf8(part, n + 1), 1)
    assert_eq(after_utf8(part, n), 0)
    assert_eq(after_utf8(part, n - 1), -1)
    assert_eq(after_utf8(part, -2147483648), -1)
  }
}

///|
test "M21.6 complete trace bytes at batch boundaries agree with the root renderer" {
  let envelope = @compare.TraceEnvelope::json()
  for n in [127, 128, 129, 255, 256, 257] {
    let policy = m11_text(
      "-A INPUT -p tcp --dport 25 -j ACCEPT\n".repeat(n - 1) +
      "-A INPUT -j DROP",
    )
    let report = m12_compare(policy, policy, regions=1, total=n * 2)
    guard report.cells[0].evidence is Both(left, right) else {
      fail("incomplete pair")
    }
    assert_eq(left.steps.length(), n)
    assert_eq(right.steps.length(), n)
    let expected = envelope.json_trace(left)
    let text = render_comparison(Ok(report), max_bytes=100000)
    assert_true(
      text.contains(
        "\"left\":" +
        expected.to_owned() +
        ",\"right\":" +
        expected.to_owned() +
        ",\"reason\":null",
      ),
    )
    let bytes = @utf8.encode(text).length()
    assert_eq(render_comparison(Ok(report), max_bytes=bytes), text)
    let rejected = try {
      ignore(render_comparison(Ok(report), max_bytes=bytes - 1))
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
}

///|
test "M21.6 inline keeps chain labels, return and goto in the root renderer order" {
  let name = "X\\月"
  let policy = m11_text(
    ":\{name} -\n:Y -\n-A INPUT -j \{name}\n-A INPUT -g Y\n-A \{name} -j RETURN",
  )
  let report = m12_compare(policy, policy, regions=1, total=20)
  guard report.cells[0].evidence is Both(l, _) else { fail("missing trace") }
  assert_true(l.steps.any(s => s.event is Matched(Goto("Y"))))
  assert_true(l.steps.any(s => s.event is Matched(Return)))
  assert_true(l.steps.any(s => s.event is EndOfChain))
  let expected = @compare.TraceEnvelope::json().json_trace(l)
  let text = render_comparison(Ok(report), max_bytes=100000)
  assert_true(text.contains(expected))
  ignore(check_indexed(report))
}

///|
test "M21.6 cut clipping preserves containment priority, disjoint fallback and holes" {
  let domain : CutDomain = {
    src: @lib.IpRange::parse_cidr("192.0.2.0/28").unwrap(),
    dst: @lib.IpRange::parse_cidr("198.51.100.0/30").unwrap(),
    sports: @lib.PortSet::from_range(@lib.PortRange::new(10, 20).unwrap()),
    dports: @lib.PortSet::from_ranges([
      @lib.PortRange::new(1, 3).unwrap(),
      @lib.PortRange::new(7, 9).unwrap(),
    ]).unwrap(),
  }
  for (lo, hi) in [(1, 3), (2, 8), (1, 10), (4, 6), (7, 7), (10, 20), (11, 19)] {
    let p = @lib.PortSet::from_range(@lib.PortRange::new(lo, hi).unwrap())
    let inside = @lib.IpRange::parse_cidr("192.0.2.4/31").unwrap()
    let m = @lib.MatchSpace::from_port_sets(
      inside,
      @lib.IpRange::any_v4(),
      Tcp,
      p,
      p,
    ).unwrap()
    let cuts = domain.cuts(m)
    assert_eq(cuts.src_ip, inside)
    assert_eq(cuts.dst_ip, domain.dst)
    for
      (d, actual) in [
        (domain.sports, cuts.src_port),
        (domain.dports, cuts.dst_port),
      ] {
      let expected = if p.contains(d) {
        @lib.PortSet::any()
      } else {
        p.intersect(d).unwrap_or(@lib.PortSet::any())
      }
      assert_eq(actual, expected)
    }
  }
}
