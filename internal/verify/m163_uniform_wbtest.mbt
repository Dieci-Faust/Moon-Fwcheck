///|
// Keep the actual first path and its charges. Only expand its four-axis box.
// This still gives a gap-free cover and the correct lower corner.
fn m163_reject_merged(
  q : ComparisonQuery,
  a : String,
  b : String,
  expected : ComparisonVerdict,
) -> Unit raise {
  for (l, r) in [(a, b), (b, a)] {
    guard q.preflight(
        @utf8.encode(l),
        @utf8.encode(r),
        left_uri="l",
        right_uri="r",
      )
      is Ready(pair) else {
      fail("expected two admitted policies")
    }
    let cells = pair.trace_regions()
    assert_true(cells.length() > 1)
    assert_eq(summarize_comparison(q.region, cells, prepared=pair).0, expected)
    let merged = [{ ..cells[0], region: q.region, }]
    check_comparison_coverage(q.region, merged)
    let error = try {
      ignore(summarize_comparison(q.region, merged, prepared=pair))
      None
    } catch {
      Invalid(message) => Some(message)
    }
    assert_eq(error, Some("nonuniform comparison cell"))
  }
}

///|
test "M16.3.1 a skipped rule may hit at the far end or only inside two port ranges" {
  let q = comparison_query(
    "10.0.0.0",
    "10.0.1.0",
    (1000, 1000),
    (22, 23),
    2,
    5,
    2,
  )
  let rule = m11_text("-A INPUT -p tcp --dport 23 -j ACCEPT")
  m163_reject_merged(q, empty_input, rule, Different(1))
  // All four corners drop. The only change is at (1000, 23).
  let box = comparison_query(
    "10.0.0.0",
    "10.0.1.0",
    (999, 1001),
    (22, 24),
    9,
    26,
    2,
  )
  let center = m11_text("-A INPUT -p tcp --sport 1000 --dport 23 -j ACCEPT")
  m163_reject_merged(box, empty_input, center, Different(4))
  // Even equal actions cannot certify an inconsistent path or step count.
  let deny = m11_text("-A INPUT -p tcp --dport 23 -j DROP")
  m163_reject_merged(q, empty_input, deny, Equivalent)
}

///|
test "M16.3.1 matching endpoints cannot hide a multiport hole on either axis" {
  let allow = "*filter\n:INPUT ACCEPT\nCOMMIT"
  for flag in ["--sports", "--dports"] {
    let q = comparison_query(
      "192.0.2.1",
      "198.51.100.1",
      (22, 24),
      (22, 24),
      3,
      9,
      2,
    )
    let positive = m11_text(
      "-A INPUT -p tcp -m multiport \{flag} 22,24 -j ACCEPT",
    )
    let negative = m11_text(
      "-A INPUT -p tcp -m multiport ! \{flag} 22,24 -j ACCEPT",
    )
    let excluded = m11_text(
      "-A INPUT -p tcp -m multiport ! \{flag} 23 -j ACCEPT",
    )
    m163_reject_merged(q, allow, positive, Different(1))
    m163_reject_merged(q, empty_input, negative, Different(1))
    m163_reject_merged(q, allow, excluded, Different(1))
  }
}

///|
test "M16.3.1 IPv6 child selectors and negated calls split the high word" {
  let q = comparison_query(
    "2001:db8::/63",
    "2001:db8::/63",
    (0, 65535),
    (53, 53),
    2,
    20,
    5,
    ipv6=true,
    proto=Udp,
    in_iface="eth1",
  )
  let allow = "*filter\n:INPUT ACCEPT\nCOMMIT"
  for flag in ["-s", "-d"] {
    let flat = m11_text("-A INPUT \{flag} 2001:db8::/64 -j ACCEPT")
    m163_reject_merged(q, allow, flat, Different(1))
    let call =
      $|*filter
      $|:INPUT DROP
      $|:X -
      $|-A INPUT -i eth+ ! \{flag} 2001:db8:0:1::/64 -g X
      $|-A X -j ACCEPT
      $|COMMIT
    m163_reject_merged(q, allow, call, Different(1))
    let child =
      $|*filter
      $|:INPUT DROP
      $|:X -
      $|-A INPUT -i eth+ -j X
      $|-A INPUT -j ACCEPT
      $|-A X ! \{flag} 2001:db8::/64 -j RETURN
      $|-A X -j DROP
      $|COMMIT
    m163_reject_merged(q, empty_input, child, Different(1))
  }
}

///|
test "M16.3.1 an interrupted path must be uniform through its charged steps" {
  let q = comparison_query(
    "10.0.0.0",
    "10.0.1.0",
    (1000, 1000),
    (22, 23),
    2,
    5,
    1,
  )
  let rule = m11_text("-A INPUT -p tcp --dport 23 -j ACCEPT")
  m163_reject_merged(q, empty_input, rule, Different(1))
  // One shared step stops the left path after the first skipped rule.
  let deny = m11_text("-A INPUT -p tcp --dport 23 -j DROP")
  let short = { ..q, max_steps: 2, max_total_steps: 1, }
  m163_reject_merged(short, rule, deny, Unknown)
  // With two steps, the left side can finish but the right cannot start.
  m163_reject_merged({ ..short, max_total_steps: 2, }, rule, deny, Unknown)
}

///|
test "M16.3.1 one decisive miss or a previous terminal can make a broad cell valid" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -i lo -p tcp --dport 23 -j ACCEPT
    #|-A INPUT -p udp --dport 23 -j ACCEPT
    #|-A INPUT ! -s 192.0.2.0/24 -p tcp --dport 23 -j ACCEPT
    #|-A INPUT -p tcp --sport 0 ! --dport 22:24 -j ACCEPT
    #|-A INPUT -j DROP
    #|-A INPUT -p tcp --dport 23 -j ACCEPT
    #|COMMIT
  let q = comparison_query(
    "192.0.2.0/24",
    "0.0.0.0/0",
    (0, 65535),
    (22, 24),
    1,
    6,
    5,
    in_iface="eth1",
  )
  guard q.compare_bytes(
      @utf8.encode(empty_input),
      @utf8.encode(rules),
      left_uri="l",
      right_uri="r",
    )
    is Ok(report) else {
    fail("expected a single valid cell")
  }
  assert_eq((report.verdict, report.steps_used), (Equivalent, 6))
  assert_eq(report.cells.length(), 1)
}

///|
test "M16.3.1 replay rejects unsupported or missing interface context and foreign axes" {
  // Simulate losing a preflight condition before replay. A rule with the
  // empty prefix still requires a supplied interface in this command.
  for condition in ["-i +", "-i eth+", "! -i eth0", "-o eth0"] {
    let text = m11_text("-A INPUT \{condition} -j ACCEPT")
    let rule = @lib.parse_iptables_v4(text).policy.tables[0]
      .find_chain("INPUT")
      .unwrap().rules
    assert_true(
      (Some(comparison_interface(rule[0], None)) catch { Invalid(_) => None })
      is None,
    )
  }
  let v4 = @lib.IpRange::parse_cidr("192.0.2.0/24").unwrap()
  let v6 = @lib.IpRange::any_v6()
  for inside in [true, false] {
    assert_true(
      (Some(uniform_address(v4, v6, inside)) catch { Invalid(_) => None })
      is None,
    )
  }
}
