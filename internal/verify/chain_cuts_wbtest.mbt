///|
// A tiny call site can exclude all four axes of an otherwise expensive
// child rule. The printed policy and both requests are in docs/m13.md.
fn chain_cut_request(upper : Int32) -> RangeRequirement {
  {
    ..ssh_range(0, 2),
    region: {
      src: @lib.IpRange::parse_cidr("192.0.2.0/30").unwrap(),
      dst: @lib.IpRange::parse_cidr("198.51.100.0/30").unwrap(),
      sport: @lib.PortRange::new(0, upper).unwrap(),
      dport: @lib.PortRange::new(0, 2).unwrap(),
    },
    max_steps: 4,
  }
}

///|
fn chain_cut_policy(
  caller : String,
  child~ : String = "X",
) -> @lib.PolicyFile raise {
  m11_policy(
    "*filter\n:INPUT DROP\n:X -\n-A INPUT -p tcp \{caller}\n-A \{child} -p tcp -s 192.0.2.1 -d 198.51.100.1 -m multiport --sports 1,3,5,7,9 --dport 1 -j ACCEPT\nCOMMIT",
  )
}

///|
test "chain cuts exclude impossible ports without dropping skipped trace steps" {
  let policy = chain_cut_policy("--dport 0 -j X")
  for upper in [9, 8] {
    let req = chain_cut_request(upper)
    let full = verify_ranges(policy, [req], max_regions=2, max_total_steps=6)[0]
    assert_eq(full.proof(), Proven)
    assert_eq(full.regions.length(), 2)
    for i, cell in full.regions {
      let dport = if i == 0 {
        @lib.PortRange::single(0).unwrap()
      } else {
        @lib.PortRange::new(1, 2).unwrap()
      }
      assert_eq(cell.region, { ..req.region, dport, })
      guard cell.evidence is Traced(check) else { fail("missing trace") }
      assert_eq(
        check.trace.steps.map(s => s.span.line),
        if i == 0 {
          [4, 5, 3, 2]
        } else {
          [4, 2]
        },
      )
      assert_eq(check.trace.outcome, DefaultPolicy(Drop))
    }
    let short = verify_ranges(policy, [req], max_total_steps=5)[0]
    assert_eq(short.proof(), Unknown)
    assert_true(short.regions[1].evidence is StepBudget)
    let limited = verify_ranges(policy, [req], max_regions=1)[0]
    assert_eq(limited.proof(), Unknown)
    assert_true(limited.regions[1].evidence is RegionLimit)
    assert_eq(limited.regions[1].region, full.regions[1].region)
  }
}

///|
test "chain cuts preserve holes and shadow only definite terminal matches" {
  let req = chain_cut_request(9)
  for caller in ["-m multiport --dports 0,2 -j X", "! --dport 1 -g X"] {
    let policy = chain_cut_policy(caller)
    let check = verify_ranges(policy, [req], max_regions=3)[0]
    assert_eq(check.proof(), Proven)
    assert_eq(check.regions.map(r => r.region.dport.to_string()), [
      "0", "1", "2",
    ])
  }
  let masked = chain_cut_policy("--dport 1 -j DROP", child="INPUT")
  let check = verify_ranges(masked, [req], max_regions=3, max_total_steps=7)[0]
  assert_eq(check.proof(), Proven)
  assert_eq(check.regions.length(), 3)
  guard check.regions[1].evidence is Traced(hit) else { fail("missing hit") }
  assert_eq(hit.trace.outcome, RuleVerdict(Drop))
  // A returning jump and LOG both allow the exception to execute.
  for target in ["X", "LOG"] {
    let policy = chain_cut_policy("--dport 1 -j \{target}", child="INPUT")
    let result = verify_ranges(policy, [{ ..req, max_steps: 5, }])[0]
    assert_eq(result.proof(), Violated)
    assert_true(result.counterexample is Some(_))
  }
}

///|
test "chain cuts revisit a shared target even after two disjoint arrivals" {
  let text =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -p tcp --dport 0 -j X
    #|-A INPUT -p tcp --dport 1 -j X
    #|-A INPUT -p tcp --dport 2:4 -j X
    #|-A X -p tcp --dport 3 -j ACCEPT
    #|COMMIT
  let policy = m11_policy(text)
  let req = ssh_range(0, 4)
  let check = verify_ranges(policy, [req])[0]
  assert_eq(check.proof(), Violated)
  assert_eq(check.regions.length(), 5)
  assert_eq(check.counterexample, Some(3))
  guard check.regions[3].evidence is Traced(hit) else {
    fail("missing exception")
  }
  assert_eq(hit.trace.steps.map(s => s.span.line), [4, 5, 6, 7])
}

///|
test "chain cuts bound fragmented ports and retain inclusive complements" {
  let all = @lib.PortSet::any()
  let ends = @lib.PortSet::parse_list("0,65535").unwrap()
  assert_eq(called_ports(all, ends, true).to_string(), "1:65534")
  let odds = @lib.PortSet::from_ranges(
    Array::makei(32, i => @lib.PortRange::single(2 * i + 1).unwrap()),
  ).unwrap()
  assert_eq(called_ports(all, odds, false), odds)
  // Dropping the refinement is safe. Dropping one gap would lose packets.
  assert_eq(called_ports(all, odds, true), all)
  let result = verify_ranges(m11_policy(fragmented_calls), [ssh_range(0, 85)])[0]
  assert_eq(result.proof(), Violated)
  guard result.counterexample is Some(i) &&
    result.regions[i].evidence is Traced(hit) else {
    fail("missing exception beyond the propagation limit")
  }
  assert_eq(hit.trace.packet.dst_port, 81)
  assert_eq(hit.trace.steps.map(s => s.span.line), [6, 7, 8, 9])
}

///|
// Three legal multiport lists would create 34 runs. If propagation
// truncated them, the sole ACCEPT at the end would disappear.
let fragmented_calls : String =
  #|*filter
  #|:INPUT DROP
  #|:A -
  #|:B -
  #|:C -
  #|-A INPUT -p tcp -m multiport ! --dports 1,3,5,7,9,11,13,15,17,19,21 -g A
  #|-A A -p tcp -m multiport ! --dports 23,25,27,29,31,33,35,37,39,41,43 -g B
  #|-A B -p tcp -m multiport ! --dports 45,47,49,51,53,55,57,59,61,63,65 -g C
  #|-A C -p tcp --dport 81 -j ACCEPT
  #|COMMIT

///|
test "chain cuts restrict each positive axis and keep a reachable exception" {
  let req = chain_cut_request(9)
  for
    caller in [
      "-s 192.0.2.2/31 -j X", "-d 198.51.100.2/31 -g X", "-m multiport --sports 0,2,4 -j X",
    ] {
    let check = verify_ranges(chain_cut_policy(caller), [req])[0]
    assert_eq(check.proof(), Proven)
    assert_eq(
      check.regions.length(),
      if caller.has_prefix("-m") {
        6
      } else {
        2
      },
    )
  }
  // A negated subnet still admits .1. A positive intersection or a
  // prematurely truncated scan of X would miss the only exception.
  let policy = chain_cut_policy("! -s 192.0.2.2/31 -j X")
  let result = verify_ranges(policy, [req])[0]
  assert_eq(result.proof(), Violated)
  guard result.counterexample is Some(i) &&
    result.regions[i].evidence is Traced(hit) else {
    fail("missing witness")
  }
  let point : M11Point = {
    src: 0xc0000201U,
    dst: 0xc6336401U,
    sport: 1,
    dport: 1,
  }
  assert_eq(hit.trace.packet, point.packet())
  assert_eq(hit.trace.outcome, RuleVerdict(Accept))
  // The excluded host cannot enter X, so it must not split the other
  // half of the query while the destination still needs its own cut.
  let nested =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -s 192.0.2.0/31 -j X
    #|-A X ! -s 192.0.2.2 -d 198.51.100.1 -j ACCEPT
    #|COMMIT
  let live = verify_ranges(m11_policy(nested), [req], max_regions=6)[0]
  assert_eq(live.regions.length(), 6)
  assert_eq(live.counterexample, Some(1))
  assert_true(live.regions.all(r => r.evidence is Traced(_)))
}

///|
test "chain cuts do not narrow ambiguous address selectors from stale bounds" {
  let policy = chain_cut_policy("-s 203.0.113.1 --dport 1 -j X")
  policy.tables[0].chains[0].rules[0].unmodeled_flags.push("--source")
  let check = verify_ranges(policy, [chain_cut_request(9)])[0]
  assert_eq(check.proof(), Unknown)
  guard check.regions[1].evidence is Traced(uncertain) else {
    fail("missing ambiguous trace")
  }
  assert_eq(uncertain.trace.outcome, UncertainMatch)
  assert_eq(uncertain.trace.stop_span.unwrap().line, 4)
}

///|
test "chain cuts clip partial multiport matches without losing the live exception" {
  let req = chain_cut_request(5)
  let range = { ..req.region, dport: @lib.PortRange::new(0, 15).unwrap(), }
  let prefix =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -p tcp --dport 0:1 -j X
    #|-A X -p tcp -s 192.0.2.1 -d 198.51.100.1 -m multiport --sports 1,3,5
  for (selector, port) in [("--dports", 0), ("! --dports", 1)] {
    let rules = prefix + " " + selector + " 0,2,4,6,8,10,12,14 -j "
    for target in ["DROP", "ACCEPT"] {
      let policy = m11_policy(rules + target + "\nCOMMIT")
      let result = verify_ranges(policy, [{ ..req, region: range, }])[0]
      assert_eq(result.regions.length(), 162)
      assert_true(result.regions.all(r => r.evidence is Traced(_)))
      if target == "DROP" {
        assert_eq(result.proof(), Proven)
      } else {
        assert_eq(result.proof(), Violated)
        guard result.counterexample is Some(i) &&
          result.regions[i].evidence is Traced(hit) else {
          fail("missing exception")
        }
        assert_eq(hit.trace.packet.dst_port, port)
        assert_eq(hit.trace.outcome, RuleVerdict(Accept))
      }
    }
  }
}
