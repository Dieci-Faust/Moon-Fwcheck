///|
test "M15.2 a negated multiport call and a negated RETURN preserve both budget boundaries" {
  let a =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -p tcp --dport 106 -j ACCEPT
    #|COMMIT
  let b =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -i eth+ -p tcp -m multiport ! --dports 101,104:105 -j X
    #|-A INPUT -p tcp --dport 106 -j ACCEPT
    #|-A X -p tcp ! --dport 103 -j RETURN
    #|-A X -j ACCEPT
    #|COMMIT
  let plain : OracleChains = { "INPUT": (2, [(3, 106, 106, Accept)]) }
  let left = Array::makei(7, i => chain_path(plain, 100 + i))
  for name in ["eth1", "lo"] {
    let right = Array::makei(7, i => {
      let port = 100 + i
      // Use literal membership and an out-of-domain interval for misses.
      // Both skipped instructions and the caller after RETURN still count.
      let enters = name == "eth1" && [100, 102, 103, 106].contains(port)
      let returns = [100, 102, 106].contains(port)
      let chains : OracleChains = {
        "INPUT": (
          2,
          [
            (4, 0, if enters { 106 } else { 0 }, Jump("X")),
            (5, 106, 106, Accept),
          ],
        ),
        "X": (
          3,
          [(6, 0, if returns { 106 } else { 0 }, Return), (7, 100, 106, Accept)],
        ),
      }
      chain_path(chains, port)
    })
    let starts = if name == "eth1" {
      [100, 101, 102, 103, 104, 106, 107]
    } else {
      [100, 106, 107]
    }
    m15_check_paths(
      name,
      [(@utf8.encode(a), left), (@utf8.encode(b), right)],
      starts,
      sweep=true,
    )
  }
}

///|
test "M15.2 a negated subnet must not narrow a Goto to the excluded addresses" {
  let a =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT ! -s 192.0.2.2/31 -g X
    #|-A INPUT -j ACCEPT
    #|-A X -s 192.0.2.0/31 ! -d 198.51.100.21 -j RETURN
    #|-A X -j ACCEPT
    #|COMMIT
  let b = m11_text("-A INPUT -s 192.0.2.2/31 -j ACCEPT")
  let point : M11Point = {
    src: 0xc0000200U,
    dst: 0xc6336415U,
    sport: 42000,
    dport: 22,
  }
  let report = m12_compare(
    a,
    b,
    src="192.0.2.0/30",
    dst="198.51.100.20/31",
    dport=(22, 22),
    regions=4,
    total=15,
    witness=point.packet(),
  )
  assert_eq(report.verdict, Different(1))
  assert_eq(report.steps_used, 15)
  assert_eq(report.cells.length(), 4)
  for i, cell in report.cells {
    guard cell.evidence is Both(l, r) else { fail("missing address path") }
    assert_eq(
      l.steps.map(s => s.span.line),
      [[4, 6], [4, 6, 7], [4, 5], [4, 5]][i],
    )
    assert_eq(l.stop_span, Some(m14_span([2, 7, 5, 5][i])))
    assert_eq(l.stop_chain, if i == 1 { "X" } else { "INPUT" })
    assert_eq(
      l.outcome,
      if i == 0 {
        DefaultPolicy(Drop)
      } else {
        RuleVerdict(Accept)
      },
    )
    assert_eq(
      r.outcome,
      if i < 2 {
        DefaultPolicy(Drop)
      } else {
        RuleVerdict(Accept)
      },
    )
  }
}

///|
test "M15.2 three exclusions keep the last gap after the 32-run propagation limit" {
  // 0..65 are singletons, followed by 66..80, 81, 82..85.
  // The only difference is reached after 67 completed pairs.
  for (slots, cost) in [(67, 336), (68, 341), (69, 347)] {
    let report = m12_compare(
      empty_input,
      fragmented_calls,
      src="192.0.2.1",
      dport=(0, 85),
      regions=slots,
      total=347,
      witness?=if slots > 67 { Some(m13_chain_packet(81)) } else { None },
    )
    assert_eq(report.steps_used, cost)
    assert_eq(report.verdict, if slots == 67 { Unknown } else { Different(67) })
    if slots < 69 {
      assert_true(report.cells[slots].evidence is RegionLimit)
      assert_eq(
        report.cells[slots].region.dport.start,
        if slots == 67 {
          81
        } else {
          82
        },
      )
    }
  }
}
