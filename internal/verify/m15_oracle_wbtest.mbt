///|
// Ports 100..104 only. Encode an interface miss as port 0 in the
// independent recursive oracle so that each skipped rule still costs a step.
fn m15_paths(exact : Bool, prefix : Bool) -> Array[(Bytes, Array[ChainPath])] {
  let before =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -i eth0 -j ACCEPT
    #|-A INPUT --in-interface eth+ -p tcp --dport 101 -j ACCEPT
    #|COMMIT
  let after =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|-A INPUT -i eth+ -j X
    #|-A INPUT -i eth0 -p tcp --dport 103 -j ACCEPT
    #|-A X -i eth0 -j RETURN
    #|-A X -i eth+ -p tcp --dport 101:102 -j ACCEPT
    #|COMMIT
  let a : OracleChains = {
    "INPUT": (
      2,
      [
        (3, 0, if exact { 104 } else { 0 }, Accept),
        if prefix {
          (4, 101, 101, Accept)
        } else {
          (4, 0, 0, Accept)
        },
      ],
    ),
  }
  let b : OracleChains = {
    "INPUT": (
      2,
      [
        (4, 0, if prefix { 104 } else { 0 }, Jump("X")),
        if exact {
          (5, 103, 103, Accept)
        } else {
          (5, 0, 0, Accept)
        },
      ],
    ),
    "X": (
      3,
      [(6, 0, if exact { 104 } else { 0 }, Return), (7, 101, 102, Accept)],
    ),
  }
  [
    (@utf8.encode(before), Array::makei(5, i => chain_path(a, 100 + i))),
    (@utf8.encode(after), Array::makei(5, i => chain_path(b, 100 + i))),
  ]
}

///|
test "M15.1 exact name, prefix, returns and budgets follow independent paths on both sides" {
  // Only eth0 returns to the exception at 103. Only a prefix hit with
  // an exact miss reveals the port 102 difference inside X.
  for
    (name, exact, prefix, starts) in [
      ("eth0", true, true, [100, 103, 104, 105]),
      ("eth1", false, true, [100, 101, 102, 103, 105]),
      ("eth", false, true, [100, 101, 102, 103, 105]),
      ("eth+", false, true, [100, 101, 102, 103, 105]),
      ("eth0+", false, true, [100, 101, 102, 103, 105]),
      ("eth01", false, true, [100, 101, 102, 103, 105]),
      ("Eth0", false, false, [100, 105]),
      ("xeth0", false, false, [100, 105]),
      ("lo", false, false, [100, 105]),
    ] {
    m15_check_paths(
      name,
      m15_paths(exact, prefix),
      starts,
      sweep=name == "eth0" || name == "eth1" || name == "lo",
    )
  }
}

///|
// All fixtures use explicit ACCEPT and default DROP. The first boundary
// gives the first port of the handwritten paths, the last is exclusive.
fn m15_check_paths(
  name : String,
  samples : Array[(Bytes, Array[ChainPath])],
  starts : Array[Int32],
  sweep~ : Bool,
  src~ : String = "192.0.2.1",
  proto~ : @lib.Protocol = Tcp,
  total~ : Int32 = 40,
) -> Unit raise {
  let n = starts.length() - 1
  let first = starts[0]
  let last = starts[n] - 1
  for (_, paths) in samples {
    assert_eq(paths.length(), last - first + 1)
  }
  let dst = "198.51.100.20"
  let packets = Array::makei(last - first + 1, i => {
    @lib.Packet::new(
      @lib.IpAddr::parse(src).unwrap(),
      @lib.IpAddr::parse(dst).unwrap(),
      proto,
      42000,
      first + i,
      in_iface=name,
    ).unwrap()
  })
  let base = comparison_query(
    src,
    dst,
    (42000, 42000),
    (first, last),
    n,
    total,
    6,
    proto~,
    in_iface=name,
  )
  let budgets = [(n, 6, total)]
  if sweep {
    for slots in 0..<n {
      budgets.push((slots, 6, total))
    }
    for limit in 1..<6 {
      budgets.push((n, limit, total))
    }
    for fuel in 0..<total {
      budgets.push((n, 6, fuel))
    }
  }
  for order in [0, 1] {
    let (a, left) = samples[order]
    let (b, right) = samples[1 - order]
    guard base.preflight(a, b, left_uri="a", right_uri="b") is Ready(pair) else {
      fail("expected two valid policies")
    }
    assert_eq(pair.proto, proto)
    for i, packet in packets {
      for (side, path) in [(Left, left[i]), (Right, right[i])] {
        let result = pair.evaluate_packet(side, packet)
        assert_eq(result.packet, packet)
        assert_eq(result.outcome, path.outcome)
        assert_eq(result.steps, path.steps.length())
        assert_eq((result.origin.chain, result.stop_span.line), path.stop)
      }
    }
    for (slots, limit, fuel) in budgets {
      errdefer println(
        "\{name} order=\{order} slots=\{slots} limit=\{limit} fuel=\{fuel}",
      )
      let q = {
        ..base,
        max_regions: slots,
        max_steps: limit,
        max_total_steps: fuel,
      }
      guard q.compare_bytes(a, b, left_uri="a", right_uri="b") is Ok(report) else {
        fail("unexpected comparison error")
      }
      assert_eq(report.proto, proto)
      assert_eq(report.in_iface, Some(name))
      assert_eq(report.cells.length(), if slots < n { slots + 1 } else { n })
      let mut spent = 0
      let mut witness = None
      let mut unknown = slots < n
      for i in 0..<slots {
        let lo = starts[i]
        let hi = starts[i + 1] - 1
        let l = left[lo - first]
        let r = right[lo - first]
        let cell = report.cells[i]
        let dport = @lib.PortRange::new(lo, hi).unwrap()
        assert_eq(cell.region, { ..base.region, dport, })
        for p in lo..<=hi {
          assert_eq((left[p - first], right[p - first]), (l, r))
        }
        let packet = packets[lo - first]
        let (cost, complete) = m14_charge(
          cell,
          packet,
          l,
          r,
          limit,
          fuel - spent,
        )
        spent += cost
        if !complete {
          unknown = true
        } else if (l.outcome is RuleVerdict(Accept)) !=
          (r.outcome is RuleVerdict(Accept)) &&
          witness is None {
          witness = Some(i)
          assert_true(m12_replay_differs(a, b, cell, packet, limit))
        }
      }
      if slots < n {
        let rest = report.cells[slots]
        let dport = @lib.PortRange::new(starts[slots], last).unwrap()
        assert_eq(rest.region, { ..base.region, dport, })
        assert_true(rest.evidence is RegionLimit)
        assert_eq((rest.left_steps, rest.right_steps), (0, 0))
      }
      assert_eq(report.steps_used, spent)
      assert_eq(
        report.verdict,
        match witness {
          Some(i) => Different(i)
          None if unknown => Unknown
          None => Equivalent
        },
      )
    }
  }
}
