///|
fn check_diagnostics(
  actual : ReadOnlyArray[@range.Diagnostic],
  expected : ReadOnlyArray[@range.Diagnostic],
) -> Unit raise {
  assert_eq(actual.length(), expected.length())
  for i, a in actual {
    let b = expected[i]
    assert_eq(
      (a.side, a.code, a.span, a.message),
      (b.side, b.code, b.span, b.message),
    )
  }
}

///|
// Compare every public field in traversal order, including unresolved cells.
fn check_report(actual : @range.Report, expected : @range.Report) -> Unit raise {
  assert_eq(actual.verdict, expected.verdict)
  assert_eq(actual.complete(), expected.complete())
  assert_eq(actual.steps_used, expected.steps_used)
  assert_eq(actual.cells.length(), expected.cells.length())
  for i, a in actual.cells {
    let b = expected.cells[i]
    assert_eq(
      (a.src, a.dst, a.sport, a.dport),
      (b.src, b.dst, b.sport, b.dport),
    )
    match (a.outcome, b.outcome) {
      (Compared(p, l, r), Compared(q, x, y)) => assert_eq((p, l, r), (q, x, y))
      (StepLimit(s, at), StepLimit(t, pos)) => assert_eq((s, at), (t, pos))
      (StepBudget(s, at), StepBudget(t, pos)) => assert_eq((s, at), (t, pos))
      (RegionLimit, RegionLimit) => ()
      (Unsupported(ds), Unsupported(es)) => check_diagnostics(ds, es)
      _ => fail("different outcome at cell \{i}")
    }
    assert_eq(
      (
        a.left_stop.map(s => (s.chain, s.span)),
        a.right_stop.map(s => (s.chain, s.span)),
      ),
      (
        b.left_stop.map(s => (s.chain, s.span)),
        b.right_stop.map(s => (s.chain, s.span)),
      ),
    )
  }
}

///|
test "P23 self-comparison covers all ports and charges both traces" {
  let old = b"*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j DROP\nCOMMIT\n"
  for
    (regions, total, steps, used) in [
      (256, 50000, 100000, 10),
      (0, 0, 1, 0),
      (2, 50000, 10000, 6),
      (3, 0, 10000, 0),
      (3, 1, 10000, 1),
      (3, 2, 10000, 2),
      (3, 9, 10000, 9),
      (3, 10, 2, 10),
      (3, 10, 1, 4),
    ] {
    let q = @range.Query::new(
      src="203.0.113.9",
      dst="198.51.100.20",
      sport=@fw.PortRange::single(42000).unwrap(),
      dport=@fw.PortRange::any(),
      max_regions=regions,
      max_total_steps=total,
      max_steps=steps,
    ).unwrap()
    let raw =
      $|{"src":"203.0.113.9","dst":"198.51.100.20","sport":42000,"proto":"tcp","dport":[0,65535],"chain":"INPUT","maxRegions":\{regions},"maxTotalSteps":\{total},"maxSteps":\{steps}}
    for partition in [@range.Global, @range.Local] {
      let r = @range.compare_query(old, old, q, partition~).unwrap()
      check_report(
        r,
        @range.compare(old, old, @utf8.encode(raw), partition~).unwrap(),
      )
      assert_eq(r.steps_used, used)
      assert_eq(r.complete(), used == 10)
      if regions == 0 {
        assert_eq(r.cells.length(), 1)
        assert_true(r.cells[0].outcome is RegionLimit)
        assert_true(r.cells[0].dport.is_any())
        continue
      }
      assert_eq(r.cells.length(), 3)
      for i, bounds in [(0, 21), (22, 22), (23, 65535)] {
        let port = r.cells[i].dport
        assert_eq((port.start, port.end), bounds)
      }
      if regions == 2 {
        assert_true(r.cells[2].outcome is RegionLimit)
      } else if steps == 1 {
        assert_true(r.cells[0].outcome is StepLimit(Left, { line: 2, .. }))
        assert_true(r.cells[1].outcome is Compared(_, Drop, Drop))
      } else {
        match total {
          0 => assert_true(r.cells[0].outcome is StepBudget(Left, None))
          1 => assert_true(r.cells[0].outcome is StepBudget(Left, Some(_)))
          2 => assert_true(r.cells[0].outcome is StepBudget(Right, None))
          9 => assert_true(r.cells[2].outcome is StepBudget(Right, Some(_)))
          _ => assert_true(r.verdict is Equivalent)
        }
      }
    }
  }
}

///|
test "one reusable query defaults to global even when local can finish" {
  let left = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 192.0.2.0 -p tcp --dport 80 -j DROP\n-A INPUT -s 192.0.2.2/31 -p tcp -j ACCEPT\nCOMMIT\n"
  let right = b"*filter\n:INPUT DROP [0:0]\nCOMMIT\n"
  let q = @range.Query::new(
    src="192.0.2.3/30",
    dst="198.51.100.20",
    sport=@fw.PortRange::single(42000).unwrap(),
    dport=@fw.PortRange::new(80, 81).unwrap(),
    max_regions=4,
  ).unwrap()
  let raw = b"{\"src\":\"192.0.2.0/30\",\"dst\":\"198.51.100.20\",\"sport\":42000,\"dport\":[80,81],\"proto\":\"tcp\",\"maxRegions\":4}"
  let global = @range.compare_query(left, right, q).unwrap()
  check_report(
    global,
    @range.compare(left, right, raw, partition=Global).unwrap(),
  )
  assert_true(global.verdict is Unknown && !global.complete())
  assert_eq(global.steps_used, 14)
  let narrow = @range.compare_query(left, right, q, partition=Local).unwrap()
  check_report(
    narrow,
    @range.compare(left, right, raw, partition=Local).unwrap(),
  )
  assert_true(narrow.verdict is Different(3) && narrow.complete())
  assert_eq(narrow.steps_used, 13)
}

///|
test "IPv6 UDP forward keeps all four axes, interfaces and fixed states" {
  let left = b"*filter\n:FORWARD DROP\nCOMMIT\n"
  let right = b"*filter\n:FORWARD DROP\n-A FORWARD -i lan0 -o wan+ -s 2001:db8:: -d 2001:db8:1:: -p udp --sport 0 --dport 65534 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT\nCOMMIT\n"
  for
    (ctstate, name) in [
      (@range.New, "NEW"),
      (Established, "ESTABLISHED"),
      (Related, "RELATED"),
    ] {
    for total in [3, 50000] {
      let q = @range.Query::new(
        src="2001:db8::1/127",
        dst="2001:db8:1::1/127",
        sport=@fw.PortRange::new(0, 1).unwrap(),
        dport=@fw.PortRange::new(65534, 65535).unwrap(),
        ipv6=true,
        proto=Udp,
        chain=Forward,
        in_iface="lan0",
        out_iface="wan0",
        ctstate~,
        max_total_steps=total,
      ).unwrap()
      let raw =
        $|{"src":"2001:db8::/127","dst":"2001:db8:1::/127","sport":[0,1],"dport":[65534,65535],"proto":"17","chain":"FORWARD","ctstate":"\{name}","inIface":"lan0","outIface":"wan0","maxTotalSteps":\{total}}
      for partition in [@range.Global, @range.Local] {
        let r = @range.compare_query(left, right, q, partition~).unwrap()
        check_report(
          r,
          @range.compare(left, right, @utf8.encode(raw), ipv6=true, partition~).unwrap(),
        )
        assert_true(r.verdict is Different(0))
        assert_true(
          r.cells[0].outcome is Compared(p, Drop, Accept) &&
          p.proto is Udp &&
          p.ctstate == Some(name) &&
          p.in_iface == Some("lan0") &&
          p.out_iface == Some("wan0"),
        )
        let count = if partition is Global { 16 } else { 5 }
        assert_eq(r.cells.length(), count)
        assert_eq(r.complete(), total > 3)
        assert_eq(r.steps_used, total.min(3 * count - 1))
        if total == 3 {
          assert_true(r.cells[1].outcome is StepBudget(Right, None))
        }
      }
    }
  }
}

///|
test "OUTPUT accepts a 128-character name and singleton port extremes" {
  let name = "🌙".repeat(128)
  let q = @range.Query::new(
    src="0.0.0.0/0",
    dst="255.255.255.255",
    sport=@fw.PortRange::single(65535).unwrap(),
    dport=@fw.PortRange::single(0).unwrap(),
    chain=Output,
    out_iface=name,
  ).unwrap()
  let raw =
    $|{"src":"0.0.0.0/0","dst":"255.255.255.255","sport":65535,"dport":0,"proto":"tcp","chain":"OUTPUT","outIface":"\{name}"}
  let policy = b"*filter\n:OUTPUT DROP\n-A OUTPUT -o + -j ACCEPT\nCOMMIT\n"
  let r = @range.compare_query(policy, policy, q).unwrap()
  check_report(r, @range.compare(policy, policy, @utf8.encode(raw)).unwrap())
  assert_true(r.cells[0].src.is_any())
  assert_true(
    r.cells[0].outcome is Compared(p, Accept, Accept) &&
    p.src_port == 65535 &&
    p.dst_port == 0 &&
    p.out_iface == Some(name),
  )
}

///|
test "zero budgets preserve unsupported and invalid policy diagnostics" {
  let policy = b"*filter\n:INPUT DROP\n-A INPUT -m conntrack --ctstate NEW -j ACCEPT\nCOMMIT\n"
  let q = @range.Query::new(
    src="192.0.2.1",
    dst="198.51.100.2",
    sport=@fw.PortRange::any(),
    dport=@fw.PortRange::any(),
    max_regions=0,
    max_total_steps=0,
  ).unwrap()
  let raw = b"{\"src\":\"192.0.2.1\",\"dst\":\"198.51.100.2\",\"sport\":[0,65535],\"dport\":[0,65535],\"proto\":\"tcp\",\"maxRegions\":0,\"maxTotalSteps\":0}"
  for partition in [@range.Global, @range.Local] {
    let r = @range.compare_query(policy, policy, q, partition~).unwrap()
    check_report(r, @range.compare(policy, policy, raw, partition~).unwrap())
    assert_true(r.verdict is Unknown && !r.complete())
    assert_true(
      r.cells[0].outcome is Unsupported(ds) &&
      ds.length() == 2 &&
      ds[0].code == "state" &&
      ds[0].span is Some({ line: 3, .. }),
    )
    guard @range.compare_query(policy, b"\xff", q, partition~)
      is Err(InvalidPolicies(ds)) &&
      @range.compare(policy, b"\xff", raw, partition~)
      is Err(InvalidPolicies(es)) else {
      fail("invalid encoding takes precedence over unsupported state")
    }
    check_diagnostics(ds, es)
    assert_true(
      ds.length() == 1 && ds[0].side is Right && ds[0].code == "encoding",
    )
  }
}

///|
test "native admission rejects out-of-range budgets before comparison" {
  for
    (regions, total, steps, field) in [
      (-1, 1, 1, "maxRegions"),
      (257, 1, 1, "maxRegions"),
      (1, -1, 1, "maxTotalSteps"),
      (1, 50001, 1, "maxTotalSteps"),
      (1, 1, 0, "maxSteps"),
      (1, 1, 100001, "maxSteps"),
    ] {
    let result = @range.Query::new(
      src="192.0.2.1",
      dst="198.51.100.2",
      sport=@fw.PortRange::any(),
      dport=@fw.PortRange::any(),
      max_regions=regions,
      max_total_steps=total,
      max_steps=steps,
    )
    assert_true(result is Err(InvalidQuery(msg)) && msg.contains(field))
  }
}

///|
test "family and CIDR failures agree with JSON even before invalid policies" {
  for
    (src, dst, ipv6) in [
      ("192.0.2.1/33", "198.51.100.2", false),
      ("192.0.2.1", "::1", false),
      ("::/0", "::1", false),
      ("::/0", "192.0.2.1", true),
      ("::1", "2001:db8::/129", true),
      ("", "::1", true),
    ] {
    let result = @range.Query::new(
      src~,
      dst~,
      sport=@fw.PortRange::any(),
      dport=@fw.PortRange::any(),
      ipv6~,
    )
    let raw =
      $|{"src":"\{src}","dst":"\{dst}","sport":[0,65535],"dport":[0,65535],"proto":"tcp"}
    guard result is Err(InvalidQuery(a)) &&
      @range.compare(b"\xff", b"", @utf8.encode(raw), ipv6~)
      is Err(InvalidQuery(b)) else {
      fail("invalid address or family accepted")
    }
    assert_eq(a, b)
  }
}

///|
test "native interface names and directions follow the selected entry" {
  fn make(
    chain : @range.Chain,
    in_iface : String?,
    out_iface : String?,
  ) -> Result[@range.Query, @range.Failure] {
    @range.Query::new(
      src="192.0.2.1",
      dst="198.51.100.2",
      sport=@fw.PortRange::any(),
      dport=@fw.PortRange::any(),
      chain~,
      in_iface?,
      out_iface?,
    )
  }
  assert_true(make(Input, None, Some("wan0")) is Err(InvalidQuery(_)))
  assert_true(make(Output, Some("lan0"), None) is Err(InvalidQuery(_)))
  for name in ["", "eth 0", "eth\n0", "eth\u202e0", "🌙".repeat(129)] {
    assert_true(
      make(Input, Some(name), None) is Err(InvalidQuery("invalid inIface name")),
    )
    assert_true(
      make(Forward, None, Some(name))
      is Err(InvalidQuery("invalid outIface name")),
    )
  }
}
