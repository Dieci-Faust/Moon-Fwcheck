///|
// #26 has two tiny IPv4 domains. Keep each source paired with its port:
// projecting the changes onto either axis would invent changed packets.
fn range_demo_counts(
  report : ComparisonReport,
  sources : Int32,
  low_port : Int32,
  high_port : Int32,
  allow_line~ : Int32,
  drop_line~ : Int32,
  expected : (Int32, Int32) -> (Bool, Bool)?,
) -> (Int32, Int32, Int32, Int32) raise {
  fn allowed(t : @lib.TraceResult) -> Bool raise {
    assert_eq((t.entry_chain, t.stop_chain), ("INPUT", "INPUT"))
    match t.outcome {
      RuleVerdict(Accept) => {
        assert_eq(t.stop_span.unwrap().line, allow_line)
        true
      }
      DefaultPolicy(Drop) => {
        assert_eq(t.stop_span.unwrap().line, drop_line)
        false
      }
      _ => fail("unexpected demo outcome")
    }
  }
  let width = high_port - low_port + 1
  let seen = Array::make(sources * width, false)
  let mut added = 0
  let mut removed = 0
  let mut same = 0
  let mut unknown = 0
  for cell in report.cells {
    let r = cell.region
    guard r.src is V4(src) && r.dst is V4(dst) else { fail("expected IPv4") }
    assert_eq((dst.start, dst.end), (0xc6336414U, 0xc6336414U))
    assert_eq((r.sport.start, r.sport.end), (42000, 42000))
    assert_true(
      src.start >= 0xc0000200U &&
      src.end < 0xc0000200U + sources.reinterpret_as_uint(),
    )
    assert_true(r.dport.start >= low_port && r.dport.end <= high_port)
    let actual = match cell.evidence {
      Both(l, r) => Some((allowed(l), allowed(r)))
      StepBudget(Left, None) => {
        assert_eq((cell.left_steps, cell.right_steps), (0, 0))
        None
      }
      StepBudget(Right, None) => {
        assert_eq((cell.left_steps, cell.right_steps), (2, 0))
        assert_eq((src.start, r.dport.start), (0xc0000200U, 24))
        None
      }
      _ => fail("only the shared step budget can interrupt these demos")
    }
    for addr in src.start..<=src.end {
      let host = (addr - 0xc0000200U).reinterpret_as_int()
      for port in r.dport.start..<=r.dport.end {
        let ix = host * width + port - low_port
        assert_false(seen[ix])
        seen[ix] = true
        assert_eq(actual, expected(host, port))
        match actual {
          Some((false, true)) => added += 1
          Some((true, false)) => removed += 1
          Some(_) => same += 1
          None => unknown += 1
        }
      }
    }
  }
  assert_false(seen.contains(false))
  (added, removed, same, unknown)
}

///|
fn range_demo_replay(
  a : Bytes,
  b : Bytes,
  report : ComparisonReport,
  index : Int32,
  src : String,
  port : Int32,
  in_iface? : String,
) -> Unit raise {
  assert_eq(report.chain, "INPUT")
  assert_eq(report.proto, Tcp)
  assert_eq((report.in_iface, report.out_iface), (in_iface, None))
  assert_eq(report.max_steps, 10000)
  let packet = @lib.Packet::new(
    @lib.IpAddr::parse(src).unwrap(),
    @lib.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    42000,
    port,
    in_iface?,
  ).unwrap()
  assert_true(
    m12_replay_differs(a, b, report.cells[index], packet, report.max_steps),
  )
}

///|
test "Range demo #26 SSH keeps only .10 of 256 sources" {
  let text =
    #|# Simulated generated edit. The broad allow was placed before the exceptions.
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 443 -j ACCEPT
    #|-A INPUT -p tcp -m tcp --dport 6379 -j DROP
    #|-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -j ACCEPT
    #|COMMIT
  let a = @utf8.encode(text)
  let b = @utf8.encode(text.replace(old="192.0.2.0/24", new="192.0.2.10/32"))
  let q = parse_comparison_query(
    (
      #|{"src":"192.0.2.0/24","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22}
    ),
  )
  for use_local in [false, true] {
    let report = m18_isolation_report(q, a, b, use_local)
    assert_eq((report.verdict, report.steps_used), (Different(0), 20))
    let counts = range_demo_counts(
      report,
      256,
      22,
      22,
      allow_line=8,
      drop_line=3,
      (host, _) => Some((true, host == 10)),
    )
    assert_eq(counts, (0, 255, 1, 0))
    range_demo_replay(a, b, report, 0, "192.0.2.0", 22)
  }
}

///|
test "Range demo #26 first change at 13 steps hides a later reverse change" {
  let a = @utf8.encode(
    (
      #|*filter
      #|:INPUT DROP [0:0]
      #|-A INPUT -i eth+ -p tcp --dport 22 -j ACCEPT
      #|COMMIT
    ),
  )
  let b = @utf8.encode(
    (
      #|*filter
      #|:INPUT DROP [0:0]
      #|-A INPUT -i eth+ ! -s 192.0.2.2/31 -p tcp -m multiport ! --dports 21,23 -j ACCEPT
      #|COMMIT
    ),
  )
  // For .0 and .1 the two sides cost 4, 2, 4, 3 steps for ports 21..24.
  // A budget of 12 stops before the right side on port 24.
  for
    (fuel, counts) in [
      (12, (0, 0, 6, 26)),
      (13, (2, 0, 6, 24)),
      (41, (6, 2, 24, 0)),
    ] {
    let q = comparison_query(
      "192.0.2.0/29",
      "198.51.100.20",
      (42000, 42000),
      (21, 24),
      256,
      fuel,
      10000,
      in_iface="eth1",
    )
    for use_local in [false, true] {
      let report = m18_isolation_report(q, a, b, use_local)
      assert_eq(report.steps_used, fuel)
      assert_eq(report.verdict, if fuel == 12 { Unknown } else { Different(3) })
      let actual = range_demo_counts(
        report,
        8,
        21,
        24,
        allow_line=3,
        drop_line=2,
        (host, port) => {
          if fuel < 41 && (host >= 2 || (fuel == 12 && port == 24)) {
            None
          } else {
            let excluded = host == 2 || host == 3
            Some((port == 22, !excluded && (port == 22 || port == 24)))
          }
        },
      )
      assert_eq(actual, counts)
      if fuel == 12 {
        let partial = report.cells[3]
        assert_true(partial.evidence is StepBudget(Right, None))
      }
      if fuel >= 13 {
        range_demo_replay(a, b, report, 3, "192.0.2.0", 24, in_iface="eth1")
      }
      if fuel == 41 {
        range_demo_replay(a, b, report, 5, "192.0.2.2", 22, in_iface="eth1")
      }
    }
  }
}
