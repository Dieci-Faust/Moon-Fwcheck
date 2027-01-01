///|
// Handwritten paths for the eight packets in ROADMAP.md. The first
// explicit DROP and the default DROP agree but have different costs.
test "M25.2 both grids preserve the charged prefix, first loss and unassigned tails" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 192.0.2.0 -p tcp --dport 80 -j DROP
    #|-A INPUT -s 192.0.2.2/31 -p tcp -j ACCEPT
    #|COMMIT
  let before = @utf8.encode(rules)
  let after = @utf8.encode(empty_input)
  let policy : ChainPath = {
    steps: [("INPUT", 2, EndOfChain)],
    outcome: DefaultPolicy(Drop),
    stop: ("INPUT", 2),
  }
  let drop : ChainPath = {
    steps: [("INPUT", 3, Matched(Drop))],
    outcome: RuleVerdict(Drop),
    stop: ("INPUT", 3),
  }
  let miss = {
    ..policy,
    steps: [
      ("INPUT", 3, Skipped(Drop)),
      ("INPUT", 4, Skipped(Accept)),
      ..policy.steps,
    ],
  }
  let accept : ChainPath = {
    steps: [("INPUT", 3, Skipped(Drop)), ("INPUT", 4, Matched(Accept))],
    outcome: RuleVerdict(Accept),
    stop: ("INPUT", 4),
  }
  // Source suffixes and destination ports, both inclusive.
  let head = [(0, 0, 80, 80), (0, 0, 81, 81)]
  let global_grid = [
    ..head,
    (1, 1, 80, 80),
    (1, 1, 81, 81),
    (2, 3, 80, 80),
    (2, 3, 81, 81),
  ]
  let local_grid = [..head, (1, 1, 80, 81), (2, 3, 80, 81)]
  let first = m11_point(80, src=0)
  let last = m11_point(81, src=3)
  // Each expectation gives the verdict, total cost, same and lost packets.
  for
    (slots, fuel, limit, g, l) in [
      (6, 20, 10000, (Different(4), 20, 4, 4), (Different(3), 13, 4, 4)),
      (4, 20, 10000, (Unknown, 14, 4, 0), (Different(3), 13, 4, 4)),
      (6, 12, 10000, (Unknown, 12, 3, 0), (Unknown, 12, 4, 0)),
      (6, 13, 10000, (Unknown, 13, 3, 0), (Different(3), 13, 4, 4)),
      (6, 17, 10000, (Different(4), 17, 4, 2), (Different(3), 13, 4, 4)),
      (0, 0, 10000, (Unknown, 0, 0, 0), (Unknown, 0, 0, 0)),
      (1, 20, 10000, (Unknown, 2, 1, 0), (Unknown, 2, 1, 0)),
      (2, 20, 10000, (Unknown, 6, 2, 0), (Unknown, 6, 2, 0)),
      (6, 20, 2, (Different(4), 14, 1, 4), (Different(3), 9, 1, 4)),
    ] {
    let q = comparison_query(
      "192.0.2.0/30",
      "198.51.100.20",
      (42000, 42000),
      (80, 81),
      slots,
      fuel,
      limit,
      in_iface="eth1",
    )
    for (use_local, expected) in [(false, g), (true, l)] {
      errdefer println(
        "local=\{use_local} slots=\{slots} fuel=\{fuel} limit=\{limit}",
      )
      let left_uri = "before.v4"
      let right_uri = "after.v4"
      let result = if use_local {
        q.compare_local_bytes(before, after, left_uri~, right_uri~)
      } else {
        q.compare_bytes(before, after, left_uri~, right_uri~)
      }
      guard result is Ok(report) else { fail("expected a valid comparison") }
      let grid = match (slots, use_local) {
        (0, _) => [(0, 3, 80, 81)]
        (1, _) => [..head, (1, 3, 80, 81)]
        (4, false) => [..global_grid[:4], (2, 3, 80, 81)]
        // After two slots both remaining source bands are unassigned.
        (2, _) | (_, true) => local_grid
        _ => global_grid
      }
      assert_eq(report.cells.length(), grid.length())
      let mut spent = 0
      let mut same = 0
      let mut lost = 0
      for i, cell in report.cells {
        let (lo, hi) = m13_box(cell.region, first, last)
        let (s, t, p, r) = grid[i]
        assert_eq(
          (lo.src, hi.src),
          (m11_point(p, src=s).src, m11_point(r, src=t).src),
        )
        assert_eq((lo.dport, hi.dport), (p, r))
        if i >= slots {
          assert_true(cell.evidence is RegionLimit)
          assert_eq((cell.left_steps, cell.right_steps), (0, 0))
          continue
        }
        let packet = @lib.Packet::new(
          @lib.IpAddr::parse("192.0.2.\{s}").unwrap(),
          @lib.IpAddr::parse("198.51.100.20").unwrap(),
          Tcp,
          42000,
          p,
          in_iface="eth1",
        ).unwrap()
        let path = if s >= 2 { accept } else if i == 0 { drop } else { miss }
        let (cost, complete) = m14_charge(
          cell,
          packet,
          path,
          policy,
          limit,
          fuel - spent,
        )
        spent += cost
        if complete {
          let size = (t - s + 1) * (r - p + 1)
          if s >= 2 {
            if lost == 0 && limit == 10000 {
              assert_eq(spent, if use_local { 13 } else { 17 })
            }
            lost += size
          } else {
            same += size
          }
        }
      }
      assert_eq(report.steps_used, spent)
      assert_eq((report.verdict, spent, same, lost), expected)
    }
  }
}
