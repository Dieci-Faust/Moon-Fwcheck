///|
// Fix the domain at 8^4 packets. Constrain dport first, then sport, dst,
// src. Each of the two rules correlates all constrained coordinates.
fn m164_pair(axes : Int32, drop_at~ : Int32 = 0) -> PreparedComparison raise {
  fn policy(drop : Int32) -> Bytes {
    fn rule(i : Int32) -> String {
      let src = if axes >= 4 { " -s 192.0.2.\{i}" } else { "" }
      let dst = if axes >= 3 { " -d 198.51.100.\{i}" } else { "" }
      let sport = if axes >= 2 { " --sport \{i}" } else { "" }
      let action = if i == drop { "DROP" } else { "ACCEPT" }
      "-A INPUT\{src}\{dst} -p tcp\{sport} --dport \{i} -j \{action}"
    }
    @utf8.encode("*filter\n:INPUT DROP\n\{rule(1)}\n\{rule(4)}\nCOMMIT\n")
  }
  guard prepare_comparison(
      policy(0),
      policy(drop_at),
      left_uri="before",
      right_uri="after",
      src="192.0.2.0/29",
      dst="198.51.100.0/29",
      sport=(0, 7),
      dport=(0, 7),
      max_regions=256,
      max_total_steps=50000,
    )
    is Ready(pair) else {
    fail("expected the two-rule grid to be admitted")
  }
  pair
}

///|
// Isolate the current cut collection and bounded Cartesian partition.
// The test can inspect the full tiny product without raising CLI limits.
fn m164_split(
  pair : PreparedComparison,
  slots : Int32,
) -> (Array[Region], Array[Region]) {
  let r = pair.region
  let domain = @lib.MatchSpace::new(r.src, r.dst, pair.proto, r.sport, r.dport).unwrap()
  let cuts = []
  comparison_cuts(pair.left, domain, pair.in_iface, cuts)
  comparison_cuts(pair.right, domain, pair.in_iface, cuts)
  partition(r, cuts, slots)
}

///|
test "M16.4.1 correlated selectors increase cell count at fixed packet volume" {
  // One axis splits into [0], [1], [2..3], [4], [5..7]. Full grids
  // spend six steps per cell except for the two hits, saving four and two.
  // A 256-cell prefix of the four-axis grid reaches only the first hit.
  for
    (axes, product, steps) in [
      (1, 5, 24),
      (2, 25, 144),
      (3, 125, 744),
      (4, 625, 1532),
    ] {
    errdefer println("axes=\{axes}")
    let pair = m164_pair(axes)
    let (all, rest) = m164_split(pair, 4096)
    assert_true(rest.is_empty())
    assert_eq(all.length(), product)
    let cells = pair.trace_regions()
    let verdict = if axes < 4 { Equivalent } else { Unknown }
    assert_eq(
      summarize_comparison(pair.region, cells, prepared=pair),
      (verdict, steps),
    )
    let assigned = product.min(256)
    assert_eq(cells.length() - assigned, if axes < 4 { 0 } else { 4 })
    let mut unknown = 0
    for i, c in cells {
      if i < assigned {
        assert_true(c.evidence is Both(_, _))
        assert_eq(c.region, all[i])
      } else {
        let r = c.region
        guard c.evidence is RegionLimit && r.src is V4(s) && r.dst is V4(d) else {
          fail("expected only unassigned IPv4 boxes in the suffix")
        }
        unknown += ((s.end - s.start + 1U) * (d.end - d.start + 1U)).reinterpret_as_int() *
          (r.sport.end - r.sport.start + 1) *
          (r.dport.end - r.dport.start + 1)
      }
    }
    // The first 256 cells include 2*8^3 packets at src 0 and 1,
    // then 2*(8+1) at src 2..3, dst 0, covering 1042 packets in total.
    assert_eq(unknown, if axes < 4 { 0 } else { 4096 - 1042 })
  }
}

///|
test "M16.4.1 changing one action can leave a difference in the unassigned suffix" {
  // The two singleton hits have base-five indices 1111 and 3333.
  for (n, index) in [(1, 156), (4, 468)] {
    let pair = m164_pair(4, drop_at=n)
    let (grid, _) = m164_split(pair, 4096)
    let packet = @lib.Packet::new(
      @lib.IpAddr::parse("192.0.2.\{n}").unwrap(),
      @lib.IpAddr::parse("198.51.100.\{n}").unwrap(),
      Tcp,
      n,
      n,
    ).unwrap()
    assert_eq(grid[index].comparison_packet(Tcp, None), packet)
    assert_eq(pair.evaluate_packet(Left, packet).outcome, RuleVerdict(Accept))
    assert_eq(pair.evaluate_packet(Right, packet).outcome, RuleVerdict(Drop))
    let cells = pair.trace_regions()
    let verdict = if n == 1 { Different(156) } else { Unknown }
    assert_eq(
      summarize_comparison(pair.region, cells, prepared=pair),
      (verdict, 1532),
    )
  }
}

///|
// Preflight, traces, evidence checks and rendering are outside the timer.
test "M16.4.1 partition 1 axis" (it : @bench.T) {
  let pair = m164_pair(1)
  it.bench(name="1 axis, 5 assigned", fn() {
    it.keep(m164_split(pair, pair.max_regions))
  })
}

///|
test "M16.4.1 partition 4 axes" (it : @bench.T) {
  let pair = m164_pair(4)
  it.bench(name="4 axes, 256 assigned + 4 tails", fn() {
    it.keep(m164_split(pair, pair.max_regions))
  })
}
