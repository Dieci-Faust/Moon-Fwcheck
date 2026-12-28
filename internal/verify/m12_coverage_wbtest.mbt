///|
// The last tuple cuts all four axes. The domain is too large to count in
// UInt64, and both address axes end at the largest possible IPv4 address.
let m12_grid_domain : Region = {
  src: @lib.IpRange::any_v4(),
  dst: @lib.IpRange::any_v4(),
  sport: @lib.PortRange::new(1, 65535).unwrap(),
  dport: @lib.PortRange::any(),
}

///|
fn m12_grid(limit : Int32) -> Array[ComparisonCell] raise {
  let edge = m11_text(
    "-A INPUT -s 255.255.255.255 -d 255.255.255.255 -p tcp --sport 65535 --dport 65535 -j ACCEPT",
  )
  m11_regions(
    empty_input,
    edge,
    src="0.0.0.0/0",
    dst="0.0.0.0/0",
    sport=(1, 65535),
    dport=(0, 65535),
    regions=limit,
  )
}

///|
test "M12 coverage accepts a complete grid and its four disjoint tails" {
  let full = m12_grid(16)
  assert_eq(full.length(), 16)
  check_comparison_coverage(m12_grid_domain, full)
  let prefix = m12_grid(1)
  assert_eq(prefix.length(), 5)
  assert_true(prefix[0].evidence is Both(_, _))
  for i in 1..<5 {
    assert_true(prefix[i].evidence is RegionLimit)
  }
  check_comparison_coverage(m12_grid_domain, prefix)
  for limit in 0..<=16 {
    let (verdict, _) = summarize_comparison(m12_grid_domain, m12_grid(limit))
    assert_eq(verdict, if limit < 16 { Unknown } else { Different(15) })
  }
}

///|
test "M12 coverage rejects holes, overlaps, reordering and out-of-domain cells" {
  let full = m12_grid(16)
  let prefix = m12_grid(1)
  let outside = full.copy()
  let widened = {
    ..full[4].region,
    sport: @lib.PortRange::new(0, 65534).unwrap(),
  }
  outside[4] = { ..full[4], region: widened, }
  for
    (label, cells) in [
      ("empty", []),
      ("missing first", [..full[1:]]),
      ("missing last", [..full[:15]]),
      ("missing interior", [..full[:6], ..full[7:]]),
      ("overlap", [..full[:6], full[5], ..full[6:]]),
      ("repeated cover", [..full, ..full]),
      ("out of order", [..full[:7], full[8], full[7], ..full[9:]]),
      ("outside", outside),
      ("missing tail", [..prefix[:3], prefix[4]]),
    ] {
    let rejected = try {
      ignore(summarize_comparison(m12_grid_domain, cells))
      false
    } catch {
      Invalid(_) => true
    }
    if !rejected {
      fail("accepted invalid coverage: \{label}")
    }
  }
}
