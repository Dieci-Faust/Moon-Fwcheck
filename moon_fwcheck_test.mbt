///|
test "ipv4 range containment and overlap" {
  let net_a = @moon_fwcheck.Ipv4Range::new(0x0A000000U, 0x0AFFFFFFU).unwrap()
  let net_b = @moon_fwcheck.Ipv4Range::new(0x0A010000U, 0x0A01FFFFU).unwrap()
  let net_c = @moon_fwcheck.Ipv4Range::new(0xC0A80000U, 0xC0A8FFFFU).unwrap()
  assert_true(net_a.contains(net_b))
  assert_false(net_b.contains(net_a))
  assert_true(net_a.overlaps(net_b))
  assert_false(net_a.overlaps(net_c))
}

///|
test "ipv4 range rejects invalid bounds" {
  assert_true(@moon_fwcheck.Ipv4Range::new(100U, 50U) is None)
}

///|
test "version banner" {
  assert_eq(@moon_fwcheck.version(), "moon-fwcheck 0.1.0")
}
