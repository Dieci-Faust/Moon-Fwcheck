///|
test "ipv4 radix trie longest prefix match, splits, and host-bit normalization" {
  let trie : @moon_fwcheck.Ipv4Trie[String] = @moon_fwcheck.Ipv4Trie::new()
  assert_eq(trie.len(), 0)
  assert_true(
    trie.longest_prefix_match(
      @moon_fwcheck.Ipv4Addr::parse("10.1.2.3").unwrap(),
    )
    is None,
  )
  // Insert out-of-order (narrow before broad + diverging siblings) to exercise all 4 split cases
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("10.1.2.99/24").unwrap(), "r_sub24")
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("10.2.0.0/16").unwrap(), "r_sib16")
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/8").unwrap(), "r_net8")
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("0.0.0.0/0").unwrap(), "r_default")
  // Duplicate CIDR with different rule ID preserves both entries in insertion order
  trie.insert(
    @moon_fwcheck.Ipv4Cidr::parse("10.1.2.0/24").unwrap(),
    "r_sub24_b",
  )
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("10.1.2.5/32").unwrap(), "r_host")
  assert_eq(trie.len(), 6)
  // Longest-prefix match picks most specific rule
  let m_host = trie
    .longest_prefix_match(@moon_fwcheck.Ipv4Addr::parse("10.1.2.5").unwrap())
    .unwrap()
  assert_eq(m_host.0.prefix_len, 32)
  assert_eq(m_host.1, ["r_host"])
  let m_sub = trie
    .longest_prefix_match(@moon_fwcheck.Ipv4Addr::parse("10.1.2.42").unwrap())
    .unwrap()
  assert_eq(m_sub.0.prefix_len, 24)
  assert_eq(m_sub.1, ["r_sub24", "r_sub24_b"])
  let m_net8 = trie
    .longest_prefix_match(@moon_fwcheck.Ipv4Addr::parse("10.99.0.1").unwrap())
    .unwrap()
  assert_eq(m_net8.0.prefix_len, 8)
  assert_eq(m_net8.1, ["r_net8"])
  let m_def = trie
    .longest_prefix_match(@moon_fwcheck.Ipv4Addr::parse("8.8.8.8").unwrap())
    .unwrap()
  assert_eq(m_def.0.prefix_len, 0)
  assert_eq(m_def.1, ["r_default"])
}

///|
test "ipv4 radix trie covering and covered prefix queries" {
  let trie : @moon_fwcheck.Ipv4Trie[Int32] = @moon_fwcheck.Ipv4Trie::new()
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("0.0.0.0/0").unwrap(), 1)
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/8").unwrap(), 2)
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("10.1.0.0/16").unwrap(), 3)
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("10.2.0.0/16").unwrap(), 4)
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("10.1.2.0/24").unwrap(), 5)
  trie.insert(@moon_fwcheck.Ipv4Cidr::parse("192.168.0.0/16").unwrap(), 6)
  // Covering prefixes for 10.1.2.3/32 -> /0, /8, /16, /24 (ordered broadest -> narrowest)
  let covering = trie.covering_prefixes(
    @moon_fwcheck.Ipv4Cidr::parse("10.1.2.3/32").unwrap(),
  )
  assert_eq(covering, [1, 2, 3, 5])
  // Covered prefixes under 10.1.0.0/15 (split-node boundary: includes 10.1/16 & 10.1.2/24, excludes 10.2/16)
  let covered_15 = trie.covered_prefixes(
    @moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/15").unwrap(),
  )
  assert_eq(covered_15, [3, 5])
  // Covered prefixes under 10.0.0.0/8 -> 2, 3, 5, 4
  let covered_8 = trie.covered_prefixes(
    @moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/8").unwrap(),
  )
  assert_eq(covered_8, [2, 3, 5, 4])
  // Disjoint query returns empty
  let disjoint = trie.covered_prefixes(
    @moon_fwcheck.Ipv4Cidr::parse("172.16.0.0/12").unwrap(),
  )
  assert_eq(disjoint, [])
}

///|
test "every IPv4 and IPv6 prefix length round-trips and agrees with trie coverage" {
  let v4 : @moon_fwcheck.Ipv4Trie[Int32] = @moon_fwcheck.Ipv4Trie::new()
  let v6 : @moon_fwcheck.Ipv6Trie[Int32] = @moon_fwcheck.Ipv6Trie::new()
  // Insert even lengths before odd lengths, with nonzero host bits.
  for i in 0..<33 {
    let n = 2 * i % 33
    v4.insert(@moon_fwcheck.Ipv4Cidr::parse("192.0.2.171/\{n}").unwrap(), n)
  }
  for i in 0..<129 {
    let n = 2 * i % 129
    v6.insert(
      @moon_fwcheck.Ipv6Cidr::parse(
        "2001:db8:5a5a:aaaa:5555:bbbb:ffff:abcd/\{n}",
      ).unwrap(),
      n,
    )
  }
  for n in 0..<33 {
    let cidr = @moon_fwcheck.Ipv4Cidr::parse("192.0.2.171/\{n}").unwrap()
    let range = cidr.to_range()
    let canonical = range.to_cidr().unwrap()
    assert_eq(canonical.prefix_len, n)
    assert_eq(canonical.to_range(), range)
    assert_eq(v4.covering_prefixes(canonical).length(), n + 1)
    assert_eq(v4.covered_prefixes(canonical).length(), 33 - n)
  }
  for n in 0..<129 {
    let cidr = @moon_fwcheck.Ipv6Cidr::parse(
      "2001:db8:5a5a:aaaa:5555:bbbb:ffff:abcd/\{n}",
    ).unwrap()
    let range = cidr.to_range()
    let canonical = range.to_cidr().unwrap()
    assert_eq(canonical.prefix_len, n)
    assert_eq(canonical.to_range(), range)
    assert_eq(v6.covering_prefixes(canonical).length(), n + 1)
    assert_eq(v6.covered_prefixes(canonical).length(), 129 - n)
  }
  let mapped = @moon_fwcheck.IpRange::parse_cidr("::ffff:0:0/96").unwrap()
  assert_true(mapped.is_v6())
  assert_false(mapped.overlaps(@moon_fwcheck.IpRange::any_v4()))
  let host = @moon_fwcheck.IpRange::parse_cidr("::ffff:192.0.2.1").unwrap()
  assert_true(mapped.contains(host))
  assert_false(host.overlaps(@moon_fwcheck.IpRange::any_v4()))
}

///|
test "ipv6 radix trie path compression, LPM, and coverage across 64-bit boundary" {
  let trie : @moon_fwcheck.Ipv6Trie[String] = @moon_fwcheck.Ipv6Trie::new()
  // Inserting 2 sparse /128 host routes uses only 3 compressed nodes instead of ~256!
  trie.insert(
    @moon_fwcheck.Ipv6Cidr::parse("2001:db8::1/128").unwrap(),
    "host1",
  )
  trie.insert(
    @moon_fwcheck.Ipv6Cidr::parse("2001:db8::2/128").unwrap(),
    "host2",
  )
  assert_eq(trie.node_count(), 3)
  // Add prefixes spanning <64, ==64, >64, and /0
  trie.insert(@moon_fwcheck.Ipv6Cidr::parse("::/0").unwrap(), "any6")
  trie.insert(@moon_fwcheck.Ipv6Cidr::parse("2001:db8::/32").unwrap(), "doc32")
  trie.insert(
    @moon_fwcheck.Ipv6Cidr::parse("2001:db8:0:0::abcd/64").unwrap(),
    "sub64",
  )
  trie.insert(
    @moon_fwcheck.Ipv6Cidr::parse("2001:db8:0:0:0:0:0:1/96").unwrap(),
    "sub96",
  )
  assert_eq(trie.len(), 6)
  // LPM verification
  let m1 = trie
    .longest_prefix_match(@moon_fwcheck.Ipv6Addr::parse("2001:db8::1").unwrap())
    .unwrap()
  assert_eq(m1.0.prefix_len, 128)
  assert_eq(m1.1, ["host1"])
  let m96 = trie
    .longest_prefix_match(
      @moon_fwcheck.Ipv6Addr::parse("2001:db8::ffff").unwrap(),
    )
    .unwrap()
  assert_eq(m96.0.prefix_len, 96)
  assert_eq(m96.1, ["sub96"])
  let m64 = trie
    .longest_prefix_match(
      @moon_fwcheck.Ipv6Addr::parse("2001:db8::1:0:0").unwrap(),
    )
    .unwrap()
  assert_eq(m64.0.prefix_len, 64)
  assert_eq(m64.1, ["sub64"])
  let m32 = trie
    .longest_prefix_match(
      @moon_fwcheck.Ipv6Addr::parse("2001:db8:1::1").unwrap(),
    )
    .unwrap()
  assert_eq(m32.0.prefix_len, 32)
  assert_eq(m32.1, ["doc32"])
  let m0 = trie
    .longest_prefix_match(@moon_fwcheck.Ipv6Addr::parse("fe80::1").unwrap())
    .unwrap()
  assert_eq(m0.0.prefix_len, 0)
  assert_eq(m0.1, ["any6"])
  // Covering & covered queries
  let covering = trie.covering_prefixes(
    @moon_fwcheck.Ipv6Cidr::parse("2001:db8::1/128").unwrap(),
  )
  assert_eq(covering, ["any6", "doc32", "sub64", "sub96", "host1"])
  let covered = trie.covered_prefixes(
    @moon_fwcheck.Ipv6Cidr::parse("2001:db8::/64").unwrap(),
  )
  assert_eq(covered, ["sub64", "sub96", "host1", "host2"])
}
