///|
fn input_spaces(
  policy : @lib.PolicyFile,
  region : Region,
) -> Array[@lib.MatchSpace] {
  let request = { ..ssh_range(0, 0), region, }
  cut_spaces(partition_index(policy.tables.get(0)), request)
}

///|
test "only the last port violates the default DROP expectation" {
  let policy = @lib.parse_iptables_v4(
      "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 65535 -j ACCEPT\nCOMMIT\n",
    ).policy
  let region : Region = {
    src: @lib.IpRange::parse_cidr("203.0.113.9").unwrap(),
    dst: @lib.IpRange::parse_cidr("198.51.100.20").unwrap(),
    sport: @lib.PortRange::single(42000).unwrap(),
    dport: @lib.PortRange::new(65533, 65535).unwrap(),
  }
  let (parts, rest) = partition(region, input_spaces(policy, region), 2)
  assert_eq(parts.map(r => r.dport.to_string()), ["65533:65534", "65535"])
  assert_true(rest.is_empty())
}

///|
test "all cutoffs preserve the same prefix and a disjoint, complete four-axis cover" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:SUB -
    #|-A INPUT -j SUB
    #|-A SUB ! -s 0.0.0.2/31 -d 255.255.255.255 -j RETURN
    #|-A SUB -p tcp -m multiport ! --sports 0,2,20 -j DROP
    #|-A SUB -p tcp --dport 65533:65534 -j REJECT
    #|-A SUB -p tcp --sport 2 -j RETURN
    #|-A SUB -s 0.0.0.0/8 -d 192.0.2.0/24 -j ACCEPT
    #|COMMIT
  let parsed = @lib.parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let region : Region = {
    src: @lib.IpRange::parse_cidr("0.0.0.0/30").unwrap(),
    dst: @lib.IpRange::parse_cidr("255.255.255.252/30").unwrap(),
    sport: @lib.PortRange::new(0, 3).unwrap(),
    dport: @lib.PortRange::new(65532, 65535).unwrap(),
  }
  let spaces = input_spaces(parsed.policy, region)
  assert_eq(partition(region, [], 1), ([region], []))
  let (all, rest) = partition(region, spaces, 100)
  assert_true(rest.is_empty())
  assert_eq(all.length(), 2 * 2 * 4 * 3)
  assert_eq(all[1].dport.to_string(), "65533:65534")
  assert_eq(all[3].sport.to_string(), "1")
  assert_eq(all[12].dst, @lib.IpRange::parse_cidr("255.255.255.255").unwrap())
  assert_eq(all[24].src, @lib.IpRange::parse_cidr("0.0.0.2/31").unwrap())
  for limit in 0..<(all.length() + 2) {
    let (parts, rest) = partition(region, spaces, limit)
    assert_eq(parts.length(), limit.min(all.length()))
    for i, part in parts {
      assert_eq(part, all[i])
    }
    assert_true(rest.length() <= 4)
    let cover = parts + rest
    let mut volume = 0
    for i, cell in cover {
      assert_true(
        region.src.contains(cell.src) && region.dst.contains(cell.dst),
      )
      assert_true(
        region.sport.contains(cell.sport) && region.dport.contains(cell.dport),
      )
      for j in 0..<i {
        let other = cover[j]
        assert_false(
          cell.src.overlaps(other.src) &&
          cell.dst.overlaps(other.dst) &&
          cell.sport.overlaps(other.sport) &&
          cell.dport.overlaps(other.dport),
        )
      }
      guard cell.src is V4(src) && cell.dst is V4(dst) else {
        fail("wrong address family")
      }
      volume += ((src.end - src.start).reinterpret_as_int() + 1) *
        ((dst.end - dst.start).reinterpret_as_int() + 1) *
        (cell.sport.end - cell.sport.start + 1) *
        (cell.dport.end - cell.dport.start + 1)
    }
    assert_eq(volume, 4 * 4 * 4 * 4)
  }
}

///|
test "IPv6 full-space cuts carry and borrow across the two halves without wrapping" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -s ::/64 -j ACCEPT
    #|-A INPUT -s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff -j ACCEPT
    #|COMMIT
  let parsed = @lib.parse_iptables_v6(rules)
  assert_true(parsed.diagnostics.is_empty())
  let region : Region = {
    src: @lib.IpRange::any_v6(),
    dst: @lib.IpRange::any_v6(),
    sport: @lib.PortRange::single(0).unwrap(),
    dport: @lib.PortRange::single(0).unwrap(),
  }
  let (parts, rest) = partition(region, input_spaces(parsed.policy, region), 3)
  assert_true(rest.is_empty())
  let max = 0xffff_ffff_ffff_ffffUL
  let middle = @lib.Ipv6Range::new(
    @lib.Ipv6Addr::new(1UL, 0UL),
    @lib.Ipv6Addr::new(max, max - 1UL),
  ).unwrap()
  assert_eq(parts.map(p => p.src), [
    @lib.IpRange::parse_cidr("::/64").unwrap(),
    V6(middle),
    @lib.IpRange::parse_cidr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").unwrap(),
  ])
}

///|
test "a 256^4 partition stops after seven rectangles without counting the product" {
  let rules = StringBuilder::StringBuilder()
  rules.write_string("*filter\n:INPUT DROP\n")
  for i in 0..<256 {
    rules.write_string(
      "-A INPUT -s 192.0.2.\{i} -d 198.51.100.\{i} -p tcp --sport \{i} --dport \{i} -j ACCEPT\n",
    )
  }
  rules.write_string("COMMIT\n")
  let parsed = @lib.parse_iptables_v4(rules.to_string())
  assert_true(parsed.diagnostics.is_empty())
  let region : Region = {
    src: @lib.IpRange::parse_cidr("192.0.2.0/24").unwrap(),
    dst: @lib.IpRange::parse_cidr("198.51.100.0/24").unwrap(),
    sport: @lib.PortRange::new(0, 255).unwrap(),
    dport: @lib.PortRange::new(0, 255).unwrap(),
  }
  let (parts, rest) = partition(region, input_spaces(parsed.policy, region), 7)
  assert_eq(parts.length(), 7)
  assert_eq(parts[6].dport.to_string(), "6")
  assert_eq(rest.length(), 4)
  assert_eq(rest[0].dport.to_string(), "7:255")
  assert_eq(rest[1].sport.to_string(), "1:255")
}
