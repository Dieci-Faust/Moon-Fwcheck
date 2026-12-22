///|
test "ipv6 range new, contains, and overlaps" {
  let a = @moon_fwcheck.Ipv6Addr::new(0x2001_0db8_0000_0000UL, 0UL)
  let b = @moon_fwcheck.Ipv6Addr::new(0x2001_0db8_0000_0000UL, 0xFFFFUL)
  let c = @moon_fwcheck.Ipv6Addr::new(0x2001_0db8_0000_0001UL, 0UL)
  // 合法与非法区间构造
  assert_true(@moon_fwcheck.Ipv6Range::new(b, a) is None)
  let r_small = @moon_fwcheck.Ipv6Range::new(a, b).unwrap()
  let r_big = @moon_fwcheck.Ipv6Range::new(a, c).unwrap()
  let r_disjoint = @moon_fwcheck.Ipv6Range::new(c, c).unwrap()
  // 包含与相交（含反向/交错部分重叠回归测试）
  assert_true(r_big.contains(r_small))
  assert_false(r_small.contains(r_big))
  assert_true(r_big.overlaps(r_small))
  assert_true(r_small.overlaps(r_big))
  assert_true(r_big.overlaps(r_disjoint))
  assert_true(r_disjoint.overlaps(r_big))
  assert_false(r_small.overlaps(r_disjoint))
  assert_false(r_disjoint.overlaps(r_small))
  let p1 = @moon_fwcheck.Ipv6Range::new(
    @moon_fwcheck.Ipv6Addr::new(0UL, 1UL),
    @moon_fwcheck.Ipv6Addr::new(0UL, 7UL),
  ).unwrap()
  let p2 = @moon_fwcheck.Ipv6Range::new(
    @moon_fwcheck.Ipv6Addr::new(0UL, 5UL),
    @moon_fwcheck.Ipv6Addr::new(0UL, 10UL),
  ).unwrap()
  assert_true(p1.overlaps(p2))
  assert_true(p2.overlaps(p1))
}

///|
test "parse valid and invalid ipv6" {
  // 全零 :: 与回环 ::1
  let zero = @moon_fwcheck.Ipv6Addr::parse("::").unwrap()
  assert_eq(zero.hi, 0UL)
  assert_eq(zero.lo, 0UL)
  let loopback = @moon_fwcheck.Ipv6Addr::parse("::1").unwrap()
  assert_eq(loopback.hi, 0UL)
  assert_eq(loopback.lo, 1UL)
  // 尾部省略与中间省略（含大小写与前导零）
  let link_local = @moon_fwcheck.Ipv6Addr::parse("fe80::").unwrap()
  assert_eq(link_local.hi, 0xFE80_0000_0000_0000UL)
  assert_eq(link_local.lo, 0UL)
  let doc = @moon_fwcheck.Ipv6Addr::parse("2001:0DB8::1").unwrap()
  assert_eq(doc.hi, 0x2001_0DB8_0000_0000UL)
  assert_eq(doc.lo, 1UL)
  // 完整 8 组
  let full = @moon_fwcheck.Ipv6Addr::parse(
    "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
  ).unwrap()
  assert_eq(full.hi, 0x2001_0DB8_85A3_0000UL)
  assert_eq(full.lo, 0x0000_8A2E_0370_7334UL)
  // 非法格式全部拦截
  assert_true(@moon_fwcheck.Ipv6Addr::parse("") is None)
  assert_true(@moon_fwcheck.Ipv6Addr::parse(":::") is None)
  assert_true(@moon_fwcheck.Ipv6Addr::parse("2001::1::2") is None)
  assert_true(@moon_fwcheck.Ipv6Addr::parse(":2001:db8::1") is None)
  assert_true(@moon_fwcheck.Ipv6Addr::parse("2001:db8::1:") is None)
  assert_true(@moon_fwcheck.Ipv6Addr::parse("1:2:3:4:5:6:7:8::") is None)
  assert_true(@moon_fwcheck.Ipv6Addr::parse("2001:db8::12345") is None)
  assert_true(@moon_fwcheck.Ipv6Addr::parse("2001:db8::g1") is None)
  assert_true(@moon_fwcheck.Ipv6Addr::parse("1:2:3:4:5:6:7") is None)
}

///|
test "IPv6 dotted tail occupies the last two hextets and stays IPv6" {
  for
    (mixed, hex) in [
      ("::ffff:192.0.2.1", "::ffff:c000:201"),
      ("::0.0.0.0", "::"),
      ("64:ff9b::203.0.113.9", "64:ff9b::cb00:7109"),
      ("1:2:3:4:5:6:255.255.255.255", "1:2:3:4:5:6:ffff:ffff"),
    ] {
    let expected = @moon_fwcheck.Ipv6Addr::parse(hex).unwrap()
    assert_eq(@moon_fwcheck.IpAddr::parse(mixed), Some(V6(expected)))
  }
  assert_eq(
    @moon_fwcheck.Ipv6Cidr::parse("::ffff:192.0.2.1/120").unwrap().to_range(),
    @moon_fwcheck.Ipv6Cidr::parse("::ffff:c000:200/120").unwrap().to_range(),
  )
  for
    bad in [
      "192.0.2.1", "::ffff:192.00.2.1", "::ffff:256.0.2.1", "::ffff:192.0.2", "192.0.2.1::",
      "::192.0.2.1:0", "1:2:3:4:5:192.0.2.1", "1:2:3:4:5:6::192.0.2.1", "1:2:3:4:5:6:7:192.0.2.1",
    ] {
    assert_true(@moon_fwcheck.Ipv6Addr::parse(bad) is None)
  }
}

///|
test "ipv6 to_string roundtrip" {
  let doc = @moon_fwcheck.Ipv6Addr::parse("2001:0DB8::1").unwrap()
  assert_eq(doc.to_string(), "2001:db8:0:0:0:0:0:1")
  assert_eq(@moon_fwcheck.Ipv6Addr::parse(doc.to_string()).unwrap(), doc)
  let zero = @moon_fwcheck.Ipv6Addr::parse("::").unwrap()
  assert_eq(zero.to_string(), "0:0:0:0:0:0:0:0")
}

///|
test "ipv6 cidr parse and to_range" {
  // /0 全网边界
  let any = @moon_fwcheck.Ipv6Cidr::parse("::/0").unwrap().to_range()
  assert_eq(any.start, @moon_fwcheck.Ipv6Addr::new(0UL, 0UL))
  assert_eq(
    any.end,
    @moon_fwcheck.Ipv6Addr::new(
      0xFFFF_FFFF_FFFF_FFFFUL, 0xFFFF_FFFF_FFFF_FFFFUL,
    ),
  )
  // /32（掩码落在 hi）
  let net32 = @moon_fwcheck.Ipv6Cidr::parse("2001:db8:1234::5/32")
    .unwrap()
    .to_range()
  assert_eq(
    net32.start,
    @moon_fwcheck.Ipv6Addr::new(0x2001_0DB8_0000_0000UL, 0UL),
  )
  assert_eq(
    net32.end,
    @moon_fwcheck.Ipv6Addr::new(
      0x2001_0DB8_FFFF_FFFFUL, 0xFFFF_FFFF_FFFF_FFFFUL,
    ),
  )
  // /64（正好切在 hi/lo 交界）
  let net64 = @moon_fwcheck.Ipv6Cidr::parse("2001:db8:1:2::abcd/64")
    .unwrap()
    .to_range()
  assert_eq(
    net64.start,
    @moon_fwcheck.Ipv6Addr::new(0x2001_0DB8_0001_0002UL, 0UL),
  )
  assert_eq(
    net64.end,
    @moon_fwcheck.Ipv6Addr::new(
      0x2001_0DB8_0001_0002UL, 0xFFFF_FFFF_FFFF_FFFFUL,
    ),
  )
  // /96（掩码落在 lo：保留 lo 高 32 位 0001:0002，清零低 32 位 0003:abcd）
  let net96 = @moon_fwcheck.Ipv6Cidr::parse("2001:db8:0:0:1:2:3:abcd/96")
    .unwrap()
    .to_range()
  assert_eq(
    net96.start,
    @moon_fwcheck.Ipv6Addr::new(
      0x2001_0DB8_0000_0000UL, 0x0001_0002_0000_0000UL,
    ),
  )
  assert_eq(
    net96.end,
    @moon_fwcheck.Ipv6Addr::new(
      0x2001_0DB8_0000_0000UL, 0x0001_0002_FFFF_FFFFUL,
    ),
  )
  // 裸地址等价 /128
  let host = @moon_fwcheck.Ipv6Cidr::parse("2001:db8:0:0:1:2::1")
    .unwrap()
    .to_range()
  assert_eq(
    host.start,
    @moon_fwcheck.Ipv6Addr::new(
      0x2001_0DB8_0000_0000UL, 0x0001_0002_0000_0001UL,
    ),
  )
  assert_eq(
    host.end,
    @moon_fwcheck.Ipv6Addr::new(
      0x2001_0DB8_0000_0000UL, 0x0001_0002_0000_0001UL,
    ),
  )
  // 包含关系联动：/0 ⊃ /32 ⊃ /64, /32 ⊃ /96 ⊃ /128
  assert_true(any.contains(net32))
  assert_true(net32.contains(net64))
  assert_true(net32.contains(net96))
  assert_true(net96.contains(host))
  assert_false(net64.contains(net32))
  // 非法输入拦截
  assert_true(@moon_fwcheck.Ipv6Cidr::parse("::/129") is None)
  assert_true(@moon_fwcheck.Ipv6Cidr::parse("::/-1") is None)
  assert_true(@moon_fwcheck.Ipv6Cidr::parse("::/08") is None)
  assert_true(@moon_fwcheck.Ipv6Cidr::parse("::/64/32") is None)
  assert_true(@moon_fwcheck.Ipv6Cidr::parse("not-an-ip") is None)
}

///|
test "ipv6 range to_cidr exact roundtrip across /0, /1, /32, /64, /96, /128 and non-cidr rejection" {
  for
    s in [
      "::/0", "::/1", "2001:db8::/32", "2001:db8:1:2::/64", "2001:db8:0:0:1:2::/96",
      "2001:db8::1/128",
    ] {
    let c = @moon_fwcheck.Ipv6Cidr::parse(s).unwrap()
    assert_eq(c.to_range().to_cidr(), Some(c))
  }
  let non_cidr = @moon_fwcheck.Ipv6Range::new(
    @moon_fwcheck.Ipv6Addr::new(0UL, 1UL),
    @moon_fwcheck.Ipv6Addr::new(0UL, 2UL),
  ).unwrap()
  assert_true(non_cidr.to_cidr() is None)
}
