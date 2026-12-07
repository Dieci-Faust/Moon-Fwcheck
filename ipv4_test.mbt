///|
test "parse valid and invalid ipv4" {
  let ip = @moon_fwcheck.Ipv4Addr::parse("192.168.1.1").unwrap()
  assert_eq(ip.value, 0xC0A80101U)
  assert_eq(@moon_fwcheck.Ipv4Addr::parse("0.0.0.0").unwrap().value, 0U)
  assert_eq(
    @moon_fwcheck.Ipv4Addr::parse("255.255.255.255").unwrap().value,
    0xFFFFFFFFU,
  )
  assert_true(@moon_fwcheck.Ipv4Addr::parse("256.0.0.1") is None)
  assert_true(@moon_fwcheck.Ipv4Addr::parse("01.2.3.4") is None)
  assert_true(@moon_fwcheck.Ipv4Addr::parse("1.2.3") is None)
  assert_true(@moon_fwcheck.Ipv4Addr::parse("") is None)
}

///|
test "ipv4 to_string roundtrip" {
  let ip = @moon_fwcheck.Ipv4Addr::parse("192.168.1.42").unwrap()
  assert_eq(ip.to_string(), "192.168.1.42")
  assert_eq(
    @moon_fwcheck.Ipv4Addr::parse("0.0.0.0").unwrap().to_string(),
    "0.0.0.0",
  )
  assert_eq(
    @moon_fwcheck.Ipv4Addr::parse("255.255.255.255").unwrap().to_string(),
    "255.255.255.255",
  )
}

///|
test "ipv4 cidr parse and to_range" {
  // 全网 /0 边界
  let any = @moon_fwcheck.Ipv4Cidr::parse("0.0.0.0/0").unwrap().to_range()
  assert_eq(any.start, 0U)
  assert_eq(any.end, 0xFFFFFFFFU)
  // 主机位清零：10.1.2.3/16 -> 10.1.0.0 .. 10.1.255.255
  let sub = @moon_fwcheck.Ipv4Cidr::parse("10.1.2.3/16").unwrap().to_range()
  assert_eq(sub.start, 0x0A010000U)
  assert_eq(sub.end, 0x0A01FFFFU)
  // 裸 IP 等价 /32
  let host = @moon_fwcheck.Ipv4Cidr::parse("10.1.2.3").unwrap().to_range()
  assert_eq(host.start, 0x0A010203U)
  assert_eq(host.end, 0x0A010203U)
  // 联动区间包含判断
  let big = @moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/8").unwrap().to_range()
  assert_true(big.contains(sub))
  assert_true(sub.contains(host))
  assert_false(sub.contains(big))
  // 非法输入全部拦截
  assert_true(@moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/33") is None)
  assert_true(@moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/-1") is None)
  assert_true(@moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/08") is None)
  assert_true(@moon_fwcheck.Ipv4Cidr::parse("10.0.0.0/16/8") is None)
  assert_true(@moon_fwcheck.Ipv4Cidr::parse("abc") is None)
}

///|
test "ipv4 range to_cidr exact roundtrip and non-cidr rejection" {
  for
    s in ["0.0.0.0/0", "0.0.0.0/1", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.3/32"] {
    let c = @moon_fwcheck.Ipv4Cidr::parse(s).unwrap()
    assert_eq(c.to_range().to_cidr(), Some(c))
  }
  let non_cidr = @moon_fwcheck.Ipv4Range::new(0x0A000001U, 0x0A000002U).unwrap()
  assert_true(non_cidr.to_cidr() is None)
}
