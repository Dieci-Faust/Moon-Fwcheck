///|
// Divide into blocks of 2^(32-prefix) addresses. UInt64 can represent the
// entire /0 block size and the exclusive upper bound of the last block.
fn m11_block(host : UInt32, prefix : Int32) -> (UInt32, UInt32) {
  let size = 1UL << (32 - prefix)
  let first = host.to_uint64() / size * size
  (first.to_uint(), (first + size - 1UL).to_uint())
}

///|
test "M11 independent IPv4 source and destination checks for every prefix" {
  let hit = m11_expect(Hit(Permit, 0), 1, (5, 1, 2))
  let pending = m11_expect(Pending, 1, (2, 1, 6))
  let miss = m11_expect(Tail(Deny), 2, (2, 1, 6))
  let mut seed = 0x4d313131U
  fn sample() -> UInt32 {
    seed = seed ^ (seed << 13)
    seed = seed ^ (seed >> 17)
    seed = seed ^ (seed << 5)
    seed
  }
  let mut checked = 0
  for prefix in 0..<33 {
    let src = 0xcbab89a5U
    let dst = 0x3454765aU
    let (s0, s1) = m11_block(src, prefix)
    let (d0, d1) = m11_block(dst, prefix)
    let left = m11_fixture(
      "source/\{prefix}",
      m11_text("-A INPUT -s 203.171.137.165/\{prefix} -p all -j ACCEPT"),
      [m11_rule(Permit, Wildcard, (5, 1, 2), src=(s0, s1))],
    )
    let right = m11_fixture(
      "destination/\{prefix}",
      m11_text("-A INPUT -d 52.84.118.90/\{prefix} -p tcp -j ACCEPT"),
      [m11_rule(Permit, TcpOnly, (5, 1, 2), dst=(d0, d1))],
    )
    // Test each immediate neighbour with the opposite selector matching.
    // Clamp at the IPv4 extrema instead of wrapping the sample address.
    let points = [
      (src, dst),
      (s0, d1),
      (s1, d0),
      (if s0 == 0U { 0U } else { s0 - 1U }, dst),
      (if s1 == 0xffffffffU { s1 } else { s1 + 1U }, dst),
      (src, if d0 == 0U { 0U } else { d0 - 1U }),
      (src, if d1 == 0xffffffffU { d1 } else { d1 + 1U }),
      (0U, 0xffffffffU),
      (0x7fffffffU, 0x80000000U),
      (0x80000000U, 0x7fffffffU),
    ]
    for _ in 0..<8 {
      points.push((sample(), sample()))
    }
    for limit in [1, 2] {
      let pair = m11_pair(left, right, limit, all_addresses=true)
      let gap = if limit == 1 { pending } else { miss }
      for (s, d) in points {
        let p : M11Point = { src: s, dst: d, sport: 0, dport: 65535, }
        // Count common leading bits independently of the block arithmetic.
        let a = if (s ^ src).clz() >= prefix { hit } else { gap }
        let b = if (d ^ dst).clz() >= prefix { hit } else { gap }
        left.check(pair, Left, p, limit, a)
        right.check(pair, Right, p, limit, b)
        checked += 2
      }
    }
  }
  assert_eq(checked, 2376)
}

///|
test "M11 four insertions, overlapping CIDRs, sparse ports and every step boundary" {
  let text =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -s 128.0.0.1/1 -p tcp --dport 8000:8100 -j ACCEPT
    #|-A INPUT -d 255.255.255.255/31 -p any -j DROP
    #|-A INPUT -s 127.255.255.255/1 -p tcp --dport 0 -j ACCEPT
    #|-I INPUT 2 -d 255.255.255.255/32 -p tcp --sport 65535 -j ACCEPT
    #|-I INPUT 1 -s 203.0.113.255/23 -p 6 -m multiport --dports 65535,8008:8010,8000,8004:8006,8003,8005:8007,0 -j DROP
    #|[0:0] -I INPUT 2 -d 192.0.255.255/15 -p tcp -m multiport --sports 65533:65535,100,102:105,104:108,0,42 --dport 8000:8010 -j DROP
    #|-I INPUT 1 -s 203.0.113.255 -d 192.1.0.0 -p tcp --sport 42 --dport 8000 -j ACCEPT
    #|-A INPUT -p tcp --dport 65535 -j ACCEPT
    #|COMMIT
  // The two insertions at position 2 displace different rules.
  let chain = m11_fixture("overlap", text, [
    m11_rule(
      Permit,
      TcpOnly,
      (9, 1, 2),
      src=(0xcb0071ffU, 0xcb0071ffU),
      dst=(0xc0010000U, 0xc0010000U),
      sports=[(42, 42)],
      dports=[(8000, 8000)],
    ),
    m11_rule(Deny, TcpOnly, (7, 1, 2), src=(0xcb007000U, 0xcb0071ffU), dports=[
      (0, 0),
      (8000, 8000),
      (8003, 8010),
      (65535, 65535),
    ]),
    m11_rule(
      Deny,
      TcpOnly,
      (8, 7, 2),
      dst=(0xc0000000U, 0xc001ffffU),
      sports=[(0, 0), (42, 42), (100, 100), (102, 108), (65533, 65535)],
      dports=[(8000, 8010)],
    ),
    m11_rule(Permit, TcpOnly, (3, 1, 2), src=(0x80000000U, 0xffffffffU), dports=[
      (8000, 8100),
    ]),
    m11_rule(Permit, TcpOnly, (6, 1, 2), dst=(0xffffffffU, 0xffffffffU), sports=[
      (65535, 65535),
    ]),
    m11_rule(Deny, Wildcard, (4, 1, 2), dst=(0xfffffffeU, 0xffffffffU)),
    m11_rule(Permit, TcpOnly, (5, 1, 2), src=(0U, 0x7fffffffU), dports=[(0, 0)]),
    m11_rule(Permit, TcpOnly, (10, 1, 2), dports=[(65535, 65535)]),
  ])
  let empty = m11_fixture("empty", empty_input, [])
  let stops = [
    m11_expect(Hit(Permit, 0), 1, (9, 1, 2)),
    m11_expect(Hit(Deny, 1), 2, (7, 1, 2)),
    m11_expect(Hit(Deny, 2), 3, (8, 7, 2)),
    m11_expect(Hit(Permit, 3), 4, (3, 1, 2)),
    m11_expect(Hit(Permit, 4), 5, (6, 1, 2)),
    m11_expect(Hit(Deny, 5), 6, (4, 1, 2)),
    m11_expect(Hit(Permit, 6), 7, (5, 1, 2)),
    m11_expect(Hit(Permit, 7), 8, (10, 1, 2)),
    m11_expect(Tail(Deny), 9, (2, 1, 6)),
  ]
  // Hand-calculated terminal step (one-based) for each packet.
  let cases = [
    (0xcb0071ffU, 0xc0010000U, 42, 8000, 1),
    (0xcb0071ffU, 0xc000ffffU, 42, 8000, 2),
    (0xcb007000U, 0xc0010000U, 42, 8000, 2),
    (0xcb0070ffU, 0xc0010000U, 42, 8003, 2),
    (0xcb007100U, 0xc0010000U, 42, 8007, 2),
    (0xcb0071ffU, 0xc0010000U, 42, 8010, 2),
    (0xcb0071ffU, 0xc0010000U, 42, 8001, 3),
    (0xcb0071ffU, 0xc001ffffU, 108, 8002, 3),
    (0xcb006fffU, 0xc0000000U, 100, 8000, 3),
    (0xcb007200U, 0xc0000000U, 65533, 8000, 3),
    (0xcb0071ffU, 0xc0010000U, 101, 8001, 4),
    (0xcb0071ffU, 0xc0010000U, 109, 8002, 4),
    (0xcb0071ffU, 0xc0020000U, 108, 8002, 4),
    (0x80000000U, 0U, 0, 8100, 4),
    (0xffffffffU, 0xffffffffU, 65535, 65535, 5),
    (0xffffffffU, 0xffffffffU, 65534, 65535, 6),
    (0U, 0xfffffffeU, 65535, 0, 6),
    (0U, 0U, 65535, 0, 7),
    (0x7fffffffU, 0U, 0, 0, 7),
    (0U, 0xfffffffdU, 65535, 65535, 8),
    (0x80000000U, 0U, 0, 0, 9),
    (0xffffffffU, 0U, 0, 8101, 9),
  ]
  for limit in 1..<10 {
    let pair = m11_pair(chain, empty, limit, all_addresses=true)
    for (src, dst, sport, dport, step) in cases {
      let expected = if limit < step {
        m11_expect(Pending, limit, stops[limit].position)
      } else {
        stops[step - 1]
      }
      chain.check(pair, Left, { src, dst, sport, dport, }, limit, expected)
    }
  }
  assert_eq(cases.length() * 9, 198)
}
