///|
let sample_range =
  #|{"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[22,23],"expect":"DROP"}

///|
test "range mode accepts CIDRs, hosts, and inclusive port endpoints only by opt-in" {
  let text = "[\{sample_range}]"
  let request = parse_ranges(text, false, max_ranges=1)[0]
  assert_eq(request.expected, Exact(Drop))
  assert_eq(request.proto, Tcp)
  assert_eq(request.chain, "INPUT")
  assert_eq(request.max_steps, 10000)
  assert_eq(request.in_iface, None)
  assert_eq(
    request.region.src,
    @lib.IpRange::parse_cidr("192.0.2.0/30").unwrap(),
  )
  assert_eq(
    request.region.dst,
    @lib.IpRange::parse_cidr("198.51.100.20/32").unwrap(),
  )
  assert_eq(request.region.sport, @lib.PortRange::single(42000).unwrap())
  assert_eq(request.region.dport, @lib.PortRange::new(22, 23).unwrap())
  for
    input in [
      text,
      text.replace(old="[22,23]", new="22"),
      text.replace(old="/30", new=""),
    ] {
    assert_true(
      (Some(parse_requirements(input, false, max_packets=1)) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
}

///|
test "IPv6 ranges preserve interfaces, non-port protocols and step limits" {
  let text =
    #|[{"src":"::/0","dst":"2001:db8::/64","proto":"58","expect":"NO_ACCEPT","inIface":"br0","outIface":"eth0","chain":"FORWARD","maxSteps":1},
    #|{"src":"::1","dst":"::ffff:192.0.2.1","proto":"udp","sport":[0,65535],"dport":[65535,65535],"expect":"REJECT"}]
  let requests = parse_ranges(text, true, max_ranges=2)
  let first = requests[0]
  assert_eq(first.proto, Icmpv6)
  assert_eq(first.expected, NoAccept)
  assert_eq(first.region.sport, @lib.PortRange::single(0).unwrap())
  assert_eq(first.region.dport, @lib.PortRange::single(0).unwrap())
  assert_true(first.region.src.is_any())
  assert_eq(first.chain, "FORWARD")
  assert_eq(first.max_steps, 1)
  assert_eq(first.in_iface, Some("br0"))
  assert_eq(first.out_iface, Some("eth0"))
  assert_eq(requests[1].region.sport, @lib.PortRange::any())
  assert_eq(requests[1].region.dport, @lib.PortRange::single(65535).unwrap())
  assert_true(
    (Some(parse_ranges(text, true, max_ranges=1)) catch { Invalid(_) => None })
    is None,
  )
}

///|
test "range endpoint and packet validation retain the failing item index" {
  let good = sample_range
  let invalid = [
    good.replace(old="/30", new="/33"),
    good.replace(old="198.51.100.20", new="::/0"),
    good.replace(old="tcp", new="all"),
    good.replace(old="tcp", new="icmp"),
    good.replace(old="DROP", new="DENY"),
    good.replace(old="42000", new="42000.0"),
    good.replace(old="42000", new="42000,\"maxSteps\":1e1"),
    good.replace(old="42000", new="42000,\"inIface\":\"bad name\""),
    good.replace(old="42000", new="42000,\"chian\":\"INPUT\""),
    good.replace(old="\"sport\":42000,", new=""),
    good.replace(old="\"src\":\"192.0.2.0/30\",", new=""),
  ]
  for
    value in [
      "null", "\"22:23\"", "[]", "[22]", "[22,23,24]", "[23,22]", "[-0,1]", "[2e1,22]",
      "[22,22.000000000000001]", "[22,\"23\"]", "[22,65536]", "[22,4294967320]",
      "[0,[1,2]]",
    ] {
    invalid.push(good.replace(old="[22,23]", new=value))
  }
  for bad in invalid {
    let error = try {
      ignore(parse_ranges("[\{good},\{bad}]", false, max_ranges=2))
      ""
    } catch {
      Invalid(reason) => reason
    }
    assert_true(error.has_prefix("requirements[1]:"))
  }
}
