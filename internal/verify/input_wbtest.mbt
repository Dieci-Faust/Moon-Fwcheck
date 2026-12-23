///|
test "identical packets preserve distinct expectations in input order" {
  let input =
    #|[
    #|  {"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22,"expect":"NO_ACCEPT"},
    #|  {"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22,"expect":"DROP"}
    #|]
  let requests = parse_requirements(input, false, max_packets=2)
  assert_eq(requests.map(r => r.expected), [NoAccept, Exact(Drop)])
  assert_eq(requests[0].query.packet, requests[1].query.packet)
  assert_eq(requests[0].query.chain, "INPUT")
  assert_eq(requests[0].query.max_steps, 10000)
  let policy = @lib.parse_iptables_v4(
      "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j REJECT\nCOMMIT\n",
    ).policy
  assert_eq(verify(policy, requests).map(c => c.status), [Satisfied, Violated])
  let rejected = try {
    ignore(@compare.parse_queries(input, false, max_packets=2))
    false
  } catch {
    Invalid(reason) => reason.has_prefix("packets[0]: unknown packet field")
  }
  assert_true(rejected)
}

///|
test "IPv6 expectations keep protocol, interface and replay limits" {
  let input =
    #|[
    #|  {"expect":"REJECT","src":"2001:db8::1","dst":"2001:db8::2","proto":"58","chain":"FORWARD","inIface":"eth0","outIface":"br0","maxSteps":1},
    #|  {"src":"2001:db8::1","expect":"ACCEPT","dst":"2001:db8::2","proto":"udp","sport":0,"dport":65535,"maxSteps":100000}
    #|]
  let requests = parse_requirements(input, true, max_packets=2)
  assert_eq(requests.map(r => r.expected), [Exact(Reject), Exact(Accept)])
  let first = requests[0].query
  assert_eq(first.packet.proto, Icmpv6)
  assert_eq(first.chain, "FORWARD")
  assert_eq(first.packet.in_iface, Some("eth0"))
  assert_eq(first.packet.out_iface, Some("br0"))
  assert_eq(first.max_steps, 1)
  let second = requests[1].query
  assert_eq(second.packet.src_port, 0)
  assert_eq(second.packet.dst_port, 65535)
  assert_eq(second.max_steps, 100000)
}

///|
let verify_input_item =
  #|{"src":"192.0.2.1","dst":"198.51.100.2","proto":"tcp","sport":42000,"dport":22,"expect":"ACCEPT"}

///|
test "missing, mistyped and invalid expectations and probes report their array index" {
  let good = verify_input_item
  for
    bad in [
      "null",
      "[]",
      good.replace(old=",\"expect\":\"ACCEPT\"", new=""),
      good.replace(old="\"ACCEPT\"", new="null"),
      good.replace(old="\"ACCEPT\"", new="true"),
      good.replace(old="ACCEPT", new="accept"),
      good.replace(old="ACCEPT", new="DENY"),
      good.replace(old="ACCEPT", new="NO_ACCEPT "),
      good.replace(old="22", new="22.000000000000000001"),
      good.replace(old="22", new="2.2e1"),
      good.replace(old="22", new="-0"),
      good.replace(old="22", new="22,\"maxSteps\":1.0"),
      good.replace(old="22", new="22,\"chian\":\"FORWARD\""),
      good.replace(old="22", new="22,\"outIface\":\"eth 0\""),
      good.replace(old="tcp", new="icmp"),
      good.replace(old="192.0.2.1", new="2001:db8::1"),
    ] {
    let message = try {
      ignore(parse_requirements("[\{good},\{bad}]", false, max_packets=2))
      ""
    } catch {
      Invalid(reason) => reason
    }
    assert_true(message.has_prefix("requirements[1]:"))
  }
}

///|
test "a null packet field names both the requirement and the field" {
  for name in ["src", "dst", "proto", "chain", "inIface", "outIface"] {
    let item = @json.parse(verify_input_item)
    guard item is Object(fields) else { fail("expected a packet object") }
    fields[name] = Json::null()
    let reason = try {
      ignore(
        parse_requirements(
          "[\{verify_input_item},\{item.stringify()}]",
          false,
          max_packets=2,
        ),
      )
      ""
    } catch {
      Invalid(message) => message
    }
    assert_eq(reason, "requirements[1]: \{name} cannot be null")
  }
}

///|
test "invalid JSON, duplicate keys and batch count errors fail the request" {
  let item = verify_input_item
  let repeated = item.replace(old="22", new="22,\"\\u0065xpect\":\"DROP\"")
  for
    invalid in [
      "[]",
      item,
      "[\{item},]",
      "[\{item},\{item}]",
      "[\{repeated}]",
      "[\{item}]".replace(old="22", new="22,\"dport\":23"),
    ] {
    assert_true(
      (Some(parse_requirements(invalid, false, max_packets=1)) catch {
        Invalid(_) => None
      })
      is None,
    )
  }
}
