///|
let packet_fields : String =
  #|"src":"192.0.2.1","dst":"198.51.100.9","proto":"6","sport":0,"dport":65535

///|
test "path query keeps omitted first-packet and route distinct from false and local" {
  let q = parse_query("{\"packet\":{\{packet_fields}}}")
  assert_eq(q.first_packet, None)
  assert_true(q.route is None)
  assert_eq(q.max_steps, 10000)
  assert_eq(q.packet.proto, Tcp)
  assert_eq(q.packet.src_port, 0)
  assert_eq(q.packet.dst_port, 65535)
  assert_eq(q.packet.in_iface, None)
  let local_input =
    #|{"firstPacketOfNewConnection":false,"maxSteps":1,
    #| "packet":{"src":"192.0.2.1","dst":"198.51.100.9","proto":"UDP","sport":1,"dport":53},
    #| "route":{"kind":"local","dst":"198.51.100.9"}}
  let q = parse_query(local_input)
  assert_eq(q.first_packet, Some(false))
  assert_true(q.route is Some({ kind: "local", out_iface: None, .. }))
  assert_eq(q.max_steps, 1)
  assert_eq(q.packet.proto, Udp)
  let forward =
    #|{"firstPacketOfNewConnection":true,"maxSteps":100000,
    #| "packet":{"src":"192.0.2.1","dst":"198.51.100.9","proto":"17","sport":0,"dport":53,"inIface":"-lan"},
    #| "route":{"kind":"forward","dst":"198.51.100.20","outIface":"br+"}}
  let q = parse_query(forward)
  assert_eq(q.first_packet, Some(true))
  assert_eq(q.max_steps, 100000)
  assert_eq(q.packet.proto, Udp)
  assert_eq(q.packet.in_iface, Some("-lan"))
  assert_eq(q.packet.out_iface, None)
  assert_eq(q.route.unwrap().dst.to_string(), "198.51.100.20")
  assert_eq(q.route.unwrap().out_iface, Some("br+"))
}

///|
fn reject_path_input(text : String) -> Unit raise {
  let rejected = try {
    ignore(parse_query(text))
    false
  } catch {
    Invalid(_) => true
  }
  assert_true(rejected, msg="unexpectedly accepted \{text}")
}

///|
test "path query rejects extra fields, duplicate decoded keys and non-integer step tokens" {
  for text in ["", "[]", "{}", "null", "{\"packet\":null}", "{\"packet\":[]}"] {
    reject_path_input(text)
  }
  let base = "{\"packet\":{\{packet_fields}},"
  for
    field in [
      "\"chain\":\"INPUT\"",
      "\"tableIndex\":0",
      "\"expect\":\"DROP\"",
      "\"firstPacketOfNewConnection\":null",
      "\"firstPacketOfNewConnection\":1",
      "\"firstPacketOfNewConnection\":\"true\"",
      "\"packet\":{\{packet_fields}}",
      "\"maxSteps\":1,\"max\\u0053teps\":2",
    ] {
    reject_path_input(base + field + "}")
  }
  for
    n in [
      "null", "\"2\"", "-1", "0", "1.0", "1e0", "1.00000000000000001", "100001",
      "4294967297",
    ] {
    reject_path_input(base + "\"maxSteps\":\{n}}")
  }
}

///|
test "path packet accepts only a concrete IPv4 TCP or UDP packet with no routing fields" {
  for
    field in [
      "\"outIface\":\"br0\"",
      "\"chain\":\"FORWARD\"",
      "\"expect\":\"DROP\"",
      "\"maxSteps\":2",
      "\"src\":\"192.0.2.1\"",
      "\"inIface\":null",
      "\"inIface\":\"x y\"",
      "\"inIface\":\"\"",
      "\"inIface\":\"\{"月".repeat(129)}\"",
    ] {
    reject_path_input("{\"packet\":{\{packet_fields},\{field}}}")
  }
  let prefix = "{\"packet\":{\"src\":\"192.0.2.1\",\"dst\":\"198.51.100.9\","
  reject_path_input(prefix + "\"proto\":\"icmp\"}}")
  reject_path_input(prefix + "\"proto\":\"tcp\",\"sport\":1}}")
  for port in ["[1,2]", "0.0", "-0", "65536", "null", "\"22\""] {
    reject_path_input(
      prefix + "\"proto\":\"tcp\",\"sport\":1,\"dport\":\{port}}}",
    )
  }
  for addr in ["192.0.2.0/24", "::1"] {
    let fields = packet_fields.replace_all(old="192.0.2.1", new=addr)
    reject_path_input("{\"packet\":{\{fields}}}")
  }
}

///|
test "path route requires a single destination and reserves outIface for forwarding" {
  let prefix = "{\"packet\":{\{packet_fields}},\"route\":"
  let route = "{\"kind\":\"forward\",\"dst\":\"198.51.100.9\""
  let q = parse_query(prefix + route + "}}")
  assert_true(q.route is Some({ kind: "forward", out_iface: None, .. }))
  for
    value in [
      "null",
      "{}",
      "[]",
      "{\"kind\":\"local\"}",
      "{\"dst\":\"198.51.100.9\"}",
      "{\"kind\":\"LOCAL\",\"dst\":\"198.51.100.9\"}",
      "{\"kind\":\"local\",\"dst\":\"198.51.100.9\",\"outIface\":\"eth0\"}",
      "{\"kind\":\"local\",\"dst\":\"::1\"}",
      "{\"kind\":\"forward\",\"dst\":\"198.51.100.9/32\"}",
      route + ",\"kind\":\"local\"}",
      route + ",\"inIface\":\"eth0\"}",
    ] {
    reject_path_input(prefix + value + "}")
  }
  for
    name in [
      "null",
      "1",
      "\"\"",
      "\"a b\"",
      "\"a\\nb\"",
      "\"\{"月".repeat(129)}\"",
    ] {
    reject_path_input(prefix + route + ",\"outIface\":\{name}}}")
  }
}
