///|
fn read_ip_range(
  fields : Map[String, Json],
  key : String,
) -> @lib.IpRange raise VerifyError {
  guard fields.get(key) is Some(String(text)) &&
    @lib.IpRange::parse_cidr(text) is Some(range) else {
    raise Invalid("\{key} must be an IP address or CIDR")
  }
  fields[key] = Json::string(first_ip(range).to_string())
  range
}

///|
fn port_endpoint(value : Json) -> Int32? {
  guard value is Number(n, ..) && @compare.is_decimal(value) && n <= 65535.0 else {
    return None
  }
  Some(n.to_int())
}

///|
fn read_port_range(
  fields : Map[String, Json],
  key : String,
) -> @lib.PortRange raise VerifyError {
  guard fields.get(key) is Some(value) else {
    // Keep the key absent so the packet validator still rejects missing
    // TCP/UDP ports. Other protocols use 0 only as an internal placeholder.
    return @lib.PortRange::single(0).unwrap()
  }
  let (lo, hi) = match value {
    Array([a, b]) => (a, b)
    _ => (value, value)
  }
  guard port_endpoint(lo) is Some(start) &&
    port_endpoint(hi) is Some(end) &&
    @lib.PortRange::new(start, end) is Some(range) else {
    raise Invalid(
      "\{key} must be a port or [lo,hi] with 0 <= lo <= hi <= 65535",
    )
  }
  fields[key] = lo
  range
}

///|
pub fn parse_ranges(
  text : String,
  ipv6 : Bool,
  max_ranges~ : Int32,
) -> Array[RangeRequirement] raise VerifyError {
  parse_items(text, max_ranges, (fields, expected) => {
    let region : Region = {
      src: read_ip_range(fields, "src"),
      dst: read_ip_range(fields, "dst"),
      sport: read_port_range(fields, "sport"),
      dport: read_port_range(fields, "dport"),
    }
    // Family, protocol, ports, names, step budget and unexpected fields
    // follow the same checks as one concrete packet.
    let query = packet_query(fields, ipv6)
    {
      region,
      proto: query.packet.proto,
      chain: query.chain,
      in_iface: query.packet.in_iface,
      out_iface: query.packet.out_iface,
      max_steps: query.max_steps,
      expected,
    }
  })
}
