///|
/// Each query fixes a single transport before either policy is opened.
pub struct ComparisonQuery {
  region : Region
  proto : @lib.Protocol
  in_iface : String?
  max_regions : Int32
  max_total_steps : Int32
  max_steps : Int32
}

///|
fn comparison_query(
  src : String,
  dst : String,
  sport : (Int32, Int32),
  dport : (Int32, Int32),
  max_regions : Int32,
  max_total_steps : Int32,
  max_steps : Int32,
  proto~ : @lib.Protocol = Tcp,
  in_iface? : String,
) -> ComparisonQuery raise VerifyError {
  validate_comparison_options(
    max_regions, max_total_steps, max_steps, proto, in_iface,
  )
  guard @lib.Ipv4Cidr::parse(src) is Some(s) &&
    @lib.Ipv4Cidr::parse(dst) is Some(d) else {
    raise Invalid("expected IPv4 addresses or CIDRs")
  }
  guard @lib.PortRange::new(sport.0, sport.1) is Some(sp) &&
    @lib.PortRange::new(dport.0, dport.1) is Some(dp) else {
    raise Invalid("expected inclusive port ranges in 0..65535")
  }
  {
    region: {
      src: V4(s.to_range()),
      dst: V4(d.to_range()),
      sport: sp,
      dport: dp,
    },
    proto,
    in_iface,
    max_regions,
    max_total_steps,
    max_steps,
  }
}

///|
pub fn parse_comparison_query(
  text : String,
) -> ComparisonQuery raise VerifyError {
  let value = @json.parse(
    text,
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    _ => raise Invalid("expected one JSON range object without duplicate keys")
  }
  guard value is Object(fields) else {
    raise Invalid("expected one JSON range object")
  }
  for key, _ in fields {
    match key {
      "src"
      | "dst"
      | "proto"
      | "sport"
      | "dport"
      | "inIface"
      | "maxRegions"
      | "maxTotalSteps"
      | "maxSteps" => ()
      _ =>
        raise Invalid(
          "unexpected range field (expected src, dst, proto, sport, dport, inIface, maxRegions, maxTotalSteps or maxSteps)",
        )
    }
  }
  guard fields.get("src") is Some(String(src)) &&
    fields.get("dst") is Some(String(dst)) else {
    raise Invalid("src and dst must be IPv4 addresses or CIDRs")
  }
  guard fields.get("proto") is Some(String(raw)) &&
    @lib.Protocol::parse(raw) is Some(proto) else {
    raise Invalid("compare-range requires proto tcp or udp")
  }
  let in_iface = match fields.get("inIface") {
    None => None
    Some(String(name)) => Some(name)
    _ => raise Invalid("inIface must be a string")
  }
  fn ports(key : String) -> (Int32, Int32) raise VerifyError {
    guard fields.contains(key) else { raise Invalid("missing \{key} in range") }
    let p = read_port_range(fields, key)
    (p.start, p.end)
  }
  fn budget(key : String, default_value : Int32) -> Int32 raise VerifyError {
    guard fields.get(key) is Some(number) else { return default_value }
    guard number is Number(n, ..) &&
      @compare.is_decimal(number) &&
      n <= 2147483647.0 else {
      raise Invalid("\{key} must be an unsigned decimal integer in range")
    }
    n.to_int()
  }
  comparison_query(
    src,
    dst,
    ports("sport"),
    ports("dport"),
    budget("maxRegions", 256),
    budget("maxTotalSteps", 50000),
    budget("maxSteps", 10000),
    proto~,
    in_iface?,
  )
}
