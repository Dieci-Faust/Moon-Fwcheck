///|
/// Fix one entry, family, transport, interface context and optional state for both sides.
pub struct ComparisonQuery {
  region : Region
  ipv6 : Bool
  proto : @lib.Protocol
  chain : String
  in_iface : String?
  out_iface : String?
  ctstate : String?
  max_regions : Int32
  max_total_steps : Int32
  max_steps : Int32
}

///|
pub const DefaultComparisonRegions : Int32 = 256

///|
pub const DefaultComparisonTotalSteps : Int32 = 50000

///|
pub const DefaultComparisonSteps : Int32 = 10000

///|
/// Common admission path for native callers and decoded JSON fields.
pub fn comparison_query(
  src : String,
  dst : String,
  sport : (Int32, Int32),
  dport : (Int32, Int32),
  max_regions : Int32,
  max_total_steps : Int32,
  max_steps : Int32,
  ipv6~ : Bool = false,
  proto~ : @lib.Protocol = Tcp,
  chain~ : String = DefaultComparisonEntry,
  in_iface? : String,
  out_iface? : String,
  ctstate? : String,
) -> ComparisonQuery raise VerifyError {
  validate_comparison_options(
    max_regions, max_total_steps, max_steps, proto, chain, in_iface, out_iface, ctstate,
  )
  guard @lib.IpRange::parse_cidr(src) is Some(s) &&
    s.is_v6() == ipv6 &&
    @lib.IpRange::parse_cidr(dst) is Some(d) &&
    d.is_v6() == ipv6 else {
    let family = if ipv6 { "IPv6" } else { "IPv4" }
    raise Invalid("expected \{family} addresses or CIDRs")
  }
  guard @lib.PortRange::new(sport.0, sport.1) is Some(sp) &&
    @lib.PortRange::new(dport.0, dport.1) is Some(dp) else {
    raise Invalid("expected inclusive port ranges in 0..65535")
  }
  {
    region: { src: s, dst: d, sport: sp, dport: dp, },
    ipv6,
    proto,
    chain,
    in_iface,
    out_iface,
    ctstate,
    max_regions,
    max_total_steps,
    max_steps,
  }
}

///|
pub fn parse_comparison_query(
  text : String,
  ipv6~ : Bool = false,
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
      | "chain"
      | "inIface"
      | "outIface"
      | "ctstate"
      | "maxRegions"
      | "maxTotalSteps"
      | "maxSteps" => ()
      _ =>
        raise Invalid(
          "unexpected range field (expected src, dst, proto, sport, dport, chain, inIface, outIface, ctstate, maxRegions, maxTotalSteps or maxSteps)",
        )
    }
  }
  guard fields.get("src") is Some(String(src)) &&
    fields.get("dst") is Some(String(dst)) else {
    let family = if ipv6 { "IPv6" } else { "IPv4" }
    raise Invalid("src and dst must be \{family} addresses or CIDRs")
  }
  guard fields.get("proto") is Some(String(raw)) &&
    @lib.Protocol::parse(raw) is Some(proto) else {
    raise Invalid("compare-range requires proto tcp or udp")
  }
  fn name(key : String) -> String? raise VerifyError {
    match fields.get(key) {
      None => None
      Some(String(value)) => Some(value)
      _ => raise Invalid("\{key} must be a string")
    }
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
    budget("maxRegions", DefaultComparisonRegions),
    budget("maxTotalSteps", DefaultComparisonTotalSteps),
    budget("maxSteps", DefaultComparisonSteps),
    ipv6~,
    proto~,
    chain=name("chain").unwrap_or(DefaultComparisonEntry),
    in_iface?=name("inIface"),
    out_iface?=name("outIface"),
    ctstate?=name("ctstate"),
  )
}
