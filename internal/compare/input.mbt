///|
pub(all) suberror CompareError {
  Invalid(String)
}

///|
#derive(@json.FromJson)
priv struct Probe {
  src : String
  dst : String
  proto : String
  sport : Int32?
  dport : Int32?
  inIface : String?
  outIface : String?
  chain : String?
  maxSteps : Int32?
}

///|
/// Shared by compare and verify. Preserve source number tokens when decoding.
pub fn parse_query(value : Json, ipv6 : Bool) -> Query raise CompareError {
  guard value is Object(fields) else { raise Invalid("expected an object") }
  // A typo in a field such as chain or inIface must not silently remove it.
  for key, field in fields {
    match key {
      "sport" | "dport" | "maxSteps" =>
        // Check the source token even if Double rounded it to an integer.
        if !is_decimal(field) {
          raise Invalid("\{key} must be an unsigned decimal integer")
        }
      "src" | "dst" | "proto" | "inIface" | "outIface" | "chain" =>
        if field is Null {
          raise Invalid("\{key} cannot be null")
        }
      _ =>
        raise Invalid(
          "unknown packet field (expected src, dst, proto, sport, dport, inIface, outIface, chain or maxSteps)",
        )
    }
  }
  let p : Probe = @json.from_json(value) catch {
    _ => raise Invalid("check src, dst, proto and packet field types")
  }
  guard @lib.IpAddr::parse(p.src) is Some(src) &&
    @lib.IpAddr::parse(p.dst) is Some(dst) &&
    (src is V6(_)) == ipv6 &&
    (dst is V6(_)) == ipv6 else {
    raise Invalid("src and dst must match the selected address family")
  }
  guard @lib.Protocol::parse(p.proto) is Some(proto) && proto != Any else {
    raise Invalid("proto must name a concrete protocol")
  }
  let (sport, dport) = match (proto.supports_ports(), p.sport, p.dport) {
    (true, Some(s), Some(d)) if s >= 0 && s <= 65535 && d >= 0 && d <= 65535 =>
      (s, d)
    (true, _, _) =>
      raise Invalid("TCP/UDP require integer sport and dport in 0..65535")
    (false, None, None) => (0, 0)
    _ => raise Invalid("sport and dport apply only to TCP/UDP")
  }
  for name in [p.chain, p.inIface, p.outIface] {
    if name is Some(n) && (n.is_empty() || @terminal.check_name(n) is Some(_)) {
      raise Invalid("invalid chain or interface name")
    }
  }
  let max_steps = p.maxSteps.unwrap_or(10000)
  guard 1 <= max_steps && max_steps <= 100000 else {
    raise Invalid("maxSteps must be in 1..100000")
  }
  guard @lib.Packet::new(
      src,
      dst,
      proto,
      sport,
      dport,
      in_iface?=p.inIface,
      out_iface?=p.outIface,
    )
    is Some(packet) else {
    raise Invalid("protocol does not match the selected address family")
  }
  { packet, chain: p.chain.unwrap_or("INPUT"), max_steps, }
}

///|
/// The decoder must retain original numeric tokens (preserve_number_repr).
pub fn is_decimal(value : Json) -> Bool {
  value is Number(_, repr=Some(raw)) &&
  !raw.is_empty() &&
  raw.iter().all(c => '0' <= c && c <= '9')
}

///|
pub fn queries_from_json(
  input : Json,
  ipv6 : Bool,
  max_packets~ : Int32,
) -> Array[Query] raise CompareError {
  guard input is Array(items) &&
    !items.is_empty() &&
    items.length() <= max_packets else {
    raise Invalid("expected a JSON array of 1..\{max_packets} packets")
  }
  let queries = []
  for i, value in items {
    let query = parse_query(value, ipv6) catch {
      Invalid(reason) => raise Invalid("packets[\{i}]: \{reason}")
    }
    queries.push(query)
  }
  queries
}

///|
pub fn parse_queries(
  text : String,
  ipv6 : Bool,
  max_packets~ : Int32,
) -> Array[Query] raise CompareError {
  let input = @json.parse(
    text,
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    _ => raise Invalid("expected a JSON packet array without duplicate keys")
  }
  queries_from_json(input, ipv6, max_packets~)
}
