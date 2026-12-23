///|
priv struct Query {
  first_packet : Bool?
  packet : @lib.Packet
  route : Route?
  max_steps : Int32
}

///|
priv struct Route {
  kind : String
  dst : @lib.Ipv4Addr
  out_iface : String?
}

///|
fn parse_route(value : Json) -> Route raise PathError {
  guard value is Object(fields) else {
    raise Invalid("route must be an object")
  }
  for key, _ in fields {
    guard key is ("kind" | "dst" | "outIface") else {
      raise Invalid("unknown route field (expected kind, dst or outIface)")
    }
  }
  guard fields.get("kind") is Some(String(kind)) &&
    kind is ("local" | "forward") else {
    raise Invalid("route.kind must be local or forward")
  }
  guard fields.get("dst") is Some(String(ip)) &&
    @lib.Ipv4Addr::parse(ip) is Some(dst) else {
    raise Invalid("route.dst must be a single IPv4 address")
  }
  let out_iface = match fields.get("outIface") {
    None => None
    Some(_) if kind == "local" =>
      raise Invalid("route.outIface is only valid for forwarding")
    Some(String(name)) if !name.is_empty() && @terminal.check_name(name) is None =>
      Some(name)
    _ => raise Invalid("invalid route.outIface")
  }
  { kind, dst, out_iface, }
}

///|
fn parse_query(text : String) -> Query raise PathError {
  let input = @json.parse(
    text,
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    _ => raise Invalid("expected a JSON path query without duplicate keys")
  }
  guard input is Object(fields) && fields.get("packet") is Some(Object(packet)) else {
    raise Invalid("expected a path query with a packet object")
  }
  for key, _ in fields {
    guard key
      is ("firstPacketOfNewConnection" | "packet" | "route" | "maxSteps") else {
      raise Invalid(
        "unknown path field (expected firstPacketOfNewConnection, packet, route or maxSteps)",
      )
    }
  }
  let first_packet = match fields.get("firstPacketOfNewConnection") {
    None => None
    Some(True) => Some(true)
    Some(False) => Some(false)
    _ => raise Invalid("firstPacketOfNewConnection must be a boolean")
  }
  for key, _ in packet {
    guard key is ("src" | "dst" | "proto" | "sport" | "dport" | "inIface") else {
      raise Invalid(
        "unknown path packet field (expected src, dst, proto, sport, dport or inIface)",
      )
    }
  }
  // Reuse the single-packet decoder's default and exact numeric checks.
  // Only the top-level query can set this shared two-table limit.
  if fields.get("maxSteps") is Some(limit) {
    packet["maxSteps"] = limit
  }
  let query = @compare.parse_query(Json::object(packet), false) catch {
    @compare.Invalid(reason) => raise Invalid(reason)
  }
  guard query.packet.proto is (Tcp | Udp) else {
    raise Invalid("path packet protocol must be TCP or UDP")
  }
  let route = match fields.get("route") {
    None => None
    Some(value) => Some(parse_route(value))
  }
  { first_packet, packet: query.packet, route, max_steps: query.max_steps, }
}
