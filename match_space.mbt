///|
/// Closed L4 port interval `[start, end]` within `0..=65535`.
#derive(Eq, Debug)
pub struct PortRange {
  start : Int32
  end : Int32
}

///|
/// Canonical IP transport/network protocol selector.
/// Numeric protocol IDs (`6`, `17`, `1`, `58`, `0`) are normalized to their named variants
/// so rules written as `-p 6` and `-p tcp` compare identically.
#derive(Eq, Debug)
pub(all) enum Protocol {
  Any
  Tcp
  Udp
  Icmp
  Icmpv6
  Other(Int32)
}

///|
/// Unified L3 IP address interval supporting both IPv4 and IPv6 families.
#derive(Eq, Debug)
pub(all) enum IpRange {
  V4(Ipv4Range)
  V6(Ipv6Range)
}

///|
/// 5-tuple L3/L4 rule match space (`src_ip × dst_ip × proto × src_port × dst_port`).
#derive(Eq, Debug)
pub struct MatchSpace {
  src_ip : IpRange
  dst_ip : IpRange
  proto : Protocol
  src_port : PortRange
  dst_port : PortRange
}

///|
/// Returns the wildcard port interval covering all ports `[0, 65535]`.
pub fn PortRange::any() -> PortRange {
  { start: 0, end: 65535, }
}

///|
/// Creates a single-port interval `[port, port]`, returning `None` if out of `0..=65535`.
pub fn PortRange::single(port : Int32) -> PortRange? {
  if port >= 0 && port <= 65535 {
    Some({ start: port, end: port, })
  } else {
    None
  }
}

///|
/// Creates a validated closed port interval `[start, end]`.
/// Returns `None` when out of `0..=65535` or `start > end`.
pub fn PortRange::new(start : Int32, end : Int32) -> PortRange? {
  if start >= 0 && start <= end && end <= 65535 {
    Some({ start, end, })
  } else {
    None
  }
}

///|
/// Parses a port or port range in `iptables` (`"80"`, `"80:443"`, `":1024"`, `"1024:"`)
/// or ACL (`"80-443"`) syntax. Leading zeros (e.g. `"080"`) are rejected.
pub fn PortRange::parse(s : String) -> PortRange? {
  let colon_parts = s.split(":").collect()
  if colon_parts.length() > 2 {
    return None
  }
  if colon_parts.length() == 2 {
    if colon_parts[0].length() == 0 && colon_parts[1].length() == 0 {
      return None
    }
    let start = if colon_parts[0].length() == 0 {
      0
    } else {
      match parse_port_number(colon_parts[0]) {
        Some(p) => p
        None => return None
      }
    }
    let end = if colon_parts[1].length() == 0 {
      65535
    } else {
      match parse_port_number(colon_parts[1]) {
        Some(p) => p
        None => return None
      }
    }
    return PortRange::new(start, end)
  }
  let dash_parts = s.split("-").collect()
  if dash_parts.length() > 2 {
    return None
  }
  if dash_parts.length() == 2 {
    let start = match parse_port_number(dash_parts[0]) {
      Some(p) => p
      None => return None
    }
    let end = match parse_port_number(dash_parts[1]) {
      Some(p) => p
      None => return None
    }
    return PortRange::new(start, end)
  }
  match parse_port_number(s[:]) {
    Some(p) => Some({ start: p, end: p, })
    None => None
  }
}

///|
/// Returns `true` if `self` covers all ports `[0, 65535]`.
pub fn PortRange::is_any(self : PortRange) -> Bool {
  self.start == 0 && self.end == 65535
}

///|
/// Returns `true` if `self` completely covers `other`.
pub fn PortRange::contains(self : PortRange, other : PortRange) -> Bool {
  self.start <= other.start && self.end >= other.end
}

///|
/// Returns `true` if `port` falls inside `[self.start, self.end]`.
pub fn PortRange::contains_port(self : PortRange, port : Int32) -> Bool {
  self.start <= port && port <= self.end
}

///|
/// Returns `true` if `self` and `other` share at least one port.
pub fn PortRange::overlaps(self : PortRange, other : PortRange) -> Bool {
  self.start <= other.end && other.start <= self.end
}

///|
/// Formats a `PortRange` using `iptables` style (`"80"` or `"80:443"`).
pub fn PortRange::to_string(self : PortRange) -> String {
  if self.start == self.end {
    "\{self.start}"
  } else {
    "\{self.start}:\{self.end}"
  }
}

///|
/// Parses a protocol name (`"tcp"`, `"udp"`, `"icmp"`, `"icmpv6"`, `"all"`)
/// or canonical IP protocol number (`"0"`..`"255"`).
pub fn Protocol::parse(s : String) -> Protocol? {
  match s.to_lower() {
    "all" | "any" => Some(Any)
    "tcp" => Some(Tcp)
    "udp" => Some(Udp)
    "icmp" => Some(Icmp)
    "icmpv6" | "ipv6-icmp" => Some(Icmpv6)
    _ =>
      match parse_octet(s[:]) {
        Some(0) => Some(Any)
        Some(1) => Some(Icmp)
        Some(6) => Some(Tcp)
        Some(17) => Some(Udp)
        Some(58) => Some(Icmpv6)
        Some(n) => Some(Other(n))
        None => None
      }
  }
}

///|
/// Returns `true` if `self` matches every protocol matched by `other`.
pub fn Protocol::contains(self : Protocol, other : Protocol) -> Bool {
  match self {
    Any => true
    _ => self == other
  }
}

///|
/// Returns `true` if `self` and `other` can match a common packet protocol.
pub fn Protocol::overlaps(self : Protocol, other : Protocol) -> Bool {
  match (self, other) {
    (Any, _) | (_, Any) => true
    _ => self == other
  }
}

///|
/// Returns `true` if the protocol carries L4 source/destination ports (or is wildcard `Any`).
pub fn Protocol::supports_ports(self : Protocol) -> Bool {
  match self {
    Any | Tcp | Udp => true
    Icmp | Icmpv6 | Other(_) => false
  }
}

///|
/// Formats a `Protocol` back into canonical lowercase notation.
pub fn Protocol::to_string(self : Protocol) -> String {
  match self {
    Any => "all"
    Tcp => "tcp"
    Udp => "udp"
    Icmp => "icmp"
    Icmpv6 => "icmpv6"
    Other(n) => "\{n}"
  }
}

///|
/// Returns the wildcard IPv4 address interval `0.0.0.0/0`.
pub fn IpRange::any_v4() -> IpRange {
  V4({ start: 0U, end: 0xFFFFFFFFU, })
}

///|
/// Returns the wildcard IPv6 address interval `::/0`.
pub fn IpRange::any_v6() -> IpRange {
  V6({
    start: Ipv6Addr::new(0UL, 0UL),
    end: Ipv6Addr::new(0xFFFF_FFFF_FFFF_FFFFUL, 0xFFFF_FFFF_FFFF_FFFFUL),
  })
}

///|
/// Parses either an IPv4 or IPv6 CIDR/host string into a unified `IpRange`.
pub fn IpRange::parse_cidr(s : String) -> IpRange? {
  match Ipv4Cidr::parse(s) {
    Some(c) => Some(V4(c.to_range()))
    None =>
      match Ipv6Cidr::parse(s) {
        Some(c) => Some(V6(c.to_range()))
        None => None
      }
  }
}

///|
/// Returns `true` if `self` and `other` belong to the same IP family (both IPv4 or both IPv6).
pub fn IpRange::same_family(self : IpRange, other : IpRange) -> Bool {
  match (self, other) {
    (V4(_), V4(_)) | (V6(_), V6(_)) => true
    _ => false
  }
}

///|
/// Returns `true` if this interval covers the entire IPv4 (`0.0.0.0/0`) or IPv6 (`::/0`) space.
pub fn IpRange::is_any(self : IpRange) -> Bool {
  match self {
    V4(r) => r.start == 0U && r.end == 0xFFFFFFFFU
    V6(r) =>
      r.start == Ipv6Addr::new(0UL, 0UL) &&
      r.end == Ipv6Addr::new(0xFFFF_FFFF_FFFF_FFFFUL, 0xFFFF_FFFF_FFFF_FFFFUL)
  }
}

///|
/// Returns `true` if this `IpRange` is IPv6.
pub fn IpRange::is_v6(self : IpRange) -> Bool {
  match self {
    V6(_) => true
    V4(_) => false
  }
}

///|
/// Returns `true` if `self` completely covers `other` (cross-family comparisons always return `false`).
pub fn IpRange::contains(self : IpRange, other : IpRange) -> Bool {
  match (self, other) {
    (V4(a), V4(b)) => a.contains(b)
    (V6(a), V6(b)) => a.contains(b)
    _ => false
  }
}

///|
/// Returns `true` if `self` and `other` share at least one address (cross-family returns `false`).
pub fn IpRange::overlaps(self : IpRange, other : IpRange) -> Bool {
  match (self, other) {
    (V4(a), V4(b)) => a.overlaps(b)
    (V6(a), V6(b)) => a.overlaps(b)
    _ => false
  }
}

///|
/// Returns a wildcard IPv4 `MatchSpace` matching any IPv4 traffic.
pub fn MatchSpace::any_v4() -> MatchSpace {
  {
    src_ip: IpRange::any_v4(),
    dst_ip: IpRange::any_v4(),
    proto: Any,
    src_port: PortRange::any(),
    dst_port: PortRange::any(),
  }
}

///|
/// Returns a wildcard IPv6 `MatchSpace` matching any IPv6 traffic.
pub fn MatchSpace::any_v6() -> MatchSpace {
  {
    src_ip: IpRange::any_v6(),
    dst_ip: IpRange::any_v6(),
    proto: Any,
    src_port: PortRange::any(),
    dst_port: PortRange::any(),
  }
}

///|
/// Constructs a validated 5-tuple `MatchSpace`.
/// Returns `None` if `src_ip` and `dst_ip` mix IPv4/IPv6 families, or if non-port protocols
/// (e.g. ICMP) constrain `src_port` / `dst_port`.
pub fn MatchSpace::new(
  src_ip : IpRange,
  dst_ip : IpRange,
  proto : Protocol,
  src_port : PortRange,
  dst_port : PortRange,
) -> MatchSpace? {
  if !src_ip.same_family(dst_ip) {
    return None
  }
  if !proto.supports_ports() && (!src_port.is_any() || !dst_port.is_any()) {
    return None
  }
  Some({ src_ip, dst_ip, proto, src_port, dst_port, })
}

///|
/// Returns `true` if every packet matched by `other` is also matched by `self` (shadowing/redundancy check).
pub fn MatchSpace::contains(self : MatchSpace, other : MatchSpace) -> Bool {
  self.src_ip.contains(other.src_ip) &&
  self.dst_ip.contains(other.dst_ip) &&
  self.proto.contains(other.proto) &&
  self.src_port.contains(other.src_port) &&
  self.dst_port.contains(other.dst_port)
}

///|
/// Returns `true` if there exists at least one 5-tuple packet matched by both `self` and `other`.
pub fn MatchSpace::overlaps(self : MatchSpace, other : MatchSpace) -> Bool {
  self.src_ip.overlaps(other.src_ip) &&
  self.dst_ip.overlaps(other.dst_ip) &&
  self.proto.overlaps(other.proto) &&
  self.src_port.overlaps(other.src_port) &&
  self.dst_port.overlaps(other.dst_port)
}

///|
/// Returns `true` if a concrete IPv4 5-tuple packet falls inside `self`.
pub fn MatchSpace::matches_v4(
  self : MatchSpace,
  src : Ipv4Addr,
  dst : Ipv4Addr,
  proto : Protocol,
  src_port : Int32,
  dst_port : Int32,
) -> Bool {
  let src_ok = self.src_ip.contains(V4({ start: src.value, end: src.value, }))
  let dst_ok = self.dst_ip.contains(V4({ start: dst.value, end: dst.value, }))
  let port_ok = if proto.supports_ports() {
    self.src_port.contains_port(src_port) &&
    self.dst_port.contains_port(dst_port)
  } else {
    self.src_port.is_any() && self.dst_port.is_any()
  }
  src_ok && dst_ok && self.proto.contains(proto) && port_ok
}

///|
/// Returns `true` if a concrete IPv6 5-tuple packet falls inside `self`.
pub fn MatchSpace::matches_v6(
  self : MatchSpace,
  src : Ipv6Addr,
  dst : Ipv6Addr,
  proto : Protocol,
  src_port : Int32,
  dst_port : Int32,
) -> Bool {
  let src_ok = self.src_ip.contains(V6({ start: src, end: src, }))
  let dst_ok = self.dst_ip.contains(V6({ start: dst, end: dst, }))
  let port_ok = if proto.supports_ports() {
    self.src_port.contains_port(src_port) &&
    self.dst_port.contains_port(dst_port)
  } else {
    self.src_port.is_any() && self.dst_port.is_any()
  }
  src_ok && dst_ok && self.proto.contains(proto) && port_ok
}

///|
/// Parses a decimal port number `"0".."65535"` without leading zeros.
fn parse_port_number(part : StringView) -> Int32? {
  if part.length() == 0 || part.length() > 5 {
    return None
  }
  let mut n = 0
  let mut idx = 0
  for c in part {
    if idx == 0 && c == '0' && part.length() > 1 {
      return None
    }
    if c < '0' || c > '9' {
      return None
    }
    n = n * 10 + (c.to_int() - '0'.to_int())
    idx += 1
  }
  if n > 65535 {
    None
  } else {
    Some(n)
  }
}
