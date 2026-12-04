///|
/// 32-bit IPv4 address stored in network byte order (`UInt32`).
#derive(Eq, Debug)
pub struct Ipv4Addr {
  value : UInt32
}

///|
/// IPv4 CIDR subnet consisting of an IPv4 address and prefix length (`0..=32`).
#derive(Eq, Debug)
pub struct Ipv4Cidr {
  addr : Ipv4Addr
  prefix_len : Int32
}

///|
/// Parses a dotted-decimal IPv4 string (e.g. `"192.168.1.1"`).
pub fn Ipv4Addr::parse(s : String) -> Ipv4Addr? {
  let parts = s.split(".").collect()
  if parts.length() != 4 {
    return None
  }
  match
    (
      parse_octet(parts[0]),
      parse_octet(parts[1]),
      parse_octet(parts[2]),
      parse_octet(parts[3]),
    ) {
    (Some(a), Some(b), Some(c), Some(d)) => {
      let a = a.reinterpret_as_uint()
      let b = b.reinterpret_as_uint()
      let c = c.reinterpret_as_uint()
      let d = d.reinterpret_as_uint()
      let value = (a << 24) | (b << 16) | (c << 8) | d
      Some({ value, })
    }
    _ => None
  }
}

///|
/// Formats an `Ipv4Addr` back into dotted-decimal notation.
pub fn Ipv4Addr::to_string(self : Ipv4Addr) -> String {
  let v = self.value
  let a = (v >> 24) & 0xFFU
  let b = (v >> 16) & 0xFFU
  let c = (v >> 8) & 0xFFU
  let d = v & 0xFFU
  "\{a}.\{b}.\{c}.\{d}"
}

///|
/// Parses an IPv4 CIDR string (`"10.1.0.0/16"`) or bare host IP (`"10.1.2.3"` as `/32`).
pub fn Ipv4Cidr::parse(s : String) -> Ipv4Cidr? {
  let parts = s.split("/").collect()
  if parts.length() == 1 {
    let addr = match Ipv4Addr::parse(s) {
      Some(x) => x
      None => return None
    }
    return Some({ addr, prefix_len: 32, })
  }
  if parts.length() == 2 {
    let addr = match Ipv4Addr::parse(parts[0].to_owned()) {
      Some(x) => x
      None => return None
    }
    let prefix_len = match parse_prefix_len(parts[1]) {
      Some(x) => x
      None => return None
    }
    return Some({ addr, prefix_len, })
  }
  None
}

///|
/// Converts an `Ipv4Cidr` subnet into its closed `[start, end]` address interval.
pub fn Ipv4Cidr::to_range(self : Ipv4Cidr) -> Ipv4Range {
  if self.prefix_len == 0 {
    return { start: 0U, end: 0xFFFFFFFFU, }
  }
  if self.prefix_len == 32 {
    return { start: self.addr.value, end: self.addr.value, }
  }
  let mask = 0xFFFFFFFFU << (32 - self.prefix_len)
  let start = self.addr.value & mask
  let end = start | mask.lnot()
  { start, end, }
}

///|
/// Parses a decimal octet `"0".."255"` without leading zeros.
fn parse_octet(part : StringView) -> Int32? {
  if part.length() == 0 || part.length() > 3 {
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
  if n > 255 {
    None
  } else {
    Some(n)
  }
}

///|
/// Parses a CIDR prefix length `"0".."32"` without leading zeros.
fn parse_prefix_len(part : StringView) -> Int32? {
  match parse_octet(part) {
    Some(n) => if n <= 32 { Some(n) } else { None }
    None => None
  }
}
