///|
/// 128-bit IPv6 address stored in network byte order as two 64-bit unsigned halves (`hi`, `lo`).
#derive(Eq, Compare, Debug)
pub struct Ipv6Addr {
  hi : UInt64
  lo : UInt64
}

///|
/// Closed IPv6 address interval `[start, end]`.
#derive(Eq, Debug)
pub struct Ipv6Range {
  start : Ipv6Addr
  end : Ipv6Addr
}

///|
/// IPv6 CIDR subnet consisting of an IPv6 address and prefix length (`0..=128`).
#derive(Eq, Debug)
pub struct Ipv6Cidr {
  addr : Ipv6Addr
  prefix_len : Int32
}

///|
/// Constructs an `Ipv6Addr` from its high 64 bits and low 64 bits.
pub fn Ipv6Addr::new(hi : UInt64, lo : UInt64) -> Ipv6Addr {
  { hi, lo, }
}

///|
/// Creates a validated closed IPv6 interval `[start, end]`.
/// Returns `None` when `start > end`.
pub fn Ipv6Range::new(start : Ipv6Addr, end : Ipv6Addr) -> Ipv6Range? {
  if start <= end {
    Some({ start, end, })
  } else {
    None
  }
}

///|
/// Returns `true` if `self` completely covers `other`.
pub fn Ipv6Range::contains(self : Ipv6Range, other : Ipv6Range) -> Bool {
  self.start <= other.start && self.end >= other.end
}

///|
/// Returns `true` if `self` and `other` share at least one IPv6 address.
pub fn Ipv6Range::overlaps(self : Ipv6Range, other : Ipv6Range) -> Bool {
  self.start <= other.end && other.start <= self.end
}

///|
/// Converts a closed `Ipv6Range` back into an exact `Ipv6Cidr` if it is CIDR-aligned,
/// or `None` for non-CIDR arbitrary ranges. Explicitly guards `/0`, `/64`, and `/128`
/// boundaries to avoid 64-bit shift wraparound.
pub fn Ipv6Range::to_cidr(self : Ipv6Range) -> Ipv6Cidr? {
  let all_ones = 0xFFFF_FFFF_FFFF_FFFFUL
  if self.start.hi == 0UL &&
    self.start.lo == 0UL &&
    self.end.hi == all_ones &&
    self.end.lo == all_ones {
    return Some({ addr: { hi: 0UL, lo: 0UL, }, prefix_len: 0, })
  }
  if self.start == self.end {
    return Some({ addr: self.start, prefix_len: 128, })
  }
  let diff_hi = self.start.hi ^ self.end.hi
  let prefix_len = if diff_hi != 0UL {
    diff_hi.clz()
  } else {
    64 + (self.start.lo ^ self.end.lo).clz()
  }
  if prefix_len <= 0 || prefix_len >= 128 {
    return None
  }
  if prefix_len == 64 {
    if self.start.hi == self.end.hi &&
      self.start.lo == 0UL &&
      self.end.lo == all_ones {
      Some({ addr: { hi: self.start.hi, lo: 0UL, }, prefix_len: 64, })
    } else {
      None
    }
  } else if prefix_len < 64 {
    let mask_hi = all_ones << (64 - prefix_len)
    let host_hi = all_ones ^ mask_hi
    if (self.start.hi & host_hi) == 0UL &&
      self.start.lo == 0UL &&
      (self.end.hi & host_hi) == host_hi &&
      self.end.lo == all_ones &&
      (self.start.hi & mask_hi) == (self.end.hi & mask_hi) {
      Some({ addr: { hi: self.start.hi, lo: 0UL, }, prefix_len, })
    } else {
      None
    }
  } else {
    let mask_lo = all_ones << (128 - prefix_len)
    let host_lo = all_ones ^ mask_lo
    if self.start.hi == self.end.hi &&
      (self.start.lo & host_lo) == 0UL &&
      (self.end.lo & host_lo) == host_lo &&
      (self.start.lo & mask_lo) == (self.end.lo & mask_lo) {
      Some({ addr: self.start, prefix_len, })
    } else {
      None
    }
  }
}

///|
/// Parses an IPv6 address, including `::` compression and an optional dotted IPv4 tail.
pub fn Ipv6Addr::parse(s : String) -> Ipv6Addr? {
  let halves = s.split("::").collect()
  let groups : Array[Int32] = []
  if halves.length() == 1 {
    let parsed = match parse_hextet_list(halves[0], allow_v4_tail=true) {
      Some(xs) => xs
      None => return None
    }
    if parsed.length() != 8 {
      return None
    }
    for x in parsed {
      groups.push(x)
    }
  } else if halves.length() == 2 {
    let left = match parse_hextet_list(halves[0], allow_v4_tail=false) {
      Some(xs) => xs
      None => return None
    }
    let right = match parse_hextet_list(halves[1], allow_v4_tail=true) {
      Some(xs) => xs
      None => return None
    }
    let missing = 8 - left.length() - right.length()
    if missing < 1 {
      return None
    }
    for x in left {
      groups.push(x)
    }
    for _ in 0..<missing {
      groups.push(0)
    }
    for x in right {
      groups.push(x)
    }
  } else {
    return None
  }
  let hi = (groups[0].to_uint64() << 48) |
    (groups[1].to_uint64() << 32) |
    (groups[2].to_uint64() << 16) |
    groups[3].to_uint64()
  let lo = (groups[4].to_uint64() << 48) |
    (groups[5].to_uint64() << 32) |
    (groups[6].to_uint64() << 16) |
    groups[7].to_uint64()
  Some({ hi, lo, })
}

///|
/// Formats an `Ipv6Addr` into 8-group lowercase hexadecimal notation.
pub fn Ipv6Addr::to_string(self : Ipv6Addr) -> String {
  let g0 = ((self.hi >> 48) & 0xFFFFUL).to_string(radix=16)
  let g1 = ((self.hi >> 32) & 0xFFFFUL).to_string(radix=16)
  let g2 = ((self.hi >> 16) & 0xFFFFUL).to_string(radix=16)
  let g3 = (self.hi & 0xFFFFUL).to_string(radix=16)
  let g4 = ((self.lo >> 48) & 0xFFFFUL).to_string(radix=16)
  let g5 = ((self.lo >> 32) & 0xFFFFUL).to_string(radix=16)
  let g6 = ((self.lo >> 16) & 0xFFFFUL).to_string(radix=16)
  let g7 = (self.lo & 0xFFFFUL).to_string(radix=16)
  "\{g0}:\{g1}:\{g2}:\{g3}:\{g4}:\{g5}:\{g6}:\{g7}"
}

///|
/// Parses an IPv6 CIDR string (`"2001:db8::/32"`) or bare host IP (`"::1"` as `/128`).
pub fn Ipv6Cidr::parse(s : String) -> Ipv6Cidr? {
  let parts = s.split("/").collect()
  if parts.length() == 1 {
    let addr = match Ipv6Addr::parse(s) {
      Some(x) => x
      None => return None
    }
    return Some({ addr, prefix_len: 128, })
  }
  if parts.length() == 2 {
    let addr = match Ipv6Addr::parse(parts[0].to_owned()) {
      Some(x) => x
      None => return None
    }
    let prefix_len = match parse_ipv6_prefix_len(parts[1]) {
      Some(x) => x
      None => return None
    }
    return Some({ addr, prefix_len, })
  }
  None
}

///|
/// Converts an `Ipv6Cidr` subnet into its closed `[start, end]` address interval.
pub fn Ipv6Cidr::to_range(self : Ipv6Cidr) -> Ipv6Range {
  let all_ones = 0xFFFF_FFFF_FFFF_FFFFUL
  if self.prefix_len == 0 {
    return {
      start: { hi: 0UL, lo: 0UL, },
      end: { hi: all_ones, lo: all_ones, },
    }
  }
  if self.prefix_len == 128 {
    return { start: self.addr, end: self.addr, }
  }
  if self.prefix_len == 64 {
    return {
      start: { hi: self.addr.hi, lo: 0UL, },
      end: { hi: self.addr.hi, lo: all_ones, },
    }
  }
  if self.prefix_len < 64 {
    let mask = all_ones << (64 - self.prefix_len)
    let start_hi = self.addr.hi & mask
    let end_hi = start_hi | mask.lnot()
    return {
      start: { hi: start_hi, lo: 0UL, },
      end: { hi: end_hi, lo: all_ones, },
    }
  }
  let mask = all_ones << (128 - self.prefix_len)
  let start_lo = self.addr.lo & mask
  let end_lo = start_lo | mask.lnot()
  {
    start: { hi: self.addr.hi, lo: start_lo, },
    end: { hi: self.addr.hi, lo: end_lo, },
  }
}

///|
/// Parses a 1..4 hex digit IPv6 group (`"0"`..`"ffff"`, case-insensitive; leading zeros allowed).
fn parse_hextet(part : StringView) -> Int32? {
  if part.length() == 0 || part.length() > 4 {
    return None
  }
  let mut n = 0
  for c in part {
    let digit = if c >= '0' && c <= '9' {
      c.to_int() - '0'.to_int()
    } else if c >= 'a' && c <= 'f' {
      c.to_int() - 'a'.to_int() + 10
    } else if c >= 'A' && c <= 'F' {
      c.to_int() - 'A'.to_int() + 10
    } else {
      return None
    }
    n = n * 16 + digit
  }
  Some(n)
}

///|
/// RFC 4291 §2.2 permits dotted decimal only in the final 32 bits.
fn parse_hextet_list(
  segment : StringView,
  allow_v4_tail~ : Bool,
) -> Array[Int32]? {
  if segment.length() == 0 {
    return Some([])
  }
  let out : Array[Int32] = []
  let parts = segment.split(":")
  for part in parts {
    match parse_hextet(part) {
      Some(v) => out.push(v)
      None => {
        guard allow_v4_tail &&
          parts.next() is None &&
          part.length() <= 15 &&
          Ipv4Addr::parse(part.to_owned()) is Some(addr) else {
          return None
        }
        out.push((addr.value >> 16).reinterpret_as_int())
        out.push((addr.value & 0xFFFFU).reinterpret_as_int())
        return Some(out)
      }
    }
  }
  Some(out)
}

///|
/// Parses an IPv6 CIDR prefix length `"0".."128"` without leading zeros.
fn parse_ipv6_prefix_len(part : StringView) -> Int32? {
  match parse_octet(part) {
    Some(n) => if n <= 128 { Some(n) } else { None }
    None => None
  }
}
