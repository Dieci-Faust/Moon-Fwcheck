///|
/// Closed IPv4 address interval `[start, end]` represented as 32-bit unsigned integers.
#derive(Eq, Debug)
pub struct Ipv4Range {
  start : UInt32
  end : UInt32
}

///|
/// Creates a validated closed IPv4 interval `[start, end]`.
/// Returns `None` when `start > end`.
pub fn Ipv4Range::new(start : UInt32, end : UInt32) -> Ipv4Range? {
  if start <= end {
    Some({ start, end, })
  } else {
    None
  }
}

///|
/// Returns `true` if `self` completely covers `other` (`self.start <= other.start` and `self.end >= other.end`).
pub fn Ipv4Range::contains(self : Ipv4Range, other : Ipv4Range) -> Bool {
  self.start <= other.start && self.end >= other.end
}

///|
/// Returns `true` if `self` and `other` share at least one IPv4 address.
pub fn Ipv4Range::overlaps(self : Ipv4Range, other : Ipv4Range) -> Bool {
  self.start <= other.end && other.start <= self.end
}

///|
/// Returns the current crate version banner.
pub fn version() -> String {
  "moon-fwcheck 0.1.0"
}
