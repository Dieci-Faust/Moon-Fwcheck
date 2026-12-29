///|
// Keep the ordered replay independent of partition's interface predicate.
// Admission requires a concrete name even for the empty prefix "+".
fn comparison_interface(
  rule : @lib.Rule,
  in_iface : String?,
  out_iface? : String,
) -> Bool raise VerifyError {
  guard !rule.negate_in_iface && !rule.negate_out_iface else {
    raise Invalid("unsupported comparison interface after preflight")
  }
  fn matches(selector : String?, actual : String?) -> Bool raise VerifyError {
    guard selector is Some(pattern) else { return true }
    guard actual is Some(name) else {
      raise Invalid("missing admitted comparison interface")
    }
    match pattern.strip_suffix("+") {
      Some(prefix) => name.has_prefix(prefix)
      None => name == pattern
    }
  }
  let inbound = matches(rule.in_iface, in_iface)
  let outbound = matches(rule.out_iface, out_iface)
  inbound && outbound
}

///|
// Use closed endpoints directly, without relying on contains/overlaps used
// to select cuts. Negation exchanges full containment and disjointness.
fn[A : Compare] uniform_interval(
  lo : A,
  hi : A,
  start : A,
  end : A,
  inside : Bool,
) -> Bool {
  if inside {
    lo <= start && end <= hi
  } else {
    hi < start || end < lo
  }
}

///|
fn uniform_address(
  selector : @lib.IpRange,
  axis : @lib.IpRange,
  inside : Bool,
) -> Bool raise VerifyError {
  match (selector, axis) {
    (V4(a), V4(b)) => uniform_interval(a.start, a.end, b.start, b.end, inside)
    (V6(a), V6(b)) => uniform_interval(a.start, a.end, b.start, b.end, inside)
    _ => raise Invalid("mixed address families in comparison rule")
  }
}

///|
// Adjacent runs are coalesced. One run must contain the whole interval,
// or every run must miss it. Covering both endpoints alone is insufficient.
fn uniform_ports(
  selector : @lib.PortSet,
  axis : @lib.PortRange,
  inside : Bool,
) -> Bool {
  if selector.is_any() {
    return inside
  }
  for r in selector.ranges() {
    if r.end < axis.start {
      continue
    }
    if axis.end < r.start {
      break
    }
    return inside && r.start <= axis.start && axis.end <= r.end
  }
  !inside
}

///|
// Earlier uniform steps put the entire cell at the same instruction and
// return stack. A hit needs every selector to hold throughout the cell.
// A skip needs one selector to fail throughout it (independent axes).
fn check_uniform_match(
  box : Region,
  proto : @lib.Protocol,
  rule : @lib.MatchSpace,
  hit : Bool,
  negate_src~ : Bool = false,
  negate_dst~ : Bool = false,
  negate_sport~ : Bool = false,
  negate_dport~ : Bool = false,
) -> Unit raise VerifyError {
  if !(rule.proto is Any) && rule.proto != proto {
    guard !hit else { raise Invalid("nonuniform comparison cell") }
    return
  }
  // Short-circuit before reading multiport runs when an address decides.
  let uniform = if hit {
    uniform_address(rule.src_ip, box.src, !negate_src) &&
    uniform_address(rule.dst_ip, box.dst, !negate_dst) &&
    uniform_ports(rule.src_port, box.sport, !negate_sport) &&
    uniform_ports(rule.dst_port, box.dport, !negate_dport)
  } else {
    uniform_address(rule.src_ip, box.src, negate_src) ||
    uniform_address(rule.dst_ip, box.dst, negate_dst) ||
    uniform_ports(rule.src_port, box.sport, negate_sport) ||
    uniform_ports(rule.dst_port, box.dport, negate_dport)
  }
  guard uniform else { raise Invalid("nonuniform comparison cell") }
}
