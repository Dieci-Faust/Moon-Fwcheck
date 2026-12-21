///|
/// CIDR keys for both address axes, including library-supplied arbitrary ranges.
priv enum CandidateCidr {
  V4Cidr(Ipv4Cidr)
  V6Cidr(Ipv6Cidr)
  V4NonCidr
  V6NonCidr
}

///|
/// A non-CIDR range needs a linear fallback in its address family.
fn candidate_cidr(range : IpRange) -> CandidateCidr {
  match range {
    V4(r) =>
      match r.to_cidr() {
        Some(cidr) => V4Cidr(cidr)
        None => V4NonCidr
      }
    V6(r) =>
      match r.to_cidr() {
        Some(cidr) => V6Cidr(cidr)
        None => V6NonCidr
      }
  }
}

///|
/// Family- and IP-dimension-indexed bucket of live exact chain-terminating rules.
/// Rules with `src_ip.is_any() && !dst_ip.is_any()` are indexed by `dst_ip` trie instead of
/// crowding the root `0.0.0.0/0` / `::/0` node of the `src_ip` trie (P2-1).
priv struct ExactRuleIndex {
  src_v4_trie : Ipv4Trie[Int32]
  src_v6_trie : Ipv6Trie[Int32]
  src_v4_non_cidr : Array[Int32]
  src_v6_non_cidr : Array[Int32]
  src_v4_all : Array[Int32]
  src_v6_all : Array[Int32]
  dst_v4_trie : Ipv4Trie[Int32]
  dst_v6_trie : Ipv6Trie[Int32]
  dst_v4_non_cidr : Array[Int32]
  dst_v6_non_cidr : Array[Int32]
  dst_v4_all : Array[Int32]
  dst_v6_all : Array[Int32]
}

///|
/// Sparse port tree. Each rule is stored under disjoint segments
/// fully covered by its port set, with an IP index at each occupied segment.
priv struct PortCandidateIndex {
  start : Int32
  end : Int32
  mut rules : ExactRuleIndex?
  mut left : PortCandidateIndex?
  mut right : PortCandidateIndex?
}

///|
/// Protocol, port, and IP candidate index for occlusion and overlap.
priv struct RuleCandidateIndex {
  axes : CandidateAxes
  by_proto : Map[Int32, PortCandidateIndex]
}

///|
/// Creates an empty IP-dimension-indexed `ExactRuleIndex` (P2-1).
fn new_exact_rule_index() -> ExactRuleIndex {
  {
    src_v4_trie: Ipv4Trie::new(),
    src_v6_trie: Ipv6Trie::new(),
    src_v4_non_cidr: [],
    src_v6_non_cidr: [],
    src_v4_all: [],
    src_v6_all: [],
    dst_v4_trie: Ipv4Trie::new(),
    dst_v6_trie: Ipv6Trie::new(),
    dst_v4_non_cidr: [],
    dst_v6_non_cidr: [],
    dst_v4_all: [],
    dst_v6_all: [],
  }
}

///|
/// Creates an empty candidate index.
fn new_rule_candidate_index(
  axes~ : CandidateAxes = default_axes,
) -> RuleCandidateIndex {
  { axes, by_proto: Map([]), }
}

///|
/// Maps `Protocol` to a compact deterministic integer bucket tag (`0` for `Any`).
fn proto_bucket_tag(proto : Protocol) -> Int32 {
  match proto {
    Any => 0
    Tcp => 1
    Udp => 2
    Icmp => 3
    Icmpv6 => 4
    Other(n) => if n >= 0 && n <= 255 { 100 + n } else { 5 }
  }
}

///|
fn new_port_candidate_index(start : Int32, end : Int32) -> PortCandidateIndex {
  { start, end, rules: None, left: None, right: None, }
}

///|
/// Queries search both IP tries. Only index constrained destinations in the
/// destination trie, since a wildcard destination query skips it for coverage.
fn insert_into_exact_index(
  idx : ExactRuleIndex,
  rule : Rule,
  rule_idx : Int32,
  prefer_dst : Bool,
) -> Unit {
  if (prefer_dst || rule.match_space.src_ip.is_any()) &&
    !rule.match_space.dst_ip.is_any() {
    match candidate_cidr(rule.match_space.dst_ip) {
      V4Cidr(cidr) => {
        idx.dst_v4_all.push(rule_idx)
        idx.dst_v4_trie.insert(cidr, rule_idx)
      }
      V4NonCidr => {
        idx.dst_v4_all.push(rule_idx)
        idx.dst_v4_non_cidr.push(rule_idx)
      }
      V6Cidr(cidr) => {
        idx.dst_v6_all.push(rule_idx)
        idx.dst_v6_trie.insert(cidr, rule_idx)
      }
      V6NonCidr => {
        idx.dst_v6_all.push(rule_idx)
        idx.dst_v6_non_cidr.push(rule_idx)
      }
    }
  } else {
    match candidate_cidr(rule.match_space.src_ip) {
      V4Cidr(cidr) => {
        idx.src_v4_all.push(rule_idx)
        idx.src_v4_trie.insert(cidr, rule_idx)
      }
      V4NonCidr => {
        idx.src_v4_all.push(rule_idx)
        idx.src_v4_non_cidr.push(rule_idx)
      }
      V6Cidr(cidr) => {
        idx.src_v6_all.push(rule_idx)
        idx.src_v6_trie.insert(cidr, rule_idx)
      }
      V6NonCidr => {
        idx.src_v6_all.push(rule_idx)
        idx.src_v6_non_cidr.push(rule_idx)
      }
    }
  }
}

///|
/// Inserts a live exact rule into the segments covered by its port set.
fn insert_rule_into_candidate_index(
  index : RuleCandidateIndex,
  rule : Rule,
  rule_idx : Int32,
) -> Unit {
  let tag = proto_bucket_tag(rule.match_space.proto)
  let root = match index.by_proto.get(tag) {
    Some(root) => root
    None => {
      let all_ports = PortRange::any()
      let root = new_port_candidate_index(all_ports.start, all_ports.end)
      index.by_proto[tag] = root
      root
    }
  }
  for range in index.ports(rule).ranges {
    insert_port_range(root, range, rule, rule_idx, index.axes.destination_ip)
  }
}

///|
fn insert_port_range(
  node : PortCandidateIndex,
  range : PortRange,
  rule : Rule,
  rule_idx : Int32,
  prefer_dst : Bool,
) -> Unit {
  if range.start <= node.start && range.end >= node.end {
    let rules = match node.rules {
      Some(rules) => rules
      None => {
        let rules = new_exact_rule_index()
        node.rules = Some(rules)
        rules
      }
    }
    insert_into_exact_index(rules, rule, rule_idx, prefer_dst)
    return
  }
  let mid = (node.start + node.end) / 2
  if range.start <= mid {
    let child = match node.left {
      Some(child) => child
      None => {
        let child = new_port_candidate_index(node.start, mid)
        node.left = Some(child)
        child
      }
    }
    insert_port_range(child, range, rule, rule_idx, prefer_dst)
  }
  if range.end > mid {
    let child = match node.right {
      Some(child) => child
      None => {
        let child = new_port_candidate_index(mid + 1, node.end)
        node.right = Some(child)
        child
      }
    }
    insert_port_range(child, range, rule, rule_idx, prefer_dst)
  }
}
