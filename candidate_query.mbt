///|
fn visit_overlapping_port_buckets(
  node : PortCandidateIndex,
  query : PortRange,
  visit : (ExactRuleIndex) -> Unit,
) -> Unit {
  if query.end < node.start || query.start > node.end {
    return
  }
  if node.rules is Some(rules) {
    visit(rules)
  }
  if node.left is Some(left) {
    visit_overlapping_port_buckets(left, query, visit)
  }
  if node.right is Some(right) {
    visit_overlapping_port_buckets(right, query, visit)
  }
}

///|
/// Appends all covering candidate rule indices from `idx` for `(src_cidr, dst_cidr)` into `out`.
fn collect_cover_from_exact_index(
  idx : ExactRuleIndex,
  src_cidr : CandidateCidr,
  dst_cidr : CandidateCidr,
  dst_is_any : Bool,
  out : Array[Int32],
) -> Unit {
  match src_cidr {
    V4Cidr(cidr) => {
      for r in idx.src_v4_trie.covering_prefixes(cidr) {
        out.push(r)
      }
      for r in idx.src_v4_non_cidr {
        out.push(r)
      }
    }
    V4NonCidr =>
      for r in idx.src_v4_all {
        out.push(r)
      }
    V6Cidr(cidr) => {
      for r in idx.src_v6_trie.covering_prefixes(cidr) {
        out.push(r)
      }
      for r in idx.src_v6_non_cidr {
        out.push(r)
      }
    }
    V6NonCidr =>
      for r in idx.src_v6_all {
        out.push(r)
      }
  }
  // Rules stored in `dst_*` have `!prev.dst_ip.is_any()`, so they can never cover `dst_is_any`.
  if !dst_is_any {
    match dst_cidr {
      V4Cidr(cidr) => {
        for r in idx.dst_v4_trie.covering_prefixes(cidr) {
          out.push(r)
        }
        for r in idx.dst_v4_non_cidr {
          out.push(r)
        }
      }
      V4NonCidr =>
        for r in idx.dst_v4_all {
          out.push(r)
        }
      V6Cidr(cidr) => {
        for r in idx.dst_v6_trie.covering_prefixes(cidr) {
          out.push(r)
        }
        for r in idx.dst_v6_non_cidr {
          out.push(r)
        }
      }
      V6NonCidr =>
        for r in idx.dst_v6_all {
          out.push(r)
        }
    }
  }
}

///|
/// Adds overlapping IP candidates, counting each rule once across port segments.
fn collect_overlap_from_exact_index(
  idx : ExactRuleIndex,
  src_cidr : CandidateCidr,
  dst_cidr : CandidateCidr,
  out : Map[Int32, Unit],
) -> Unit {
  match src_cidr {
    V4Cidr(cidr) => {
      for r in idx.src_v4_trie.covering_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.src_v4_trie.covered_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.src_v4_non_cidr {
        out[r] = ()
      }
    }
    V4NonCidr =>
      for r in idx.src_v4_all {
        out[r] = ()
      }
    V6Cidr(cidr) => {
      for r in idx.src_v6_trie.covering_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.src_v6_trie.covered_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.src_v6_non_cidr {
        out[r] = ()
      }
    }
    V6NonCidr =>
      for r in idx.src_v6_all {
        out[r] = ()
      }
  }
  match dst_cidr {
    V4Cidr(cidr) => {
      for r in idx.dst_v4_trie.covering_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.dst_v4_trie.covered_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.dst_v4_non_cidr {
        out[r] = ()
      }
    }
    V4NonCidr =>
      for r in idx.dst_v4_all {
        out[r] = ()
      }
    V6Cidr(cidr) => {
      for r in idx.dst_v6_trie.covering_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.dst_v6_trie.covered_prefixes(cidr) {
        out[r] = ()
      }
      for r in idx.dst_v6_non_cidr {
        out[r] = ()
      }
    }
    V6NonCidr =>
      for r in idx.dst_v6_all {
        out[r] = ()
      }
  }
}

///|
/// Look up the first port on the selected axis. The caller counts these raw
/// visits before pruning by port containment and checking the full rule.
fn raw_cover_candidates(index : RuleCandidateIndex, cur : Rule) -> Array[Int32] {
  let raw : Array[Int32] = []
  let src_cidr = candidate_cidr(cur.match_space.src_ip)
  let dst_cidr = candidate_cidr(cur.match_space.dst_ip)
  let dst_is_any = cur.match_space.dst_ip.is_any()
  let cur_tag = proto_bucket_tag(cur.match_space.proto)
  // A candidate that covers the complete port set must contain its first port.
  let first = index.ports(cur).ranges[0].start
  let query : PortRange = { start: first, end: first, }
  let collect = fn(bucket) {
    collect_cover_from_exact_index(bucket, src_cidr, dst_cidr, dst_is_any, raw)
  }
  if index.by_proto.get(0) is Some(root) {
    visit_overlapping_port_buckets(root, query, collect)
  }
  if cur_tag != 0 && index.by_proto.get(cur_tag) is Some(root) {
    visit_overlapping_port_buckets(root, query, collect)
  }
  raw
}

///|
/// Collects only protocol-, port-, and IP-compatible earlier terminal verdict rules
/// that could possibly overlap `cur` for `FW003` (P2-1). `index` holds only the opposite
/// verdict polarity, so a chain of same-action rules performs no candidate traversal.
fn collect_overlap_candidates_from_index(
  index : RuleCandidateIndex,
  cur : Rule,
) -> Array[Int32] {
  let out : Map[Int32, Unit] = Map([])
  let src_cidr = candidate_cidr(cur.match_space.src_ip)
  let dst_cidr = candidate_cidr(cur.match_space.dst_ip)
  let cur_tag = proto_bucket_tag(cur.match_space.proto)
  let ranges = index.ports(cur).ranges
  let collect = fn(bucket) {
    collect_overlap_from_exact_index(bucket, src_cidr, dst_cidr, out)
  }
  let visit = fn(root) {
    for range in ranges {
      visit_overlapping_port_buckets(root, range, collect)
    }
  }
  if cur_tag == 0 {
    for _, root in index.by_proto {
      visit(root)
    }
  } else {
    if index.by_proto.get(0) is Some(root) {
      visit(root)
    }
    if index.by_proto.get(cur_tag) is Some(root) {
      visit(root)
    }
  }
  out.keys().collect()
}
