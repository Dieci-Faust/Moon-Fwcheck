///|
/// Internal node of a path-compressed IPv4 binary Radix Trie (Patricia Trie).
priv struct Ipv4TrieNode[T] {
  prefix : UInt32
  prefix_len : Int32
  values : Array[T]
  mut zero : Ipv4TrieNode[T]?
  mut one : Ipv4TrieNode[T]?
}

///|
/// Path-compressed binary Radix Trie indexing IPv4 CIDR prefixes to rule payloads.
/// Supports O(W) longest-prefix lookup and hierarchical covering/covered prefix queries.
// Preserve the v0.1.0 pub struct interface. RC3 adds warning 102.
// RC1 only accepts IDs through 99. Keep those enabled.
#warnings("-a+1..99")
pub struct Ipv4Trie[T] {
  priv mut root : Ipv4TrieNode[T]?
  priv mut count : Int32
}

///|
/// Internal node of a path-compressed IPv6 binary Radix Trie (128-bit Patricia Trie).
priv struct Ipv6TrieNode[T] {
  prefix : Ipv6Addr
  prefix_len : Int32
  values : Array[T]
  mut zero : Ipv6TrieNode[T]?
  mut one : Ipv6TrieNode[T]?
}

///|
/// Path-compressed binary Radix Trie indexing IPv6 CIDR prefixes to rule payloads.
/// Path compression avoids allocating 128 linear nodes for sparse `/128` host routes.
// Same declaration-only compatibility exception as Ipv4Trie.
#warnings("-a+1..99")
pub struct Ipv6Trie[T] {
  priv mut root : Ipv6TrieNode[T]?
  priv mut count : Int32
}

///|
/// Creates an empty `Ipv4Trie`.
pub fn[T] Ipv4Trie::new() -> Ipv4Trie[T] {
  { root: None, count: 0, }
}

///|
/// Returns the total number of inserted entries in the IPv4 trie.
pub fn[T] Ipv4Trie::len(self : Ipv4Trie[T]) -> Int32 {
  self.count
}

///|
/// Returns the number of allocated trie nodes (reflecting path compression).
pub fn[T] Ipv4Trie::node_count(self : Ipv4Trie[T]) -> Int32 {
  count_nodes_v4(self.root)
}

///|
/// Inserts a payload associated with an IPv4 CIDR (host bits are normalized to zero).
pub fn[T] Ipv4Trie::insert(
  self : Ipv4Trie[T],
  cidr : Ipv4Cidr,
  value : T,
) -> Unit {
  let norm_prefix = cidr.addr.value & mask_v4(cidr.prefix_len)
  self.root = Some(
    match self.root {
      None =>
        {
          prefix: norm_prefix,
          prefix_len: cidr.prefix_len,
          values: [value],
          zero: None,
          one: None,
        }
      Some(root) => insert_node_v4(root, norm_prefix, cidr.prefix_len, value)
    },
  )
  self.count += 1
}

///|
/// Finds the most-specific (longest-prefix) CIDR matching `addr` and returns its
/// `(matched_cidr, payloads)`, or `None` if no prefix covers `addr`.
pub fn[T] Ipv4Trie::longest_prefix_match(
  self : Ipv4Trie[T],
  addr : Ipv4Addr,
) -> (Ipv4Cidr, Array[T])? {
  let mut cur = self.root
  let mut best_node : Ipv4TrieNode[T]? = None
  while cur is Some(node) {
    let common = common_prefix_v4(node.prefix, node.prefix_len, addr.value, 32)
    if common < node.prefix_len {
      break
    }
    if !node.values.is_empty() {
      best_node = Some(node)
    }
    if node.prefix_len == 32 {
      break
    }
    cur = if bit_v4(addr.value, node.prefix_len) { node.one } else { node.zero }
  }
  match best_node {
    Some(node) =>
      Some(
        (
          { addr: { value: node.prefix, }, prefix_len: node.prefix_len, },
          copy_array(node.values),
        ),
      )
    None => None
  }
}

///|
/// Returns all payloads whose CIDR equals or completely covers `cidr` (broadest to narrowest).
/// Useful for finding broader ancestor rules that may shadow `cidr`.
pub fn[T] Ipv4Trie::covering_prefixes(
  self : Ipv4Trie[T],
  cidr : Ipv4Cidr,
) -> Array[T] {
  let q_prefix = cidr.addr.value & mask_v4(cidr.prefix_len)
  let q_len = cidr.prefix_len
  let result : Array[T] = []
  let mut cur = self.root
  while cur is Some(node) {
    if node.prefix_len > q_len {
      break
    }
    let common = common_prefix_v4(node.prefix, node.prefix_len, q_prefix, q_len)
    if common < node.prefix_len {
      break
    }
    for v in node.values {
      result.push(v)
    }
    if node.prefix_len == q_len {
      break
    }
    cur = if bit_v4(q_prefix, node.prefix_len) { node.one } else { node.zero }
  }
  result
}

///|
/// Returns all payloads whose CIDR equals or is strictly narrower than `cidr`.
/// Useful for finding downstream rules covered by a newly inserted broad prefix.
pub fn[T] Ipv4Trie::covered_prefixes(
  self : Ipv4Trie[T],
  cidr : Ipv4Cidr,
) -> Array[T] {
  let q_prefix = cidr.addr.value & mask_v4(cidr.prefix_len)
  let q_len = cidr.prefix_len
  let result : Array[T] = []
  let mut cur = self.root
  while cur is Some(node) {
    let common = common_prefix_v4(node.prefix, node.prefix_len, q_prefix, q_len)
    if common < q_len && common < node.prefix_len {
      break
    }
    if node.prefix_len >= q_len {
      collect_subtree_v4(node, result)
      break
    }
    cur = if bit_v4(q_prefix, node.prefix_len) { node.one } else { node.zero }
  }
  result
}

///|
/// Creates an empty `Ipv6Trie`.
pub fn[T] Ipv6Trie::new() -> Ipv6Trie[T] {
  { root: None, count: 0, }
}

///|
/// Returns the total number of inserted entries in the IPv6 trie.
pub fn[T] Ipv6Trie::len(self : Ipv6Trie[T]) -> Int32 {
  self.count
}

///|
/// Returns the number of allocated IPv6 trie nodes (reflecting path compression).
pub fn[T] Ipv6Trie::node_count(self : Ipv6Trie[T]) -> Int32 {
  count_nodes_v6(self.root)
}

///|
/// Inserts a payload associated with an IPv6 CIDR (host bits are normalized to zero).
pub fn[T] Ipv6Trie::insert(
  self : Ipv6Trie[T],
  cidr : Ipv6Cidr,
  value : T,
) -> Unit {
  let norm_prefix = normalize_v6(cidr.addr, cidr.prefix_len)
  self.root = Some(
    match self.root {
      None =>
        {
          prefix: norm_prefix,
          prefix_len: cidr.prefix_len,
          values: [value],
          zero: None,
          one: None,
        }
      Some(root) => insert_node_v6(root, norm_prefix, cidr.prefix_len, value)
    },
  )
  self.count += 1
}

///|
/// Finds the most-specific (longest-prefix) IPv6 CIDR matching `addr`.
pub fn[T] Ipv6Trie::longest_prefix_match(
  self : Ipv6Trie[T],
  addr : Ipv6Addr,
) -> (Ipv6Cidr, Array[T])? {
  let mut cur = self.root
  let mut best_node : Ipv6TrieNode[T]? = None
  while cur is Some(node) {
    let common = common_prefix_v6(node.prefix, node.prefix_len, addr, 128)
    if common < node.prefix_len {
      break
    }
    if !node.values.is_empty() {
      best_node = Some(node)
    }
    if node.prefix_len == 128 {
      break
    }
    cur = if bit_v6(addr, node.prefix_len) { node.one } else { node.zero }
  }
  match best_node {
    Some(node) =>
      Some(
        (
          { addr: node.prefix, prefix_len: node.prefix_len, },
          copy_array(node.values),
        ),
      )
    None => None
  }
}

///|
/// Returns all payloads whose IPv6 CIDR equals or completely covers `cidr`.
pub fn[T] Ipv6Trie::covering_prefixes(
  self : Ipv6Trie[T],
  cidr : Ipv6Cidr,
) -> Array[T] {
  let q_prefix = normalize_v6(cidr.addr, cidr.prefix_len)
  let q_len = cidr.prefix_len
  let result : Array[T] = []
  let mut cur = self.root
  while cur is Some(node) {
    if node.prefix_len > q_len {
      break
    }
    let common = common_prefix_v6(node.prefix, node.prefix_len, q_prefix, q_len)
    if common < node.prefix_len {
      break
    }
    for v in node.values {
      result.push(v)
    }
    if node.prefix_len == q_len {
      break
    }
    cur = if bit_v6(q_prefix, node.prefix_len) { node.one } else { node.zero }
  }
  result
}

///|
/// Returns all payloads whose IPv6 CIDR equals or is strictly narrower than `cidr`.
pub fn[T] Ipv6Trie::covered_prefixes(
  self : Ipv6Trie[T],
  cidr : Ipv6Cidr,
) -> Array[T] {
  let q_prefix = normalize_v6(cidr.addr, cidr.prefix_len)
  let q_len = cidr.prefix_len
  let result : Array[T] = []
  let mut cur = self.root
  while cur is Some(node) {
    let common = common_prefix_v6(node.prefix, node.prefix_len, q_prefix, q_len)
    if common < q_len && common < node.prefix_len {
      break
    }
    if node.prefix_len >= q_len {
      collect_subtree_v6(node, result)
      break
    }
    cur = if bit_v6(q_prefix, node.prefix_len) { node.one } else { node.zero }
  }
  result
}

///|
/// Creates a shallow copy of an `Array[T]` so callers cannot mutate internal trie storage.
fn[T] copy_array(xs : Array[T]) -> Array[T] {
  let out : Array[T] = []
  for x in xs {
    out.push(x)
  }
  out
}

///|
/// Computes an IPv4 network mask safely across all prefix lengths `0..=32`.
fn mask_v4(prefix_len : Int32) -> UInt32 {
  if prefix_len <= 0 {
    0U
  } else if prefix_len >= 32 {
    0xFFFFFFFFU
  } else {
    0xFFFFFFFFU << (32 - prefix_len)
  }
}

///|
/// Reads bit `pos` (`0` = MSB, `31` = LSB) of a 32-bit IPv4 address.
fn bit_v4(addr : UInt32, pos : Int32) -> Bool {
  ((addr >> (31 - pos)) & 1U) != 0U
}

///|
/// Computes the longest shared prefix bit length between two normalized IPv4 prefixes.
fn common_prefix_v4(
  a : UInt32,
  len_a : Int32,
  b : UInt32,
  len_b : Int32,
) -> Int32 {
  let max_len = if len_a < len_b { len_a } else { len_b }
  let first_diff = (a ^ b).clz()
  if first_diff < max_len {
    first_diff
  } else {
    max_len
  }
}

///|
/// Recursive path-compressed insertion into an IPv4 Radix Trie node.
fn[T] insert_node_v4(
  node : Ipv4TrieNode[T],
  prefix : UInt32,
  prefix_len : Int32,
  value : T,
) -> Ipv4TrieNode[T] {
  let common = common_prefix_v4(
    node.prefix,
    node.prefix_len,
    prefix,
    prefix_len,
  )
  if common == node.prefix_len && common == prefix_len {
    node.values.push(value)
    return node
  }
  if common == node.prefix_len && prefix_len > node.prefix_len {
    if bit_v4(prefix, node.prefix_len) {
      node.one = Some(
        match node.one {
          None =>
            { prefix, prefix_len, values: [value], zero: None, one: None, }
          Some(child) => insert_node_v4(child, prefix, prefix_len, value)
        },
      )
    } else {
      node.zero = Some(
        match node.zero {
          None =>
            { prefix, prefix_len, values: [value], zero: None, one: None, }
          Some(child) => insert_node_v4(child, prefix, prefix_len, value)
        },
      )
    }
    return node
  }
  if common == prefix_len && prefix_len < node.prefix_len {
    let parent : Ipv4TrieNode[T] = {
      prefix,
      prefix_len,
      values: [value],
      zero: None,
      one: None,
    }
    if bit_v4(node.prefix, prefix_len) {
      parent.one = Some(node)
    } else {
      parent.zero = Some(node)
    }
    return parent
  }
  let split_prefix = prefix & mask_v4(common)
  let new_leaf : Ipv4TrieNode[T] = {
    prefix,
    prefix_len,
    values: [value],
    zero: None,
    one: None,
  }
  if bit_v4(prefix, common) {
    {
      prefix: split_prefix,
      prefix_len: common,
      values: [],
      zero: Some(node),
      one: Some(new_leaf),
    }
  } else {
    {
      prefix: split_prefix,
      prefix_len: common,
      values: [],
      zero: Some(new_leaf),
      one: Some(node),
    }
  }
}

///|
/// Collects all payloads in the IPv4 subtree in pre-order (broadest to narrowest).
fn[T] collect_subtree_v4(node : Ipv4TrieNode[T], out : Array[T]) -> Unit {
  for v in node.values {
    out.push(v)
  }
  if node.zero is Some(z) {
    collect_subtree_v4(z, out)
  }
  if node.one is Some(o) {
    collect_subtree_v4(o, out)
  }
}

///|
/// Counts allocated nodes in an IPv4 Radix Trie subtree.
fn[T] count_nodes_v4(node : Ipv4TrieNode[T]?) -> Int32 {
  match node {
    None => 0
    Some(n) => 1 + count_nodes_v4(n.zero) + count_nodes_v4(n.one)
  }
}

///|
/// Zeroes host bits of an `Ipv6Addr` below `prefix_len` safely across `0..=128`.
fn normalize_v6(addr : Ipv6Addr, prefix_len : Int32) -> Ipv6Addr {
  let all_ones = 0xFFFF_FFFF_FFFF_FFFFUL
  if prefix_len <= 0 {
    { hi: 0UL, lo: 0UL, }
  } else if prefix_len >= 128 {
    addr
  } else if prefix_len == 64 {
    { hi: addr.hi, lo: 0UL, }
  } else if prefix_len < 64 {
    let mask = all_ones << (64 - prefix_len)
    { hi: addr.hi & mask, lo: 0UL, }
  } else {
    let mask = all_ones << (128 - prefix_len)
    { hi: addr.hi, lo: addr.lo & mask, }
  }
}

///|
/// Reads bit `pos` (`0` = MSB, `127` = LSB) of a 128-bit IPv6 address.
fn bit_v6(addr : Ipv6Addr, pos : Int32) -> Bool {
  if pos < 64 {
    ((addr.hi >> (63 - pos)) & 1UL) != 0UL
  } else {
    ((addr.lo >> (127 - pos)) & 1UL) != 0UL
  }
}

///|
/// Computes the longest shared prefix bit length between two normalized IPv6 prefixes.
fn common_prefix_v6(
  a : Ipv6Addr,
  len_a : Int32,
  b : Ipv6Addr,
  len_b : Int32,
) -> Int32 {
  let max_len = if len_a < len_b { len_a } else { len_b }
  let diff_hi = a.hi ^ b.hi
  let first_diff = if diff_hi != 0UL {
    diff_hi.clz()
  } else {
    64 + (a.lo ^ b.lo).clz()
  }
  if first_diff < max_len {
    first_diff
  } else {
    max_len
  }
}

///|
/// Recursive path-compressed insertion into an IPv6 Radix Trie node.
fn[T] insert_node_v6(
  node : Ipv6TrieNode[T],
  prefix : Ipv6Addr,
  prefix_len : Int32,
  value : T,
) -> Ipv6TrieNode[T] {
  let common = common_prefix_v6(
    node.prefix,
    node.prefix_len,
    prefix,
    prefix_len,
  )
  if common == node.prefix_len && common == prefix_len {
    node.values.push(value)
    return node
  }
  if common == node.prefix_len && prefix_len > node.prefix_len {
    if bit_v6(prefix, node.prefix_len) {
      node.one = Some(
        match node.one {
          None =>
            { prefix, prefix_len, values: [value], zero: None, one: None, }
          Some(child) => insert_node_v6(child, prefix, prefix_len, value)
        },
      )
    } else {
      node.zero = Some(
        match node.zero {
          None =>
            { prefix, prefix_len, values: [value], zero: None, one: None, }
          Some(child) => insert_node_v6(child, prefix, prefix_len, value)
        },
      )
    }
    return node
  }
  if common == prefix_len && prefix_len < node.prefix_len {
    let parent : Ipv6TrieNode[T] = {
      prefix,
      prefix_len,
      values: [value],
      zero: None,
      one: None,
    }
    if bit_v6(node.prefix, prefix_len) {
      parent.one = Some(node)
    } else {
      parent.zero = Some(node)
    }
    return parent
  }
  let split_prefix = normalize_v6(prefix, common)
  let new_leaf : Ipv6TrieNode[T] = {
    prefix,
    prefix_len,
    values: [value],
    zero: None,
    one: None,
  }
  if bit_v6(prefix, common) {
    {
      prefix: split_prefix,
      prefix_len: common,
      values: [],
      zero: Some(node),
      one: Some(new_leaf),
    }
  } else {
    {
      prefix: split_prefix,
      prefix_len: common,
      values: [],
      zero: Some(new_leaf),
      one: Some(node),
    }
  }
}

///|
/// Collects all payloads in the IPv6 subtree in pre-order (broadest to narrowest).
fn[T] collect_subtree_v6(node : Ipv6TrieNode[T], out : Array[T]) -> Unit {
  for v in node.values {
    out.push(v)
  }
  if node.zero is Some(z) {
    collect_subtree_v6(z, out)
  }
  if node.one is Some(o) {
    collect_subtree_v6(o, out)
  }
}

///|
/// Counts allocated nodes in an IPv6 Radix Trie subtree.
fn[T] count_nodes_v6(node : Ipv6TrieNode[T]?) -> Int32 {
  match node {
    None => 0
    Some(n) => 1 + count_nodes_v6(n.zero) + count_nodes_v6(n.one)
  }
}
