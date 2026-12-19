///|
let bench_tables : Array[Table] = []

///|
#export_name("prepare")
pub fn bench_prepare(rules : String, v6 : Bool) -> Int32 {
  let result = if v6 {
    parse_iptables_v6(rules)
  } else {
    parse_iptables_v4(rules)
  }
  if !result.diagnostics.is_empty() {
    return -1
  }
  let t = result.policy.tables[0]
  bench_tables.clear()
  bench_tables.push(t)
  t.chains[0].rules.length()
}

///|
#export_name("measure")
pub fn bench_measure() -> String {
  let table = bench_tables[0]
  let (ds, b, _) = analyze_table_rules_with_budget(
    table,
    default_table_step_budget(table),
  )
  "\{ds.length()},\{b.occlusion_candidate_visits},\{b.occlusion_comparisons},\{b.overlap_comparisons},\{b.steps_used}"
}

///|
fn node_pair(node : PortCandidateIndex) -> (Int32, Int32) {
  let mut n = 1
  let mut r = 0
  if node.rules is Some(t) {
    r = t.src_v4_trie.node_count() +
      t.src_v6_trie.node_count() +
      t.dst_v4_trie.node_count() +
      t.dst_v6_trie.node_count()
  }
  for edge in [node.left, node.right] {
    if edge is Some(child) {
      let (nc, rc) = node_pair(child)
      n += nc
      r += rc
    }
  }
  (n, r)
}

///|
#export_name("countNodes")
pub fn bench_nodes() -> String {
  let chain = bench_tables[0].chains[0]
  let idx = new_rule_candidate_index()
  // All datasets are pairwise disjoint exact terminal rules.
  for i, rule in chain.rules {
    if !rule.is_exact_match_space() || !rule.action.terminates_current_chain() {
      return "invalid"
    }
    insert_rule_into_candidate_index(idx, rule, i)
  }
  let mut ports = 0
  let mut tries = 0
  for _, tree in idx.by_proto {
    let (n, r) = node_pair(tree)
    ports += n
    tries += r
  }
  "\{ports},\{tries}"
}
