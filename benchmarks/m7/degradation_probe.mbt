///|
#export_name("measureWithBudget")
pub fn bench_measure_budget(limit : Int32) -> String {
  let table = bench_tables[0]
  let (ds, b, _) = analyze_table_rules_with_budget(table, limit)
  "\{ds.length()},\{b.occlusion_candidate_visits},\{b.occlusion_comparisons},\{b.overlap_comparisons},\{b.steps_used}"
}

///|
#export_name("measureReport")
pub fn bench_measure_report(limit : Int32) -> String {
  let table = bench_tables[0]
  let budget = if limit < 0 { default_table_step_budget(table) } else { limit }
  let (ds, b, _) = analyze_table_rules_with_budget(table, budget)
  "\{bench_replayed(b)}\n" + render_report(ReportFormat::Json, diagnostics=ds)
}

///|
/// Reconstruct only the occlusion index, using the analyzer's own occlusion
/// decisions before inserting a rule. Count each payload once per port segment.
/// The replay changes axes, never which rules are covered.
#export_name("occlusionIndexes")
pub fn bench_occlusion_indexes(replay : Bool) -> String {
  let rows : Array[Json] = []
  for chain in bench_tables[0].chains {
    let covered = compute_chain_occlusion(chain, new_flow_eval_budget(0))
    let index = if replay {
      new_rule_candidate_index()
    } else {
      bench_index(chain)
    }
    let mut inserted = 0
    for i, rule in chain.rules {
      if covered[i] is None &&
        rule.action.terminates_current_chain() &&
        rule.is_exact_match_space() {
        insert_rule_into_candidate_index(index, rule, i)
        inserted += 1
      }
    }
    let mut port_nodes = 0
    let mut trie_nodes = 0
    let mut copies = 0
    for _, tree in index.by_proto {
      let (p, t) = node_pair(tree)
      port_nodes += p
      trie_nodes += t
      visit_overlapping_port_buckets(tree, PortRange::any(), fn(bucket) {
        copies += bucket.src_v4_all.length() +
          bucket.src_v6_all.length() +
          bucket.dst_v4_all.length() +
          bucket.dst_v6_all.length()
      })
    }
    let (sport, dst) = bench_axes(index)
    rows.push({
      "chain": Json::string(chain.name),
      "sourcePorts": Json::boolean(sport),
      "destinationIp": Json::boolean(dst),
      "inputRules": Json::number(chain.rules.length().to_double()),
      "indexedRules": Json::number(inserted.to_double()),
      "copies": Json::number(copies.to_double()),
      "portNodes": Json::number(port_nodes.to_double()),
      "trieNodes": Json::number(trie_nodes.to_double()),
    })
  }
  Json::array(rows).stringify()
}
