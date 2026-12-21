///|
#export_name("probe")
pub fn flow_diff_probe(input : String, v6 : Bool, limit : Int32) -> String {
  let parsed = if v6 {
    parse_iptables_v6(input)
  } else {
    parse_iptables_v4(input)
  }
  if !parsed.diagnostics.is_empty() || parsed.policy.tables.length() != 1 {
    return render_report(Json, parse_diagnostics=parsed.diagnostics)
  }
  if limit < 0 {
    return "public\n" +
      render_report(Json, diagnostics=analyze_policy(parsed.policy))
  }
  let (findings, b, ctx) = analyze_table_rules_with_budget(
    parsed.policy.tables[0],
    limit,
  )
  let stats : Json = {
    "steps": Json::number(b.steps_used.to_double()),
    "hits": Json::number(b.cache_hits.to_double()),
    "visits": Json::number(b.occlusion_candidate_visits.to_double()),
    "covers": Json::number(b.occlusion_comparisons.to_double()),
    "overlaps": Json::number(b.overlap_comparisons.to_double()),
    "reports": Json::number(b.overlap_reports.to_double()),
    "truncated": Json::boolean(b.overlap_truncated),
    "exhausted": Json::boolean(b.budget_exhausted),
    "adaptive": Json::boolean(b.adaptive),
    "switched": Json::boolean(b.switched_axes),
    "depth": Json::boolean(b.depth_limit_span is Some(_)),
    "expansions": Json::number(ctx.total_expansions.to_double()),
  }
  stats.stringify() + "\n" + render_report(Json, diagnostics=findings)
}
