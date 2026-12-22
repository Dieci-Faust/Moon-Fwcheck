///|
/// Built only in a temporary copy, after the unmodified CLI has been built.
async fn main {
  let args = @env.args()
  let rules = @fs.read_text(args[1]) catch { err => abort(err.to_string()) }
  let parsed = parse_iptables_v4(rules)
  guard parsed.diagnostics.is_empty() && parsed.policy.tables.length() == 1 else {
    abort("invalid benchmark policy")
  }
  let table = parsed.policy.tables[0]
  let limit = if args[2] == "mixed-replay" {
    151
  } else {
    default_table_step_budget(table)
  }
  let start = @bench.monotonic_clock_start()
  let (diags, budget, _) = analyze_table_rules_with_budget(table, limit)
  let ms = @bench.monotonic_clock_end(start) / 1000.0
  println(
    "\{ms},\{budget.steps_used},\{budget.occlusion_candidate_visits},\{budget.occlusion_comparisons},\{budget.overlap_comparisons}",
  )
  println(render_report(ReportFormat::Json, diagnostics=diags))
}
