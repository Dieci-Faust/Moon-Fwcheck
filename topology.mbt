///|
/// Returns `true` if `target` is a well-known built-in `iptables`/`ip6tables` target extension
/// (e.g. `MASQUERADE`, `SNAT`, `DNAT`, `NFLOG`) rather than a user-defined chain name.
/// Prevents false-positive `FW005` diagnostics on `-j` rules in `*nat`/`*mangle`/`*raw`.
pub fn is_builtin_target_extension(target : String) -> Bool {
  match target {
    "MASQUERADE"
    | "SNAT"
    | "DNAT"
    | "REDIRECT"
    | "NETMAP"
    | "MARK"
    | "CONNMARK"
    | "TCPMSS"
    | "NFLOG"
    | "ULOG"
    | "NOTRACK"
    | "CT"
    | "SYNPROXY"
    | "CLUSTERIP"
    | "TTL"
    | "HL"
    | "DSCP"
    | "TOS"
    | "TPROXY"
    | "CLASSIFY"
    | "AUDIT"
    | "SECMARK"
    | "CONNSECMARK"
    | "CHECKSUM"
    | "TEE"
    | "QUEUE"
    | "NFQUEUE"
    | "MIRROR"
    | "SAME"
    | "HMARK"
    | "IDLETIMER"
    | "LED"
    | "RATEEST"
    | "SET"
    | "TCPOPTSTRIP"
    | "TRACE" => true
    _ => false
  }
}

///|
/// Three-color DFS visitation state for cycle detection (`White` -> `Gray` -> `Black`).
priv enum VisitColor {
  White
  Gray
  Black
}

///|
/// Analyzes chain jump/goto topology across all tables in a `PolicyFile`.
/// Detects:
/// - `FW004` (Error): chain jump/goto cycles (self-loop, mutual loop, or multi-hop cycle)
/// - `FW005` (Error): jumps or gotos to undefined custom chains
/// - `FW006` (Warning): unreachable/orphan custom chains not reachable from any built-in table entry hook
/// Incomplete tables also receive a table-level FW008 review notice.
pub fn analyze_topology(policy : PolicyFile) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  for table in policy.tables {
    let table_diags = analyze_table_topology(table)
    for d in table_diags {
      diagnostics.push(d)
    }
  }
  diagnostics
}

///|
/// Analyzes chain jump/goto topology within a single `Table` (`FW004`, `FW005`, `FW006`).
/// Built-in entry identity is determined strictly by `(table.name, chain.name, chain.default_policy)`.
/// Appends a table-level review notice when the table may omit rules or chains.
pub fn analyze_table_topology(table : Table) -> Array[Diagnostic] {
  let diagnostics = analyze_table_topology_diagnostics(table)
  append_incomplete_table_notice(table, diagnostics)
  diagnostics
}

///|
/// Downgrades a missing-data-dependent topology conclusion to Info on incomplete tables.
fn topology_missing_info_severity(
  default_severity : Severity,
  incomplete_reason : String?,
) -> Severity {
  match incomplete_reason {
    Some(_) => Info
    None => default_severity
  }
}

///|
/// Prefixes a missing-data-dependent topology message with incomplete-table guidance.
fn topology_missing_info_message(
  table : Table,
  incomplete_reason : String?,
  message : String,
) -> String {
  match incomplete_reason {
    Some(reason) =>
      "table '*\{table.name}' is incomplete (\{reason}); requires manual review on the complete policy: \{message}"
    None => message
  }
}

///|
/// Table-aware classification of a jump/goto target, shared by diagnostics and graph traversal.
priv enum TopologyTargetClass {
  TopoValidChain(Int32)
  TopoAllowedExtension
  TopoInvalidBuiltin
  TopoMissingTarget
}

///|
/// Classifies a jump/goto target consistently for diagnostics and DFS/BFS edges.
fn classify_topology_target(
  table : Table,
  chain_index : Map[String, Int32],
  action : PolicyAction,
  target : String,
) -> TopologyTargetClass {
  if is_builtin_chain_in_table(table.name, target) {
    TopoInvalidBuiltin
  } else {
    match chain_index.get(target) {
      Some(idx) => TopoValidChain(idx)
      None =>
        if action is Jump(_) && is_builtin_target_extension(target) {
          TopoAllowedExtension
        } else {
          TopoMissingTarget
        }
    }
  }
}

///|
/// Topology core without the incomplete-table notice (combined by `analyze_policy`).
fn analyze_table_topology_diagnostics(table : Table) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  let chain_index = build_chain_index(table)
  let incomplete_reason = table_incomplete_reason(table)
  // 1. Detect invalid/undefined targets (FW005) with shared table-aware classification.
  for chain in table.chains {
    for rule in chain.rules {
      match rule.action {
        Jump(target) =>
          match
            classify_topology_target(table, chain_index, rule.action, target) {
            TopoInvalidBuiltin =>
              diagnostics.push({
                code: "FW005",
                severity: Error,
                table: table.name,
                chain: chain.name,
                line: rule.line,
                span: rule.span,
                related_line: None,
                related_span: None,
                message: "jump cannot target built-in chain '\{target}' in table '*\{table.name}'",
              })
            TopoMissingTarget =>
              diagnostics.push({
                code: "FW005",
                severity: topology_missing_info_severity(
                  Error,
                  incomplete_reason,
                ),
                table: table.name,
                chain: chain.name,
                line: rule.line,
                span: rule.span,
                related_line: None,
                related_span: None,
                message: topology_missing_info_message(
                  table,
                  incomplete_reason,
                  "jump to undefined chain '\{target}' in table '*\{table.name}'",
                ),
              })
            _ => ()
          }
        Goto(target) =>
          // Per `iptables(8)`, `-g/--goto` only targets user-defined chains
          // (never built-in chains or target extensions).
          match
            classify_topology_target(table, chain_index, rule.action, target) {
            TopoInvalidBuiltin =>
              diagnostics.push({
                code: "FW005",
                severity: Error,
                table: table.name,
                chain: chain.name,
                line: rule.line,
                span: rule.span,
                related_line: None,
                related_span: None,
                message: "goto cannot target built-in chain '\{target}' in table '*\{table.name}'",
              })
            TopoMissingTarget =>
              diagnostics.push({
                code: "FW005",
                severity: topology_missing_info_severity(
                  Error,
                  incomplete_reason,
                ),
                table: table.name,
                chain: chain.name,
                line: rule.line,
                span: rule.span,
                related_line: None,
                related_span: None,
                message: topology_missing_info_message(
                  table,
                  incomplete_reason,
                  "goto undefined chain '\{target}' in table '*\{table.name}'",
                ),
              })
            _ => ()
          }
        _ => ()
      }
    }
  }
  // 2. Detect chain jump/goto cycles (FW004) via deterministic three-color DFS.
  let n = table.chains.length()
  let colors : Array[VisitColor] = []
  for _ in 0..<n {
    colors.push(White)
  }
  let active_stack : Array[(Int32, Int32)] = []
  let reported_back_edges : Map[(Int32, Int32), Bool] = Map([])
  // Visit active built-in table entry hooks first so cycle paths start from natural entry points.
  for i in 0..<n {
    if table.chains[i].is_builtin_entry(table.name) && colors[i] is White {
      dfs_detect_cycles(
        table, chain_index, colors, active_stack, reported_back_edges, i, diagnostics,
      )
    }
  }
  // Also inspect remaining unvisited custom chains to catch disconnected cycles.
  for i in 0..<n {
    if colors[i] is White {
      dfs_detect_cycles(
        table, chain_index, colors, active_stack, reported_back_edges, i, diagnostics,
      )
    }
  }
  // 3. Detect unreachable / orphan custom chains (FW006) via shared reachability from built-in hooks.
  let entry_indices : Array[Int32] = []
  for i in 0..<n {
    if table.chains[i].is_builtin_entry(table.name) {
      entry_indices.push(i)
    }
  }
  let reachable = compute_reachable_indices(table, chain_index, entry_indices)
  for i in 0..<n {
    let chain = table.chains[i]
    if !chain.is_builtin_entry(table.name) && !reachable[i] {
      diagnostics.push({
        code: "FW006",
        severity: topology_missing_info_severity(Warning, incomplete_reason),
        table: table.name,
        chain: chain.name,
        line: chain.span.line,
        span: chain.span,
        related_line: None,
        related_span: None,
        message: topology_missing_info_message(
          table,
          incomplete_reason,
          "unreachable custom chain '\{chain.name}' in table '*\{table.name}' (not reachable from any built-in entry chain)",
        ),
      })
    }
  }
  diagnostics
}

///|
/// Computes the set of chain names in `table` reachable from inbound/forwarded entry hooks
/// (`INPUT`, `FORWARD` in `filter` / `security` tables) via `Jump` or `Goto` edges.
/// Shared by `analyzer.mbt` so orphan chains and `OUTPUT`-only helper chains never trigger
/// false-positive inbound exposure diagnostics (`FW007`/`FW008`).
pub fn inbound_reachable_chains(table : Table) -> Map[String, Bool] {
  let out : Map[String, Bool] = Map([])
  if table.name != "filter" && table.name != "security" {
    return out
  }
  let chain_index = build_chain_index(table)
  let inbound_entries : Array[Int32] = []
  for i in 0..<table.chains.length() {
    let chain = table.chains[i]
    if chain.is_builtin_entry(table.name) &&
      (chain.name == "INPUT" || chain.name == "FORWARD") {
      inbound_entries.push(i)
    }
  }
  let reachable = compute_reachable_indices(table, chain_index, inbound_entries)
  for i in 0..<table.chains.length() {
    if reachable[i] {
      out[table.chains[i].name] = true
    }
  }
  out
}

///|
/// Maps each chain name in `table` to its index in `table.chains`.
fn build_chain_index(table : Table) -> Map[String, Int32] {
  let chain_index : Map[String, Int32] = Map([])
  for i in 0..<table.chains.length() {
    chain_index[table.chains[i].name] = i
  }
  chain_index
}

///|
/// Runs BFS from `entry_indices` following all `Jump` and `Goto` edges within `table`.
fn compute_reachable_indices(
  table : Table,
  chain_index : Map[String, Int32],
  entry_indices : Array[Int32],
) -> Array[Bool] {
  let n = table.chains.length()
  let reachable : Array[Bool] = []
  for _ in 0..<n {
    reachable.push(false)
  }
  let queue : Array[Int32] = []
  for idx in entry_indices {
    if !reachable[idx] {
      reachable[idx] = true
      queue.push(idx)
    }
  }
  let mut head = 0
  while head < queue.length() {
    let cur_idx = queue[head]
    head += 1
    let cur_chain = table.chains[cur_idx]
    for rule in cur_chain.rules {
      match rule.action {
        Jump(target) | Goto(target) =>
          match
            classify_topology_target(table, chain_index, rule.action, target) {
            TopoValidChain(next_idx) =>
              if !reachable[next_idx] {
                reachable[next_idx] = true
                queue.push(next_idx)
              }
            _ => ()
          }
        _ => ()
      }
    }
  }
  reachable
}

///|
/// Each frame holds a chain and its next rule index. Keep the path on the heap
/// so a deeply nested policy cannot exhaust the host's execution stack.
fn dfs_detect_cycles(
  table : Table,
  chain_index : Map[String, Int32],
  colors : Array[VisitColor],
  active_stack : Array[(Int32, Int32)],
  reported_back_edges : Map[(Int32, Int32), Bool],
  root : Int32,
  diagnostics : Array[Diagnostic],
) -> Unit {
  colors[root] = Gray
  active_stack.push((root, 0))
  while !active_stack.is_empty() {
    let top = active_stack.length() - 1
    let (u_idx, next_rule) = active_stack[top]
    let chain = table.chains[u_idx]
    if next_rule == chain.rules.length() {
      colors[u_idx] = Black
      let _ = active_stack.pop()
      continue
    }
    let rule = chain.rules[next_rule]
    active_stack[top] = (u_idx, next_rule + 1)
    guard rule.action.target_chain() is Some(target) else { continue }
    guard classify_topology_target(table, chain_index, rule.action, target)
      is TopoValidChain(v_idx) else {
      continue
    }
    match colors[v_idx] {
      White => {
        colors[v_idx] = Gray
        active_stack.push((v_idx, 0))
      }
      Gray => {
        let edge_key = (u_idx, v_idx)
        if !reported_back_edges.contains(edge_key) {
          reported_back_edges[edge_key] = true
          if reported_back_edges.length() <= max_cycle_reports {
            let cycle_path = format_cycle_path(table, active_stack, v_idx)
            let target_chain = table.chains[v_idx]
            diagnostics.push({
              code: "FW004",
              severity: Error,
              table: table.name,
              chain: chain.name,
              line: rule.line,
              span: rule.span,
              related_line: Some(target_chain.span.line),
              related_span: Some(target_chain.span),
              message: "chain jump cycle detected: \{cycle_path}",
            })
          } else if reported_back_edges.length() == max_cycle_reports + 1 {
            diagnostics.push({
              code: "FW008",
              severity: Info,
              table: table.name,
              chain: chain.name,
              line: rule.line,
              span: rule.span,
              related_line: None,
              related_span: None,
              message: "cycle reporting limit (\{max_cycle_reports}) exceeded in table '*\{table.name}'; additional FW004 cycle edges omitted",
            })
          }
        }
      }
      Black => ()
    }
  }
}

///|
let max_cycle_reports : Int32 = 256

///|
let max_cycle_path_chars : Int32 = 1024

///|
/// CLI names are bounded, but library callers can supply longer labels.
/// Preserve both ends of a shortened name without cutting a Unicode scalar.
fn cycle_label(name : String, limit : Int32) -> String {
  if !name.char_length_ge(limit + 1) {
    return name
  }
  let left = (limit - 3) / 2
  let right = limit - 3 - left
  String::from_iter(name.iter().take(left)) +
  "..." +
  String::from_iter(name.rev_iter().take(right)).rev()
}

///|
/// Bound the work and output for each back edge, retaining both endpoints.
fn format_cycle_path(
  table : Table,
  active_stack : Array[(Int32, Int32)],
  target_idx : Int32,
) -> String {
  let target_name = table.chains[target_idx].name
  let target_len = target_name.char_length()
  let arrow = " -> "
  let gap = " -> ... -> "
  // Reserve the closing target, then consider each preceding "name -> ".
  // Keep a suffix that also leaves room for the opening target and ellipsis.
  // A complete path does not need the ellipsis, even at exactly the limit.
  let mut remaining = max_cycle_path_chars - target_len
  let mut start_pos = active_stack.length()
  let mut suffix = start_pos
  while start_pos > 0 && active_stack.length() - start_pos < 64 {
    let idx = active_stack[start_pos - 1].0
    let len = table.chains[idx].name.char_length()
    if len > remaining - arrow.length() {
      break
    }
    remaining -= len + arrow.length()
    start_pos -= 1
    if idx == target_idx {
      suffix = start_pos
      break
    }
    if remaining - gap.length() >= target_len {
      suffix = start_pos
    }
  }
  if suffix == active_stack.length() {
    // Even the endpoints alone do not fit. Share the available characters
    // between them, keeping a short endpoint intact when the other is long.
    let last = active_stack.length() - 1
    if active_stack[last].0 == target_idx {
      let name = cycle_label(
        target_name,
        (max_cycle_path_chars - arrow.length()) / 2,
      )
      return name + arrow + name
    }
    let source = table.chains[active_stack[last].0].name
    let separator = if active_stack[last - 1].0 == target_idx {
      arrow
    } else {
      gap
    }
    let room = max_cycle_path_chars - separator.length() - arrow.length()
    let reserved = if source.char_length_ge(room / 3) {
      room / 3
    } else {
      source.char_length()
    }
    let target = cycle_label(target_name, (room - reserved) / 2)
    let from = cycle_label(source, room - 2 * target.char_length())
    return target + separator + from + arrow + target
  }
  let sb = StringBuilder::StringBuilder()
  if active_stack[suffix].0 != target_idx {
    sb.write_string(target_name)
    sb.write_string(gap)
  }
  for i in suffix..<active_stack.length() {
    sb.write_string(table.chains[active_stack[i].0].name)
    sb.write_string(arrow)
  }
  sb.write_string(target_name)
  sb.to_string()
}
