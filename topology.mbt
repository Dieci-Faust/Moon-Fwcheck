///|
/// Severity level for static analysis diagnostics (`FW001`–`FW007`).
#derive(Eq, Debug)
pub(all) enum Severity {
  Error
  Warning
  Info
}

///|
/// Formats a `Severity` into its canonical lowercase string (`"error"`, `"warning"`, `"info"`).
pub fn Severity::to_string(self : Severity) -> String {
  match self {
    Error => "error"
    Warning => "warning"
    Info => "info"
  }
}

///|
/// Structured static-analysis finding reusable by Text, JSON, and SARIF 2.1.0 reporters.
#derive(Eq, Debug)
pub struct Diagnostic {
  code : String
  severity : Severity
  table : String
  chain : String
  line : Int32
  span : SourceSpan
  related_line : Int32?
  related_span : SourceSpan?
  message : String
}

///|
/// Constructs a `Diagnostic` record with exact primary and optional related source spans.
pub fn Diagnostic::new(
  code : String,
  severity : Severity,
  table : String,
  chain : String,
  line : Int32,
  span : SourceSpan,
  related_line : Int32?,
  related_span : SourceSpan?,
  message : String,
) -> Diagnostic {
  {
    code,
    severity,
    table,
    chain,
    line,
    span,
    related_line,
    related_span,
    message,
  }
}

///|
/// Formats a `Diagnostic` into a compact single-line human-readable summary.
pub fn Diagnostic::to_string(self : Diagnostic) -> String {
  let sev = self.severity.to_string()
  let rel = match self.related_line {
    Some(rl) => " (related: line \{rl})"
    None => ""
  }
  "[\{self.code}] \{sev} (*\{self.table}/\{self.chain} line \{self.line}): \{self.message}\{rel}"
}

///|
/// Returns `true` if `name` is one of the standard Linux `netfilter` built-in hook chains.
pub fn is_builtin_chain(name : String) -> Bool {
  match name {
    "INPUT" | "FORWARD" | "OUTPUT" | "PREROUTING" | "POSTROUTING" => true
    _ => false
  }
}

///|
/// Returns `true` if `target` is a well-known built-in `iptables`/`ip6tables` target extension
/// (e.g. `MASQUERADE`, `SNAT`, `DNAT`, `NFLOG`) rather than a user-defined chain name.
/// Prevents false-positive `FW005` diagnostics on real `iptables-save` files containing `*nat`/`*mangle`.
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
/// Analyzes chain jump topology across all tables in a `PolicyFile`.
/// Detects:
/// - `FW004` (Error): chain jump cycles (self-loop, mutual loop, or multi-hop cycle)
/// - `FW005` (Error): jumps to undefined custom chains
/// - `FW006` (Warning): unreachable/orphan custom chains not reachable from any built-in entry chain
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
/// Analyzes chain jump topology within a single `Table` (`FW004`, `FW005`, `FW006`).
pub fn analyze_table_topology(table : Table) -> Array[Diagnostic] {
  let diagnostics : Array[Diagnostic] = []
  let chain_index : Map[String, Int32] = Map([])
  for i in 0..<table.chains.length() {
    chain_index[table.chains[i].name] = i
  }
  // 1. Detect jumps to undefined custom chains (FW005) across all chains in declaration order.
  for chain in table.chains {
    for rule in chain.rules {
      match rule.action {
        Jump(target) =>
          if !chain_index.contains(target) &&
            !is_builtin_target_extension(target) {
            diagnostics.push({
              code: "FW005",
              severity: Error,
              table: table.name,
              chain: chain.name,
              line: rule.line,
              span: rule.span,
              related_line: None,
              related_span: None,
              message: "jump to undefined chain '\{target}' in table '*\{table.name}'",
            })
          }
        _ => ()
      }
    }
  }
  // 2. Detect chain jump cycles (FW004) via deterministic three-color DFS.
  let n = table.chains.length()
  let colors : Array[VisitColor] = []
  for _ in 0..<n {
    colors.push(White)
  }
  let active_stack : Array[Int32] = []
  // Visit built-in entry chains first so cycle paths are reported from natural entry points.
  for i in 0..<n {
    if is_builtin_chain(table.chains[i].name) && colors[i] is White {
      dfs_detect_cycles(
        table, chain_index, colors, active_stack, i, diagnostics,
      )
    }
  }
  // Also inspect remaining unvisited custom chains to catch disconnected cycles.
  for i in 0..<n {
    if colors[i] is White {
      dfs_detect_cycles(
        table, chain_index, colors, active_stack, i, diagnostics,
      )
    }
  }
  // 3. Detect unreachable / orphan custom chains (FW006) via reachability from built-in hooks.
  let reachable : Array[Bool] = []
  for _ in 0..<n {
    reachable.push(false)
  }
  let queue : Array[Int32] = []
  for i in 0..<n {
    if is_builtin_chain(table.chains[i].name) {
      reachable[i] = true
      queue.push(i)
    }
  }
  let mut head = 0
  while head < queue.length() {
    let cur_idx = queue[head]
    head += 1
    let cur_chain = table.chains[cur_idx]
    for rule in cur_chain.rules {
      match rule.action {
        Jump(target) =>
          match chain_index.get(target) {
            Some(next_idx) =>
              if !reachable[next_idx] {
                reachable[next_idx] = true
                queue.push(next_idx)
              }
            None => ()
          }
        _ => ()
      }
    }
  }
  for i in 0..<n {
    let chain = table.chains[i]
    if !is_builtin_chain(chain.name) && !reachable[i] {
      diagnostics.push({
        code: "FW006",
        severity: Warning,
        table: table.name,
        chain: chain.name,
        line: chain.span.line,
        span: chain.span,
        related_line: None,
        related_span: None,
        message: "unreachable custom chain '\{chain.name}' in table '*\{table.name}' (not reachable from any built-in entry chain)",
      })
    }
  }
  diagnostics
}

///|
/// Recursive three-color DFS helper that reports `FW004` whenever an edge hits a `Gray` ancestor.
fn dfs_detect_cycles(
  table : Table,
  chain_index : Map[String, Int32],
  colors : Array[VisitColor],
  active_stack : Array[Int32],
  u_idx : Int32,
  diagnostics : Array[Diagnostic],
) -> Unit {
  colors[u_idx] = Gray
  active_stack.push(u_idx)
  let u_chain = table.chains[u_idx]
  for rule in u_chain.rules {
    match rule.action {
      Jump(target) =>
        match chain_index.get(target) {
          Some(v_idx) =>
            match colors[v_idx] {
              White =>
                dfs_detect_cycles(
                  table, chain_index, colors, active_stack, v_idx, diagnostics,
                )
              Gray => {
                let cycle_path = format_cycle_path(table, active_stack, v_idx)
                let target_chain = table.chains[v_idx]
                diagnostics.push({
                  code: "FW004",
                  severity: Error,
                  table: table.name,
                  chain: u_chain.name,
                  line: rule.line,
                  span: rule.span,
                  related_line: Some(target_chain.span.line),
                  related_span: Some(target_chain.span),
                  message: "chain jump cycle detected: \{cycle_path}",
                })
              }
              Black => ()
            }
          None => ()
        }
      _ => ()
    }
  }
  let _ = active_stack.pop()
  colors[u_idx] = Black
}

///|
/// Formats the closed cycle slice from `target_idx` along `active_stack` back to `target_idx`
/// (e.g. `"A -> B -> C -> A"` or `"SELF -> SELF"`).
fn format_cycle_path(
  table : Table,
  active_stack : Array[Int32],
  target_idx : Int32,
) -> String {
  let mut start_pos = 0
  for i in 0..<active_stack.length() {
    if active_stack[i] == target_idx {
      start_pos = i
      break
    }
  }
  let sb = StringBuilder::StringBuilder()
  for i in start_pos..<active_stack.length() {
    if i > start_pos {
      sb.write_string(" -> ")
    }
    sb.write_string(table.chains[active_stack[i]].name)
  }
  sb.write_string(" -> ")
  sb.write_string(table.chains[target_idx].name)
  sb.to_string()
}
