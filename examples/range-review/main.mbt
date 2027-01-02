///|
// Review one requirement: no previously accepted packet may lose access.
// A known gain does not rule out a later loss, especially on a partial run.
fn review(report : @range.Report) -> Int32 {
  let verdict = match report.verdict {
    Equivalent => "EQUIVALENT"
    Different(i) => "DIFFERENT[\{i}]"
    Unknown => "UNKNOWN"
  }
  println("\{verdict} steps=\{report.steps_used} complete=\{report.complete()}")
  for i, cell in report.cells {
    if cell.outcome is Compared(packet, Accept, Drop | Reject) {
      println(
        "BLOCK cell=\{i} src=\{packet.src_ip.to_string()} dport=\{packet.dst_port}",
      )
      return 4
    }
  }
  if !report.complete() {
    println("REVIEW")
    return 3
  }
  println("PASS")
  0
}

///|
async fn run() -> Int32 {
  guard @env.args()[1:] is [before, after, query, mode] &&
    (mode == "global" || mode == "local") else {
    eprintln("expected: before.v4 after.v4 query.json global|local")
    return 2
  }
  let result = @range.compare(
    @fs.read_binary(before),
    @fs.read_binary(after),
    @fs.read_binary(query),
    partition=if mode == "local" { Local } else { Global },
  )
  match result {
    Ok(report) => review(report)
    Err(InvalidPolicies(items)) => {
      for item in items {
        let side = match item.side {
          Left => "before"
          Right => "after"
        }
        eprintln("\{side} \{item.code}")
      }
      2
    }
    Err(InvalidQuery(_)) => {
      eprintln("invalid query")
      2
    }
    Err(Inconsistent(_)) => {
      eprintln("inconsistent evidence")
      2
    }
  }
}

///|
async fn main {
  let code = run() catch {
    _ => {
      eprintln("cannot read input")
      2
    }
  }
  if code != 0 {
    @env.exit(code)
  }
}
