///|
fn action(verdict : @fw.TraceVerdict) -> String {
  match verdict {
    Accept => "ACCEPT"
    Drop => "DROP"
    Reject => "REJECT"
  }
}

///|
fn main {
  let before = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 203.0.113.32/29 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"
  let after = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 203.0.113.32/30 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"
  for budget in [1, 5] {
    let query = @range.Query::new(
      src="203.0.113.32/29",
      dst="192.0.2.8",
      sport=@fw.PortRange::single(48765).unwrap(),
      dport=@fw.PortRange::single(22).unwrap(),
      max_total_steps=budget,
    )
    guard query is Ok(q) else { abort("invalid query") }
    guard @range.compare_query(before, after, q) is Ok(report) else {
      abort("comparison failed")
    }
    println(
      "budget=\{budget} steps=\{report.steps_used} complete=\{report.complete()}",
    )
    match report.verdict {
      Unknown => println("UNKNOWN")
      Equivalent => println("EQUIVALENT")
      Different(i) => {
        guard report.cells[i].outcome is Compared(packet, old, new) else {
          abort("missing witness")
        }
        println(
          "DIFFERENT \{packet.src_ip.to_string()} \{action(old)} -> \{action(new)}",
        )
      }
    }
  }
}
