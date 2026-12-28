///|
// A handwritten IPv4 TCP oracle. Addresses are unsigned network-order words.
// No production packet, parser, match, partition or trace types enter here.
priv struct M11Point {
  src : UInt32
  dst : UInt32
  sport : Int32
  dport : Int32
}

///|
// Both selectors match the test packets, but conversion must preserve which.
priv enum M11Protocol {
  TcpOnly
  Wildcard
}

///|
#derive(Eq, Debug)
priv enum M11Action {
  Permit
  Deny
}

///|
priv struct M11Rule {
  src : (UInt32, UInt32)
  dst : (UInt32, UInt32)
  proto : M11Protocol
  sports : Array[(Int32, Int32)]
  dports : Array[(Int32, Int32)]
  action : M11Action
  position : (Int32, Int32, Int32)
}

///|
fn m11_rule(
  action : M11Action,
  proto : M11Protocol,
  position : (Int32, Int32, Int32),
  src~ : (UInt32, UInt32) = (0U, 0xffffffffU),
  dst~ : (UInt32, UInt32) = (0U, 0xffffffffU),
  sports~ : Array[(Int32, Int32)] = [(0, 65535)],
  dports~ : Array[(Int32, Int32)] = [(0, 65535)],
) -> M11Rule {
  { src, dst, proto, sports, dports, action, position, }
}

///|
priv struct M11Model {
  rules : Array[M11Rule]
  fallback : M11Action
  chain : (Int32, Int32, Int32)
}

///|
#derive(Eq, Debug)
priv enum M11Stop {
  Hit(M11Action, Int32)
  Tail(M11Action)
  Pending
}

///|
#derive(Eq, Debug)
priv struct M11Expected {
  stop : M11Stop
  steps : Int32
  position : (Int32, Int32, Int32)
}

///|
fn M11Model::predict(
  self : M11Model,
  p : M11Point,
  limit : Int32,
) -> M11Expected {
  fn inside(n : Int32, interval : (Int32, Int32)) -> Bool {
    interval.0 <= n && n <= interval.1
  }
  // Find the first match without a budget. The default occupies slot N.
  // Truncate that path at the requested step count in a separate operation.
  let n = self.rules.length()
  let terminal = self.rules
    .search_by(r => {
      r.src.0 <= p.src &&
      p.src <= r.src.1 &&
      r.dst.0 <= p.dst &&
      p.dst <= r.dst.1 &&
      r.sports.any(range => inside(p.sport, range)) &&
      r.dports.any(range => inside(p.dport, range))
    })
    .unwrap_or(n)
  let at = terminal.min(limit)
  let position = if at == n { self.chain } else { self.rules[at].position }
  if terminal >= limit {
    { stop: Pending, steps: limit, position, }
  } else if terminal == n {
    { stop: Tail(self.fallback), steps: n + 1, position, }
  } else {
    {
      stop: Hit(self.rules[terminal].action, terminal),
      steps: terminal + 1,
      position,
    }
  }
}
