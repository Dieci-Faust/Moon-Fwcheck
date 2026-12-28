///|
// A handwritten TCP oracle for the two documentation /24s only.
// Address fields are the last octets of 192.0.2.x and 198.51.100.y.
// No production packet, parser, match, partition or trace types enter here.
priv struct M11Point {
  src : Int32
  dst : Int32
  sport : Int32
  dport : Int32
}

///|
#derive(Eq, Debug)
priv enum M11Action {
  Permit
  Deny
}

///|
priv struct M11Rule {
  src : (Int32, Int32)
  dst : (Int32, Int32)
  sports : Array[(Int32, Int32)]
  dports : Array[(Int32, Int32)]
  action : M11Action
  position : (Int32, Int32, Int32)
}

///|
fn m11_rule(
  action : M11Action,
  position : (Int32, Int32, Int32),
  src~ : (Int32, Int32) = (0, 255),
  dst~ : (Int32, Int32) = (0, 255),
  sports~ : Array[(Int32, Int32)] = [(0, 65535)],
  dports~ : Array[(Int32, Int32)] = [(0, 65535)],
) -> M11Rule {
  { src, dst, sports, dports, action, position, }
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
      inside(p.src, r.src) &&
      inside(p.dst, r.dst) &&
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
