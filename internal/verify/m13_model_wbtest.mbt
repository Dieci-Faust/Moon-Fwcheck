///|
// IPv4 network-order words and prefix lengths, then inclusive TCP ports.
// Materialise small test domains only. No production selector or trace types.
priv struct M13Domain {
  src : (UInt32, Int32)
  dst : (UInt32, Int32)
  sport : (Int32, Int32)
  dport : (Int32, Int32)
}

///|
priv struct M13Policy {
  text : String
  model : M11Model
}

///|
fn m13_policy(
  text : String,
  rules : Array[M11Rule],
  fallback~ : M11Action = Deny,
) -> M13Policy {
  { text, model: { rules, fallback, chain: (2, 1, 6), }, }
}

///|
priv struct M13Case {
  name : String
  domain : M13Domain
  left : M13Policy
  right : M13Policy
}

///|
#valtype
priv struct M13Row {
  point : M11Point
  left : M11Action
  right : M11Action
}

///|
// Check widths before multiplying. A /0 x /0 query alone would overflow
// even a 64-bit product. No accepted axis can have more than 4096 values.
fn M13Domain::size(self : M13Domain) -> Int32? {
  for prefix in [self.src.1, self.dst.1] {
    guard prefix >= 20 && prefix <= 32 else { return None }
  }
  let mut count = 1 << (64 - self.src.1 - self.dst.1)
  for (lo, hi) in [self.sport, self.dport] {
    guard lo >= 0 && lo <= hi && hi <= 65535 else { return None }
    let width = hi - lo + 1
    guard count <= 4096 / width else { return None }
    count *= width
  }
  Some(count)
}

///|
fn m13_reference(model : M11Model, p : M11Point) -> M11Action {
  match model.predict(p, model.rules.length() + 1).stop {
    Hit(action, _) | Tail(action) => action
    Pending => abort("M13 reference must reach at least the default policy")
  }
}

///|
// The domain is TCP, so both M11 selectors (TcpOnly and Wildcard) apply.
// Stop at the first match without building a step count or a position.
fn m13_action(model : M11Model, p : M11Point) -> M11Action {
  fn contains(ports : Array[(Int32, Int32)], n : Int32) -> Bool {
    for (lo, hi) in ports {
      if lo <= n && n <= hi {
        return true
      }
    }
    false
  }
  for rule in model.rules {
    if rule.src.0 <= p.src &&
      p.src <= rule.src.1 &&
      rule.dst.0 <= p.dst &&
      p.dst <= rule.dst.1 &&
      contains(rule.sports, p.sport) &&
      contains(rule.dports, p.dport) {
      return rule.action
    }
  }
  model.fallback
}

///|
fn M13Case::rows(self : M13Case) -> Array[M13Row] {
  self.enumerate(m13_action).unwrap()
}

///|
// Always enumerate the input, including CIDR network and broadcast addresses.
// Offsets avoid incrementing 255.255.255.255 past the end of UInt32.
fn M13Case::enumerate(
  self : M13Case,
  action : (M11Model, M11Point) -> M11Action,
) -> Array[M13Row]? {
  let q = self.domain
  guard q.size() is Some(count) else { return None }
  let (s, _) = m11_block(q.src.0, q.src.1)
  let (d, _) = m11_block(q.dst.0, q.dst.1)
  let rows : Array[M13Row] = Array(capacity=count)
  for si in 0..<(1 << (32 - q.src.1)) {
    for di in 0..<(1 << (32 - q.dst.1)) {
      for sport in q.sport.0..<(q.sport.1 + 1) {
        for dport in q.dport.0..<(q.dport.1 + 1) {
          let point : M11Point = {
            src: s + si.reinterpret_as_uint(),
            dst: d + di.reinterpret_as_uint(),
            sport,
            dport,
          }
          rows.push({
            point,
            left: action(self.left.model, point),
            right: action(self.right.model, point),
          })
        }
      }
    }
  }
  Some(rows)
}

///|
test "M13.1 cap the domain before enumeration" {
  let q : M13Domain = {
    src: (0U, 20),
    dst: (0U, 32),
    sport: (0, 0),
    dport: (65535, 65535),
  }
  assert_eq(q.size(), Some(4096))
  assert_eq({ ..q, dst: (0U, 31), }.size(), None)
  // 2^12 * 2^12 * 2^16 would wrap to zero in a multiply-first check.
  assert_eq({ ..q, dst: (0U, 20), sport: (0, 65535), }.size(), None)
  assert_eq({ ..q, src: (0U, 0), dst: (0U, 0), }.size(), None)
  assert_eq({ ..q, src: (0U, 33), }.size(), None)
  assert_eq({ ..q, sport: (0, 65535), }.size(), None)
  assert_eq({ ..q, sport: (-1, 0), }.size(), None)
  assert_eq({ ..q, dport: (0, 65536), }.size(), None)
  assert_eq({ ..q, dport: (2, 1), }.size(), None)
  let empty = m13_policy("*filter\n:INPUT DROP\nCOMMIT", [])
  let sample : M13Case = {
    name: "limit",
    domain: { ..q, src: (0xffffffffU, 32), sport: (61440, 65535), },
    left: empty,
    right: empty,
  }
  let rows = sample.rows()
  assert_eq(rows.length(), 4096)
  assert_eq(rows[4095].point.sport, 65535)
  let large = { ..sample, domain: { ..sample.domain, sport: (61439, 65535), }, }
  assert_true(large.enumerate(m13_action) is None)
}
