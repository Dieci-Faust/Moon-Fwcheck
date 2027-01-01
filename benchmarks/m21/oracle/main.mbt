///|
// M23. These fixed IPv4 TCP domains use filter/INPUT. Each address
// parameter below is the last octet in 192.0.2.* or 198.51.100.*.
#derive(@json.ToJson)
priv struct Point {
  sample : String
  src : String
  dst : String
  sport : Int32
  dport : Int32
  left : Answer
  right : Answer
}

///|
#derive(@json.ToJson)
priv struct Answer {
  matches : Array[Bool]
  verdict : String
  line : Int32
  steps : Int32
}

///|
// All three examples have contiguous terminal INPUT rules and default DROP.
// Keep every condition bit, even for rules after the first match. Only the
// actual visits, including an executed default policy, contribute to steps.
fn answer(
  rules : Array[(Bool, String)],
  start~ : Int32,
  policy~ : Int32,
) -> Answer {
  let matches = rules.map(rule => rule.0)
  for i, rule in rules {
    if rule.0 {
      return { matches, verdict: rule.1, line: start + i, steps: i + 1, }
    }
  }
  { matches, verdict: "DROP", line: policy, steps: rules.length() + 1, }
}

///|
// eth-prefix.v4 and exclusions.v4. The fixed input interface eth1
// satisfies eth+ on both sides. The excluded /31 consists of .2 and .3.
fn ports() -> Array[Point] {
  let rows = []
  for s in 0..<=7 {
    for dport in 21..<=24 {
      let allowed = s != 2 && s != 3 && dport != 21 && dport != 23
      rows.push({
        sample: "ports",
        src: "192.0.2.\{s}",
        dst: "198.51.100.20",
        sport: 42000,
        dport,
        left: answer([(dport == 22, "ACCEPT")], start=3, policy=2),
        right: answer([(allowed, "ACCEPT")], start=3, policy=2),
      })
    }
  }
  rows
}

///|
// compare/after.v4 and range-demo/candidate.v4, INPUT lines 6-8.
fn ssh() -> Array[Point] {
  let rows = []
  let dport = 22
  for s in 0..<=255 {
    fn side(source_matches : Bool) -> Answer {
      answer(
        [
          (dport == 443, "ACCEPT"),
          (dport == 6379, "DROP"),
          (source_matches && dport == 22, "ACCEPT"),
        ],
        start=6,
        policy=3,
      )
    }

    rows.push({
      sample: "ssh",
      src: "192.0.2.\{s}",
      dst: "198.51.100.20",
      sport: 42000,
      dport,
      left: side(0 <= s && s <= 255),
      right: side(s == 10),
    })
  }
  rows
}

///|
// M16.5: ! -s 192.0.2.4/30. The second rule has the same condition
// on both sides but changes its action. In particular, a right-hand DROP
// at line 4 must be distinguished from a default DROP at line 2.
fn negated() -> Array[Point] {
  let rows = []
  for s in 0..<=7 {
    for d in 0..<=7 {
      for sport in 1000..<=1007 {
        for dport in 2000..<=2007 {
          let a = !(4 <= s && s <= 7) &&
            d == 1 &&
            sport == 1001 &&
            dport == 2001
          let b = s == 6 && d == 6 && sport == 1006 && dport == 2006
          rows.push({
            sample: "negated",
            src: "192.0.2.\{s}",
            dst: "198.51.100.\{d}",
            sport,
            dport,
            left: answer([(a, "ACCEPT"), (b, "ACCEPT")], start=3, policy=2),
            right: answer([(a, "ACCEPT"), (b, "DROP")], start=3, policy=2),
          })
        }
      }
    }
  }
  rows
}

///|
fn main {
  for rows in [ports(), ssh(), negated()] {
    for point in rows {
      println(@json.to_json(point).stringify())
    }
  }
}
