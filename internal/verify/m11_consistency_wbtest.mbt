///|
// Keep the direct parse independent of the adapter's retained Selection.
// Only handwritten rules and points enter the reference calculation.
priv struct M11Fixture {
  uri : String
  text : String
  policy : @lib.PolicyFile
  table_line : Int32
  model : M11Model
}

///|
fn m11_fixture(
  uri : String,
  text : String,
  rules : Array[M11Rule],
  fallback~ : M11Action = Deny,
  table_line~ : Int32 = 1,
  chain~ : (Int32, Int32, Int32) = (2, 1, 6),
) -> M11Fixture raise {
  {
    uri,
    text,
    policy: m11_policy(text),
    table_line,
    model: { rules, fallback, chain, },
  }
}

///|
fn m11_span(p : (Int32, Int32, Int32)) -> @lib.SourceSpan {
  @lib.SourceSpan::new(p.0, p.1, p.2)
}

///|
fn m11_pair(
  left : M11Fixture,
  right : M11Fixture,
  limit : Int32,
) -> PreparedComparison raise {
  guard prepare_comparison(
      @utf8.encode(left.text),
      @utf8.encode(right.text),
      left_uri=left.uri,
      right_uri=right.uri,
      src="192.0.2.11/24",
      dst="198.51.100.20/24",
      sport=(0, 65535),
      dport=(0, 65535),
      max_regions=256,
      max_total_steps=50000,
      max_steps=limit,
    )
    is Ready(pair) else {
    fail("unexpected refusal of \{left.uri} and \{right.uri}")
  }
  assert_eq(pair.max_steps, limit)
  guard pair.region.src is V4(s) && pair.region.dst is V4(d) else {
    fail("expected two IPv4 domains")
  }
  assert_eq((s.start, s.end), (0xc0000200U, 0xc00002ffU))
  assert_eq((d.start, d.end), (0xc6336400U, 0xc63364ffU))
  for ports in [pair.region.sport, pair.region.dport] {
    assert_eq((ports.start, ports.end), (0, 65535))
  }
  for
    (input, fixture, side) in [
      (pair.left, left, Left),
      (pair.right, right, Right),
    ] {
    assert_eq(input.origin.side, side)
    assert_eq(input.origin.source_uri, fixture.uri)
    assert_eq(input.origin.table, "filter")
    assert_eq(input.origin.table_index, 0)
    assert_eq(input.origin.chain, "INPUT")
    assert_eq(
      input.origin.table_span,
      @lib.SourceSpan::new(fixture.table_line, 1, 7),
    )
    assert_eq(input.origin.chain_span, m11_span(fixture.model.chain))
    assert_eq(input.original.index, Some(0))
    assert_eq(input.text, fixture.text)
    assert_eq(input.rules.length(), fixture.model.rules.length())
    for i, r in fixture.model.rules {
      assert_eq(input.rules[i].span, m11_span(r.position))
    }
  }
  pair
}

///|
fn m11_point(
  dport : Int32,
  src~ : Int32 = 10,
  dst~ : Int32 = 20,
  sport~ : Int32 = 42000,
) -> M11Point {
  { src, dst, sport, dport, }
}

///|
fn M11Point::packet(p : M11Point) -> @lib.Packet raise {
  let src = @lib.Ipv4Addr::parse("192.0.2.\{p.src}").unwrap()
  let dst = @lib.Ipv4Addr::parse("198.51.100.\{p.dst}").unwrap()
  assert_eq(src.value, 0xc0000200U + p.src.reinterpret_as_uint())
  assert_eq(dst.value, 0xc6336400U + p.dst.reinterpret_as_uint())
  let packet = @lib.Packet::new(V4(src), V4(dst), Tcp, p.sport, p.dport).unwrap()
  assert_eq(packet.src_ip, V4(src))
  assert_eq(packet.dst_ip, V4(dst))
  assert_eq(packet.src_port, p.sport)
  assert_eq(packet.dst_port, p.dport)
  assert_eq(packet.proto, Tcp)
  packet
}

///|
fn m11_expect(
  stop : M11Stop,
  steps : Int32,
  position : (Int32, Int32, Int32),
) -> M11Expected {
  { stop, steps, position, }
}

///|
fn M11Fixture::check(
  self : M11Fixture,
  pair : PreparedComparison,
  side : PolicySide,
  p : M11Point,
  limit : Int32,
  hand : M11Expected,
) -> Unit raise {
  errdefer {
    let label = if side == Left { "left" } else { "right" }
    println(
      "\{label} \{self.uri} TCP 192.0.2.\{p.src}:\{p.sport} -> 198.51.100.\{p.dst}:\{p.dport} limit=\{limit}",
    )
  }
  assert_eq(self.model.predict(p, limit), hand)
  assert_eq(pair.max_steps, limit)
  let packet = p.packet()
  let trace = @lib.trace_packet(
    self.policy,
    packet,
    "filter",
    "INPUT",
    max_steps=limit,
  )
  let input = if side == Left { pair.left } else { pair.right }
  let replay = input.original.trace({
    packet,
    chain: "INPUT",
    max_steps: limit,
  })
  assert_eq(replay, trace)
  let decision = pair.evaluate_packet(side, packet)
  let outcome : @lib.TraceOutcome = match hand.stop {
    Hit(Permit, _) => RuleVerdict(Accept)
    Hit(Deny, _) => RuleVerdict(Drop)
    Tail(Permit) => DefaultPolicy(Accept)
    Tail(Deny) => DefaultPolicy(Drop)
    Pending => StepLimit
  }
  let index = match hand.stop {
    Hit(_, i) => Some(i)
    _ => None
  }
  let span = m11_span(hand.position)
  assert_eq(trace.packet, packet)
  assert_eq(trace.table, "filter")
  assert_eq(trace.entry_chain, "INPUT")
  assert_eq(trace.stop_chain, "INPUT")
  assert_eq(trace.stop_span, Some(span))
  assert_eq(trace.outcome, outcome)
  assert_eq(trace.steps.length(), hand.steps)
  for i, step in trace.steps {
    assert_eq(step.chain, "INPUT")
    if i == self.model.rules.length() {
      assert_eq(step.span, m11_span(self.model.chain))
      assert_eq(step.event, EndOfChain)
    } else {
      let rule = self.model.rules[i]
      let action : @lib.PolicyAction = if rule.action == Permit {
        Accept
      } else {
        Drop
      }
      assert_eq(step.span, m11_span(rule.position))
      assert_eq(
        step.event,
        if index == Some(i) {
          Matched(action)
        } else {
          Skipped(action)
        },
      )
    }
  }
  assert_eq(decision.packet, packet)
  assert_eq(decision.origin.side, side)
  assert_eq(decision.origin.source_uri, self.uri)
  assert_eq(decision.origin.table_index, 0)
  assert_eq(decision.origin.table, "filter")
  assert_eq(decision.origin.chain, "INPUT")
  assert_eq(decision.origin.table_span, input.origin.table_span)
  assert_eq(decision.origin.chain_span, input.origin.chain_span)
  assert_eq(decision.outcome, outcome)
  assert_eq(decision.stop_span, span)
  assert_eq(decision.steps, hand.steps)
  assert_eq(decision.rule_index, index)
}

///|
test "M11.5 S4 same coordinates, distinct defaults and explicit ACCEPT" {
  let allow = m11_fixture(
    "allow",
    "*filter\n:INPUT ACCEPT\nCOMMIT",
    [],
    fallback=Permit,
  )
  let deny = m11_fixture("deny", empty_input, [])
  let explicit = m11_fixture(
    "explicit",
    "*filter\n:INPUT DROP\n-A INPUT -j ACCEPT\nCOMMIT",
    [m11_rule(Permit, (3, 1, 2))],
  )
  let p = m11_point(22)
  let yes = m11_expect(Tail(Permit), 1, (2, 1, 6))
  let no = m11_expect(Tail(Deny), 1, (2, 1, 6))
  let hit = m11_expect(Hit(Permit, 0), 1, (3, 1, 2))
  for (other, result) in [(deny, no), (explicit, hit)] {
    let pair = m11_pair(allow, other, 1)
    allow.check(pair, Left, p, 1, yes)
    other.check(pair, Right, p, 1, result)
    let swapped = m11_pair(other, allow, 1)
    other.check(swapped, Left, p, 1, result)
    allow.check(swapped, Right, p, 1, yes)
  }
}

///|
test "M11.5 six packets at three limits survive side reversal" {
  let (text_a, text_b, text_c) = m11_example_texts()
  let a = m11_fixture("A", text_a, [
    m11_rule(Permit, (5, 1, 2), src=(10, 11), dports=[(65534, 65535)]),
  ])
  let b = m11_fixture("B", text_b, [
    m11_rule(Deny, (5, 1, 2), src=(11, 11), dports=[(65535, 65535)]),
    m11_rule(Permit, (6, 1, 2), src=(10, 11), dports=[(65534, 65535)]),
  ])
  let c = m11_fixture("C", text_c, [
    m11_rule(Permit, (5, 1, 2), src=(10, 10), dports=[(65534, 65535)]),
    m11_rule(Permit, (6, 1, 2), src=(11, 11), dports=[(65534, 65535)]),
  ])
  // Columns are the six queries in docs/m11.md. Each row is a complete
  // hand calculation at the indicated budget, independent of the oracle.
  let a5 = m11_expect(Hit(Permit, 0), 1, (5, 1, 2))
  let d5 = m11_expect(Hit(Deny, 0), 1, (5, 1, 2))
  let a6 = m11_expect(Hit(Permit, 1), 2, (6, 1, 2))
  let d2 = m11_expect(Tail(Deny), 2, (2, 1, 6))
  let d3 = m11_expect(Tail(Deny), 3, (2, 1, 6))
  let wait6 = m11_expect(Pending, 1, (6, 1, 2))
  let wait1 = m11_expect(Pending, 1, (2, 1, 6))
  let wait2 = m11_expect(Pending, 2, (2, 1, 6))
  for
    (limit, ta, tb, tc) in [
      (
        1,
        [wait1, a5, a5, wait1, a5, a5],
        [wait6, wait6, wait6, wait6, wait6, d5],
        [wait6, a5, a5, wait6, wait6, wait6],
      ),
      (
        2,
        [d2, a5, a5, d2, a5, a5],
        [wait2, a6, a6, wait2, a6, d5],
        [wait2, a5, a5, wait2, a6, a6],
      ),
      (
        3,
        [d2, a5, a5, d2, a5, a5],
        [d3, a6, a6, d3, a6, d5],
        [d3, a5, a5, d3, a6, a6],
      ),
    ] {
    for (other, expected) in [(b, tb), (c, tc)] {
      let pair = m11_pair(a, other, limit)
      let reversed = m11_pair(other, a, limit)
      for i in 0..<6 {
        let p = m11_point(65533 + i % 3, src=10 + i / 3)
        a.check(pair, Left, p, limit, ta[i])
        other.check(pair, Right, p, limit, expected[i])
        other.check(reversed, Left, p, limit, expected[i])
        a.check(reversed, Right, p, limit, ta[i])
      }
    }
  }
}

///|
test "M11.5 S1 counters and insertion keep the next rule and chain tail distinct" {
  let left = m11_fixture("same", inserted_input, [
    m11_rule(Permit, (6, 7, 2), dports=[(65535, 65535)]),
    m11_rule(Deny, (5, 1, 2)),
  ])
  let moved = "\r\n*filter\r\n  :INPUT DROP [0:0]\r\n-A INPUT -p tcp --dport 22 -j ACCEPT\r\n[0:0] --insert INPUT 1 -p tcp --dport 443 -j DROP\r\nCOMMIT\r\n"
  let right = m11_fixture(
    "same",
    moved,
    [
      m11_rule(Deny, (5, 7, 8), dports=[(443, 443)]),
      m11_rule(Permit, (4, 1, 2), dports=[(22, 22)]),
    ],
    table_line=2,
    chain=(3, 3, 6),
  )
  for limit in [1, 2, 3] {
    let pair = m11_pair(left, right, limit)
    left.check(
      pair,
      Left,
      m11_point(65535),
      limit,
      m11_expect(Hit(Permit, 0), 1, (6, 7, 2)),
    )
    left.check(
      pair,
      Left,
      m11_point(65534),
      limit,
      if limit == 1 {
        m11_expect(Pending, 1, (5, 1, 2))
      } else {
        m11_expect(Hit(Deny, 1), 2, (5, 1, 2))
      },
    )
    right.check(
      pair,
      Right,
      m11_point(443),
      limit,
      m11_expect(Hit(Deny, 0), 1, (5, 7, 8)),
    )
    right.check(
      pair,
      Right,
      m11_point(22),
      limit,
      if limit == 1 {
        m11_expect(Pending, 1, (4, 1, 2))
      } else {
        m11_expect(Hit(Permit, 1), 2, (4, 1, 2))
      },
    )
    right.check(
      pair,
      Right,
      m11_point(80),
      limit,
      match limit {
        1 => m11_expect(Pending, 1, (4, 1, 2))
        2 => m11_expect(Pending, 2, (3, 3, 6))
        _ => m11_expect(Tail(Deny), 3, (3, 3, 6))
      },
    )
  }
}

///|
test "M11.5 S5 every port in the multiport gap at one and two steps" {
  let text =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -p tcp -m multiport --dports 0,65535 -j ACCEPT
    #|COMMIT
  let edge = m11_fixture("edges", text, [
    m11_rule(Permit, (3, 1, 2), dports=[(0, 0), (65535, 65535)]),
  ])
  let empty = m11_fixture("empty", empty_input, [])
  let hit = m11_expect(Hit(Permit, 0), 1, (3, 1, 2))
  for limit in [1, 2] {
    let pair = m11_pair(empty, edge, limit)
    let gap = if limit == 1 {
      m11_expect(Pending, 1, (2, 1, 6))
    } else {
      m11_expect(Tail(Deny), 2, (2, 1, 6))
    }
    let mut hits = 0
    let mut holes = 0
    for port in 0..<65536 {
      let expected = if port == 0 || port == 65535 {
        hits += 1
        hit
      } else {
        holes += 1
        gap
      }
      edge.check(pair, Right, m11_point(port), limit, expected)
    }
    assert_eq((hits, holes), (2, 65534))
  }
}

///|
test "M11.5 S5 four axes, unaligned CIDRs and an overlapping exception" {
  let broad = "-A INPUT -s 192.0.2.11/31 -d 198.51.100.21/31 -p 6 -m multiport --sports 0,41999:42001,65535 --dport 1:2 -j ACCEPT"
  let exception = "--append INPUT -s 192.0.2.11 -d 198.51.100.21 -p tcp --sport 42000 --dport 2 -j DROP"
  let region = m11_rule(
    Permit,
    (5, 1, 2),
    src=(10, 11),
    dst=(20, 21),
    sports=[(0, 0), (41999, 42001), (65535, 65535)],
    dports=[(1, 2)],
  )
  let a = m11_fixture("range", m11_text(broad), [region])
  let b = m11_fixture(
    "exception",
    m11_text(exception + "\n" + broad + "\n-A INPUT -p 0 -j DROP"),
    [
      m11_rule(
        Deny,
        (5, 1, 8),
        src=(11, 11),
        dst=(21, 21),
        sports=[(42000, 42000)],
        dports=[(2, 2)],
      ),
      { ..region, position: (6, 1, 2), },
      m11_rule(Deny, (7, 1, 2)),
    ],
  )
  for limit in [1, 2, 3] {
    let pair = m11_pair(a, b, limit)
    let mut checked = 0
    let mut permits = 0
    let mut changes = 0
    for src in [9, 10, 11, 12] {
      for dst in [19, 20, 21, 22] {
        for sport in [0, 1, 41998, 41999, 42000, 42001, 42002, 65534, 65535] {
          for dport in [0, 1, 2, 3] {
            let p = m11_point(dport, src~, dst~, sport~)
            let in_range = (src == 10 || src == 11) &&
              (dst == 20 || dst == 21) &&
              (dport == 1 || dport == 2) &&
              (
                sport == 0 ||
                sport == 41999 ||
                sport == 42000 ||
                sport == 42001 ||
                sport == 65535
              )
            let changed = (src, dst, sport, dport) == (11, 21, 42000, 2)
            let left = if in_range {
              m11_expect(Hit(Permit, 0), 1, (5, 1, 2))
            } else if limit == 1 {
              m11_expect(Pending, 1, (2, 1, 6))
            } else {
              m11_expect(Tail(Deny), 2, (2, 1, 6))
            }
            let right = if changed {
              m11_expect(Hit(Deny, 0), 1, (5, 1, 8))
            } else if limit == 1 {
              m11_expect(Pending, 1, (6, 1, 2))
            } else if in_range {
              m11_expect(Hit(Permit, 1), 2, (6, 1, 2))
            } else if limit == 2 {
              m11_expect(Pending, 2, (7, 1, 2))
            } else {
              m11_expect(Hit(Deny, 2), 3, (7, 1, 2))
            }
            a.check(pair, Left, p, limit, left)
            b.check(pair, Right, p, limit, right)
            checked += 1
            if in_range {
              permits += 1
            }
            if changed {
              changes += 1
            }
          }
        }
      }
    }
    assert_eq((checked, permits, changes), (576, 40, 1))
  }
}

///|
test "M11.5 S2 S3 an original trace does not authorize a partial conversion" {
  let p = m11_point(22).packet()
  let implicit = ":INPUT DROP\nCOMMIT"
  let incomplete = "*filter\n:INPUT DROP\n"
  let uncertain = "*filter\n:INPUT DROP\n-A INPUT -m state --state NEW -j ACCEPT\nCOMMIT"
  let jump = "*filter\n:INPUT ACCEPT\n:SUB -\n-A INPUT -j SUB\n-A SUB -j DROP\nCOMMIT"
  for
    (text, outcome, span, steps, chain) in [
      (implicit, @lib.TraceOutcome::DefaultPolicy(Drop), (1, 1, 6), 1, "INPUT"),
      (incomplete, IncompletePolicy(MissingCommit), (1, 1, 7), 0, "INPUT"),
      (uncertain, UncertainMatch, (3, 1, 2), 1, "INPUT"),
      (jump, RuleVerdict(Drop), (5, 1, 2), 2, "SUB"),
    ] {
    let trace = @lib.trace_packet(
      @lib.parse_iptables_v4(text).policy,
      p,
      "filter",
      "INPUT",
      max_steps=2,
    )
    assert_eq(trace.outcome, outcome)
    assert_eq(trace.stop_chain, chain)
    assert_eq(trace.stop_span, Some(m11_span(span)))
    assert_eq(trace.steps.length(), steps)
  }
  for side in [Left, Right] {
    let bad = if side == Left {
      prepare_sample(implicit, uncertain, max_steps=2)
    } else {
      prepare_sample(uncertain, implicit, max_steps=2)
    }
    guard bad is InvalidPolicies(errors) else {
      fail("implicit header must take precedence")
    }
    assert_eq(errors.length(), 1)
    assert_eq(errors[0].code, "implicitFilter")
    assert_eq(errors[0].side, side)
    assert_eq(errors[0].span, Some(m11_span((1, 1, 6))))
    let missing = if side == Left {
      prepare_sample(incomplete, jump, max_steps=2)
    } else {
      prepare_sample(jump, incomplete, max_steps=2)
    }
    guard missing is InvalidPolicies(errors) else {
      fail("missing COMMIT must take precedence")
    }
    assert_eq(errors[0].side, side)
    assert_eq(errors[0].code, "PARSE002")
    assert_eq(errors[0].span, Some(m11_span((1, 1, 7))))
  }
  guard prepare_sample(uncertain, jump, max_steps=2)
    is UnsupportedPolicies(issues) else {
    fail("no evaluable pair")
  }
  assert_eq(issues.length(), 3)
  for
    (i, side, code, span) in [
      (0, Left, "state", (3, 1, 2)),
      (1, Right, "chain", (3, 1, 4)),
      (2, Right, "action", (4, 1, 2)),
    ] {
    assert_eq(issues[i].side, side)
    assert_eq(issues[i].code, code)
    assert_eq(issues[i].span, Some(m11_span(span)))
  }
}

///|
test "M11.5 S5 invalid domains and budgets cannot admit even an empty chain" {
  let data = @utf8.encode(empty_input)
  for field in 0..<7 {
    let rejected = try {
      let _ = match field {
        0 => m11_preflight(data, src="")
        1 => m11_preflight(data, dst="")
        2 => m11_preflight(data, sport=(1, 0))
        3 => m11_preflight(data, dport=(65535, 65534))
        4 => m11_preflight(data, regions=257)
        5 => m11_preflight(data, total=-1)
        _ => m11_preflight(data, steps=0)
      }
      false
    } catch {
      Invalid(_) => true
    }
    assert_true(rejected)
  }
}
