///|
// A TCP terminal covers all sources. Neither it nor the TCP-only host
// should contribute any UDP cuts. The last rule is protocol-independent.
let m16_mixed : String =
  #|*filter
  #|:INPUT DROP
  #|-A INPUT -s 192.0.2.1 -p tcp -j ACCEPT
  #|-A INPUT -p 6 -j DROP
  #|-A INPUT -d 198.51.100.21 -p 17 -m multiport --sports 0,2,4 -m multiport --dports 51,53:54 -j ACCEPT
  #|-A INPUT -s 192.0.2.2/31 -p all -j ACCEPT
  #|COMMIT

///|
fn m16_packet(
  proto : @lib.Protocol,
  s : Int32,
  d : Int32,
  sport : Int32,
  dport : Int32,
) -> @lib.Packet {
  @lib.Packet::new(
    @lib.IpAddr::parse("192.0.2.\{s}").unwrap(),
    @lib.IpAddr::parse("198.51.100.\{20 + d}").unwrap(),
    proto,
    sport,
    dport,
  ).unwrap()
}

///|
test "M16.1 UDP port endpoints survive a TCP terminal on the same full domain" {
  let a = @utf8.encode(empty_input)
  let b = @utf8.encode(
    m11_text(
      "-A INPUT -p tcp -j DROP\n-A INPUT -p udp -m multiport --sports 0,65535 -m multiport --dports 0,65535 -j ACCEPT",
    ),
  )
  for (proto, slots, total) in [(@lib.Protocol::Tcp, 1, 2), (Udp, 9, 32)] {
    let q = comparison_query(
      "0.0.0.0/0",
      "0.0.0.0/0",
      (0, 65535),
      (0, 65535),
      slots,
      total,
      3,
      proto~,
    )
    guard q.compare_bytes(a, b, left_uri="a", right_uri="b") is Ok(report) else {
      fail("expected full-domain result")
    }
    assert_eq(report.cells.length(), slots)
    assert_eq(report.steps_used, total)
    if proto is Tcp {
      assert_eq(report.verdict, Equivalent)
      assert_eq(report.cells[0].region, q.region)
      continue
    }
    assert_eq(report.verdict, Different(0))
    let bands = ["0", "1:65534", "65535"]
    for i, c in report.cells {
      assert_eq(c.region.sport.to_string(), bands[i / 3])
      assert_eq(c.region.dport.to_string(), bands[i % 3])
      guard c.evidence is Both(_, r) else { fail("missing endpoint evidence") }
      assert_eq(r.steps[0].event, Skipped(Drop))
      assert_eq(
        r.outcome,
        if i / 3 == 1 || i % 3 == 1 {
          DefaultPolicy(Drop)
        } else {
          RuleVerdict(Accept)
        },
      )
    }
    let zero = @lib.IpAddr::parse("0.0.0.0").unwrap()
    let first = @lib.Packet::new(zero, zero, Udp, 0, 0).unwrap()
    assert_true(m12_replay_differs(a, b, report.cells[0], first, 3))
  }
}

///|
test "M16.1 mixed flat policies match every packet of both four-axis grids" {
  let narrow = m16_mixed.replace(old="51,53:54", new="51,54")
  for order in [0, 1] {
    let (a, b) = if order == 0 {
      (m16_mixed, narrow)
    } else {
      (narrow, m16_mixed)
    }
    let left = @utf8.encode(a)
    let right = @utf8.encode(b)
    let policies = [m11_policy(a), m11_policy(b)]
    for (proto, slots, total) in [(@lib.Protocol::Tcp, 3, 10), (Udp, 120, 1035)] {
      let q = comparison_query(
        "192.0.2.0/30",
        "198.51.100.20/31",
        (0, 4),
        (50, 55),
        slots,
        total,
        5,
        proto~,
      )
      guard q.preflight(left, right, left_uri="l", right_uri="r") is Ready(pair) &&
        q.compare_bytes(left, right, left_uri="l", right_uri="r") is Ok(report) else {
        fail("mixed transport preflight")
      }
      assert_true(pair.left.multi is None && pair.right.multi is None)
      assert_eq(report.cells.length(), slots)
      assert_eq(report.steps_used, total)
      let mut changes = 0
      for s in 0..<4 {
        for d in 0..<2 {
          for sp in 0..<5 {
            for dp in 50..<=55 {
              // Locate each packet by independent ordinal, including the
              // nonrepresentative member of every UDP source pair.
              let i = if proto is Tcp {
                s.min(2)
              } else {
                ((s / 2 * 2 + d) * 5 + sp) * 6 + dp - 50
              }
              let c = report.cells[i]
              let packet = m16_packet(proto, s, d, sp, dp)
              guard c.evidence is Both(l, r) &&
                c.region.src is V4(src) &&
                c.region.dst is V4(dst) &&
                packet.src_ip is V4(x) &&
                packet.dst_ip is V4(y) else {
                fail("missing IPv4 traces")
              }
              assert_true(src.start <= x.value && x.value <= src.end)
              assert_true(dst.start <= y.value && y.value <= dst.end)
              assert_true(
                c.region.sport.contains_port(sp) &&
                c.region.dport.contains_port(dp),
              )
              if l.outcome != r.outcome {
                changes += 1
              }
              for j, (side, trace) in [(Left, l), (Right, r)] {
                let broad = j == order
                let dns = d == 1 &&
                  sp % 2 == 0 &&
                  (dp == 51 || dp == 54 || (broad && dp == 53))
                let (outcome, line, steps) : (@lib.TraceOutcome, Int32, Int32) = if proto
                  is Tcp {
                  if s == 1 {
                    (RuleVerdict(Accept), 3, 1)
                  } else {
                    (RuleVerdict(Drop), 4, 2)
                  }
                } else if dns {
                  (RuleVerdict(Accept), 5, 3)
                } else if s >= 2 {
                  (RuleVerdict(Accept), 6, 4)
                } else {
                  (DefaultPolicy(Drop), 2, 5)
                }
                let decision = pair.evaluate_packet(side, packet)
                let fresh = @lib.trace_packet(
                  policies[j],
                  packet,
                  "filter",
                  "INPUT",
                )
                assert_eq(
                  (decision.outcome, decision.stop_span.line, decision.steps),
                  (outcome, line, steps),
                )
                assert_eq(
                  (trace.outcome, trace.stop_span, trace.steps.length()),
                  (outcome, Some(m14_span(line)), steps),
                )
                assert_eq(trace.packet.proto, proto)
                assert_eq(trace.steps, fresh.steps)
                assert_eq(fresh.outcome, outcome)
              }
            }
          }
        }
      }
      if proto is Tcp {
        assert_eq((changes, report.verdict), (0, Equivalent))
      } else {
        assert_eq((changes, report.verdict), (6, Different(33)))
        let witness = m16_packet(Udp, 0, 1, 0, 53)
        assert_true(
          m12_replay_differs(left, right, report.cells[33], witness, 5),
        )
        // 30 pairs cost ten steps each, then 10 + 6 + 10 + 8.
        for fuel in [333, 334] {
          let short = { ..q, max_total_steps: fuel, }
          guard short.compare_bytes(left, right, left_uri="l", right_uri="r")
            is Ok(partial) else {
            fail("invalid budget")
          }
          assert_eq(partial.steps_used, fuel)
          assert_eq(
            partial.verdict,
            if fuel == 333 {
              Unknown
            } else {
              Different(33)
            },
          )
          assert_true(partial.cells[34].evidence is StepBudget(Left, None))
        }
      }
    }
  }
}
