///|
// Only the list on line 11 changes. Its ESTABLISHED arm is shadowed by
// RETURN. For RELATED the NEW rule on line 12 costs a skip when reached,
// but cannot split 79..80.
fn m19_policy(proto : String, states : String) -> String {
  (
    $|*filter
    $|:INPUT DROP
    $|:OUTPUT ACCEPT
    $|:FORWARD DROP
    $|:X -
    $|-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j X
    $|-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -g X
    $|-A FORWARD -i lan+ -o wan0 -m conntrack --ctstate ESTABLISHED,RELATED -j X
    $|-A FORWARD -m conntrack --ctstate NEW -j ACCEPT
    $|-A X -m conntrack --ctstate ESTABLISHED -j RETURN
    $|-A X -p \{proto} --dport 81 -m conntrack --ctstate \{states} -j ACCEPT
    $|-A X -p \{proto} --dport 80 -m conntrack --ctstate NEW -j DROP
    $|COMMIT
  )
}

///|
// Handwritten expectations independent of the parser, partitioner and tracer.
fn m19_path(
  entry : String,
  state : String,
  port : Int32,
  before : Bool,
) -> ChainPath {
  let decl = match entry {
    "INPUT" => 2
    "OUTPUT" => 3
    _ => 4
  }
  let output = entry == "OUTPUT"
  let call : @lib.PolicyAction = if output { Goto("X") } else { Jump("X") }
  let steps : Array[(String, Int32, @lib.TraceEvent)] = [
    (
      entry,
      decl + 4,
      if state == "NEW" {
        Skipped(call)
      } else {
        Matched(call)
      },
    ),
  ]
  if state == "ESTABLISHED" {
    steps.push(("X", 10, Matched(Return)))
  } else if state == "RELATED" {
    steps.push(("X", 10, Skipped(Return)))
    if before && port == 81 {
      steps.push(("X", 11, Matched(Accept)))
      return { steps, outcome: RuleVerdict(Accept), stop: ("X", 11), }
    }
    steps.push(("X", 11, Skipped(Accept)))
    steps.push(("X", 12, Skipped(Drop)))
    steps.push(("X", 5, EndOfChain))
  }
  if entry == "FORWARD" {
    if state == "NEW" {
      steps.push((entry, 9, Matched(Accept)))
      return { steps, outcome: RuleVerdict(Accept), stop: (entry, 9), }
    }
    steps.push((entry, 9, Skipped(Accept)))
  }
  // Goto leaves no caller. Both kinds of return use the OUTPUT policy.
  if !output || state == "NEW" {
    steps.push((entry, decl, EndOfChain))
  }
  {
    steps,
    outcome: DefaultPolicy(if output { Accept } else { Drop }),
    stop: (entry, decl),
  }
}

///|
fn m19_json(
  report : ComparisonReport,
  entry : String,
  state : String,
) -> Unit raise {
  for compact in [false, true] {
    let text = render_comparison(Ok(report), compact~, max_bytes=100000)
    guard @json.parse(text)
      is {
        "model": { "chain": String(chain), "ctstate": String(ct), .. },
        "cells": Array(cells),
        ..
      } else {
      fail("missing fixed state or chain in model")
    }
    assert_eq((chain, ct), (entry, state))
    assert_eq(cells.length(), report.cells.length())
    for i, cell in cells {
      guard cell is { "left": left, "right": right, .. } else {
        fail("missing sides")
      }
      if report.cells[i].evidence is Both(_, _) {
        for side in [left, right] {
          guard side
            is {
              "entryChain": String(name),
              "packet": { "ctstate": String(value), .. },
              ..
            } else {
            fail("missing replay context")
          }
          assert_eq((name, value), (entry, state))
        }
      } else {
        assert_true(left is Null && right is Null)
      }
    }
  }
}

///|
test "M19 fixed state selects ordered paths and both replays on every hook" {
  for
    (ipv6, proto, src, dst) in [
      (false, @lib.Protocol::Tcp, "192.0.2.1", "198.51.100.20"),
      (true, Udp, "2001:db8::1", "2001:db8::2"),
    ] {
    let name = proto.to_string()
    let before = m19_policy(name, "ESTABLISHED,RELATED")
    let after = m19_policy(name, "ESTABLISHED")
    let originals = [before, after].map(text => {
      if ipv6 {
        @lib.parse_iptables_v6(text).policy
      } else {
        @lib.parse_iptables_v4(text).policy
      }
    })
    for entry in ["INPUT", "OUTPUT", "FORWARD"] {
      let forward = entry == "FORWARD"
      let ifaces = if forward {
        ",\"inIface\":\"lan0\",\"outIface\":\"wan0\""
      } else {
        ""
      }
      for state in ["NEW", "ESTABLISHED", "RELATED"] {
        let raw =
          $|{"chain":"\{entry}","ctstate":"\{state}","src":"\{src}","dst":"\{dst}","proto":"\{name}","sport":42000,"dport":[79,82],"maxSteps":7\{ifaces}}
        let q = parse_comparison_query(raw, ipv6~)
        assert_eq((q.chain, q.ctstate), (entry, Some(state)))
        let bounds = if state == "RELATED" {
          [(79, 80), (81, 81), (82, 82)]
        } else {
          [(79, 82)]
        }
        for use_local in [false, true] {
          errdefer println("\{entry} \{state} \{name} local=\{use_local}")
          let report = m18_isolation_report(
            q,
            @utf8.encode(before),
            @utf8.encode(after),
            use_local,
          )
          assert_eq((report.chain, report.ctstate), (entry, Some(state)))
          assert_eq(
            report.verdict,
            if state == "RELATED" && entry != "OUTPUT" {
              Different(1)
            } else {
              Equivalent
            },
          )
          assert_eq(report.cells.length(), bounds.length())
          let mut cost = 0
          for i, cell in report.cells {
            guard cell.evidence is Both(l, r) else {
              fail("expected two complete paths")
            }
            let (lo, hi) = bounds[i]
            assert_eq(cell.region, {
              ..q.region,
              dport: @lib.PortRange::new(lo, hi).unwrap(),
            })
            let packet = @lib.Packet::new(
              @lib.IpAddr::parse(src).unwrap(),
              @lib.IpAddr::parse(dst).unwrap(),
              proto,
              42000,
              lo,
              in_iface?=if forward { Some("lan0") } else { None },
              out_iface?=if forward { Some("wan0") } else { None },
              ctstate=state,
            ).unwrap()
            for j, (t, charged) in [(l, cell.left_steps), (r, cell.right_steps)] {
              let replay = @lib.trace_packet(
                originals[j],
                packet,
                "filter",
                entry,
                max_steps=q.max_steps,
              )
              assert_eq(t, replay)
              assert_eq((t.entry_chain, t.packet.ctstate), (entry, Some(state)))
              for port in lo..<=hi {
                let expected = m19_path(entry, state, port, j == 0)
                assert_eq(t.outcome, expected.outcome)
                assert_eq(
                  (t.stop_chain, t.stop_span.unwrap().line),
                  expected.stop,
                )
                assert_eq(
                  t.steps.map(s => (s.chain, s.span.line, s.event)),
                  expected.steps,
                )
                assert_eq(charged, expected.steps.length())
              }
              cost += charged
            }
          }
          assert_eq(report.steps_used, cost)
          m19_json(report, entry, state)
        }
      }
    }
  }
}

///|
// FORWARD, RELATED: 79..80 costs 7+7, the changed port costs 3+7.
// Both sides return naturally on 82. The right side also does so on 81.
test "M19 budget stops do not promote an incomplete pair or erase a proven change" {
  let raw =
    #|{"chain":"FORWARD","ctstate":"RELATED","src":"192.0.2.1","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[79,82],"inIface":"lan0","outIface":"wan0","maxSteps":7}
  let q = parse_comparison_query(raw)
  let left = @utf8.encode(m19_policy("tcp", "ESTABLISHED,RELATED"))
  let right = @utf8.encode(m19_policy("tcp", "ESTABLISHED"))
  for use_local in [false, true] {
    fn run(query : ComparisonQuery) -> ComparisonReport raise {
      let r = m18_isolation_report(query, left, right, use_local)
      m19_json(r, "FORWARD", "RELATED")
      r
    }
    // Matching state cannot override an interface mismatch on the same jump.
    let bypass = run({ ..q, out_iface: Some("wan1"), max_regions: 1, })
    assert_eq((bypass.verdict, bypass.steps_used), (Equivalent, 6))
    let partial = run({ ..q, max_regions: 1, })
    assert_eq((partial.verdict, partial.steps_used), (Unknown, 14))
    assert_true(partial.cells[1].evidence is RegionLimit)
    let limited = run({ ..q, max_steps: 6, })
    assert_eq((limited.verdict, limited.steps_used), (Unknown, 21))
    assert_true(limited.cells[0].evidence is StepLimit(Left, { line: 4, .. }))
    assert_true(limited.cells[1].evidence is StepLimit(Right, { line: 4, .. }))
    let short = run({ ..q, max_total_steps: 23, })
    assert_eq((short.verdict, short.steps_used), (Unknown, 23))
    assert_true(
      short.cells[1].evidence is StepBudget(Right, Some({ line: 4, .. })),
    )
    let enough = run({ ..q, max_total_steps: 24, })
    assert_eq((enough.verdict, enough.steps_used), (Different(1), 24))
    assert_true(enough.cells[2].evidence is StepBudget(Left, None))
  }
}

///|
test "M19 only a matching goto hides the next port cut after RETURN" {
  let raw =
    #|{"src":"192.0.2.1","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[80,81]}
  let q = parse_comparison_query(raw)
  for action in ["-g", "-j"] {
    let call = ":X -\n-A INPUT -m conntrack --ctstate NEW \{action} X\n"
    let tail = "-A X -j RETURN"
    let a = @utf8.encode(
      m11_text(call + "-A INPUT -p tcp --dport 81 -j ACCEPT\n" + tail),
    )
    let b = @utf8.encode(m11_text(call + tail))
    for state in ["NEW", "RELATED"] {
      let entered = state == "NEW"
      for use_local in [false, true] {
        for slots in [1, 2] {
          let query = { ..q, ctstate: Some(state), max_regions: slots, }
          let r = m18_isolation_report(query, a, b, use_local)
          if entered && action == "-g" {
            // Both gotos leave no caller. The default costs no extra step.
            assert_eq((r.verdict, r.steps_used), (Equivalent, 4))
            assert_eq(r.cells.length(), 1)
            assert_eq(r.cells[0].region, q.region)
            continue
          }
          // Each side pays for a skipped call or a call followed by RETURN.
          let first = if entered { 7 } else { 5 }
          assert_eq(r.cells.length(), 2)
          assert_eq(
            r.cells[1].region.dport,
            @lib.PortRange::single(81).unwrap(),
          )
          if slots == 1 {
            assert_eq((r.verdict, r.steps_used), (Unknown, first))
            assert_true(r.cells[1].evidence is RegionLimit)
          } else {
            assert_eq((r.verdict, r.steps_used), (Different(1), first * 2 - 1))
          }
        }
      }
    }
  }
}

///|
test "M19 a shared chain with a negated source splits only its second caller locally" {
  let raw =
    #|{"src":"192.0.2.0/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[80,81],"ctstate":"RELATED","maxRegions":4}
  let q = parse_comparison_query(raw)
  // The flat side splits .0 from .1. On the right, only .2 and .3 can
  // reach ACCEPT, and only for port 81 in the RELATED state.
  let a = @utf8.encode(m11_text("-A INPUT -s 192.0.2.0 -j DROP"))
  let calls =
    #|:X -
    #|-A INPUT -s 192.0.2.0/31 -j X
    #|-A INPUT -s 192.0.2.2/31 -j X
    #|-A X ! -s 192.0.2.0/31 -p tcp --dport 81 -m conntrack --ctstate RELATED -j ACCEPT
  let b = @utf8.encode(m11_text(calls))
  let limited = m18_isolation_report(q, a, b, false)
  assert_eq((limited.verdict, limited.steps_used), (Unknown, 26))
  for use_local in [false, true] {
    let slots = if use_local { 4 } else { 6 }
    let r = m18_isolation_report({ ..q, max_regions: slots, }, a, b, use_local)
    assert_eq(r.verdict, Different(slots - 1))
    assert_eq(r.steps_used, if use_local { 25 } else { 38 })
    let changed = r.cells[slots - 1].region
    assert_eq(changed.src, @lib.IpRange::parse_cidr("192.0.2.2/31").unwrap())
    assert_eq(changed.dport, @lib.PortRange::single(81).unwrap())
    let skipped = m18_isolation_report(
      { ..q, ctstate: Some("NEW"), },
      a,
      b,
      use_local,
    )
    assert_eq(
      (skipped.verdict, skipped.cells.length(), skipped.steps_used),
      (Equivalent, 3, 20),
    )
  }
}
