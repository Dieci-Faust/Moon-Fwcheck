///|
fn m18_three_chains(changed : String) -> Bytes {
  let text = StringBuilder()
  text.write_string("*filter\n:INPUT DROP\n:OUTPUT DROP\n:FORWARD DROP\n")
  for chain in ["INPUT", "OUTPUT", "FORWARD"] {
    let action = if chain == changed { "ACCEPT" } else { "DROP" }
    text.write_string(
      "-A \{chain} -p tcp -d 198.51.100.20 --dport 8080 -j \{action}\n",
    )
  }
  text.write_string("COMMIT\n")
  @utf8.encode(text.to_string())
}

///|
fn m18_isolation_query(
  chain? : String,
  wide~ : Bool = false,
) -> ComparisonQuery raise {
  let entry = match chain {
    None => ""
    Some(name) => ",\"chain\":\"\{name}\""
  }
  let ports = if wide { "[8000,8100]" } else { "[8079,8081]" }
  let text =
    $|{"src":"192.0.2.1","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":\{ports}\{entry}}
  parse_comparison_query(text)
}

///|
fn m18_isolation_report(
  q : ComparisonQuery,
  a : Bytes,
  b : Bytes,
  use_local : Bool,
) -> ComparisonReport raise {
  let result = if use_local {
    q.compare_local_bytes(a, b, left_uri="a", right_uri="b")
  } else {
    q.compare_bytes(a, b, left_uri="a", right_uri="b")
  }
  guard result is Ok(report) else { fail("expected valid policies") }
  report
}

///|
// Line numbers and expected actions come from the three-hook fixture in #18.
// Even an explicit DROP at 8080 must be distinguishable from the DROP default.
test "M18.1 omitted chain and each of three explicit entries isolate one change" {
  let a = m18_three_chains("")
  for changed in ["FORWARD", "OUTPUT", "INPUT"] {
    let b = m18_three_chains(changed)
    for use_local in [false, true] {
      let implicit = m18_isolation_report(
        m18_isolation_query(),
        a,
        b,
        use_local,
      )
      assert_eq(
        implicit.verdict,
        if changed == "INPUT" {
          Different(1)
        } else {
          Equivalent
        },
      )
      for
        (entry, decl, rule) in [
          ("INPUT", 2, 5),
          ("OUTPUT", 3, 6),
          ("FORWARD", 4, 7),
        ] {
        errdefer println("changed=\{changed} entry=\{entry} local=\{use_local}")
        let q = m18_isolation_query(chain=entry)
        let report = m18_isolation_report(q, a, b, use_local)
        let differs = changed == entry
        assert_eq(
          report.verdict,
          if differs {
            Different(1)
          } else {
            Equivalent
          },
        )
        assert_eq(report.cells.length(), 3)
        assert_eq(report.steps_used, 10)
        for i, cell in report.cells {
          let port = 8079 + i
          let hit = port == 8080
          let n = if hit { 1 } else { 2 }
          assert_eq(
            (cell.region.dport.start, cell.region.dport.end),
            (port, port),
          )
          assert_eq((cell.left_steps, cell.right_steps), (n, n))
          guard cell.evidence is Both(left, right) else {
            fail("incomplete pair")
          }
          for (trace, allow) in [(left, false), (right, differs)] {
            assert_eq(trace.packet.dst_port, port)
            assert_eq((trace.entry_chain, trace.stop_chain), (entry, entry))
            assert_eq(
              trace.stop_span.map(s => s.line),
              Some(if hit { rule } else { decl }),
            )
            assert_true(trace.steps.all(s => s.chain == entry))
            assert_eq(
              trace.steps.map(s => s.span.line),
              if hit {
                [rule]
              } else {
                [rule, decl]
              },
            )
            assert_eq(
              trace.outcome,
              if !hit {
                DefaultPolicy(Drop)
              } else if allow {
                RuleVerdict(Accept)
              } else {
                RuleVerdict(Drop)
              },
            )
          }
        }
        let document = render_comparison(Ok(report), max_bytes=100000)
        guard @json.parse(document)
          is { "model": { "chain": String(name), .. }, .. } else {
          fail("missing model.chain")
        }
        assert_eq(name, entry)
        if entry == "INPUT" {
          assert_eq(document, render_comparison(Ok(implicit), max_bytes=100000))
        }
      }
    }
  }
}

///|
// Lines 1..4 and 6 remain identical. The unused hook would introduce
// extra boundaries at 8010 and 8090, and require interface names, if it
// leaked into the selected path. The changed hook also calls a user chain.
test "M18.2 unselected rules cannot add cuts or consume the selected budget" {
  let header = "*filter\n:INPUT DROP\n:OUTPUT DROP\n:FORWARD DROP\n"
  for
    (entry, other, iface) in [
      ("INPUT", "OUTPUT", "-o wan+"),
      ("OUTPUT", "FORWARD", "-i eth0 -o wan+"),
      ("FORWARD", "INPUT", "-i eth0"),
    ] {
    let rule = "-A \{entry} -p tcp --dport 8080 -j ACCEPT\n"
    let a = @utf8.encode(header + "\n" + rule + "COMMIT\n")
    let edits = [
      ("\n", "-A \{other} -p tcp --dport 8010 -j ACCEPT\n"),
      (
        ":X -\n",
        (
          $|-A \{other} -p tcp --dport 8010 -j ACCEPT
          $|-A \{other} \{iface} -j X
          $|-A X -p tcp --dport 8090 -j DROP
        ) +
        "\n",
      ),
    ]
    let base = m18_isolation_query(chain=entry, wide=true)
    for use_local in [false, true] {
      for
        (slots, fuel, limit) in [(3, 10, 2), (2, 10, 2), (3, 9, 2), (3, 10, 1)] {
        errdefer println(
          "entry=\{entry} local=\{use_local} slots=\{slots} fuel=\{fuel} limit=\{limit}",
        )
        let q = {
          ..base,
          max_regions: slots,
          max_total_steps: fuel,
          max_steps: limit,
        }
        let clean = m18_isolation_report(q, a, a, use_local)
        if slots == 3 && fuel == 10 && limit == 2 {
          assert_eq(clean.verdict, Equivalent)
          assert_eq(clean.steps_used, 10)
          assert_eq(clean.cells.length(), 3)
        } else {
          assert_eq(clean.verdict, Unknown)
        }
        let expected = render_comparison(Ok(clean), max_bytes=100000)
        for (decl, extra) in edits {
          let b = @utf8.encode(header + decl + rule + extra + "COMMIT\n")
          for (left, right) in [(a, b), (b, a)] {
            let actual = m18_isolation_report(q, left, right, use_local)
            assert_eq(render_comparison(Ok(actual), max_bytes=100000), expected)
          }
        }
      }
    }
    // An unsupported action on an unselected hook cannot affect this query.
    let extra = @utf8.encode(
      header + "\n" + rule + "-A \{other} -j LOG\nCOMMIT\n",
    )
    let q = { ..base, max_total_steps: 0, }
    guard q.preflight(a, extra, left_uri="a", right_uri="b") is Ready(_) else {
      fail("unselected LOG must not force UNKNOWN")
    }
    let reachable = @utf8.encode(
      header + "\n" + rule + "-A \{entry} -j LOG\nCOMMIT\n",
    )
    guard q.preflight(a, reachable, left_uri="a", right_uri="b")
      is UnsupportedPolicies(ds) else {
      fail("unsupported action on the selected entry was not reported")
    }
    assert_eq(ds.length(), 1)
    assert_eq(
      (ds[0].side, ds[0].code, ds[0].span.map(s => s.line)),
      (Right, "action", Some(7)),
    )
  }
}

///|
// Both collectors must prune the shadowed 8035 cut without removing its
// skipped instruction on ports outside 8030:8040.
// Only the left policy provides cuts, so the other side cannot mask a loss.
test "M18.2 adding an OUTPUT-only call graph cannot change flat INPUT cuts" {
  let header = "*filter\n:INPUT DROP\n:OUTPUT DROP\n"
  let rules = (
      #|-A INPUT -p tcp --dport 8030:8040 -j DROP
      #|-A INPUT -p tcp --dport 8035 -j ACCEPT
    ) +
    "\n"
  let empty = @utf8.encode(header + "COMMIT\n")
  let flat = @utf8.encode(header + "\n\n" + rules + "COMMIT\n")
  let nested = @utf8.encode(
    header +
    ":X -\n:Y -\n" +
    rules +
    (
      #|-A OUTPUT -j X
      #|-A X -g Y
      #|-A Y -o wan+ -p tcp --dport 8090 -j ACCEPT
      #|COMMIT
    ) +
    "\n",
  )
  let base = m18_isolation_query(wide=true)
  for use_local in [false, true] {
    for
      (slots, verdict, steps) in [
        (2, ComparisonVerdict::Unknown, 6),
        (3, Equivalent, 10),
      ] {
      let q = { ..base, max_regions: slots, }
      let original = m18_isolation_report(q, flat, empty, use_local)
      assert_eq((original.verdict, original.steps_used), (verdict, steps))
      let changed = m18_isolation_report(q, nested, empty, use_local)
      assert_eq((changed.verdict, changed.steps_used), (verdict, steps))
      assert_eq(
        render_comparison(Ok(changed), max_bytes=100000),
        render_comparison(Ok(original), max_bytes=100000),
      )
    }
  }
}

///|
// A containing bounding box is insufficient. Port 8035 is in a hole of
// the first rule, and a narrower source cannot shadow every source.
test "M18.2 pruning requires containment on the whole tuple including multiport holes" {
  let query = parse_comparison_query(
    (
      #|{"chain":"OUTPUT","src":"192.0.2.0/31","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[8030,8040]}
    ),
  )
  let empty = @utf8.encode(m11_text(""))
  for
    (guard_rule, source) in [
      ("-p tcp -m multiport --dports 8030:8033,8037:8040", "192.0.2.0"),
      ("-s 192.0.2.0 -p tcp --dport 8030:8040", "192.0.2.1"),
    ] {
    let data = @utf8.encode(
      m11_text(
        "-A OUTPUT \{guard_rule} -j ACCEPT\n-A OUTPUT -p tcp --dport 8035 -j DROP",
      ),
    )
    for use_local in [false, true] {
      let r = m18_isolation_report(query, data, empty, use_local)
      guard r.verdict is Different(i) && r.cells[i].evidence is Both(l, right) else {
        fail("lost a reachable exception")
      }
      assert_eq(
        (l.packet.src_ip.to_string(), l.packet.dst_port),
        (source, 8035),
      )
      assert_eq(
        (l.outcome, right.outcome),
        (RuleVerdict(Drop), DefaultPolicy(Accept)),
      )
      assert_eq(l.steps.map(step => step.span.line), [5, 6])
    }
  }
}

///|
test "M18.3 disconnecting a helper from OUTPUT cannot require its egress on INPUT" {
  let base = m18_isolation_query()
  let other = @utf8.encode(empty_input)
  let prefix = "*filter\n:INPUT DROP\n:OUTPUT ACCEPT\n:X -\n-A INPUT -j ACCEPT\n"
  for action in ["X", "ACCEPT"] {
    let text = prefix + "-A OUTPUT -j \{action}\n-A X -o wan0 -j DROP\nCOMMIT"
    let a = @utf8.encode(text)
    for use_local in [false, true] {
      let r = m18_isolation_report(base, a, other, use_local)
      assert_eq((r.verdict, r.steps_used), (Different(0), 2))
    }
    // Missing packet context is entry-specific. An unreachable helper
    // with a forbidden selector or action cannot force this INPUT query
    // to UNKNOWN. The same rule on a reachable chain still does.
    for rule in ["! -o wan0 -j DROP", "-o wan0 -j LOG"] {
      let isolated = @utf8.encode(text.replace(old="-o wan0 -j DROP", new=rule))
      guard base.preflight(isolated, other, left_uri="a", right_uri="b")
        is Ready(_) else {
        fail("unreachable helper must not force UNKNOWN")
      }
    }
    let reachable = @utf8.encode(
      prefix + "-A INPUT -j X\n-A OUTPUT -j ACCEPT\n-A X -j LOG\nCOMMIT",
    )
    guard base.preflight(reachable, other, left_uri="a", right_uri="b")
      is UnsupportedPolicies([d]) else {
      fail("reachable LOG must stay UNKNOWN")
    }
    assert_eq(
      (d.side, d.code, d.span.map(s => s.line)),
      (Left, "action", Some(8)),
    )
  }
}

///|
// The unselected exclusion has the same boundaries as the positive rule.
// Passing only its polarity to the local fallback would still cost two cells.
test "M18.2 an exclusion in OUTPUT must not disable local INPUT cuts" {
  let text =
    #|{"src":"192.0.2.0/31","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[8079,8081],"maxRegions":4}
  let q = parse_comparison_query(text)
  let prefix =
    #|*filter
    #|:INPUT DROP
    #|:OUTPUT DROP
    #|-A INPUT -s 192.0.2.1 -p tcp --dport 8080 -j ACCEPT
  let a = @utf8.encode(prefix + "\nCOMMIT\n")
  let b = @utf8.encode(
    prefix + "\n-A OUTPUT ! -s 192.0.2.1 -p tcp --dport 8080 -j DROP\nCOMMIT\n",
  )
  for right in [a, b] {
    let global = m18_isolation_report(q, a, right, false)
    let narrowed = m18_isolation_report(q, a, right, true)
    // Globally each source splits three ways. Locally .0 is a single miss.
    assert_eq((global.verdict, global.steps_used), (Unknown, 16))
    assert_eq((narrowed.verdict, narrowed.steps_used), (Equivalent, 14))
    assert_eq(narrowed.cells.length(), 4)
  }
}

///|
// Before M18, merely declaring an unused X could prune the shadowed
// 8035 boundary. Now disconnecting or reconnecting X from another entry
// cannot move the witness into or out of a fixed region budget.
test "M18.2 an orphan and an OUTPUT-only helper keep the same INPUT witness budget" {
  let header = "*filter\n:INPUT DROP\n:OUTPUT DROP\n"
  let rules = "-A INPUT -p tcp --dport 8030:8040 -j DROP\n" +
    "-A INPUT -p tcp --dport 8035 -j ACCEPT\n" +
    "-A INPUT -p tcp --dport 8090:8100 -j ACCEPT\n"
  let empty = @utf8.encode(header + "COMMIT\n")
  let base = m18_isolation_query(wide=true)
  for
    (decl, call) in [("\n", ""), (":X -\n", ""), (":X -\n", "-A OUTPUT -j X\n")] {
    let input = @utf8.encode(header + decl + rules + call + "COMMIT\n")
    for use_local in [false, true] {
      for (slots, steps) in [(3, 12), (4, 16)] {
        let q = { ..base, max_regions: slots, }
        let r = m18_isolation_report(q, input, empty, use_local)
        assert_eq(r.steps_used, steps)
        if slots < 4 {
          assert_eq(r.verdict, Unknown)
          assert_true(r.cells[slots].evidence is RegionLimit)
          assert_true(r.cells[slots].region.dport.contains_port(8090))
        } else {
          assert_eq(r.verdict, Different(3))
          guard r.cells[3].evidence is Both(l, right) else {
            fail("missing witness")
          }
          assert_eq(
            (l.packet.dst_port, l.outcome, right.outcome),
            (8090, RuleVerdict(Accept), DefaultPolicy(Drop)),
          )
        }
      }
    }
  }
}
