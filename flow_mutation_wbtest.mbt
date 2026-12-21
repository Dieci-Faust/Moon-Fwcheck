///|
fn run_flow_probe(
  rules : String,
  steps~ : Int32 = 1000,
) -> ChainFlowResult raise {
  let parsed = parse_iptables_v4(
    "*filter\n:INPUT DROP\n:C -\n" + rules + "COMMIT\n",
  )
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.tables[0]
  let incoming : ProbeBox = {
    src_ip: IpRange::any_v4(),
    dst_ip: IpRange::any_v4(),
    src_port: PortSet::any(),
    ifaces: [],
  }
  eval_chain_for_flow(
    Some(table),
    table.chains[0],
    [incoming],
    Tcp,
    22,
    ["INPUT"],
    new_flow_eval_budget(steps),
  )
}

///|
test "the last available child step goes to the exact half of the source space" {
  let result = run_flow_probe(
    "-A INPUT -s 0.0.0.0/1 -m limit --limit 1/min -j DROP\n" +
    "-A INPUT -j C\n-A C -j ACCEPT\n",
    steps=3,
  )
  assert_true(result.aborted_by_budget)
  assert_eq(result.accepted.exact.boxes.length(), 1)
  assert_eq(result.accepted.possible.boxes.length(), 0)
}

///|
test "neither a partial child return nor an interface split proves an opaque call harmless" {
  for
    (edge, child) in [
      ("", "-A C -s 0.0.0.0/1 -j DROP\n"),
      ("-i eth0", "-A C -j RETURN\n"),
    ] {
    let result = run_flow_probe(
      "-A INPUT \{edge} -m limit --limit 1/min -j C\n-A INPUT -j ACCEPT\n" +
      child,
    )
    assert_eq(result.accepted.possible.boxes.length(), 1)
    assert_eq(
      result.accepted.exact.boxes.length(),
      if edge == "" {
        0
      } else {
        1
      },
    )
  }
}

///|
test "a recursive child reports the cycle to its entry chain" {
  let result = run_flow_probe("-A INPUT -j C\n-A C -j C\n")
  assert_true(result.hit_cycle)
  assert_false(result.aborted_by_budget)
  assert_true(result.accepted.exact.boxes.is_empty())
}

///|
test "conditional and interface paths retain the earliest relevant evidence" {
  let possible = run_flow_probe(
    "-A INPUT -m limit --limit 1/min -j DROP\n" +
    "-A INPUT -p tcp --dport 22 -m limit --limit 2/min -j ACCEPT\n",
  )
  assert_eq(possible.accepted.possible.span.map(s => s.line), Some(4))
  let exact = run_flow_probe(
    "-A INPUT -i eth0 -j DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
  )
  assert_eq(exact.accepted.exact.span.map(s => s.line), Some(4))
  assert_false(exact.accepted.exact.reasons.is_empty())
}

///|
test "unknown destinations acquire explicit port scope only on a constrained edge" {
  for
    (edge, child) in [
      ("-p tcp --dport 22", "-A C -m limit --limit 1/min -j ACCEPT\n"),
      (
        "-m limit --limit 1/min", "-A C -p tcp --dport 22 -m limit --limit 2/min -j ACCEPT\n",
      ),
    ] {
    let result = run_flow_probe("-A INPUT \{edge} -j C\n" + child)
    assert_eq(result.accepted.possible.boxes.length(), 1)
    assert_true(result.accepted.possible.boxes[0].explicit_dst)
    assert_true(result.accepted.unknown.is_empty())
    assert_true(result.accepted.exact.boxes.is_empty())
  }
}

///|
test "unknown destination overflow can originate in a child or while merging it" {
  for in_parent in [false, true] {
    let rules = StringBuilder::StringBuilder()
    if in_parent {
      rules.write_string(
        "-A INPUT -p tcp --sport 0 -m limit --limit 1/min -j ACCEPT\n",
      )
    }
    rules.write_string("-A INPUT -j C\n")
    let first = if in_parent { 1 } else { 0 }
    for i in first..<=max_probe_boxes {
      rules.write_string(
        "-A C -p tcp --sport \{i} -m limit --limit 1/min -j ACCEPT\n",
      )
    }
    let result = run_flow_probe(rules.to_string())
    assert_false(result.aborted_by_budget)
    assert_true(result.accepted.overflow_unknown)
    assert_false(result.accepted.overflow_explicit)
    assert_eq(result.accepted.unknown.length(), max_probe_boxes)
  }
}
