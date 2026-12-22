///|
test "a full child preserves the scope and provenance of omitted accepts" {
  let incoming : ProbeBox = {
    src_ip: IpRange::any_v4(),
    dst_ip: IpRange::any_v4(),
    src_port: PortSet::any(),
    ifaces: [],
  }
  // Adjacent source ports leave just one tail, but each ACCEPT needs a
  // separate evidence slot. An unmodeled edge cannot invent a service name.
  for
    (edge, dst, unmodeled) in [
      ("", "", false),
      ("", "--dport 22", false),
      ("-m limit --limit 1/min", "", true),
      ("-m limit --limit 1/min", "--dport 22", true),
    ] {
    let rules = StringBuilder::StringBuilder()
    rules.write_string("*filter\n:INPUT DROP\n:C -\n-A INPUT \{edge} -j C\n")
    for i in 0..<=max_probe_boxes {
      rules.write_string("-A C -p tcp --sport \{i} \{dst} -j ACCEPT\n")
    }
    rules.write_string("COMMIT\n")
    let parsed = parse_iptables_v4(rules.to_string())
    assert_eq(parsed.diagnostics, [])
    let table = parsed.policy.tables[0]
    let result = eval_chain_for_flow(
      Some(table),
      table.chains[0],
      [incoming],
      Tcp,
      22,
      ["INPUT"],
      new_flow_eval_budget(1000),
    )
    let accepted = result.accepted
    let explicit = dst != ""
    assert_eq(accepted.overflow_explicit, explicit)
    assert_eq(accepted.overflow_any, !unmodeled && !explicit)
    assert_eq(accepted.overflow_unknown, unmodeled && !explicit)
    let entries = if !unmodeled {
      accepted.exact.boxes
    } else if explicit {
      accepted.possible.boxes
    } else {
      accepted.unknown
    }
    assert_eq(entries.length(), max_probe_boxes)
    assert_eq(entries[0].spans[0].line, 5)
    assert_eq(entries[max_probe_boxes - 1].spans[0].line, 4 + max_probe_boxes)
  }
}

///|
test "uncommitted policy downgrades explicit evidence before the table notice" {
  let source = "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"
  let complete = analyze_policy(parse_iptables_v4(source + "COMMIT\n").policy)
  assert_eq(complete.map(d => (d.code, d.severity, d.line)), [
    ("FW007", Warning, 3),
  ])
  let partial = analyze_policy(parse_iptables_v4(source).policy)
  assert_eq(partial.map(d => (d.code, d.severity, d.chain, d.line)), [
    ("FW008", Info, "INPUT", 3),
    ("FW008", Info, "", 1),
  ])
  assert_true(partial[0].message.contains(complete[0].message))
  assert_true(partial[1].message.contains("missing COMMIT"))
}

///|
test "a conditional child RETURN resumes JUMP but sends GOTO to the entry policy" {
  for
    (policy, call, tail, line, related) in [
      ("DROP", "-j", "-p tcp --dport 22 -j ACCEPT", 5, (None : Int32?)),
      ("ACCEPT", "-g", "-j DROP", 2, Some(6)),
    ] {
    let rules =
      $|*filter
      $|:INPUT \{policy}
      $|:C -
      $|-A INPUT -p tcp --dport 22 \{call} C
      $|-A INPUT \{tail}
      $|-A C -i eth0 -j RETURN
      $|-A C -j DROP
      $|COMMIT
    let findings = analyze_policy(parse_iptables_v4(rules).policy)
    assert_eq(findings.length(), 1)
    let d = findings[0]
    assert_eq((d.code, d.severity, d.chain), ("FW008", Info, "INPUT"))
    assert_eq((d.span.line, d.related_line), (line, related))
    assert_true(d.message.contains("[22/SSH]"))
    assert_true(d.message.contains("[C:line 6 (RETURN)]"))
  }
}

///|
test "cycles and invalid targets retain the original error before the uncertain accept" {
  for
    (decl, target, child, code, line, cause) in [
      (":C -", "C", "-A C -j C\n", "FW004", 6, "[C]"),
      (
        ":FORWARD DROP", "FORWARD", "", "FW005", 4, "[invalid target 'FORWARD' (built-in chain)]",
      ),
    ] {
    let rules =
      $|*filter
      $|:INPUT DROP
      $|\{decl}
      $|-A INPUT -p tcp --dport 22 -j \{target}
      $|-A INPUT -p tcp --dport 22 -j ACCEPT
      $|\{child}COMMIT
    let diagnostics = analyze_policy(parse_iptables_v4(rules).policy)
    assert_eq(diagnostics.length(), 2)
    let first = diagnostics[0]
    assert_eq((first.code, first.severity, first.line), (code, Error, line))
    let review = diagnostics[1]
    assert_eq((review.code, review.severity, review.line), ("FW008", Info, 5))
    assert_true(review.message.contains(cause))
  }
}

///|
test "shared step limit leaves switched axes intact when the second entry already reports truncation" {
  let rules = StringBuilder::StringBuilder()
  rules.write_string(
    "*filter\n:INPUT DROP\n:FORWARD DROP\n:OUTPUT DROP\n-A INPUT -j DROP\n-A FORWARD -j DROP\n",
  )
  for i in 0..<64 {
    rules.write_string(
      "-A OUTPUT -p tcp --sport \{1000 + i} --dport 443 -j DROP\n",
    )
  }
  rules.write_string("COMMIT\n")
  let table = parse_iptables_v4(rules.to_string()).policy.tables[0]
  // Both prefixes use eight steps each. INPUT then finishes its eight audits.
  let (diags, budget, _) = analyze_table_rules_with_budget(table, 24)
  assert_true(
    budget.budget_exhausted && budget.adaptive && budget.switched_axes,
  )
  assert_eq(budget.steps_used, 24)
  assert_eq(budget.occlusion_candidate_visits, 0)
  assert_eq(diags.length(), 1)
  let d = diags[0]
  assert_eq((d.code, d.severity, d.chain), ("FW008", Info, "FORWARD"))
  assert_eq((d.line, d.related_line), (3, Some(6)))
  assert_true(d.message.contains("flow evaluation step budget exceeded"))
  let (full, complete, _) = analyze_table_rules_with_budget(table, 32)
  assert_false(complete.budget_exhausted)
  assert_eq(full, [])
}

///|
test "a cached child keeps exact, conditional and unmodeled destination evidence separate" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|:C -
    #|-A INPUT -j C
    #|-A C -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A C -m limit --limit 1/min -p tcp --dport 22 -j ACCEPT
    #|-A C -m limit --limit 2/min -j ACCEPT
    #|-A C -j RETURN
    #|COMMIT
  let table = parse_iptables_v4(rules).policy.tables[0]
  let budget = new_flow_eval_budget(4)
  let all : ProbeBox = {
    src_ip: IpRange::any_v4(),
    dst_ip: IpRange::any_v4(),
    src_port: PortSet::any(),
    ifaces: [],
  }
  for hits in 0..<=1 {
    let result = eval_named_chain_for_flow(
      Some(table),
      "C",
      [all],
      Tcp,
      22,
      ["INPUT"],
      table.chains[0].rules[0].span,
      budget,
    )
    assert_eq(budget.cache_hits, hits)
    assert_eq(budget.steps_used, 4)
    assert_false(result.aborted_by_budget)
    assert_eq(result.accepted.exact.boxes[0].box.ifaces[0].name, "eth0")
    assert_eq(result.accepted.exact.span.unwrap().line, 5)
    assert_eq(result.accepted.possible.boxes[0].spans[0].line, 6)
    assert_eq(result.accepted.unknown[0].spans[0].line, 7)
    assert_true(result.returned.possible.boxes[0].ifaces[0].negated)
    assert_eq(result.returned.possible.span.unwrap().line, 5)
  }
}

///|
test "a gated rule and the entry default combine evidence in source order" {
  let rules =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -i eth0 -j ACCEPT
    #|-A INPUT -s 0.0.0.0/2 -j DROP
    #|-A INPUT -s 128.0.0.0/1 -j DROP
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  let diags = analyze_policy(parsed.policy)
  assert_eq(diags.map(d => (d.code, d.line, d.related_line, d.message)), [
    (
      "FW008",
      2,
      Some(3),
      "combined ACCEPT rules at lines [2, 3] may expose sensitive port(s) [22/SSH] to broad worldwide traffic (0.0.0.0/0) under condition(s) [INPUT:line 3 (ACCEPT)]; manual review required",
    ),
  ])
}

///|
test "interface partition keeps each skipped prefix and never splits an entailed path" {
  let parsed = parse_iptables_v4(
    "*filter\n:FORWARD DROP\n-A FORWARD -i eth+ ! -o br+ -j ACCEPT\nCOMMIT\n",
  )
  assert_eq(parsed.diagnostics, [])
  let rule = parsed.policy.tables[0].chains[0].rules[0]
  let required = rule.inbound_ifaces("FORWARD").unwrap()
  let all : ProbeBox = {
    src_ip: IpRange::any_v4(),
    dst_ip: IpRange::any_v4(),
    src_port: PortSet::any(),
    ifaces: [],
  }
  let split = split_probe_boxes([all], rule, required)
  assert_false(split.overflow)
  assert_true(split.hit.is_empty() && split.miss.is_empty())
  assert_eq(split.split_hit.map(b => format_iface_constraint_list(b.ifaces)), [
    ["-i eth+", "! -o br+"],
  ])
  assert_eq(split.split_miss.map(b => format_iface_constraint_list(b.ifaces)), [
    ["! -i eth+"],
    ["-i eth+", "-o br+"],
  ])
  let repeated = split_probe_boxes(
    split.split_hit + split.split_miss,
    rule,
    required,
  )
  assert_true(
    repeated.hit == split.split_hit && repeated.miss == split.split_miss,
  )
  assert_true(repeated.split_hit.is_empty() && repeated.split_miss.is_empty())
}

///|
test "a negated destination carries independent surviving channels into each interval" {
  let rules =
    #|*filter
    #|:FORWARD DROP
    #|:C -
    #|-A FORWARD -d 0.0.0.0/1 -p tcp --dport 22 -j DROP
    #|-A FORWARD ! -d 128.0.0.0/8 -p tcp --dport 22 -j C
    #|-A C -j ACCEPT
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.tables[0]
  let channels = sensitive_channels_catalog()
  let ctx = root_inbound_context("FORWARD", false)
  let states = init_channel_states_from_ctx(ctx, channels, IpRange::any_v4())
  let budget = new_flow_eval_budget(1000)
  let rules = table.chains[0].rules
  for i, ch in channels {
    assert_true(
      step_chain_flow_by_rule(
        Some(table),
        "FORWARD",
        states[i],
        rules[0],
        ch.proto,
        ch.port,
        ["FORWARD"],
        budget,
      ),
    )
  }
  let paths = narrow_context_by_rule(
    ctx,
    rules[1],
    channels,
    states,
    IpRange::any_v4(),
  )
  assert_eq(paths.length(), 2)
  assert_true(paths[0].dst_ip == IpRange::parse_cidr("0.0.0.0/1").unwrap())
  assert_true(
    find_channel_override(paths[0], Tcp, 22)
    is Some({ rem_def: [], rem_may: [], overflow: false, .. }),
  )
  assert_true(paths[1].channel_overrides.is_empty())
}
