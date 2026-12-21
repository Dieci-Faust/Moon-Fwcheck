///|
test "whitebox reaches_broad_internet_union handles complementary, overlapping, and definite-first boxes (P1-1)" {
  let any_dst_v4 = IpRange::any_v4()
  let any_port = PortSet::any()
  let q1_v4 : ProbeBox = {
    src_ip: V4(Ipv4Cidr::parse("0.0.0.0/2").unwrap().to_range()),
    dst_ip: any_dst_v4,
    src_port: any_port,
    ifaces: [],
  }
  let q2_v4 : ProbeBox = {
    src_ip: V4(Ipv4Cidr::parse("64.0.0.0/2").unwrap().to_range()),
    dst_ip: any_dst_v4,
    src_port: any_port,
    ifaces: [],
  }
  let half_v4 : ProbeBox = {
    src_ip: V4(Ipv4Cidr::parse("0.0.0.0/1").unwrap().to_range()),
    dst_ip: any_dst_v4,
    src_port: any_port,
    ifaces: [],
  }
  // Complementary 1/4 + 1/4: each alone is false, union is true!
  assert_false(reaches_broad_internet([q1_v4], false))
  assert_false(reaches_broad_internet([q2_v4], false))
  assert_true(reaches_broad_internet_union([q1_v4], [q2_v4], false))
  // Overlapping 1/4 + 1/4 (same src_ip): union stays 1/4 => false (no double counting)!
  assert_false(reaches_broad_internet_union([q1_v4], [q1_v4], false))
  // Definite half already meets threshold => true!
  assert_true(reaches_broad_internet([half_v4], false))
  // IPv6 complementary 1/4 + 1/4 (::/2 + 4000::/2 = ::/1) & overlapping check
  let any_dst_v6 = IpRange::any_v6()
  let q1_v6 : ProbeBox = {
    src_ip: V6(Ipv6Cidr::parse("::/2").unwrap().to_range()),
    dst_ip: any_dst_v6,
    src_port: any_port,
    ifaces: [],
  }
  let q2_v6 : ProbeBox = {
    src_ip: V6(Ipv6Cidr::parse("4000::/2").unwrap().to_range()),
    dst_ip: any_dst_v6,
    src_port: any_port,
    ifaces: [],
  }
  assert_false(reaches_broad_internet([q1_v6], true))
  assert_false(reaches_broad_internet([q2_v6], true))
  assert_true(reaches_broad_internet_union([q1_v6], [q2_v6], true))
  assert_false(reaches_broad_internet_union([q1_v6], [q1_v6], true))
}

///|
test "whitebox inbound context propagation matches expansion counts across broad->narrow vs narrow->broad and compresses history (P2-1)" {
  // 1. Compare broad->narrow vs narrow->broad on INPUT -> TARGET -> LEAF:
  //    Evicted narrow contexts in narrow->broad MUST NOT charge expansions or pollute `processed`.
  let sb_a = StringBuilder::StringBuilder()
  sb_a.write_string(
    "*filter\n:INPUT DROP [0:0]\n:TARGET - [0:0]\n:LEAF - [0:0]\n",
  )
  sb_a.write_string("-A INPUT -p tcp -j TARGET\n")
  for p in 8001..<=8035 {
    sb_a.write_string("-A INPUT -p tcp --dport \{p} -j TARGET\n")
  }
  sb_a.write_string("-A TARGET -j LEAF\n-A LEAF -j ACCEPT\nCOMMIT\n")
  let sb_b = StringBuilder::StringBuilder()
  sb_b.write_string(
    "*filter\n:INPUT DROP [0:0]\n:TARGET - [0:0]\n:LEAF - [0:0]\n",
  )
  for p in 8001..<=8035 {
    sb_b.write_string("-A INPUT -p tcp --dport \{p} -j TARGET\n")
  }
  sb_b.write_string("-A INPUT -p tcp -j TARGET\n")
  sb_b.write_string("-A TARGET -j LEAF\n-A LEAF -j ACCEPT\nCOMMIT\n")
  let t_a = parse_iptables_v4(sb_a.to_string()).policy
    .find_table("filter")
    .unwrap()
  let t_b = parse_iptables_v4(sb_b.to_string()).policy
    .find_table("filter")
    .unwrap()
  let st_a = compute_inbound_contexts_with_budget(
    t_a,
    new_flow_eval_budget(default_table_step_budget(t_a)),
  )
  let st_b = compute_inbound_contexts_with_budget(
    t_b,
    new_flow_eval_budget(default_table_step_budget(t_b)),
  )
  // Chain indices: 0=INPUT, 1=TARGET, 2=LEAF
  assert_eq(st_a.total_expansions, st_b.total_expansions)
  assert_eq(st_a.total_expansions, 3)
  assert_eq(st_a.expansions_per_chain[1], 1)
  assert_eq(st_b.expansions_per_chain[1], 1)
  assert_eq(st_a.processed_per_chain[1].length(), 1)
  assert_eq(st_b.processed_per_chain[1].length(), 1)
  assert_false(st_a.truncated_chains[1])
  assert_false(st_b.truncated_chains[1])
  // 2. Multi-wave progressive broadening: Wave 1 expands narrow `/24` in HUB, Wave 2 delivers
  //    broader `/16` after Wave 1 is already processed => `processed[HUB]` compresses to length 1!
  let multi_wave =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:WAVE1 - [0:0]
    #|:WAVE2 - [0:0]
    #|:HUB - [0:0]
    #|-A INPUT -d 203.0.113.0/24 -j HUB
    #|-A INPUT -j WAVE1
    #|-A WAVE1 -d 203.0.0.0/16 -j WAVE2
    #|-A WAVE2 -j HUB
    #|-A HUB -p tcp --dport 80 -j ACCEPT
    #|COMMIT
  let t_mw = parse_iptables_v4(multi_wave).policy.find_table("filter").unwrap()
  let st_mw = compute_inbound_contexts_with_budget(
    t_mw,
    new_flow_eval_budget(default_table_step_budget(t_mw)),
  )
  // HUB is chain index 3: expanded twice (first `/24`, then `/16`), yet `processed[HUB]` compresses to 1!
  assert_eq(st_mw.expansions_per_chain[3], 2)
  assert_eq(st_mw.processed_per_chain[3].length(), 1)
  assert_eq(st_mw.contexts_per_chain[3].length(), 1)
  assert_false(st_mw.truncated_chains[3])
  // 3. Explicit per-chain expansion work limit (`max_inbound_expansions_per_chain = 64`) triggers
  //    explicit `FW008` truncation even when active slots stay `<= 32` via progressive broadening!
  let sb_work = StringBuilder::StringBuilder()
  sb_work.write_string(
    "*filter\n:INPUT DROP [0:0]\n:W1 - [0:0]\n:W2 - [0:0]\n:W3 - [0:0]\n:HUB - [0:0]\n:LEAF - [0:0]\n",
  )
  // Wave 1 (depth 1): 32 disjoint narrow /24 contexts directly to HUB (expansions 1..32)
  for k in 0..<32 {
    sb_work.write_string("-A INPUT -d 198.18.\{k}.0/24 -j HUB\n")
  }
  // Wave 2 (depth 2 via W1): 32 disjoint /23 contexts strictly dominating Wave 1 (expansions 33..64)
  sb_work.write_string("-A INPUT -j W1\n")
  for k in 0..<32 {
    let octet = k * 2
    sb_work.write_string("-A W1 -d 198.18.\{octet}.0/23 -j HUB\n")
  }
  // Wave 3 (depth 3 via W1 -> W2 -> W3): broader /16 context attempting expansion #65 on HUB!
  sb_work.write_string(
    "-A W1 -j W2\n-A W2 -j W3\n-A W3 -d 198.18.0.0/16 -j HUB\n",
  )
  sb_work.write_string(
    "-A HUB -j LEAF\n-A LEAF -p tcp --dport 80 -j ACCEPT\nCOMMIT\n",
  )
  let t_work = parse_iptables_v4(sb_work.to_string()).policy
    .find_table("filter")
    .unwrap()
  let st_work = compute_inbound_contexts_with_budget(
    t_work,
    new_flow_eval_budget(default_table_step_budget(t_work)),
  )
  // Chain indices: 0=INPUT, 1=W1, 2=W2, 3=W3, 4=HUB, 5=LEAF
  assert_eq(st_work.expansions_per_chain[4], max_inbound_expansions_per_chain)
  assert_true(st_work.truncated_chains[4])
  assert_true(st_work.truncated_chains[5])
  let diags_work = analyze_table_rules(t_work)
  let mut saw_work_limit = false
  for d in diags_work {
    if d.code == "FW008" &&
      d.chain == "HUB" &&
      d.message.contains("expansion work limit") {
      saw_work_limit = true
    }
  }
  assert_true(saw_work_limit)
}

///|
test "whitebox flow evaluation reuses memoized subchain summaries, steps prefixes incrementally, and enforces step budget (P2-1)" {
  // 1. Small acyclic diamond DAG: INPUT -> L1A/L1B -> L2A/L2B -> SHARED_LEAF
  //    Shared subchain summaries MUST be memoized (`cache_hits > 0`) without exhausting budget.
  let diamond =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:L1A - [0:0]
    #|:L1B - [0:0]
    #|:L2A - [0:0]
    #|:L2B - [0:0]
    #|:SHARED_LEAF - [0:0]
    #|-A INPUT -j L1A
    #|-A INPUT -j L1B
    #|-A L1A -j L2A
    #|-A L1A -j L2B
    #|-A L1B -j L2A
    #|-A L1B -j L2B
    #|-A L2A -j SHARED_LEAF
    #|-A L2B -j SHARED_LEAF
    #|-A SHARED_LEAF -p tcp --dport 80 -j ACCEPT
    #|-A SHARED_LEAF -j RETURN
    #|COMMIT
  let t_dag = parse_iptables_v4(diamond).policy.find_table("filter").unwrap()
  let (d_dag, budget_dag, _) = analyze_table_rules_with_budget(
    t_dag,
    default_table_step_budget(t_dag),
  )
  assert_eq(d_dag.length(), 0)
  assert_false(budget_dag.budget_exhausted)
  assert_true(budget_dag.cache_hits > 0)
  // 2. Tight recursive step budget (`step_budget = 6`) deterministically caps work and emits explicit FW008!
  let (d_tight, budget_tight, _) = analyze_table_rules_with_budget(t_dag, 6)
  assert_true(budget_tight.budget_exhausted)
  assert_eq(budget_tight.steps_used, 6)
  let mut saw_step_budget_fw008 = false
  for d in d_tight {
    if d.code == "FW008" && d.message.contains("flow evaluation step budget") {
      saw_step_budget_fw008 = true
    }
  }
  assert_true(saw_step_budget_fw008)
  // 3. Linear chain of 20 distinct explicit ACCEPT rules scales linearly in steps (incremental prefix reuse, not O(R^2))
  let sb_lin = StringBuilder::StringBuilder()
  sb_lin.write_string("*filter\n:INPUT DROP [0:0]\n")
  for p in 9001..<=9020 {
    sb_lin.write_string("-A INPUT -p tcp --dport \{p} -j ACCEPT\n")
  }
  sb_lin.write_string("COMMIT\n")
  let t_lin = parse_iptables_v4(sb_lin.to_string()).policy
    .find_table("filter")
    .unwrap()
  let (d_lin, budget_lin, _) = analyze_table_rules_with_budget(
    t_lin,
    default_table_step_budget(t_lin),
  )
  assert_eq(d_lin.length(), 0)
  assert_false(budget_lin.budget_exhausted)
  // 20 rules * 8 channels * 2 passes (ctx propagation=0 jumps, chain incremental=160, entry audit=160) <= 320 steps
  // AND protocol/port-indexed occlusion & overlap checks perform ZERO quadratic candidate comparisons!
  assert_true(budget_lin.steps_used <= 320)
  assert_eq(budget_lin.occlusion_comparisons, 0)
  assert_eq(budget_lin.overlap_comparisons, 0)
}

///|
test "whitebox budget exhaustion never promotes unscanned flow to FW007 while preserving prior proven exposure (P0-1)" {
  // 1. Minimal counterexample: default ACCEPT + unconditional DROP with step_budget = 0
  //    MUST emit 0 FW007 and emit FW008 explaining incomplete budget-truncated audit.
  let drop_first =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -j DROP
    #|COMMIT
  let t_drop_first = parse_iptables_v4(drop_first).policy
    .find_table("filter")
    .unwrap()
  let (d0, b0, _) = analyze_table_rules_with_budget(t_drop_first, 0)
  assert_true(b0.budget_exhausted)
  assert_eq(b0.steps_used, 0)
  let mut fw007_0 = 0
  let mut fw008_budget_0 = 0
  for d in d0 {
    if d.code == "FW007" {
      fw007_0 += 1
    } else if d.code == "FW008" &&
      d.message.contains("flow evaluation step budget") {
      fw008_budget_0 += 1
    }
  }
  assert_eq(fw007_0, 0)
  assert_eq(fw008_budget_0, 1)
  // 2. Subchain aborts midway BEFORE its catch-all DROP => MUST emit 0 FW007, only FW008!
  let sub_abort =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:SUB - [0:0]
    #|-A INPUT -j SUB
    #|-A SUB -p tcp --dport 80 -j ACCEPT
    #|-A SUB -j DROP
    #|COMMIT
  let t_sub = parse_iptables_v4(sub_abort).policy.find_table("filter").unwrap()
  // Direct eval_chain_for_flow with step_budget = 2:
  // step 1 = INPUT `-j SUB`, step 2 = SUB `--dport 80`, step 3 aborts BEFORE SUB `-j DROP`!
  let b_sub_direct = new_flow_eval_budget(2)
  let root_box : ProbeBox = {
    src_ip: IpRange::any_v4(),
    dst_ip: IpRange::any_v4(),
    src_port: PortSet::any(),
    ifaces: [],
  }
  let res_sub = eval_chain_for_flow(
    Some(t_sub),
    t_sub.find_chain("INPUT").unwrap(),
    [root_box],
    Tcp,
    22,
    ["INPUT"],
    b_sub_direct,
  )
  assert_true(b_sub_direct.budget_exhausted)
  assert_true(res_sub.aborted_by_budget)
  assert_eq(res_sub.returned.exact.boxes.length(), 0)
  assert_eq(res_sub.returned.possible.boxes.length(), 1)
  assert_true(res_sub.overflow_may_return)
  // Table-level analysis with tight budget hitting subchain midway also emits 0 FW007 + FW008!
  let (d_sub, b_sub, _) = analyze_table_rules_with_budget(t_sub, 10)
  assert_true(b_sub.budget_exhausted)
  let mut sub_fw007 = 0
  let mut sub_fw008 = 0
  for d in d_sub {
    if d.code == "FW007" {
      sub_fw007 += 1
    } else if d.code == "FW008" &&
      d.message.contains("flow evaluation step budget") {
      sub_fw008 += 1
    }
  }
  assert_eq(sub_fw007, 0)
  assert_true(sub_fw008 >= 1)
  // 3. Genuine proven ACCEPT (0.0.0.0/1 on 22/SSH) BEFORE budget aborts at `-j DROP`:
  //    22/SSH keeps confirmed FW007; unscanned channels (e.g. 3306/MySQL) get 0 FW007, only FW008!
  let proven_before_abort =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s 0.0.0.0/1 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -j DROP
    #|COMMIT
  let t_proven = parse_iptables_v4(proven_before_abort).policy
    .find_table("filter")
    .unwrap()
  // 16 steps consumed by chain incremental scan (2 rules * 8 channels); step 17 executes line 3
  // in entry-hook audit for 22/SSH (`acc_def = [0.0.0.0/1]`), then aborts before line 4 `-j DROP`!
  let (d_prov, b_prov, _) = analyze_table_rules_with_budget(t_proven, 17)
  assert_true(b_prov.budget_exhausted)
  let mut prov_fw007_ssh = false
  let mut prov_fw007_mysql = false
  let mut prov_fw008_budget = false
  for d in d_prov {
    if d.code == "FW007" {
      if d.message.contains("22/SSH") {
        prov_fw007_ssh = true
      }
      if d.message.contains("3306/MySQL") {
        prov_fw007_mysql = true
      }
    } else if d.code == "FW008" &&
      d.message.contains("flow evaluation step budget") {
      prov_fw008_budget = true
    }
  }
  assert_true(prov_fw007_ssh)
  assert_false(prov_fw007_mysql)
  assert_true(prov_fw008_budget)
  // 4. Stale `rem_def` after budget exhaustion MUST NOT form FW007 on subsequent rules or callees!
  let stale_prefix =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:DOWN - [0:0]
    #|-A INPUT ! -s 192.0.2.0/24 -p tcp --dport 22 -j DROP
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -j DOWN
    #|-A DOWN -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let t_stale = parse_iptables_v4(stale_prefix).policy
    .find_table("filter")
    .unwrap()
  let (d_stale, b_stale, _) = analyze_table_rules_with_budget(t_stale, 0)
  assert_true(b_stale.budget_exhausted)
  let mut stale_fw007 = 0
  let mut stale_fw008 = 0
  for d in d_stale {
    if d.code == "FW007" {
      stale_fw007 += 1
    } else if d.code == "FW008" {
      stale_fw008 += 1
    }
  }
  assert_eq(stale_fw007, 0)
  assert_true(stale_fw008 >= 1)
}

///|
test "whitebox occlusion precomputation decouples candidate comparisons from inbound contexts and distinct L4/dst rules (P2-1)" {
  // 1. Long same-source chain with alternating ACCEPT/DROP across 40 distinct `--dport` values:
  //    track BOTH `steps_used` (linear) and `occlusion_comparisons`/`overlap_comparisons` (0!) separately.
  let sb_ports = StringBuilder::StringBuilder()
  sb_ports.write_string("*filter\n:INPUT DROP [0:0]\n")
  for k in 0..<40 {
    let port = 9001 + k
    let action = if k % 2 == 0 { "ACCEPT" } else { "DROP" }
    sb_ports.write_string("-A INPUT -p tcp --dport \{port} -j \{action}\n")
  }
  sb_ports.write_string("COMMIT\n")
  let t_ports = parse_iptables_v4(sb_ports.to_string()).policy
    .find_table("filter")
    .unwrap()
  let (d_ports, b_ports, _) = analyze_table_rules_with_budget(
    t_ports,
    default_table_step_budget(t_ports),
  )
  assert_eq(d_ports.length(), 0)
  assert_false(b_ports.budget_exhausted)
  assert_eq(b_ports.occlusion_comparisons, 0)
  assert_eq(b_ports.overlap_comparisons, 0)
  assert_true(b_ports.steps_used <= 640)
  // 2. Occlusion comparisons MUST NOT multiply with inbound context fan-in to `HUB`:
  //    compare 1 caller context vs 16 distinct caller contexts entering the same 25-rule `HUB`.
  let build_fanin = fn(callers : Int32) -> Table {
    let sb = StringBuilder::StringBuilder()
    sb.write_string("*filter\n:INPUT DROP [0:0]\n:HUB - [0:0]\n:LEAF - [0:0]\n")
    for k in 0..<callers {
      sb.write_string("-A INPUT -d 198.18.\{k}.0/24 -j HUB\n")
    }
    for k in 0..<24 {
      let port = 8100 + k
      sb.write_string("-A HUB -p tcp --dport \{port} -j DROP\n")
    }
    // One shadowed rule inside HUB to ensure occlusion still runs accurately once per chain.
    sb.write_string("-A HUB -p tcp --dport 8100 -j ACCEPT\n")
    sb.write_string(
      "-A HUB -j LEAF\n-A LEAF -p tcp --dport 80 -j ACCEPT\nCOMMIT\n",
    )
    parse_iptables_v4(sb.to_string()).policy.find_table("filter").unwrap()
  }
  let t_one = build_fanin(1)
  let t_many = build_fanin(16)
  let (d_one, b_one, st_one) = analyze_table_rules_with_budget(t_one, 16384)
  let (d_many, b_many, st_many) = analyze_table_rules_with_budget(t_many, 16384)
  assert_false(b_one.budget_exhausted)
  assert_false(b_many.budget_exhausted)
  // Both find the exact 1 shadowed rule (`FW001`) inside HUB!
  assert_eq(d_one.length(), 1)
  assert_eq(d_one[0].code, "FW001")
  assert_eq(d_many.length(), 1)
  assert_eq(d_many[0].code, "FW001")
  assert_eq(st_one.expansions_per_chain[1], 1)
  assert_eq(st_many.expansions_per_chain[1], 16)
  // Precomputed once per chain + port/IP bucketing => IDENTICAL tiny comparison count (1!) regardless of fan-in!
  assert_eq(b_one.occlusion_comparisons, 1)
  assert_eq(b_many.occlusion_comparisons, 1)
  // 3. Same-source (`0.0.0.0/0`), wide-port, disjoint `-d 198.18.k.0/24` rules also avoid quadratic scans!
  let sb_dst = StringBuilder::StringBuilder()
  sb_dst.write_string("*filter\n:INPUT DROP [0:0]\n")
  for k in 0..<30 {
    sb_dst.write_string("-A INPUT -d 198.18.\{k}.0/24 -j DROP\n")
  }
  sb_dst.write_string("COMMIT\n")
  let t_dst = parse_iptables_v4(sb_dst.to_string()).policy
    .find_table("filter")
    .unwrap()
  let (d_dst, b_dst, _) = analyze_table_rules_with_budget(
    t_dst,
    default_table_step_budget(t_dst),
  )
  assert_eq(d_dst.length(), 0)
  assert_eq(b_dst.occlusion_comparisons, 0)
  assert_eq(b_dst.overlap_comparisons, 0)
}

///|
test "whitebox disjoint destination port ranges and multiport sets avoid candidate comparisons" {
  let sb = StringBuilder::StringBuilder()
  sb.write_string("*filter\n:INPUT DROP [0:0]\n")
  for k in 0..<40 {
    let start = 8000 + k * 4
    let action = if k % 2 == 0 { "ACCEPT" } else { "DROP" }
    sb.write_string(
      "-A INPUT -p tcp --dport \{start}:\{start + 1} -j \{action}\n",
    )
    sb.write_string(
      "-A INPUT -p tcp -m multiport --dports \{start + 2},\{9000 + k} -j \{action}\n",
    )
  }
  sb.write_string("COMMIT\n")
  let parsed = parse_iptables_v4(sb.to_string())
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.find_table("filter").unwrap()
  let (diagnostics, budget, _) = analyze_table_rules_with_budget(
    table,
    default_table_step_budget(table),
  )
  assert_eq(diagnostics, [])
  assert_false(budget.budget_exhausted)
  assert_eq((budget.occlusion_comparisons, budget.overlap_comparisons), (0, 0))
}

///|
test "whitebox overlap index queries only opposite-action candidates" {
  // 1. Forty same-action rules with identical protocol and destination port but
  // disjoint sources must not produce FW003 comparisons.
  let sb_same = StringBuilder::StringBuilder()
  sb_same.write_string("*filter\n:INPUT DROP [0:0]\n")
  for k in 0..<40 {
    sb_same.write_string(
      "-A INPUT -p tcp --dport 443 -s 198.18.\{k}.0/24 -j ACCEPT\n",
    )
  }
  sb_same.write_string("COMMIT\n")
  let parsed_same = parse_iptables_v4(sb_same.to_string())
  assert_eq(parsed_same.diagnostics, [])
  let table_same = parsed_same.policy.find_table("filter").unwrap()
  let (d_same, b_same, _) = analyze_table_rules_with_budget(
    table_same,
    default_table_step_budget(table_same),
  )
  assert_eq(d_same, [])
  assert_eq((b_same.occlusion_comparisons, b_same.overlap_comparisons), (0, 0))
  // 2. A genuine opposite-verdict partial overlap still emits exactly one FW003
  // and compares only the one relevant candidate.
  let partial =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 443 --sport 1000:2000 -j ACCEPT
    #|-A INPUT -p tcp --dport 443 --sport 1500:2500 -j DROP
    #|COMMIT
  let parsed_partial = parse_iptables_v4(partial)
  assert_eq(parsed_partial.diagnostics, [])
  let table_partial = parsed_partial.policy.find_table("filter").unwrap()
  let (d_partial, b_partial, _) = analyze_table_rules_with_budget(
    table_partial,
    default_table_step_budget(table_partial),
  )
  assert_eq(d_partial.map(d => d.code), ["FW003"])
  assert_eq(b_partial.overlap_comparisons, 1)
}

///|
test "whitebox source-port-disjoint occlusion candidates avoid comparisons" {
  // 1. Same protocol, IPs, and destination port; only the source port ranges differ.
  // Raw candidates still grow quadratically (measured separately), but every one is
  // pruned by source-port containment before `covers_match`, leaving zero comparisons.
  for n in [10, 20, 40] {
    let sb = StringBuilder::StringBuilder()
    sb.write_string("*filter\n:INPUT DROP [0:0]\n")
    for k in 0..<n {
      let start = 1000 + k * 2
      sb.write_string(
        "-A INPUT -p tcp --sport \{start}:\{start + 1} --dport 443 -j ACCEPT\n",
      )
    }
    sb.write_string("COMMIT\n")
    let parsed = parse_iptables_v4(sb.to_string())
    assert_eq(parsed.diagnostics, [])
    let table = parsed.policy.find_table("filter").unwrap()
    let (diagnostics, budget, _) = analyze_table_rules_with_budget(
      table,
      default_table_step_budget(table),
    )
    assert_eq(diagnostics, [])
    assert_eq(budget.occlusion_candidate_visits, n * (n - 1) / 2)
    assert_eq(budget.occlusion_comparisons, 0)
  }
  // 2. A genuine source-port containment still produces FW001 and exactly one comparison.
  let contained =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --sport 1000:2000 --dport 443 -j DROP
    #|-A INPUT -p tcp --sport 1200:1300 --dport 443 -j ACCEPT
    #|COMMIT
  let parsed_contained = parse_iptables_v4(contained)
  assert_eq(parsed_contained.diagnostics, [])
  let table_contained = parsed_contained.policy.find_table("filter").unwrap()
  let (d_contained, b_contained, _) = analyze_table_rules_with_budget(
    table_contained,
    default_table_step_budget(table_contained),
  )
  assert_eq(d_contained.map(d => d.code), ["FW001"])
  assert_eq(b_contained.occlusion_candidate_visits, 1)
  assert_eq(b_contained.occlusion_comparisons, 1)
}

///|
test "whitebox occlusion candidate visit counter saturates instead of wrapping" {
  let sb = StringBuilder::StringBuilder()
  sb.write_string("*filter\n:INPUT DROP [0:0]\n")
  for k in 0..<5 {
    sb.write_string(
      "-A INPUT -p tcp --sport \{1000 + k} --dport 443 -j ACCEPT\n",
    )
  }
  sb.write_string(
    "-A INPUT -p tcp --sport 2000 --dport 443 -j ACCEPT\nCOMMIT\n",
  )
  let parsed = parse_iptables_v4(sb.to_string())
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.find_table("filter").unwrap()
  let rules = table.find_chain("INPUT").unwrap().rules
  let index = new_rule_candidate_index()
  for i in 0..<5 {
    insert_rule_into_candidate_index(index, rules[i], i)
  }
  let budget = new_flow_eval_budget(64)
  budget.occlusion_candidate_visits = 2147483645
  let candidates = collect_cover_candidates_from_index(
    index,
    rules[5],
    rules,
    budget,
  )
  assert_eq(candidates, [])
  assert_eq(budget.occlusion_candidate_visits, 2147483647)
  // Normal increments below the cap still accumulate exactly.
  let small_budget = new_flow_eval_budget(64)
  let _ = collect_cover_candidates_from_index(
    index,
    rules[5],
    rules,
    small_budget,
  )
  assert_eq(small_budget.occlusion_candidate_visits, 5)
}

///|
fn topology_wb_rule(chain : String, action : PolicyAction) -> Rule {
  {
    line: 1,
    span: SourceSpan::new(1, 1, 1),
    chain,
    match_space: MatchSpace::any_v4(),
    has_explicit_dst_port: false,
    negate_src_ip: false,
    negate_dst_ip: false,
    negate_proto: false,
    negate_src_port: false,
    negate_dst_port: false,
    in_iface: None,
    out_iface: None,
    negate_in_iface: false,
    negate_out_iface: false,
    comment: None,
    action,
    has_unmodeled_match: false,
    state_clauses: [],
    unmodeled_modules: [],
    unmodeled_flags: [],
  }
}

///|
fn topology_wb_chain(
  name : String,
  default_policy : ChainPolicy,
  rules : Array[Rule],
) -> Chain {
  {
    name,
    is_ipv6: false,
    default_policy,
    span: SourceSpan::new(1, 1, 1),
    rules,
  }
}

///|
fn topology_wb_table(
  chains : Array[Chain],
  committed : Bool,
  has_parse_errors : Bool,
) -> Table {
  {
    name: "filter",
    is_ipv6: false,
    span: SourceSpan::new(1, 1, 1),
    chains,
    committed,
    has_parse_errors,
  }
}

///|
test "whitebox topology Goto to built-in chain stays FW005 Error across completeness matrix" {
  for declared in [true, false] {
    for has_parse_errors in [true, false] {
      let input_chain = topology_wb_chain("INPUT", Drop, [
        topology_wb_rule("INPUT", Goto("OUTPUT")),
      ])
      let chains = if declared {
        let output_chain = topology_wb_chain("OUTPUT", Drop, [])
        [input_chain, output_chain]
      } else {
        [input_chain]
      }
      let table = topology_wb_table(chains, true, has_parse_errors)
      let policy : PolicyFile = { is_ipv6: false, tables: [table], }
      let topo = analyze_table_topology(table)
      let policy_diags = analyze_policy(policy)
      let topo_fw005 = topo.filter(d => d.code == "FW005")
      let policy_fw005 = policy_diags.filter(d => d.code == "FW005")
      assert_eq(topo_fw005.length(), 1)
      assert_eq(policy_fw005.length(), 1)
      assert_eq(topo_fw005[0].severity, Error)
      assert_eq(policy_fw005[0], topo_fw005[0])
      assert_true(
        topo_fw005[0].message.contains(
          "goto cannot target built-in chain 'OUTPUT'",
        ),
      )
      assert_false(topo_fw005[0].message.contains("incomplete"))
      let notices = topo.filter(d => {
        d.code == "FW008" && d.chain == "" && d.message.contains("incomplete")
      })
      assert_eq(notices.length(), if has_parse_errors { 1 } else { 0 })
    }
  }
}

///|
test "whitebox topology excludes invalid Goto builtin edges from cycles and inbound reachability" {
  let cycle_table = topology_wb_table(
    [
      topology_wb_chain("INPUT", Drop, [
        topology_wb_rule("INPUT", Goto("OUTPUT")),
      ]),
      topology_wb_chain("OUTPUT", Drop, [
        topology_wb_rule("OUTPUT", Goto("INPUT")),
      ]),
    ],
    true,
    false,
  )
  let cycle_diags = analyze_table_topology(cycle_table)
  assert_eq(cycle_diags.filter(d => d.code == "FW004"), [])
  assert_eq(cycle_diags.filter(d => d.code == "FW005").length(), 2)
  let reach_table = topology_wb_table(
    [
      topology_wb_chain("INPUT", Drop, [
        topology_wb_rule("INPUT", Goto("OUTPUT")),
      ]),
      topology_wb_chain("OUTPUT", Accept, [
        topology_wb_rule("OUTPUT", Goto("WEB")),
      ]),
      topology_wb_chain("WEB", None, []),
    ],
    true,
    false,
  )
  let reachable = inbound_reachable_chains(reach_table)
  assert_eq(reachable.get("INPUT"), Some(true))
  assert_eq(reachable.get("OUTPUT"), None)
  assert_eq(reachable.get("WEB"), None)
}

///|
test "whitebox invalid Goto built-in target adds no confirmed exposure" {
  let table = topology_wb_table(
    [
      topology_wb_chain("INPUT", Drop, [
        topology_wb_rule("INPUT", Goto("OUTPUT")),
      ]),
      topology_wb_chain("OUTPUT", Drop, [topology_wb_rule("OUTPUT", Accept)]),
    ],
    true,
    false,
  )
  let rule_diags = analyze_table_rules(table)
  assert_eq(rule_diags.filter(d => d.code == "FW007"), [])
  let policy : PolicyFile = { is_ipv6: false, tables: [table], }
  let policy_diags = analyze_policy(policy)
  assert_eq(policy_diags.filter(d => d.code == "FW007"), [])
  let fw005 = policy_diags.filter(d => d.code == "FW005")
  assert_eq(fw005.length(), 1)
  assert_eq(fw005[0].severity, Error)
}

///|
test "scaled analysis budgets saturate at the Int32 limit" {
  assert_eq(scaled_budget(1, 32, 4096), 4096)
  assert_eq(scaled_budget(67108863, 32, 4096), 2147483616)
  assert_eq(scaled_budget(67108864, 32, 4096), 2147483647)
  assert_eq(scaled_budget(2147483647, 64, 256), 2147483647)
}

///|
test "topology follows very deep chains and bounds cycle path rendering" {
  let chains = [
    topology_wb_chain("INPUT", Drop, [topology_wb_rule("INPUT", Jump("C0"))]),
  ]
  for i in 0..<10000 {
    let name = "C\{i}"
    let target = if i == 9999 { "C0" } else { "C\{i + 1}" }
    chains.push(
      topology_wb_chain(name, None, [topology_wb_rule(name, Goto(target))]),
    )
  }
  let table = topology_wb_table(chains, true, false)
  let diags = analyze_table_topology(table)
  assert_eq(diags.map(d => d.code), ["FW004"])
  assert_eq(diags[0].chain, "C9999")
  assert_true(diags[0].message.contains("C0 -> ... -> "))
  assert_true(diags[0].message.has_suffix("C9999 -> C0"))
  assert_true(diags[0].message.length() < 1000)
}

///|
test "flow depth limit returns uncertainty and never memoizes a truncated summary" {
  for depth in [max_flow_depth, max_flow_depth + 1] {
    let chains = [
      topology_wb_chain("INPUT", Accept, [topology_wb_rule("INPUT", Jump("C1"))]),
    ]
    for i in 1..<depth {
      let name = "C\{i}"
      let action : PolicyAction = if i == depth - 1 {
        Drop
      } else {
        Jump("C\{i + 1}")
      }
      chains.push(
        topology_wb_chain(name, None, [topology_wb_rule(name, action)]),
      )
    }
    let table = topology_wb_table(chains, true, false)
    let (diags, budget, _) = analyze_table_rules_with_budget(table, 100000)
    assert_false(budget.budget_exhausted)
    if depth == max_flow_depth {
      assert_eq(diags, [])
      assert_eq(budget.depth_limit_span, None)
    } else {
      assert_true(budget.depth_limit_span is Some(_))
      assert_false(budget.memo.any(e => e.result.aborted_by_budget))
      assert_true(
        diags.any(d => {
          d.code == "FW008" && d.message.contains("flow evaluation depth limit")
        }),
      )
      assert_false(diags.any(d => d.code == "FW007"))
    }
  }
}

///|
test "flow explanation budget survives returns and memoized explanations stay immutable" {
  let labels = Array::makei(max_flow_reasons, i => "cause \{i}")
  let original = labels.copy()
  assert_eq(merge_flow_reasons(labels, []).length(), max_flow_reasons)
  assert_eq(merge_flow_reasons(labels, labels).length(), max_flow_reasons)
  let expanded = [..labels, "one more"]
  for
    capped in [
      merge_flow_reasons(labels, ["one more"]),
      merge_flow_reasons([], expanded),
      merge_flow_reasons(expanded, []),
    ] {
    assert_eq(capped.length(), max_flow_reasons + 1)
    assert_eq(capped[max_flow_reasons], omitted_flow_reasons)
    assert_eq(merge_flow_reasons(capped, ["again"]), capped)
    assert_eq(merge_flow_reasons(["again"], capped), capped)
  }
  assert_eq(labels, original)
  let rules = "*filter\n:INPUT ACCEPT\n:CHILD -\n-A INPUT -j CHILD\n" +
    "-A CHILD -m limit --limit 5/min -j DROP\n".repeat(128) +
    "COMMIT\n"
  let diags = analyze_policy(parse_iptables_v4(rules).policy)
  assert_true(
    diags.any(d => d.code == "FW008" && d.message.contains(omitted_flow_reasons)),
  )
  assert_false(diags.any(d => d.code == "FW007"))
}

///|
test "FW003 budget omits only excess conflicts and continues the rest of the audit" {
  let sb = StringBuilder::StringBuilder()
  sb.write_string("*filter\n:OUTPUT DROP [0:0]\n:INPUT DROP [0:0]\n")
  // Independent source and destination predicates yield 64 * 64 live pairs.
  for i in 0..<64 {
    sb.write_string("-A OUTPUT -s 192.0.2.\{i} -j ACCEPT\n")
  }
  for i in 0..<64 {
    sb.write_string("-A OUTPUT -d 198.51.100.\{i} -j DROP\n")
  }
  let base = sb.to_string()
  let within = parse_iptables_v4(base + "COMMIT\n")
  assert_eq(within.diagnostics, [])
  let complete = analyze_policy(within.policy)
  assert_eq(complete.length(), max_overlap_reports)
  assert_true(complete.all(d => d.code == "FW003"))
  let extra = parse_iptables_v4(
    base +
    "-A OUTPUT -d 198.51.100.65 -j DROP\n-A OUTPUT -d 198.51.100.65 -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  assert_eq(extra.diagnostics, [])
  let diags = analyze_policy(extra.policy)
  assert_eq(diags.filter(d => d.code == "FW003"), complete)
  let notices = diags.filter(d => d.code == "FW008")
  assert_eq(notices.length(), 1)
  assert_true(notices[0].message.contains("FW003 report limit"))
  assert_eq(notices[0].line, 132)
  assert_eq(notices[0].related_line, Some(4))
  assert_true(diags.any(d => d.code == "FW001" && d.chain == "OUTPUT"))
  assert_true(diags.any(d => d.code == "FW007" && d.chain == "INPUT"))
}
