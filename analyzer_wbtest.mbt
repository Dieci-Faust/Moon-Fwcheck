///|
test "whitebox reaches_broad_internet_union handles complementary, overlapping, and definite-first boxes (P1-1)" {
  let any_dst_v4 = IpRange::any_v4()
  let any_port = PortSet::any()
  let q1_v4 : ProbeBox = {
    src_ip: V4(Ipv4Cidr::parse("0.0.0.0/2").unwrap().to_range()),
    dst_ip: any_dst_v4,
    src_port: any_port,
  }
  let q2_v4 : ProbeBox = {
    src_ip: V4(Ipv4Cidr::parse("64.0.0.0/2").unwrap().to_range()),
    dst_ip: any_dst_v4,
    src_port: any_port,
  }
  let half_v4 : ProbeBox = {
    src_ip: V4(Ipv4Cidr::parse("0.0.0.0/1").unwrap().to_range()),
    dst_ip: any_dst_v4,
    src_port: any_port,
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
  }
  let q2_v6 : ProbeBox = {
    src_ip: V6(Ipv6Cidr::parse("4000::/2").unwrap().to_range()),
    dst_ip: any_dst_v6,
    src_port: any_port,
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
  let st_a = compute_inbound_contexts_with_stats(t_a)
  let st_b = compute_inbound_contexts_with_stats(t_b)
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
    #|-A HUB -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let t_mw = parse_iptables_v4(multi_wave).policy.find_table("filter").unwrap()
  let st_mw = compute_inbound_contexts_with_stats(t_mw)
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
  let st_work = compute_inbound_contexts_with_stats(t_work)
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
