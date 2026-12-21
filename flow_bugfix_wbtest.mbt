///|
test "bugfix 1: opaque child overflow without explicit dst port never fabricates named FW008" {
  let sb = StringBuilder::StringBuilder()
  sb.write_string(
    "*filter\n:INPUT DROP [0:0]\n:MID - [0:0]\n:LEAF - [0:0]\n" +
    "-A INPUT -m limit --limit 1/min -j MID\n" +
    "-A INPUT -s 10.0.0.1 -j ACCEPT\n" +
    "-A MID -m limit --limit 2/min -j DROP\n" +
    "-A MID -p tcp --sport 0 -j ACCEPT\n" +
    "-A MID -j LEAF\n",
  )
  for i in 1..<=max_probe_boxes {
    sb.write_string("-A LEAF -p tcp --sport \{i} -j ACCEPT\n")
  }
  sb.write_string("COMMIT\n")
  let parsed = parse_iptables_v4(sb.to_string())
  assert_true(parsed.diagnostics.is_empty())
  let diags = analyze_policy(parsed.policy)
  assert_false(
    diags.any(d => {
      d.chain == "INPUT" && d.message.contains("may expose sensitive port(s)")
    }),
  )
  assert_true(
    diags.any(d => {
      d.chain == "MID" &&
      d.message.contains("unknown effective destination port scope")
    }),
  )
}

///|
test "bugfix 2: opaque jump that returns cleanly never poisons overflow_may_return" {
  let sb = StringBuilder::StringBuilder()
  sb.write_string(
    "*filter\n:INPUT ACCEPT [0:0]\n:NOOP - [0:0]\n-A NOOP -j RETURN\n",
  )
  for i in 0..<max_probe_boxes {
    sb.write_string("-A INPUT -s 10.0.0.\{i}/32 -m limit --limit 1/s -j DROP\n")
  }
  sb.write_string(
    "-A INPUT -s 10.0.0.\{max_probe_boxes}/32 -m limit --limit 1/s -j NOOP\n" +
    "-A INPUT -j DROP\nCOMMIT\n",
  )
  let parsed = parse_iptables_v4(sb.to_string())
  assert_true(parsed.diagnostics.is_empty())
  let diags = analyze_policy(parsed.policy)
  assert_eq(diags, [])
}

///|
test "bugfix 3: conditional pure jump/goto preserves caller interface reasons" {
  let accept_case =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:C - [0:0]
    #|-A INPUT -s 0.0.0.0/1 -i eth0 -j C
    #|-A INPUT -s 128.0.0.0/1 -i eth0 -j C
    #|-A C -s 0.0.0.0/1 -p tcp --dport 22 -m limit --limit 1/min -j ACCEPT
    #|-A C -s 128.0.0.0/1 -p tcp --dport 22 -m limit --limit 1/min -j ACCEPT
    #|COMMIT
  let parsed_acc = parse_iptables_v4(accept_case)
  let diags_acc = analyze_policy(parsed_acc.policy)
  assert_true(
    diags_acc.any(d => {
      d.code == "FW008" &&
      d.message.contains("combined ACCEPT") &&
      d.message.contains("INPUT:line 4 (C)") &&
      d.message.contains("INPUT:line 5 (C)") &&
      d.message.contains("C:line 6 (ACCEPT)") &&
      d.message.contains("C:line 7 (ACCEPT)")
    }),
  )
  let ret_case =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:C - [0:0]
    #|-A INPUT -i eth0 -g C
    #|-A INPUT -j DROP
    #|-A C -p tcp --dport 22 -m limit --limit 1/min -j DROP
    #|COMMIT
  let parsed_ret = parse_iptables_v4(ret_case)
  let diags_ret = analyze_policy(parsed_ret.policy)
  assert_true(
    diags_ret.any(d => {
      d.code == "FW008" &&
      d.related_line == Some(4) &&
      d.message.contains("default chain policy ACCEPT") &&
      d.message.contains("INPUT:line 4 (goto:C)") &&
      d.message.contains("-i eth0") &&
      d.message.contains("C:line 6 (DROP)")
    }),
  )
}

///|
test "bugfix 4: promoting complementary default ACCEPT to FW007 clears stale FW008" {
  let rules =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s 0.0.0.0/1 ! -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 128.0.0.0/1 -p tcp --dport 22 -j DROP
    #|COMMIT
  let parsed = parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let diags = analyze_policy(parsed.policy)
  assert_false(
    diags.any(d => {
      d.code == "FW008" &&
      d.message.contains("default chain policy ACCEPT") &&
      d.message.contains("22/SSH")
    }),
  )
  assert_true(
    diags.any(d => {
      d.code == "FW007" &&
      d.message.contains("combined ACCEPT") &&
      d.message.contains("22/SSH")
    }),
  )
}

///|
test "bugfix 5: proto_bucket_tag avoids wraparound and collisions for out-of-range protocols" {
  assert_eq(proto_bucket_tag(Other(-100)), 5)
  assert_eq(proto_bucket_tag(Other(-99)), 5)
  assert_eq(proto_bucket_tag(Other(256)), 5)
  assert_eq(proto_bucket_tag(Other(2147483647)), 5)
  assert_eq(proto_bucket_tag(Other(47)), 147)
  assert_eq(proto_bucket_tag(Any), 0)
  assert_eq(proto_bucket_tag(Tcp), 1)
}
