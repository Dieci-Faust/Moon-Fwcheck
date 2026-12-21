///|
test "topology rejects goto to a builtin target extension as FW005" {
  let rules =
    #|*nat
    #|:POSTROUTING ACCEPT [0:0]
    #|-A POSTROUTING -g MASQUERADE
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  let fw005 = diags.filter(d => d.code == "FW005")
  assert_eq(fw005.length(), 1)
  assert_eq(fw005[0].severity, @moon_fwcheck.Error)
  assert_true(fw005[0].message.contains("goto undefined chain 'MASQUERADE'"))
}

///|
test "topology visits builtin entry hooks first and detects inbound exposure in security table" {
  let rules =
    #|*filter
    #|:Z - [0:0]
    #|:INPUT DROP [0:0]
    #|:A - [0:0]
    #|:B - [0:0]
    #|-A Z -j A
    #|-A INPUT -j B
    #|-A B -j A
    #|-A A -j B
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(rules)
  assert_true(parsed.diagnostics.is_empty())
  let cycles = @moon_fwcheck.analyze_topology(parsed.policy).filter(d => {
    d.code == "FW004"
  })
  assert_eq(cycles.length(), 1)
  assert_eq(cycles[0].chain, "A")
  assert_eq(cycles[0].message, "chain jump cycle detected: B -> A -> B")
  let sec = @moon_fwcheck.parse_iptables_v4(
    "*security\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  assert_true(sec.diagnostics.is_empty())
  assert_true(
    @moon_fwcheck.inbound_reachable_chains(sec.policy.tables[0]).contains(
      "INPUT",
    ),
  )
  let exposure = @moon_fwcheck.analyze_policy(sec.policy).filter(d => {
    d.code == "FW007"
  })
  assert_eq(exposure.length(), 1)
}

///|
test "topology formats a 64-chain cycle without ellipsis" {
  let sb = StringBuilder::StringBuilder()
  sb.write_string("*filter\n:INPUT DROP [0:0]\n")
  for i in 0..<64 {
    sb.write_string(":C\{i} - [0:0]\n")
  }
  sb.write_string("-A INPUT -j C0\n")
  for i in 0..<63 {
    sb.write_string("-A C\{i} -j C\{i + 1}\n")
  }
  sb.write_string("-A C63 -j C0\nCOMMIT\n")
  let parsed = @moon_fwcheck.parse_iptables_v4(sb.to_string())
  assert_true(parsed.diagnostics.is_empty())
  let cycles = @moon_fwcheck.analyze_topology(parsed.policy).filter(d => {
    d.code == "FW004"
  })
  assert_eq(cycles.length(), 1)
  assert_false(cycles[0].message.contains("..."))
  assert_true(cycles[0].message.contains("C0 -> C1 ->"))
}
