///|
fn evidence_packet(
  proto~ : @lib.Protocol = Tcp,
  in_iface~ : String? = Some("eth0"),
) -> @lib.Packet {
  @lib.Packet::new(
    @lib.IpAddr::parse("203.0.113.9").unwrap(),
    @lib.IpAddr::parse("198.51.100.9").unwrap(),
    proto,
    42000,
    443,
    in_iface?,
  ).unwrap()
}

///|
fn evidence_case(
  rules : String,
  packet~ : @lib.Packet = evidence_packet(),
  table_index~ : Int32 = 0,
) -> (@lib.TraceResult, DnatEvidence) raise {
  let parsed = @lib.parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let trace = @lib.trace_packet(parsed.policy, packet, "nat", "PREROUTING")
  let tokens = @lib.lex_iptables(rules).tokens
  (trace, dnat_evidence(tokens, table_index, parsed.policy, trace))
}

///|
fn target_case(suffix : String) -> (@lib.TraceResult, DnatEvidence) raise {
  let rules = "*nat\n:PREROUTING ACCEPT [0:0]\n" +
    "-A PREROUTING -i eth0 -d 198.51.100.9 -p tcp --dport 443 -j DNAT --to-destination" +
    suffix +
    "\nCOMMIT"
  evidence_case(rules)
}

///|
fn assert_rewrite(
  evidence : DnatEvidence,
  address : String,
  port : Int32?,
) -> Unit raise {
  guard evidence is Rewrite(ip, mapped_port) else {
    fail("missing DNAT evidence")
  }
  assert_eq(ip.to_string(), address)
  assert_eq(mapped_port, port)
}

///|
test "original destination is available only from source evidence" {
  let (trace, evidence) = target_case(" 198.51.100.20:8080")
  assert_eq(trace.outcome, UncertainMatch)
  assert_eq(trace.stop_span, Some(@lib.SourceSpan::new(3, 1, 2)))
  assert_rewrite(evidence, "198.51.100.20", Some(8080))
}

///|
test "different destination changes the mapping despite identical single-table trace" {
  let (trace, evidence) = target_case(" 198.51.100.21:8081")
  assert_eq(trace, target_case(" 198.51.100.20:8080").0)
  assert_rewrite(evidence, "198.51.100.21", Some(8081))
}

///|
test "missing target value cannot continue despite identical single-table trace" {
  let (trace, evidence) = target_case("")
  assert_eq(trace, target_case(" 198.51.100.20:8080").0)
  assert_true(evidence is Unsupported)
}

///|
test "repeated target cannot continue despite identical single-table trace" {
  let (trace, evidence) = target_case(
    " 198.51.100.20:8080 --to-destination 198.51.100.20:8080",
  )
  assert_eq(trace, target_case(" 198.51.100.20:8080").0)
  assert_true(evidence is Unsupported)
}

///|
test "DNAT uses the executed insert with a leading counter in the selected table" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -j DNAT --to-destination 198.51.100.40
    #|COMMIT
    #|*nat
    #|:PREROUTING ACCEPT [0:0]
    #|:APP - [0:0]
    #|-A PREROUTING -j APP
    #|-A PREROUTING -j DNAT --to-destination 198.51.100.50
    #|-A APP -j DNAT --to-destination 198.51.100.60
    #|[7:42] -I APP 1 -m comment --comment "-j DNAT --to-destination 198.51.100.70" -j DNAT --to-destination 198.51.100.80
    #|COMMIT
  let (trace, evidence) = evidence_case(rules, table_index=1)
  assert_eq(trace.stop_chain, "APP")
  assert_eq(trace.stop_span, Some(@lib.SourceSpan::new(11, 8, 2)))
  assert_rewrite(evidence, "198.51.100.80", None)
  assert_true(evidence_case(rules, table_index=0).1 is Unrelated)
}

///|
test "implicit earlier tables count and non-unique source associations stay unknown" {
  let rules =
    #|-A INPUT -j DROP
    #|*nat
    #|:PREROUTING ACCEPT
    #|--append PREROUTING -j DNAT --to-destination 192.0.2.1
    #|COMMIT
  let (trace, evidence) = evidence_case(rules, table_index=1)
  assert_rewrite(evidence, "192.0.2.1", None)
  let policy = @lib.parse_iptables_v4(rules).policy
  let tokens = @lib.lex_iptables(rules).tokens
  let no_header = tokens.filter(t => !(t.kind is TableHeader(_)))
  assert_true(dnat_evidence(no_header, 1, policy, trace) is Unrelated)
  guard trace.steps[0].event is Uncertain(_, [UnmodeledMatch(flags)]) else {
    fail("missing DNAT event")
  }
  flags.push("--state")
  assert_true(dnat_evidence(tokens, 1, policy, trace) is Unrelated)
  ignore(flags.pop())
  let other_chain = @lib.lex_iptables(
      rules.replace(old="--append PREROUTING", new="--append UNRELATED"),
    ).tokens
  assert_true(dnat_evidence(other_chain, 1, policy, trace) is Unrelated)
  let chain = policy.tables[1].chains[0]
  chain.rules.push(chain.rules[0])
  assert_true(dnat_evidence(tokens, 1, policy, trace) is Unrelated)
}

///|
test "matching a user chain, goto, or comment never supplies a mapping" {
  let rules =
    #|*nat
    #|:PREROUTING ACCEPT [0:0]
    #|:DNAT - [0:0]
    #|-A DNAT -j DROP
  for action in ["-j", "-g"] {
    let (trace, evidence) = evidence_case(
      rules + "\n-A PREROUTING \{action} DNAT\nCOMMIT",
    )
    assert_eq(trace.outcome, RuleVerdict(Drop))
    assert_true(evidence is Unrelated)
    assert_true(
      evidence_case(
        rules +
        "\n-A PREROUTING \{action} DNAT --to-destination 192.0.2.1\nCOMMIT",
      ).1
      is Unrelated,
    )
  }
  for
    option in [
      "-g DNAT --to-destination 192.0.2.1", "-m comment --comment \"-j DNAT --to-destination 192.0.2.1\" -j ACCEPT",
      "-m \"--to-destination\" -j DNAT",
    ] {
    assert_true(
      evidence_case("*nat\n:PREROUTING DROP\n-A PREROUTING \{option}\nCOMMIT").1
      is Unrelated,
    )
  }
}

///|
test "interface uncertainty, ambiguous selectors and unmodeled matches outrank DNAT" {
  let no_iface = evidence_packet(in_iface=None)
  for
    selector in [
      "-i eth0", "-o br-app", "-p tcp --protocol tcp", "-d 198.51.100.9 --dst 198.51.100.9",
      "-p tcp --dport 443 --destination-port 443", "-m conntrack --ctstate NEW",
      "--state NEW", "--other-option",
    ] {
    for target in ["", " --to-destination 192.0.2.1"] {
      let rules = "*nat\n:PREROUTING DROP\n-A PREROUTING \{selector} -j DNAT\{target}\nCOMMIT"
      let (trace, evidence) = evidence_case(rules, packet=no_iface)
      assert_eq(trace.outcome, UncertainMatch)
      assert_true(evidence is Unrelated)
    }
  }
  let rules = "*nat\n:PREROUTING DROP\n-A PREROUTING -i + -j DNAT --to-destination 192.0.2.1\nCOMMIT"
  assert_rewrite(evidence_case(rules, packet=no_iface).1, "192.0.2.1", None)
}

///|
test "an incomplete trace reason list cannot erase an opaque selector in the rule" {
  for selector in ["--state NEW", "-m limit"] {
    let rules = "*nat\n:PREROUTING DROP\n-A PREROUTING \{selector} -j DNAT --to-destination 192.0.2.1\nCOMMIT"
    let policy = @lib.parse_iptables_v4(rules).policy
    let trace = @lib.trace_packet(
      policy,
      evidence_packet(),
      "nat",
      "PREROUTING",
    )
    guard trace.steps[0].event is Uncertain(_, [UnmodeledMatch(flags)]) else {
      fail("missing match reasons")
    }
    flags.clear()
    flags.push("--to-destination")
    let tokens = @lib.lex_iptables(rules).tokens
    assert_true(dnat_evidence(tokens, 0, policy, trace) is Unrelated)
  }
}

///|
test "a definite mismatch skips opaque target options and never supplies a mapping" {
  let rules =
    #|*nat
    #|:PREROUTING DROP [0:0]
    #|-A PREROUTING -p tcp -m tcp -i eth0 -j DNAT --to-destination 192.0.2.1:80
    #|-A PREROUTING -p udp -m udp -j DNAT --to-destination 192.0.2.2:53
    #|COMMIT
  let (trace, evidence) = evidence_case(
    rules,
    packet=evidence_packet(proto=Udp, in_iface=None),
  )
  assert_eq(trace.steps[0].event, Skipped(Jump("DNAT")))
  assert_eq(trace.stop_span, Some(@lib.SourceSpan::new(4, 1, 2)))
  assert_rewrite(evidence, "192.0.2.2", Some(53))
  let packet = evidence_packet(in_iface=Some("eth1"))
  let (missed, absent) = evidence_case(rules, packet~)
  assert_eq(missed.outcome, DefaultPolicy(Drop))
  assert_true(absent is Unrelated)
}

///|
test "a bare DNAT and unsupported target forms never infer an address or port" {
  let prefix = "*nat\n:PREROUTING ACCEPT\n-A PREROUTING "
  let (bare, evidence) = evidence_case(prefix + "-j DNAT\nCOMMIT")
  assert_eq(bare.outcome, UnmodeledTarget("DNAT"))
  assert_true(evidence is Unsupported)
  for
    option in [
      "--to-destination 192.0.2.1 -j DNAT --to-destination 192.0.2.2", "-j DNAT --to-destination 192.0.2.1 --persistent",
      "-j DNAT --random --to-destination 192.0.2.1", "-j DNAT --to-destination 192.0.2.1 -p tcp",
      "-j DNAT --to-destination 192.0.2.1:80", "! -p udp -j DNAT --to-destination 192.0.2.1:80",
      "-j DNAT ! --to-destination 192.0.2.1", "-j DNAT --to-destination 192.0.2.1 192.0.2.2",
      "--jump DNAT --to-destination 192.0.2.1", "-j DNAT --to-destination \"192.0.2.1\"",
      "-m comment --comment \"ignored\"-j DNAT --to-destination 192.0.2.1", "-j DNAT --to-destination=192.0.2.1",
    ] {
    assert_true(
      evidence_case(prefix + option + "\nCOMMIT").1 is Unsupported,
      msg="expected unsupported DNAT option: \{option}",
    )
  }
  for
    raw in [
      "192.0.2.1/32", "192.0.2.1-192.0.2.2", "192.0.2.256", "2001:db8::1", "192.0.2.1:0",
      "192.0.2.1:65536", "192.0.2.1:80:80", "192.0.2.1:80-80", "192.0.2.1:80/1",
      "192.0.2.1:", "192.0.2.1:+1", "192.0.2.1:080",
    ] {
    assert_true(
      target_case(" " + raw).1 is Unsupported,
      msg="expected unsupported DNAT endpoint: \{raw}",
    )
  }
}

///|
test "only positive unambiguous TCP and UDP rules can supply a destination port" {
  for (proto, name, port) in [(@lib.Tcp, "tcp", 1), (@lib.Udp, "17", 65535)] {
    let rules = "*nat\n:PREROUTING DROP\n-A PREROUTING -p \{name} -j DNAT --to-destination 192.0.2.1:\{port}\nCOMMIT"
    let evidence = evidence_case(rules, packet=evidence_packet(proto~)).1
    assert_rewrite(evidence, "192.0.2.1", Some(port))
  }
}

///|
test "adjacent selector tokens cannot justify a rewrite" {
  let prefix = "*nat\n:PREROUTING ACCEPT\n-A PREROUTING "
  let suffix = " -j DNAT --to-destination 192.0.2.7:80\nCOMMIT"
  for
    (left, right) in [
      ("-m comment --comment \"dummy\"", "-p tcp"),
      ("-p \"tcp\"", "--dport 443"),
      ("-p \"tcp\"", "! -s 192.0.2.12"),
      ("-p tcp !", "-s 192.0.2.12"),
    ] {
    let (trace, evidence) = evidence_case(prefix + left + right + suffix)
    assert_eq(trace.outcome, UncertainMatch)
    assert_true(evidence is Unrelated)
    let (_, spaced) = evidence_case(prefix + left + " " + right + suffix)
    assert_rewrite(spaced, "192.0.2.7", Some(80))
  }
}
