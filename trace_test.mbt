///|
fn trace_test_packet(dst_port : Int32) -> @moon_fwcheck.Packet {
  @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    49152,
    dst_port,
  ).unwrap()
}

///|
test "Packet validates addresses, port bounds and concrete protocol" {
  let v4 = @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap()
  let v6 = @moon_fwcheck.IpAddr::parse("2001:db8::20").unwrap()
  assert_eq(v4.to_string(), "192.0.2.10")
  assert_eq(@moon_fwcheck.IpAddr::parse(v6.to_string()), Some(v6))
  assert_true(@moon_fwcheck.IpAddr::parse("invalid") is None)
  assert_true(@moon_fwcheck.Packet::new(v4, v6, Tcp, 0, 0) is None)
  assert_true(@moon_fwcheck.Packet::new(v4, v4, Tcp, -1, 0) is None)
  assert_true(@moon_fwcheck.Packet::new(v4, v4, Udp, 0, 65536) is None)
  assert_true(@moon_fwcheck.Packet::new(v4, v4, Any, 0, 0) is None)
  assert_true(@moon_fwcheck.Packet::new(v4, v4, Other(256), 0, 0) is None)
  assert_true(@moon_fwcheck.Packet::new(v4, v4, Icmpv6, 0, 0) is None)
  assert_true(@moon_fwcheck.Packet::new(v6, v6, Icmp, 0, 0) is None)
  assert_true(
    @moon_fwcheck.Packet::new(v4, v4, Tcp, 0, 0, out_iface="") is None,
  )
  let canonical = @moon_fwcheck.Packet::new(v4, v4, Other(6), 0, 65535).unwrap()
  assert_eq(canonical.proto, Tcp)
}

///|
test "trace applies negated and discrete IPv4 tuple predicates" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m multiport --dports 22,443 -s 192.0.2.0/24 ! -d 203.0.113.0/24 ! --sport 1000:2000 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics, [])
  let accepted = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(accepted.outcome, RuleVerdict(Accept))
  assert_eq(accepted.steps.length(), 1)
  assert_eq(accepted.steps[0].event, Matched(Accept))
  assert_eq(accepted.stop_span.unwrap().line, 3)
  let denied = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(80),
    "filter",
    "INPUT",
  )
  assert_eq(denied.outcome, DefaultPolicy(Drop))
  assert_eq(denied.steps.map(step => step.event), [Skipped(Accept), EndOfChain])
  assert_eq(denied.stop_span.unwrap().line, 2)
}

///|
test "trace checks the table family even for empty chains and matches IPv6" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|-A INPUT -s 2001:db8:1::/48 -p ipv6-icmp -j REJECT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v6(source)
  assert_eq(parsed.diagnostics, [])
  let packet = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("2001:db8:1::10").unwrap(),
    @moon_fwcheck.IpAddr::parse("2001:db8:2::20").unwrap(),
    Icmpv6,
    0,
    0,
  ).unwrap()
  assert_eq(
    @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "INPUT").outcome,
    RuleVerdict(Reject),
  )
  let wrong_family = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(22),
    "filter",
    "OUTPUT",
  )
  assert_eq(wrong_family.outcome, FamilyMismatch)
  assert_eq(wrong_family.steps, [])
  assert_eq(
    @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "OUTPUT").outcome,
    DefaultPolicy(Accept),
  )
}

///|
test "trace resumes nested jumps after RETURN and records LOG and COUNT" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTER - [0:0]
    #|:INNER - [0:0]
    #|-A INPUT -j OUTER
    #|-A INPUT -j DROP
    #|-A OUTER -j INNER
    #|-A OUTER -j ACCEPT
    #|-A INNER -j LOG
    #|-A INNER -p tcp
    #|-A INNER -j RETURN
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics, [])
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(22),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, RuleVerdict(Accept))
  assert_eq(result.stop_chain, "OUTER")
  assert_eq(result.steps.map(step => step.span.line), [5, 7, 9, 10, 11, 8])
  assert_eq(result.steps.map(step => step.event), [
    Matched(Jump("OUTER")),
    Matched(Jump("INNER")),
    Matched(Log),
    Matched(Count),
    Matched(Return),
    Matched(Accept),
  ])
}

///|
test "trace replaces the frame on GOTO and falls back to the entry policy" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:A - [0:0]
    #|:B - [0:0]
    #|-A INPUT -j A
    #|-A INPUT -j REJECT
    #|-A A -g B
    #|-A A -j ACCEPT
    #|COMMIT
  let packet = trace_test_packet(22)
  let policy = @moon_fwcheck.parse_iptables_v4(source).policy
  let nested = @moon_fwcheck.trace_packet(policy, packet, "filter", "INPUT")
  assert_eq(nested.outcome, RuleVerdict(Reject))
  assert_eq(nested.steps.map(step => step.span.line), [5, 7, 4, 6])
  let root_goto = source.replace(old="-A INPUT -j A", new="-A INPUT -g A")
  let result = @moon_fwcheck.trace_packet(
    @moon_fwcheck.parse_iptables_v4(root_goto).policy,
    packet,
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, DefaultPolicy(Drop))
  assert_eq(result.stop_chain, "INPUT")
  assert_eq(result.stop_span.unwrap().line, 2)
  assert_eq(result.steps.map(step => step.event), [
    Matched(Goto("A")),
    Matched(Goto("B")),
    EndOfChain,
  ])
  assert_eq(
    @moon_fwcheck.trace_packet(policy, packet, "filter", "A").outcome,
    NoDefaultPolicy,
  )
}

///|
test "trace stops on unknown interface or extension matches unless a predicate rules it out" {
  let source =
    #|*filter
    #|:FORWARD DROP [0:0]
    #|-A FORWARD -d 203.0.113.0/24 -m limit --limit 1/s -j DROP
    #|-A FORWARD -i lan+ ! -o wg0 -m conntrack --ctstate ESTABLISHED -j ACCEPT
    #|-A FORWARD -j REJECT
    #|COMMIT
  let policy = @moon_fwcheck.parse_iptables_v4(source).policy
  let packet = trace_test_packet(22)
  let unknown = @moon_fwcheck.trace_packet(policy, packet, "filter", "FORWARD")
  assert_eq(unknown.outcome, UncertainMatch)
  assert_eq(unknown.steps.map(step => step.event), [
    Skipped(Drop),
    Uncertain(Accept, [
      MissingInputInterface,
      MissingOutputInterface,
      UnmodeledMatch(["conntrack", "--ctstate"]),
    ]),
  ])
  let mismatched = @moon_fwcheck.Packet::new(
    packet.src_ip,
    packet.dst_ip,
    Tcp,
    49152,
    22,
    out_iface="wg0",
  ).unwrap()
  assert_eq(
    @moon_fwcheck.trace_packet(policy, mismatched, "filter", "FORWARD").outcome,
    RuleVerdict(Reject),
  )
  let known = @moon_fwcheck.Packet::new(
    packet.src_ip,
    packet.dst_ip,
    Tcp,
    49152,
    22,
    in_iface="lan2",
    out_iface="wg1",
  ).unwrap()
  let modeled = source.replace(
    old=" -m conntrack --ctstate ESTABLISHED",
    new="",
  )
  assert_eq(
    @moon_fwcheck.trace_packet(
      @moon_fwcheck.parse_iptables_v4(modeled).policy,
      known,
      "filter",
      "FORWARD",
    ).outcome,
    RuleVerdict(Accept),
  )
  assert_eq(
    @moon_fwcheck.trace_packet(policy, known, "filter", "FORWARD").steps[1].event,
    Uncertain(Accept, [UnmodeledMatch(["conntrack", "--ctstate"])]),
  )
}

///|
test "trace does not assume a lossy tuple projection proves a skip" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp ! --dport 22 --dport 443 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics, [])
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, UncertainMatch)
  assert_eq(
    result.steps[0].event,
    Uncertain(Accept, [UnmodeledMatch(["--dport"])]),
  )
}

///|
test "an opaque either-port test preserves independent transport constraints" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    ":INPUT DROP\n-A INPUT -p tcp --dport 443 -m multiport --ports 80,443 -j ACCEPT\n",
  )
  assert_eq(parsed.diagnostics, [])
  let trace = fn(port) {
    @moon_fwcheck.trace_packet(
      parsed.policy,
      trace_test_packet(port),
      "filter",
      "INPUT",
    )
  }
  assert_eq(trace(22).outcome, DefaultPolicy(Drop))
  assert_eq(trace(443).outcome, UncertainMatch)
}

///|
test "trace detects mixed Jump and Goto cycles and enforces the step budget" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:A - [0:0]
    #|:B - [0:0]
    #|-A INPUT -j A
    #|-A A -g B
    #|-A B -j A
    #|COMMIT
  let policy = @moon_fwcheck.parse_iptables_v4(source).policy
  let packet = trace_test_packet(22)
  let result = @moon_fwcheck.trace_packet(policy, packet, "filter", "INPUT")
  assert_eq(result.outcome, Loop("A"))
  assert_eq(result.steps.map(step => step.span.line), [5, 6, 7])
  let limited = @moon_fwcheck.trace_packet(
    policy,
    packet,
    "filter",
    "INPUT",
    max_steps=2,
  )
  assert_eq(limited.outcome, StepLimit)
  assert_eq(limited.steps.map(step => step.span.line), [5, 6])
  assert_eq(limited.stop_span.unwrap().line, 7)
  let zero = @moon_fwcheck.trace_packet(
    policy,
    packet,
    "filter",
    "INPUT",
    max_steps=0,
  )
  assert_eq(zero.outcome, StepLimit)
  assert_eq(zero.steps, [])
}

///|
test "trace can revisit a returned subchain and uses the exact step limit" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:A - [0:0]
    #|:B - [0:0]
    #|-A INPUT -j A
    #|-A INPUT -j B
    #|-A INPUT -j RETURN
    #|-A A -g B
    #|-A B -j RETURN
    #|COMMIT
  let result = @moon_fwcheck.trace_packet(
    @moon_fwcheck.parse_iptables_v4(source).policy,
    trace_test_packet(22),
    "filter",
    "INPUT",
    max_steps=6,
  )
  assert_eq(result.outcome, DefaultPolicy(Drop))
  assert_eq(result.steps.map(step => step.span.line), [5, 8, 9, 6, 9, 7])
}

///|
test "trace distinguishes unresolved entries, invalid chain targets and target extensions" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -j TARGET
    #|COMMIT
  let packet = trace_test_packet(22)
  let policy = @moon_fwcheck.parse_iptables_v4(source).policy
  assert_eq(
    @moon_fwcheck.trace_packet(policy, packet, "raw", "INPUT").outcome,
    MissingTable,
  )
  assert_eq(
    @moon_fwcheck.trace_packet(policy, packet, "filter", "OUTPUT").outcome,
    MissingEntryChain,
  )
  assert_eq(
    @moon_fwcheck.trace_packet(policy, packet, "filter", "INPUT").outcome,
    MissingTarget("TARGET"),
  )
  let invalid = source.replace(old="TARGET", new="OUTPUT")
  assert_eq(
    @moon_fwcheck.trace_packet(
      @moon_fwcheck.parse_iptables_v4(invalid).policy,
      packet,
      "filter",
      "INPUT",
    ).outcome,
    InvalidTarget("OUTPUT"),
  )
  let extension = source.replace(old="TARGET", new="MARK")
  assert_eq(
    @moon_fwcheck.trace_packet(
      @moon_fwcheck.parse_iptables_v4(extension).policy,
      packet,
      "filter",
      "INPUT",
    ).outcome,
    UnmodeledTarget("MARK"),
  )
}

///|
test "trace refuses a table without COMMIT instead of returning a verdict" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE002"])
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, IncompletePolicy(MissingCommit))
  assert_eq(result.steps, [])
  assert_eq(result.stop_span.unwrap().line, 1)
}

///|
test "trace refuses a committed table whose invalid rule was omitted" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s broken -j ACCEPT
    #|-A INPUT -p tcp --dport 443 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE005"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.committed)
  assert_true(table.has_parse_errors)
  assert_eq(table.find_chain("INPUT").unwrap().rules.length(), 1)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, IncompletePolicy(ParseErrors))
  assert_eq(result.steps, [])
  assert_eq(result.stop_span.unwrap().line, 1)
}

///|
test "trace ignores parse errors confined to a different table" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 443 -j ACCEPT
    #|COMMIT
    #|*nat
    #|:PREROUTING ACCEPT [0:0]
    #|-A PREROUTING -s broken -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE005"])
  assert_false(parsed.policy.find_table("filter").unwrap().has_parse_errors)
  assert_true(parsed.policy.find_table("nat").unwrap().has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, RuleVerdict(Accept))
}

///|
test "trace skips a rule on a definite mismatch even when another field is ambiguous" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp ! --dport 22 --dport 443 -d 203.0.113.0/24 -j ACCEPT
    #|-A INPUT -p tcp --dport 443 -j REJECT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics, [])
  let outside = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.1").unwrap(),
    Tcp,
    49152,
    443,
  ).unwrap()
  let skipped = @moon_fwcheck.trace_packet(
    parsed.policy,
    outside,
    "filter",
    "INPUT",
  )
  assert_eq(skipped.outcome, RuleVerdict(Reject))
  assert_eq(skipped.steps.map(step => step.event), [
    Skipped(Accept),
    Matched(Reject),
  ])
  let inside = @moon_fwcheck.Packet::new(
    outside.src_ip,
    @moon_fwcheck.IpAddr::parse("203.0.113.5").unwrap(),
    Tcp,
    49152,
    443,
  ).unwrap()
  let uncertain = @moon_fwcheck.trace_packet(
    parsed.policy,
    inside,
    "filter",
    "INPUT",
  )
  assert_eq(uncertain.outcome, UncertainMatch)
  assert_eq(
    uncertain.steps[0].event,
    Uncertain(Accept, [UnmodeledMatch(["--dport"])]),
  )
}

///|
test "trace applies per-field mismatch handling to IPv6" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 22 --dport 443 -d 2001:db8:1::/48 -j ACCEPT
    #|-A INPUT -p tcp --dport 443 -j REJECT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v6(source)
  assert_eq(parsed.diagnostics, [])
  let packet = fn(dst : String) {
    @moon_fwcheck.Packet::new(
      @moon_fwcheck.IpAddr::parse("2001:db8::10").unwrap(),
      @moon_fwcheck.IpAddr::parse(dst).unwrap(),
      Tcp,
      49152,
      443,
    ).unwrap()
  }
  let skipped = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet("2001:db8:2::1"),
    "filter",
    "INPUT",
  )
  assert_eq(skipped.outcome, RuleVerdict(Reject))
  assert_eq(skipped.steps.map(step => step.event), [
    Skipped(Accept),
    Matched(Reject),
  ])
  let uncertain = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet("2001:db8:1::5"),
    "filter",
    "INPUT",
  )
  assert_eq(uncertain.outcome, UncertainMatch)
  assert_eq(
    uncertain.steps[0].event,
    Uncertain(Accept, [UnmodeledMatch(["--dport"])]),
  )
}

///|
test "trace still accepts a complete bare ACL fragment" {
  let parsed = @moon_fwcheck.parse_iptables_v4(
    "-A INPUT -p tcp --dport 443 -j ACCEPT\n",
  )
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.committed)
  assert_false(table.has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, RuleVerdict(Accept))
}

///|
test "trace refuses a table with a token-less lexical error line" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|"
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE001"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.committed)
  assert_true(table.has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, IncompletePolicy(ParseErrors))
  assert_eq(result.steps, [])
}

///|
test "trace attributes a token-less lexical error to a bare fragment" {
  let source =
    #|"
    #|-A INPUT -p tcp --dport 443 -j ACCEPT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE001"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_false(table.find_chain("INPUT").unwrap().rules.is_empty())
  assert_true(table.has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, IncompletePolicy(ParseErrors))
}

///|
test "trace leaves token-less lexical errors before an explicit table unattributed" {
  let source =
    #|"
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 443 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE001"])
  assert_false(parsed.policy.find_table("filter").unwrap().has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, RuleVerdict(Accept))
}

///|
test "trace ignores token-less lexical errors confined to another table" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 443 -j ACCEPT
    #|COMMIT
    #|*nat
    #|:PREROUTING DROP [0:0]
    #|"
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE001"])
  assert_false(parsed.policy.find_table("filter").unwrap().has_parse_errors)
  assert_true(parsed.policy.find_table("nat").unwrap().has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, RuleVerdict(Accept))
}

///|
test "trace refuses a table with a token-less broken counter line" {
  let source = "*filter\n:INPUT DROP [0:0]\n[0:0\nCOMMIT\n"
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE001"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.committed)
  assert_true(table.has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, IncompletePolicy(ParseErrors))
}

///|
test "trace attributes a rejected counter-prefixed rule before the implicit table" {
  let source =
    #|[abc] -A INPUT -p tcp --dport 443 -j ACCEPT
    #|-A INPUT -p tcp --dport 8443 -j ACCEPT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE002"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(8443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, IncompletePolicy(ParseErrors))
}

///|
test "trace attributes a rejected counter-prefixed rule after the implicit table" {
  let source =
    #|-A INPUT -p tcp --dport 8443 -j ACCEPT
    #|[abc] -A INPUT -p tcp --dport 443 -j ACCEPT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE002"])
  assert_true(parsed.policy.find_table("filter").unwrap().has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(8443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, IncompletePolicy(ParseErrors))
}

///|
test "trace accepts a valid counter-prefixed bare rule" {
  let source = "[1:2] -A INPUT -p tcp --dport 8443 -j ACCEPT\n"
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics, [])
  assert_false(parsed.policy.find_table("filter").unwrap().has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(8443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, RuleVerdict(Accept))
}

///|
test "trace does not transfer a rejected bare rule into a later explicit table" {
  let source =
    #|[abc] -A INPUT -p tcp --dport 443 -j ACCEPT
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 8443 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE002"])
  assert_false(parsed.policy.find_table("filter").unwrap().has_parse_errors)
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(8443),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, RuleVerdict(Accept))
}

///|
test "trace refuses a table with an overflowing insert index" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|-I INPUT 4294967297 -p tcp --dport 80 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE004"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.has_parse_errors)
  assert_eq(table.find_chain("INPUT").unwrap().rules.map(r => r.line), [3])
  let result = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(22),
    "filter",
    "INPUT",
  )
  assert_eq(result.outcome, IncompletePolicy(ParseErrors))
  assert_eq(result.steps, [])
}
