///|
test "parse full ipv4 iptables-save with comments, stateful modules, and custom chains" {
  let src =
    #|# Sample production iptables-save
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|:WEB_IN - [0:0]
    #|-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -m comment --comment "admin ssh" -j ACCEPT
    #|-A INPUT ! -s 192.168.0.0/16 -p 6 --dport 80:443 -j WEB_IN
    #|-A WEB_IN -j REJECT --reject-with icmp-port-unreachable
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(res.diagnostics.length(), 0)
  assert_false(res.policy.is_ipv6)
  let filter = res.policy.find_table("filter").unwrap()
  assert_true(filter.committed)
  assert_eq(filter.chains.length(), 4)
  let input_chain = filter.find_chain("INPUT").unwrap()
  assert_eq(input_chain.default_policy, Drop)
  assert_eq(input_chain.rules.length(), 3)
  // Rule 0: conntrack rule marked unmodeled so M3 won't falsely claim shadowing
  let r0 = input_chain.rules[0]
  assert_eq(r0.line, 7)
  assert_true(r0.has_unmodeled_match)
  assert_false(r0.is_exact_match_space())
  assert_eq(r0.action, Accept)
  // Rule 1: exact 5-tuple match space with comment
  let r1 = input_chain.rules[1]
  assert_eq(r1.line, 8)
  assert_true(r1.is_exact_match_space())
  assert_eq(r1.comment, Some("admin ssh"))
  assert_eq(r1.match_space.proto, Tcp)
  assert_eq(
    r1.match_space.dst_port,
    @moon_fwcheck.PortRange::parse("22").unwrap(),
  )
  // Rule 2: negated source + numeric protocol "6" canonicalized to Tcp + jump
  let r2 = input_chain.rules[2]
  assert_true(r2.negate_src_ip)
  assert_false(r2.is_exact_match_space())
  assert_eq(r2.match_space.proto, Tcp)
  assert_eq(r2.action, Jump("WEB_IN"))
  // Custom chain
  let web = filter.find_chain("WEB_IN").unwrap()
  assert_eq(web.default_policy, None)
  assert_eq(web.rules[0].action, Reject)
}

///|
test "parse ip6tables-save and insert ordering (-I)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 2001:db8::/32 -p tcp --dport 443 -j ACCEPT
    #|-I INPUT 1 -s ::1 -j ACCEPT
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v6(src)
  assert_eq(res.diagnostics.length(), 0)
  assert_true(res.policy.is_ipv6)
  let input_chain = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap()
  assert_eq(input_chain.rules.length(), 2)
  // -I INPUT 1 inserted ::1 rule ahead of 2001:db8::/32
  assert_eq(input_chain.rules[0].line, 4)
  assert_eq(input_chain.rules[1].line, 3)
  assert_true(input_chain.rules[0].match_space.src_ip.is_v6())
}

///|
test "parse reports precise diagnostics and recovers across bad lines" {
  let src =
    #|*filter
    #|:INPUT INVALID [0:0]
    #|-A INPUT -s 2001:db8::/32 -j ACCEPT
    #|-A INPUT --dport 22 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8
  let res = @moon_fwcheck.parse_iptables_v4(src)
  // Expect 5 diagnostics:
  // line 2: invalid chain policy (PARSE003)
  // line 3: IPv6 CIDR inside IPv4 iptables-save (PARSE005)
  // line 4: --dport without -p tcp/udp (PARSE006)
  // line 6: missing -j target (PARSE004)
  // line 1: *filter missing COMMIT at EOF (PARSE002)
  assert_eq(res.diagnostics.length(), 5)
  assert_eq(res.diagnostics[0].code, "PARSE003")
  assert_eq(res.diagnostics[0].span.line, 2)
  assert_eq(res.diagnostics[1].code, "PARSE005")
  assert_eq(res.diagnostics[1].span.line, 3)
  assert_eq(res.diagnostics[2].code, "PARSE006")
  assert_eq(res.diagnostics[2].span.line, 4)
  assert_eq(res.diagnostics[3].code, "PARSE004")
  assert_eq(res.diagnostics[3].span.line, 6)
  assert_eq(res.diagnostics[4].code, "PARSE002")
  assert_eq(res.diagnostics[4].span.line, 1)
  // Parser recovered and still kept valid rule on line 5!
  let filter = res.policy.find_table("filter").unwrap()
  assert_false(filter.committed)
  let input_chain = filter.find_chain("INPUT").unwrap()
  assert_eq(input_chain.rules.length(), 1)
  assert_eq(input_chain.rules[0].line, 5)
}

///|
test "parse bare ACL snippet without explicit table or COMMIT" {
  let src =
    #|-A INPUT -s 0.0.0.0/0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j DROP
  let res = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(res.diagnostics.length(), 0)
  let input_chain = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap()
  assert_eq(input_chain.rules.length(), 2)
}

///|
test "parse iptables-save -c leading rule counters and reject malformed counters" {
  let src =
    #|*filter
    #|:INPUT DROP [10:640]
    #|[42:3500] -A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT
    #|[0:0] -I INPUT 1 -i lo -j ACCEPT
    #|[bad:cnt] -A INPUT -j DROP
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  // Line 5 malformed counter `[bad:cnt]` must fail closed with PARSE002
  assert_eq(res.diagnostics.length(), 1)
  assert_eq(res.diagnostics[0].code, "PARSE002")
  assert_eq(res.diagnostics[0].span.line, 5)
  let input_chain = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap()
  assert_eq(input_chain.rules.length(), 2)
  // `-I INPUT 1` on line 4 was inserted before `-A` on line 3
  assert_eq(input_chain.rules[0].line, 4)
  assert_eq(input_chain.rules[0].in_iface, Some("lo"))
  assert_eq(input_chain.rules[1].line, 3)
}

///|
test "parse classifies pure ESTABLISHED/RELATED vs NEW or custom unmodeled modules" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|-A INPUT -m conntrack --ctstate NEW -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -m limit --limit 1000/sec -j ACCEPT
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(res.diagnostics.length(), 0)
  let rules = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap().rules
  assert_true(rules[0].is_established_return)
  assert_eq(rules[0].unmodeled_modules, ["conntrack"])
  assert_eq(rules[0].state_match_flags, ["--ctstate"])
  assert_eq(rules[0].unmodeled_flags, [])
  assert_false(rules[1].is_established_return)
  assert_eq(rules[1].unmodeled_modules, ["conntrack"])
  assert_eq(rules[1].state_match_flags, ["--ctstate"])
  assert_false(rules[2].is_established_return)
  assert_eq(rules[2].unmodeled_modules, ["limit"])
  assert_eq(rules[2].unmodeled_flags, ["--limit"])
}

///|
test "parse collects modules, state flags, and unmodeled flags completely and order-independently" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m tcp --dport 22 --tcp-flags SYN,ACK SYN --syn -j ACCEPT
    #|-A INPUT -p tcp -m tcp --dport 22 --syn --tcp-flags SYN,ACK SYN -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -m limit -m limit --limit 100/s --limit 100/s --state NEW -j ACCEPT
    #|-A INPUT -p tcp --dport 22 --state NEW -m limit --limit 100/s -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 8000,8001,9000:9010 -j ACCEPT
    #|-A INPUT -m multiport --dports 80,443 -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 80,99999 -j ACCEPT
    #|COMMIT
  let res = @moon_fwcheck.parse_iptables_v4(src)
  // Line 8 missing -p tcp/udp, line 9 invalid port 99999 => 2 PARSE006 diagnostics
  assert_eq(res.diagnostics.length(), 2)
  assert_eq(res.diagnostics[0].code, "PARSE006")
  assert_eq(res.diagnostics[0].span.line, 8)
  assert_eq(res.diagnostics[1].code, "PARSE006")
  assert_eq(res.diagnostics[1].span.line, 9)
  let rules = res.policy
    .find_table("filter")
    .unwrap()
    .find_chain("INPUT")
    .unwrap().rules
  assert_eq(rules.length(), 5)
  // Swapping --tcp-flags and --syn produces identical sorted flag lists
  assert_eq(rules[0].unmodeled_flags, ["--syn", "--tcp-flags"])
  assert_eq(rules[1].unmodeled_flags, ["--syn", "--tcp-flags"])
  // Duplicate module/flag deduplicated; --state preserved alongside -m limit regardless of order
  assert_eq(rules[2].unmodeled_modules, ["limit"])
  assert_eq(rules[2].state_match_flags, ["--state"])
  assert_eq(rules[2].unmodeled_flags, ["--limit"])
  assert_eq(rules[3].unmodeled_modules, ["limit"])
  assert_eq(rules[3].state_match_flags, ["--state"])
  assert_eq(rules[3].unmodeled_flags, ["--limit"])
  // multiport --dports parsed as discrete PortRange list
  assert_true(rules[4].has_explicit_dst_port)
  assert_eq(rules[4].multiport_dst_ports.length(), 3)
  assert_eq(
    rules[4].multiport_dst_ports[0],
    @moon_fwcheck.PortRange::single(8000).unwrap(),
  )
  assert_eq(
    rules[4].multiport_dst_ports[2],
    @moon_fwcheck.PortRange::new(9000, 9010).unwrap(),
  )
}
