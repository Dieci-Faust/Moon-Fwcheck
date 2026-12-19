///|
test "analyzer detects shadowing (FW001) and redundancy (FW002) with earliest dominating rule" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 80:443 -j ACCEPT
    #|-A INPUT -s 10.1.0.0/16 -p tcp --dport 80 -j ACCEPT
    #|-A INPUT -s 10.1.2.3/32 -p tcp --dport 80 -j DROP
    #|-A INPUT -s 192.168.0.0/16 -j DROP
    #|-A INPUT -s 192.168.1.0/24 -j REJECT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Line 4 redundant with Line 3 (FW002)
  // Line 5 shadowed by Line 3 (FW001, earliest live cover; NOT duplicated against dead Line 4)
  // Line 7 (REJECT) shadowed by Line 6 (DROP) (FW001)
  assert_eq(diags.length(), 3)
  assert_eq(diags[0].code, "FW002")
  assert_eq(diags[0].severity, Warning)
  assert_eq(diags[0].line, 4)
  assert_eq(diags[0].related_line, Some(3))
  assert_eq(diags[1].code, "FW001")
  assert_eq(diags[1].severity, Error)
  assert_eq(diags[1].line, 5)
  assert_eq(diags[1].related_line, Some(3))
  assert_eq(diags[2].code, "FW001")
  assert_eq(diags[2].severity, Error)
  assert_eq(diags[2].line, 7)
  assert_eq(diags[2].related_line, Some(6))
}

///|
test "analyzer detects partial conflicting overlap (FW003) but allows specific-before-general exceptions" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 10.0.0.1/32 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j DROP
    #|-A INPUT -s 172.16.0.0/16 -p tcp --dport 8000:8100 -j ACCEPT
    #|-A INPUT -s 172.16.1.0/24 -p tcp --dport 8050:8200 -j DROP
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Line 3 + Line 4 is a normal allow-exception before broad deny => NO warning!
  // Line 5 + Line 6 partially overlap (src_ip narrower on line 6, dst_port wider/shifted on line 6) => FW003!
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW003")
  assert_eq(diags[0].severity, Warning)
  assert_eq(diags[0].line, 6)
  assert_eq(diags[0].related_line, Some(5))
}

///|
test "analyzer respects is_exact_match_space and avoids false positives on conntrack, interfaces, negation, and LOG" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -i lo -j ACCEPT
    #|-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|-A INPUT -i eth0 -p tcp --dport 80 -j ACCEPT
    #|-A INPUT -i eth1 -p tcp --dport 80 -j DROP
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j LOG --log-prefix "https: "
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 8080 -j DROP
    #|-A INPUT ! -s 10.0.0.0/8 -p tcp --dport 8080 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp ! --dport 22 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Zero false positives:
  // - `-i lo -j ACCEPT` exempted from FW007 and not shadowing later rules
  // - `conntrack ESTABLISHED,RELATED` exempted from FW001/FW007
  // - `-i eth0` vs `-i eth1` not flagged as shadowing or overlap
  // - `LOG` is non-terminating so it does not shadow `ACCEPT`
  // - `! -s 10.0.0.0/8` is disjoint from `-s 10.0.0.0/8`
  // - private `-s 10.0.0.0/8 ! --dport 22` is not worldwide exposure
  assert_eq(diags.length(), 0)
}

///|
test "analyzer catches shadowing caused by -I rule insertion order" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 10.0.0.1/32 -p tcp --dport 443 -j DROP
    #|-I INPUT 1 -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW001")
  assert_eq(diags[0].line, 3)
  assert_eq(diags[0].related_line, Some(4))
}

///|
test "analyzer catches catch-all DROP shadowing a later interface-scoped rule" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -j DROP
    #|-A INPUT -i eth0 -p tcp --dport 443 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW001")
  assert_eq(diags[0].line, 4)
  assert_eq(diags[0].related_line, Some(3))
}

///|
test "analyzer detects worldwide sensitive port exposure (FW007) for IPv4, IPv6, and port ranges" {
  let src_v4 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 80 -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -m comment --comment "open ssh" -j ACCEPT
    #|-A INPUT -s 0.0.0.0/0 -p tcp --dport 3300:3400 -j ACCEPT
    #|-A INPUT -p udp --dport 3389 -j ACCEPT
    #|-A INPUT -p udp --dport 22 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 6379 -j ACCEPT
    #|-A OUTPUT -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let parsed_v4 = @moon_fwcheck.parse_iptables_v4(src_v4)
  assert_eq(parsed_v4.diagnostics.length(), 0)
  let diags_v4 = @moon_fwcheck.analyze_rules(parsed_v4.policy)
  // Expect 3 FW007:
  // - line 5: 22/SSH
  // - line 6: 3306/MySQL, 3389/RDP
  // - line 7: 3389/RDP over UDP
  // Exempt: line 4 (HTTP 80), line 8 (UDP 22), line 9 (private 10.0.0.0/8), line 10 (OUTPUT)
  assert_eq(diags_v4.length(), 3)
  assert_eq(diags_v4[0].code, "FW007")
  assert_eq(diags_v4[0].line, 5)
  assert_true(diags_v4[0].message.contains("0.0.0.0/0"))
  assert_true(diags_v4[0].message.contains("22/SSH"))
  assert_eq(diags_v4[1].code, "FW007")
  assert_eq(diags_v4[1].line, 6)
  assert_true(diags_v4[1].message.contains("3306/MySQL"))
  assert_true(diags_v4[1].message.contains("3389/RDP"))
  assert_eq(diags_v4[2].code, "FW007")
  assert_eq(diags_v4[2].line, 7)
  assert_true(diags_v4[2].message.contains("3389/RDP"))
  // IPv6 wildcard exposure + shadowing
  let src_v6 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s ::/0 -p tcp --dport 5432 -j ACCEPT
    #|-A INPUT -s 2001:db8::/32 -p tcp --dport 5432 -j DROP
    #|-A INPUT -s ::/0 -p tcp --dport 2375 -j ACCEPT
    #|-A INPUT -s ::/0 -p tcp --dport 27017 -j ACCEPT
    #|COMMIT
  let parsed_v6 = @moon_fwcheck.parse_iptables_v6(src_v6)
  assert_eq(parsed_v6.diagnostics.length(), 0)
  let diags_v6 = @moon_fwcheck.analyze_rules(parsed_v6.policy)
  // line 3: FW007 (5432/PostgreSQL)
  // line 4: FW001 shadowed by line 3
  // line 5: FW007 (2375/Docker)
  // line 6: FW007 (27017/MongoDB)
  assert_eq(diags_v6.length(), 4)
  assert_eq(diags_v6[0].code, "FW007")
  assert_true(diags_v6[0].message.contains("::/0"))
  assert_true(diags_v6[0].message.contains("5432/PostgreSQL"))
  assert_eq(diags_v6[1].code, "FW001")
  assert_eq(diags_v6[1].line, 4)
  assert_eq(diags_v6[1].related_line, Some(3))
  assert_eq(diags_v6[2].code, "FW007")
  assert_true(diags_v6[2].message.contains("2375/Docker"))
  assert_eq(diags_v6[3].code, "FW007")
  assert_true(diags_v6[3].message.contains("27017/MongoDB"))
}

///|
test "analyze_policy combines topology (FW004-FW006) and rule (FW001-FW003, FW007) diagnostics" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:CUSTOM_WEB - [0:0]
    #|:ORPHAN - [0:0]
    #|-A INPUT -p tcp --dport 80:443 -j CUSTOM_WEB
    #|-A INPUT -p tcp --dport 6379 -j ACCEPT
    #|-A CUSTOM_WEB -j UNKNOWN_CHAIN
    #|-A CUSTOM_WEB -s 10.0.0.0/8 -p tcp --dport 80 -j ACCEPT
    #|-A CUSTOM_WEB -s 10.1.0.0/16 -p tcp --dport 80 -j DROP
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  // Expect: FW005 (line 7), FW006 (ORPHAN line 4), FW007 (line 6 Redis), FW001 (line 9 shadowed by line 8)
  assert_eq(diags.length(), 4)
  assert_eq(diags[0].code, "FW005")
  assert_eq(diags[0].line, 7)
  assert_eq(diags[1].code, "FW006")
  assert_eq(diags[1].chain, "ORPHAN")
  assert_eq(diags[2].code, "FW007")
  assert_eq(diags[2].line, 6)
  assert_true(diags[2].message.contains("6379/Redis"))
  assert_eq(diags[3].code, "FW001")
  assert_eq(diags[3].line, 9)
  assert_eq(diags[3].related_line, Some(8))
}

///|
test "analyzer handles IPv6 /64, /32, /96, /128 CIDR prefix boundaries in Radix Trie" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 2001:db8:abcd::/48 -p tcp --dport 8000:8100 -j ACCEPT
    #|-A INPUT -s 2001:db8:abcd:1::/64 -p tcp --dport 8050:8200 -j DROP
    #|-A INPUT -s 2001:db8:abcd:1:2:3::/96 -p tcp --dport 8060 -j ACCEPT
    #|-A INPUT -s 2001:db8:abcd:1:2:3::4/128 -p tcp --dport 8060 -j DROP
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v6(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // line 4 partially overlaps line 3 (FW003)
  // line 5 covered by BOTH line 3 (ACCEPT 8000:8100) and line 4 (DROP 8050:8200);
  // earliest cover is line 3 (ACCEPT == ACCEPT) => FW002!
  // line 6 covered by earliest live rule line 3 (ACCEPT vs DROP) => FW001!
  assert_eq(diags.length(), 3)
  assert_eq(diags[0].code, "FW003")
  assert_eq(diags[0].line, 4)
  assert_eq(diags[0].related_line, Some(3))
  assert_eq(diags[1].code, "FW002")
  assert_eq(diags[1].line, 5)
  assert_eq(diags[1].related_line, Some(3))
  assert_eq(diags[2].code, "FW001")
  assert_eq(diags[2].line, 6)
  assert_eq(diags[2].related_line, Some(3))
}

///|
test "analyzer catches reverse-direction FW003 and wildcard/negated-loopback FW007 while exempting nat" {
  let src =
    #|*nat
    #|:PREROUTING ACCEPT [0:0]
    #|-A PREROUTING -j ACCEPT
    #|COMMIT
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 10.1.0.0/16 -p tcp --dport 80:443 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 80 -j DROP
    #|-A INPUT ! -i lo -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // *nat PREROUTING -j ACCEPT must NOT trigger FW007.
  // Line 8 (wider src_ip 10.0.0.0/8, narrower port 80) partially overlaps Line 7 (10.1.0.0/16, 80:443) => FW003.
  // Line 9 (`! -i lo -j ACCEPT`) accepts external traffic on all ports => FW007 listing all 7 sensitive ports!
  assert_eq(diags.length(), 2)
  assert_eq(diags[0].code, "FW003")
  assert_eq(diags[0].line, 8)
  assert_eq(diags[0].related_line, Some(7))
  assert_eq(diags[1].code, "FW007")
  assert_eq(diags[1].line, 9)
  assert_true(diags[1].message.contains("22/SSH"))
  assert_true(diags[1].message.contains("2375/Docker"))
  assert_true(diags[1].message.contains("3306/MySQL"))
  assert_true(diags[1].message.contains("3389/RDP"))
  assert_true(diags[1].message.contains("5432/PostgreSQL"))
  assert_true(diags[1].message.contains("6379/Redis"))
  assert_true(diags[1].message.contains("27017/MongoDB"))
}

///|
test "analyzer emits FW008 Info audit notice for unmodeled sensitive-port ACCEPT bypasses while keeping ESTABLISHED noise-free" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|-A INPUT -p tcp --dport 80 -m limit --limit 50/sec -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -m limit --limit 5/min -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -m limit --limit 1000/sec -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT
    #|-A INPUT -p tcp --dport 3306 -m set --match-set allow_db src -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Exempt:
  // - line 3: pure ESTABLISHED,RELATED return traffic
  // - line 4: non-sensitive port 80
  // - line 5: private source subnet 10.0.0.0/8
  // Flagged with FW008 (Info):
  // - line 6: 22/SSH gated by unmodeled `limit`
  // - line 7: 22/SSH gated by `conntrack` with NEW state
  // - line 8: 3306/MySQL gated by unmodeled runtime ipset `set`
  assert_eq(diags.length(), 3)
  assert_eq(diags[0].code, "FW008")
  assert_eq(diags[0].severity, Info)
  assert_eq(diags[0].line, 6)
  assert_true(diags[0].message.contains("22/SSH"))
  assert_true(diags[0].message.contains("limit"))
  assert_true(diags[0].message.contains("--limit"))
  assert_eq(diags[1].code, "FW008")
  assert_eq(diags[1].severity, Info)
  assert_eq(diags[1].line, 7)
  assert_true(diags[1].message.contains("22/SSH"))
  assert_true(diags[1].message.contains("conntrack"))
  assert_true(diags[1].message.contains("--ctstate"))
  assert_eq(diags[2].code, "FW008")
  assert_eq(diags[2].severity, Info)
  assert_eq(diags[2].line, 8)
  assert_true(diags[2].message.contains("3306/MySQL"))
  assert_true(diags[2].message.contains("set"))
  assert_true(diags[2].message.contains("--match-set"))
}

///|
test "analyzer handles discrete multiport sets without bounding-box or unknown-port false positives" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m multiport --dports 8000,8001 -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 20,25 -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 80,22,443 -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 80,3306,443 -m limit --limit 100/s -j ACCEPT
    #|-A INPUT -p tcp -m multiport --ports 8000,8001 -j ACCEPT
    #|-A INPUT -p tcp -m bpf --bytecode "4,48 0 0 9,21 0 1 6,6 0 0 1,6 0 0 0" -j ACCEPT
    #|-A INPUT -m conntrack --ctstate NEW -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Line 3 (`8000,8001`) & Line 4 (`20,25`, discrete NOT `[20..25]`): 0 diagnostics!
  // Line 5 (`80,22,443` without extra gate): FW007 listing ONLY `22/SSH`!
  // Line 6 (`80,3306,443` + `-m limit`): FW008 listing ONLY `3306/MySQL` + `limit`, `--limit`!
  // Line 7 (`--ports` matches src OR dst), Line 8 (`-m bpf`), Line 9 (`--ctstate NEW` without `--dport`):
  //   FW008 with unknown effective destination port scope (must NOT fabricate `22/SSH` or `3306/MySQL`)!
  assert_eq(diags.length(), 5)
  assert_eq(diags[0].code, "FW007")
  assert_eq(diags[0].severity, Warning)
  assert_eq(diags[0].line, 5)
  assert_true(diags[0].message.contains("22/SSH"))
  assert_false(diags[0].message.contains("3306/MySQL"))
  assert_eq(diags[1].code, "FW008")
  assert_eq(diags[1].severity, Info)
  assert_eq(diags[1].line, 6)
  assert_true(diags[1].message.contains("3306/MySQL"))
  assert_true(diags[1].message.contains("limit"))
  assert_true(diags[1].message.contains("--limit"))
  assert_false(diags[1].message.contains("22/SSH"))
  assert_eq(diags[2].code, "FW008")
  assert_eq(diags[2].line, 7)
  assert_true(
    diags[2].message.contains("unknown effective destination port scope"),
  )
  assert_true(diags[2].message.contains("--ports"))
  assert_false(diags[2].message.contains("22/SSH"))
  assert_eq(diags[3].code, "FW008")
  assert_eq(diags[3].line, 8)
  assert_true(
    diags[3].message.contains("unknown effective destination port scope"),
  )
  assert_true(diags[3].message.contains("bpf"))
  assert_true(diags[3].message.contains("--bytecode"))
  assert_false(diags[3].message.contains("22/SSH"))
  assert_eq(diags[4].code, "FW008")
  assert_eq(diags[4].line, 9)
  assert_true(
    diags[4].message.contains("unknown effective destination port scope"),
  )
  assert_true(diags[4].message.contains("conntrack"))
  assert_true(diags[4].message.contains("--ctstate"))
  assert_false(diags[4].message.contains("22/SSH"))
}

///|
test "analyzer detects multiport shadowing, redundancy, and partial overlap (P2 #5)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 80:443 -j ACCEPT
    #|-A INPUT -s 10.0.0.0/8 -p tcp -m multiport --dports 80,443 -j DROP
    #|-A INPUT -s 192.168.0.0/16 -p tcp -m multiport --dports 8000,8080 -j ACCEPT
    #|-A INPUT -s 192.168.1.0/24 -p tcp --dport 8080 -j DROP
    #|-A INPUT -s 192.168.0.0/16 -p tcp -m multiport --dports 8080,9000 -j DROP
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Line 4 (`{80, 443}` DROP) shadowed by Line 3 (`80:443` ACCEPT) => FW001
  // Line 6 (`8080` DROP) shadowed by Line 5 (`{8000, 8080}` ACCEPT) => FW001
  // Line 7 (`{8080, 9000}` DROP) partially overlaps Line 5 (`{8000, 8080}` ACCEPT) => FW003
  assert_eq(diags.length(), 3)
  assert_eq(diags[0].code, "FW001")
  assert_eq(diags[0].line, 4)
  assert_eq(diags[0].related_line, Some(3))
  assert_eq(diags[1].code, "FW001")
  assert_eq(diags[1].line, 6)
  assert_eq(diags[1].related_line, Some(5))
  assert_eq(diags[2].code, "FW003")
  assert_eq(diags[2].line, 7)
  assert_eq(diags[2].related_line, Some(5))
}

///|
test "analyzer FW008 condition listing is order-independent and keeps state source alongside modules" {
  let src_a =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m tcp --dport 22 --tcp-flags SYN,ACK SYN --syn -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -m limit --limit 100/s --state NEW -j ACCEPT
    #|COMMIT
  let src_b =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m tcp --dport 22 --syn --tcp-flags SYN,ACK SYN -j ACCEPT
    #|-A INPUT -p tcp --dport 22 --state NEW -m limit --limit 100/s -j ACCEPT
    #|COMMIT
  let diags_a = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(src_a).policy,
  )
  let diags_b = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(src_b).policy,
  )
  assert_eq(diags_a.length(), 2)
  assert_eq(diags_b.length(), 2)
  assert_eq(diags_a[0].message, diags_b[0].message)
  assert_eq(diags_a[1].message, diags_b[1].message)
  assert_true(diags_a[0].message.contains("[--syn, --tcp-flags]"))
  assert_true(diags_a[1].message.contains("[limit, --limit, --state]"))
}

///|
test "analyzer suppresses FW007 for ports already blocked by earlier rules (P1 #1)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 22 -j DROP
    #|-A INPUT -p tcp --dport 20:25 -j ACCEPT
    #|-A INPUT -p tcp -m multiport --dports 22,80 -j ACCEPT
    #|-A INPUT -p tcp --dport 3389 -j DROP
    #|-A INPUT -p udp --dport 3389 -j DROP
    #|-A INPUT -p tcp --dport 3306 -j DROP
    #|-A INPUT -p tcp --dport 3300:3400 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Line 4 (`20:25` ACCEPT) & Line 5 (`22,80` ACCEPT): port 22 was already dropped on Line 3 => NO FW007!
  // Line 9 (`3300:3400` ACCEPT): both 3306/TCP (line 8) and 3389/TCP (line 6) are already blocked => NO FW007!
  assert_eq(diags.length(), 0)
  // Partial source block (`10.0.0.0/8` DROP 22) does NOT protect the rest of `0.0.0.0/0` => FW007 still fires!
  let src_partial =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j DROP
    #|-A INPUT -p tcp --dport 20:25 -j ACCEPT
    #|COMMIT
  let diags_partial = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(src_partial).policy,
  )
  assert_eq(diags_partial.length(), 1)
  assert_eq(diags_partial[0].code, "FW007")
  assert_true(diags_partial[0].message.contains("22/SSH"))
}

///|
test "analyzer shares inbound reachability so orphan and OUTPUT-only chains do not report FW007 (P1 #2)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|:OUT_HELPER - [0:0]
    #|:ORPHAN_CHAIN - [0:0]
    #|:IN_HELPER - [0:0]
    #|-A OUTPUT -j OUT_HELPER
    #|-A OUT_HELPER -p tcp --dport 22 -j ACCEPT
    #|-A ORPHAN_CHAIN -p tcp --dport 3306 -j ACCEPT
    #|-A INPUT -g IN_HELPER
    #|-A IN_HELPER -p tcp --dport 6379 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // OUT_HELPER (only reachable from OUTPUT) and ORPHAN_CHAIN (unreachable) MUST NOT trigger FW007!
  // IN_HELPER (reachable from INPUT via -g) MUST trigger FW007 for 6379/Redis!
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW007")
  assert_eq(diags[0].chain, "IN_HELPER")
  assert_eq(diags[0].line, 11)
  assert_true(diags[0].message.contains("6379/Redis"))
}

///|
test "analyzer catches shadowing after RETURN and GOTO, while counter-only rules stay non-terminating (P2 #6, P1 #4)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:CUSTOM_RET - [0:0]
    #|:CUSTOM_GOTO - [0:0]
    #|-A INPUT -p tcp --dport 80
    #|-A INPUT -p tcp --dport 80 -j ACCEPT
    #|-A INPUT -j CUSTOM_RET
    #|-A INPUT -s 10.0.0.0/8 -g CUSTOM_GOTO
    #|-A INPUT -s 10.1.0.0/16 -j DROP
    #|-A CUSTOM_RET -j RETURN
    #|-A CUSTOM_RET -p tcp --dport 22 -j ACCEPT
    #|-A CUSTOM_GOTO -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Line 5 is counter-only (Count) => does NOT shadow Line 6!
  // Line 9 (`10.1.0.0/16` DROP) is shadowed by Line 8 (`10.0.0.0/8` GOTO CUSTOM_GOTO) => FW001!
  // Line 11 (`22/SSH` ACCEPT in CUSTOM_RET) is shadowed by Line 10 (`RETURN`) => FW001 (and NO FW007)!
  // Line 12 (`CUSTOM_GOTO` ACCEPT all) is ONLY reachable from private `-s 10.0.0.0/8` => NO false FW007!
  assert_eq(diags.length(), 2)
  assert_eq(diags[0].code, "FW001")
  assert_eq(diags[0].line, 9)
  assert_eq(diags[0].related_line, Some(8))
  assert_eq(diags[1].code, "FW001")
  assert_eq(diags[1].line, 11)
  assert_eq(diags[1].related_line, Some(10))
}

///|
test "analyzer never shadows downstream rules from a lex-corrupted rule line (P1 #3)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -j ACCEPT "unclosed quote
    #|-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j DROP
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 1)
  assert_eq(parsed.diagnostics[0].code, "PARSE001")
  // Corrupted line 3 was dropped fail-closed, so line 4 must NOT get a false FW001 shadowing error!
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW008")
  assert_eq(diags[0].severity, Info)
  assert_true(diags[0].message.contains("incomplete"))
}

///|
test "analyzer propagates caller Jump/Goto constraints into custom chains (P1 #3)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:ADMIN_IN - [0:0]
    #|:WEB_IN - [0:0]
    #|:LO_IN - [0:0]
    #|:BLOCKED_SSH_IN - [0:0]
    #|:REAL_SSH_IN - [0:0]
    #|:LIMIT_IN - [0:0]
    #|-A INPUT -s 10.0.0.0/8 -j ADMIN_IN
    #|-A INPUT -p tcp --dport 80 -j WEB_IN
    #|-A INPUT -i lo -j LO_IN
    #|-A INPUT -p tcp --dport 22:80 -j REAL_SSH_IN
    #|-A INPUT -m limit --limit 50/s -j LIMIT_IN
    #|-A INPUT -p tcp --dport 22 -j DROP
    #|-A INPUT -p tcp --dport 20:25 -j BLOCKED_SSH_IN
    #|-A ADMIN_IN -p tcp --dport 22 -j ACCEPT
    #|-A WEB_IN -j ACCEPT
    #|-A LO_IN -j ACCEPT
    #|-A BLOCKED_SSH_IN -j ACCEPT
    #|-A REAL_SSH_IN -j ACCEPT
    #|-A LIMIT_IN -p tcp --dport 3306 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let diags = @moon_fwcheck.analyze_rules(parsed.policy)
  // Expect ONLY 2 exposure diagnostics:
  // - REAL_SSH_IN line 20: FW007 listing ONLY `22/SSH` (narrowed by caller's `22:80`, NOT 3306/6379!)
  // - LIMIT_IN line 21: FW008 listing `3306/MySQL` gated by caller's `[limit, --limit]`!
  // Zero false positives on ADMIN_IN (10.0.0.0/8), WEB_IN (dport 80), LO_IN (-i lo),
  // and BLOCKED_SSH_IN (port 22 dropped before jump in INPUT)!
  assert_eq(diags.length(), 2)
  assert_eq(diags[0].code, "FW007")
  assert_eq(diags[0].chain, "REAL_SSH_IN")
  assert_eq(diags[0].line, 20)
  assert_true(diags[0].message.contains("22/SSH"))
  assert_false(diags[0].message.contains("3306/MySQL"))
  assert_eq(diags[1].code, "FW008")
  assert_eq(diags[1].severity, Info)
  assert_eq(diags[1].chain, "LIMIT_IN")
  assert_eq(diags[1].line, 21)
  assert_true(diags[1].message.contains("3306/MySQL"))
  assert_true(diags[1].message.contains("limit"))
  assert_true(diags[1].message.contains("--limit"))
}

///|
test "analyzer skips shadowed dead jumps and keeps standalone analyze_chain_rules consistent (P1 #3, P2 #4)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|:DEAD_JUMP - [0:0]
    #|-A INPUT -j DROP
    #|-A INPUT -j DEAD_JUMP
    #|-A DEAD_JUMP -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(src)
  assert_eq(parsed.diagnostics.length(), 0)
  let table = parsed.policy.find_table("filter").unwrap()
  let diags = @moon_fwcheck.analyze_table_rules(table)
  // Only FW001 for shadowed `-j DEAD_JUMP` on line 6; DEAD_JUMP itself gets NO FW007!
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW001")
  assert_eq(diags[0].line, 6)
  // Standalone analyze_chain_rules agrees on DEAD_JUMP (0 exposure), INPUT (FW001), OUTPUT (0 exposure)
  assert_eq(
    @moon_fwcheck.analyze_chain_rules(
      "filter",
      table.find_chain("DEAD_JUMP").unwrap(),
    ).length(),
    0,
  )
  assert_eq(
    @moon_fwcheck.analyze_chain_rules(
      "filter",
      table.find_chain("OUTPUT").unwrap(),
    ).length(),
    0,
  )
  assert_eq(
    @moon_fwcheck.analyze_chain_rules(
      "filter",
      table.find_chain("INPUT").unwrap(),
    ),
    diags,
  )
}

///|
test "analyzer audits default ACCEPT inbound chains and stays silent when catch-all DROP exists (P2 #5)" {
  // 1. Empty IPv4 :INPUT ACCEPT [0:0] exposes all 7 sensitive ports
  let empty_v4 =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:FORWARD DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|COMMIT
  let d_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(empty_v4).policy,
  )
  assert_eq(d_v4.length(), 1)
  assert_eq(d_v4[0].code, "FW007")
  assert_eq(d_v4[0].chain, "INPUT")
  assert_eq(d_v4[0].line, 2)
  assert_true(d_v4[0].message.contains("default chain policy ACCEPT"))
  assert_true(d_v4[0].message.contains("0.0.0.0/0"))
  assert_true(d_v4[0].message.contains("22/SSH"))
  // 2. Empty IPv6 :INPUT ACCEPT [0:0] reports ::/0
  let empty_v6 =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|COMMIT
  let d_v6 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v6(empty_v6).policy,
  )
  assert_eq(d_v6.length(), 1)
  assert_eq(d_v6[0].code, "FW007")
  assert_true(d_v6[0].message.contains("::/0"))
  // 3. :INPUT ACCEPT [0:0] with explicit port 22 DROP still exposes remaining 6 ports (not 22/SSH)
  let partial_v4 =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 22 -j DROP
    #|COMMIT
  let d_partial = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(partial_v4).policy,
  )
  assert_eq(d_partial.length(), 1)
  assert_eq(d_partial[0].code, "FW007")
  assert_false(d_partial[0].message.contains("22/SSH"))
  assert_true(d_partial[0].message.contains("3306/MySQL"))
  // 4. :INPUT ACCEPT [0:0] with catch-all `-A INPUT -j DROP` has 0 diagnostics
  let guarded_v4 =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 80 -j ACCEPT
    #|-A INPUT -j DROP
    #|COMMIT
  let d_guarded = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(guarded_v4).policy,
  )
  assert_eq(d_guarded.length(), 0)
  // 5. Empty IPv4 & IPv6 chains produce identical diagnostics via standalone analyze_chain_rules (P1 #4)
  let t_v4 = @moon_fwcheck.parse_iptables_v4(empty_v4).policy
    .find_table("filter")
    .unwrap()
  assert_eq(
    @moon_fwcheck.analyze_chain_rules(
      "filter",
      t_v4.find_chain("INPUT").unwrap(),
    ),
    d_v4,
  )
  let t_v6 = @moon_fwcheck.parse_iptables_v6(empty_v6).policy
    .find_table("filter")
    .unwrap()
  assert_eq(
    @moon_fwcheck.analyze_chain_rules(
      "filter",
      t_v6.find_chain("INPUT").unwrap(),
    ),
    d_v6,
  )
}

///|
test "analyzer default ACCEPT audit handles RETURN and GOTO chains accurately (P0-1)" {
  // 1. Built-in INPUT ACCEPT + `-p tcp --dport 22 -j RETURN` before `-j DROP`:
  //    RETURN immediately invokes default ACCEPT => 22/SSH IS exposed (FW007), other 6 ports dropped!
  let ret_accept =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_ret_acc = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(ret_accept).policy,
  )
  assert_eq(d_ret_acc.length(), 1)
  assert_eq(d_ret_acc[0].code, "FW007")
  assert_eq(d_ret_acc[0].line, 2)
  assert_true(d_ret_acc[0].message.contains("22/SSH"))
  assert_false(d_ret_acc[0].message.contains("3306/MySQL"))
  // 2. Built-in INPUT DROP + `-p tcp --dport 22 -j RETURN`: default policy is DROP => 0 diagnostics!
  let ret_drop =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 22 -j RETURN
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(ret_drop).policy,
    ).length(),
    0,
  )
  // 3. Built-in INPUT ACCEPT + GOTO paths:
  //    - port 22 -> DENY_SUB (`-j DROP`) => provably prevented (NO warning!)
  //    - port 3306 -> RET_SUB (`-j RETURN`) => reaches default ACCEPT => FW007 (3306/MySQL)!
  //    - port 6379 -> COND_SUB (`-m limit ... -j DROP`, falls off end) => FW008 Info review (6379/Redis)!
  let goto_cases =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:DENY_SUB - [0:0]
    #|:RET_SUB - [0:0]
    #|:COND_SUB - [0:0]
    #|-A INPUT -p tcp --dport 22 -g DENY_SUB
    #|-A INPUT -p tcp --dport 3306 -g RET_SUB
    #|-A INPUT -p tcp --dport 6379 -g COND_SUB
    #|-A INPUT -j DROP
    #|-A DENY_SUB -j DROP
    #|-A RET_SUB -j RETURN
    #|-A COND_SUB -m limit --limit 5/s -j DROP
    #|COMMIT
  let d_goto = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(goto_cases).policy,
  )
  assert_eq(d_goto.length(), 2)
  assert_eq(d_goto[0].code, "FW007")
  assert_true(d_goto[0].message.contains("3306/MySQL"))
  assert_false(d_goto[0].message.contains("22/SSH"))
  assert_false(d_goto[0].message.contains("6379/Redis"))
  assert_eq(d_goto[1].code, "FW008")
  assert_eq(d_goto[1].severity, Info)
  assert_true(d_goto[1].message.contains("6379/Redis"))
  assert_true(d_goto[1].message.contains("COND_SUB"))
}

///|
test "analyzer reports inbound path context truncation without false alarms on equivalent paths (P1 #1)" {
  // 1. 40 genuinely distinct non-subsumed caller contexts -> hits budget (32) and emits FW008 truncation notice!
  let sb_fan = StringBuilder::StringBuilder()
  sb_fan.write_string("*filter\n:INPUT DROP [0:0]\n:FAN_TARGET - [0:0]\n")
  for p in 8001..<=8040 {
    sb_fan.write_string("-A INPUT -p tcp --dport \{p} -j FAN_TARGET\n")
  }
  sb_fan.write_string("-A FAN_TARGET -j ACCEPT\nCOMMIT\n")
  let d_fan = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(sb_fan.to_string()).policy,
  )
  assert_eq(d_fan.length(), 1)
  assert_eq(d_fan[0].code, "FW008")
  assert_eq(d_fan[0].severity, Info)
  assert_eq(d_fan[0].chain, "FAN_TARGET")
  assert_true(d_fan[0].message.contains("context budget"))
  assert_true(d_fan[0].message.contains("truncated"))
  // 2. 40 duplicate/subsumed jumps to the same target -> deduplicated/subsumed, NO truncation notice!
  let sb_dup = StringBuilder::StringBuilder()
  sb_dup.write_string("*filter\n:INPUT DROP [0:0]\n:DUP_TARGET - [0:0]\n")
  for _ in 0..<40 {
    sb_dup.write_string("-A INPUT -p tcp --dport 8080 -j DUP_TARGET\n")
  }
  sb_dup.write_string("-A DUP_TARGET -j ACCEPT\nCOMMIT\n")
  let d_dup = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(sb_dup.to_string()).policy,
  )
  assert_eq(d_dup.length(), 0)
}

///|
test "analyzer preserves both confirmed FW007 and distinct gated/unknown FW008 on merged paths (P1 #2)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SHARED - [0:0]
    #|-A INPUT -p tcp --dport 22 -j SHARED
    #|-A INPUT -p tcp --dport 22 -m limit --limit 50/s -j SHARED
    #|-A INPUT -p tcp --dport 3306 -m set --match-set db_peers src -j SHARED
    #|-A INPUT -p tcp -m bpf --bytecode "4,48 0 0 9,21 0 1 6,6 0 0 1,6 0 0 0" -j SHARED
    #|-A SHARED -j ACCEPT
    #|COMMIT
  let diags = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(src).policy,
  )
  // Expect 3 diagnostics on SHARED line 8:
  // 1. FW007 for confirmed `22/SSH` (and gated `22/SSH` is deduplicated against it!)
  // 2. FW008 for distinct gated `3306/MySQL` with `[set, --match-set]` (NOT swallowed by FW007!)
  // 3. FW008 for unknown destination port scope via `[bpf, --bytecode]` (NOT swallowed by FW007!)
  assert_eq(diags.length(), 3)
  assert_eq(diags[0].code, "FW007")
  assert_eq(diags[0].line, 8)
  assert_true(diags[0].message.contains("22/SSH"))
  assert_false(diags[0].message.contains("3306/MySQL"))
  assert_eq(diags[1].code, "FW008")
  assert_eq(diags[1].line, 8)
  assert_true(diags[1].message.contains("3306/MySQL"))
  assert_true(diags[1].message.contains("set"))
  assert_false(diags[1].message.contains("22/SSH"))
  assert_false(diags[1].message.contains("limit"))
  assert_eq(diags[2].code, "FW008")
  assert_eq(diags[2].line, 8)
  assert_true(
    diags[2].message.contains("unknown effective destination port scope"),
  )
  assert_true(diags[2].message.contains("bpf"))
}

///|
test "analyzer audits complement ports of negated ! --dport and ! --dports on IPv4 & IPv6 (P1 #3)" {
  let src_excl =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m multiport ! --dports 22,3306 -j ACCEPT
    #|COMMIT
  let d_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(src_excl).policy,
  )
  assert_eq(d_v4.length(), 1)
  assert_eq(d_v4[0].code, "FW007")
  assert_true(d_v4[0].message.contains("0.0.0.0/0"))
  assert_false(d_v4[0].message.contains("22/SSH"))
  assert_false(d_v4[0].message.contains("3306/MySQL"))
  assert_true(d_v4[0].message.contains("6379/Redis"))
  assert_true(d_v4[0].message.contains("2375/Docker"))
  let d_v6 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v6(src_excl).policy,
  )
  assert_eq(d_v6.length(), 1)
  assert_eq(d_v6[0].code, "FW007")
  assert_true(d_v6[0].message.contains("::/0"))
  assert_false(d_v6[0].message.contains("22/SSH"))
  assert_false(d_v6[0].message.contains("3306/MySQL"))
  assert_true(d_v6[0].message.contains("6379/Redis"))
  // Excluding ALL 7 sensitive ports yields 0 FW007 warnings on both IPv4 & IPv6
  let src_all_excl =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp -m multiport ! --dports 22,2375,3306,3389,5432,6379,27017 -j ACCEPT
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(src_all_excl).policy,
    ).length(),
    0,
  )
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v6(src_all_excl).policy,
    ).length(),
    0,
  )
}

///|
test "analyzer default ACCEPT audits non-exact, negated, and partitioned entry-chain exits (P0-1)" {
  // 1. Opaque interface early RETURN before catch-all DROP => FW008 with related_line/span on line 3
  let iface_ret =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -i eth0 -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_iface = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(iface_ret).policy,
  )
  assert_eq(d_iface.length(), 1)
  assert_eq(d_iface[0].code, "FW008")
  assert_eq(d_iface[0].severity, Info)
  assert_eq(d_iface[0].related_line, Some(3))
  assert_true(d_iface[0].related_span is Some(_))
  assert_true(d_iface[0].message.contains("22/SSH"))
  assert_false(d_iface[0].message.contains("3306/MySQL"))
  // 2. Opaque unmodeled module early RETURN before catch-all DROP => FW008 with related_line 3
  let limit_ret =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -m limit --limit 5/s -p tcp --dport 3306 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_limit = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(limit_ret).policy,
  )
  assert_eq(d_limit.length(), 1)
  assert_eq(d_limit[0].code, "FW008")
  assert_eq(d_limit[0].related_line, Some(3))
  assert_true(d_limit[0].message.contains("3306/MySQL"))
  // 3. Modeled negated `! --dport 22 -j RETURN` before `-j DROP`:
  //    port 22 skips RETURN and hits DROP; all other TCP sensitive ports hit RETURN => FW007!
  let neg_ret =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp ! --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_neg = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(neg_ret).policy,
  )
  assert_eq(d_neg.length(), 1)
  assert_eq(d_neg[0].code, "FW007")
  assert_false(d_neg[0].message.contains("22/SSH"))
  assert_true(d_neg[0].message.contains("3306/MySQL"))
  assert_true(d_neg[0].message.contains("3389/RDP (tcp)"))
  // 4. Non-sensitive opaque early RETURN before `-j DROP` => 0 diagnostics
  let safe_ret =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -i eth0 -p tcp --dport 80 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(safe_ret).policy,
    ).length(),
    0,
  )
  // 5. Exact modeled predicate partitions covering entire address space => provably 0 diagnostics
  let split_dst =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -d 203.0.113.0/24 -j DROP
    #|-A INPUT ! -d 203.0.113.0/24 -j DROP
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(split_dst).policy,
    ).length(),
    0,
  )
  let split_src =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s 0.0.0.0/1 -j DROP
    #|-A INPUT -s 128.0.0.0/1 -j DROP
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(split_src).policy,
    ).length(),
    0,
  )
  // 6. Loopback + ESTABLISHED,RELATED rules without catch-all DROP still report confirmed FW007;
  //    narrow `-s 10.0.0.0/8 -j RETURN` before DROP stays silent; `! -s 10.0.0.0/8 -j RETURN` reports FW007.
  let open_with_lo_est =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -i lo -j ACCEPT
    #|-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    #|COMMIT
  let d_open = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(open_with_lo_est).policy,
  )
  assert_eq(d_open.length(), 1)
  assert_eq(d_open[0].code, "FW007")
  assert_true(d_open[0].message.contains("22/SSH"))
  let lan_ret =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s 10.0.0.0/8 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(@moon_fwcheck.parse_iptables_v4(lan_ret).policy).length(),
    0,
  )
  let non_lan_ret =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT ! -s 10.0.0.0/8 -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_non_lan = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(non_lan_ret).policy,
  )
  assert_eq(d_non_lan.length(), 1)
  assert_eq(d_non_lan[0].code, "FW007")
  assert_true(d_non_lan[0].message.contains("22/SSH"))
}

///|
test "analyzer default ACCEPT evaluates entry and nested JUMP/GOTO subchains uniformly (P1-1)" {
  // 1. Entry chain calling a JUMP subchain that terminates all traffic => 0 diagnostics
  let entry_jump_drop =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:ALWAYS_DROP - [0:0]
    #|-A INPUT -j ALWAYS_DROP
    #|-A ALWAYS_DROP -j DROP
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(entry_jump_drop).policy,
    ).length(),
    0,
  )
  // 2. Entry chain JUMP returning + fallback DROP => 0 diagnostics (even when subchain has opaque DROP)
  let entry_jump_cond_then_drop =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:COND_J - [0:0]
    #|-A INPUT -j COND_J
    #|-A INPUT -j DROP
    #|-A COND_J -m limit --limit 5/s -j DROP
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(entry_jump_cond_then_drop).policy,
    ).length(),
    0,
  )
  // 3. Nested GOTO subchains combining JUMP vs GOTO against Terminated / ReturnsToCaller / Uncertain / Cycle:
  //    - 22/SSH -> OUTER_J_DROP (`-j INNER_DROP`) => Terminated (no alert!)
  //    - 3306/MySQL -> OUTER_J_RET_DROP (`-j INNER_RET`, then `-j DROP`) => continues after JUMP => Terminated (no alert!)
  //    - 5432/PostgreSQL -> OUTER_G_RET_DROP (`-g INNER_RET`, then `-j DROP`) => exits OUTER on GOTO => FW007!
  //    - 6379/Redis -> OUTER_J_COND (`-j INNER_COND` with `-m limit -j DROP`, no fallback DROP) => FW008!
  //    - 27017/MongoDB -> OUTER_LOOP_A (`-j OUTER_LOOP_B` -> `-j OUTER_LOOP_A`) => cycle => FW008!
  let nested =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:INNER_DROP - [0:0]
    #|:INNER_RET - [0:0]
    #|:INNER_COND - [0:0]
    #|:OUTER_J_DROP - [0:0]
    #|:OUTER_J_RET_DROP - [0:0]
    #|:OUTER_G_RET_DROP - [0:0]
    #|:OUTER_J_COND - [0:0]
    #|:OUTER_LOOP_A - [0:0]
    #|:OUTER_LOOP_B - [0:0]
    #|-A INPUT -p tcp --dport 22 -g OUTER_J_DROP
    #|-A INPUT -p tcp --dport 3306 -g OUTER_J_RET_DROP
    #|-A INPUT -p tcp --dport 5432 -g OUTER_G_RET_DROP
    #|-A INPUT -p tcp --dport 6379 -g OUTER_J_COND
    #|-A INPUT -p tcp --dport 27017 -g OUTER_LOOP_A
    #|-A INPUT -j DROP
    #|-A INNER_DROP -j DROP
    #|-A INNER_RET -j RETURN
    #|-A INNER_COND -m limit --limit 5/s -j DROP
    #|-A OUTER_J_DROP -j INNER_DROP
    #|-A OUTER_J_RET_DROP -j INNER_RET
    #|-A OUTER_J_RET_DROP -j DROP
    #|-A OUTER_G_RET_DROP -g INNER_RET
    #|-A OUTER_G_RET_DROP -j DROP
    #|-A OUTER_J_COND -j INNER_COND
    #|-A OUTER_LOOP_A -j OUTER_LOOP_B
    #|-A OUTER_LOOP_B -j OUTER_LOOP_A
    #|COMMIT
  let d_nested = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(nested).policy,
  )
  // Expect:
  // - FW001 on OUTER_G_RET_DROP `-j DROP` (shadowed by `-g INNER_RET`)
  // - FW007 on INPUT default ACCEPT for ONLY `5432/PostgreSQL`
  // - FW008 on INPUT default ACCEPT for `6379/Redis` & `27017/MongoDB` (NOT 22/SSH or 3306/MySQL!)
  let mut fw007_count = 0
  let mut fw008_count = 0
  for d in d_nested {
    if d.code == "FW007" {
      fw007_count += 1
      assert_true(d.message.contains("5432/PostgreSQL"))
      assert_false(d.message.contains("22/SSH"))
      assert_false(d.message.contains("3306/MySQL"))
      assert_false(d.message.contains("6379/Redis"))
      assert_false(d.message.contains("27017/MongoDB"))
    } else if d.code == "FW008" {
      fw008_count += 1
      assert_true(d.message.contains("6379/Redis"))
      assert_true(d.message.contains("27017/MongoDB"))
      assert_true(d.message.contains("INNER_COND"))
      assert_true(d.message.contains("OUTER_LOOP_A"))
      assert_false(d.message.contains("22/SSH"))
      assert_false(d.message.contains("3306/MySQL"))
      assert_false(d.message.contains("5432/PostgreSQL"))
    }
  }
  assert_eq(fw007_count, 1)
  assert_eq(fw008_count, 1)
  // 4. Standalone analyze_chain_rules with unresolved GOTO target degrades conservatively to FW008
  let t_nested = @moon_fwcheck.parse_iptables_v4(nested).policy
    .find_table("filter")
    .unwrap()
  let d_standalone = @moon_fwcheck.analyze_chain_rules(
    "filter",
    t_nested.find_chain("INPUT").unwrap(),
  )
  assert_eq(d_standalone.length(), 1)
  assert_eq(d_standalone[0].code, "FW008")
  assert_true(d_standalone[0].message.contains("22/SSH"))
  assert_true(d_standalone[0].message.contains("OUTER_J_DROP"))
}

///|
test "analyzer computes exact negated ! -d IPv4 and IPv6 interval difference on direct and call paths (P1-2)" {
  // 1. IPv4 (RFC 5737): complete exclusion, superset exclusion, partial trim, interior hole split, disjoint
  let v4_src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:V4_EXACT_EXCL - [0:0]
    #|:V4_SUPER_EXCL - [0:0]
    #|:V4_TRIM_MID - [0:0]
    #|:V4_TRIM_LEAF - [0:0]
    #|:V4_HOLE_MID - [0:0]
    #|:V4_HOLE_LEAF - [0:0]
    #|:V4_DISJ - [0:0]
    #|-A INPUT -d 203.0.113.0/24 -j V4_EXACT_EXCL
    #|-A INPUT -d 203.0.113.0/24 -j V4_SUPER_EXCL
    #|-A INPUT -d 203.0.113.0/24 -j V4_TRIM_MID
    #|-A INPUT -d 203.0.113.0/24 -j V4_HOLE_MID
    #|-A INPUT -d 203.0.113.0/24 -j V4_DISJ
    #|-A INPUT -p tcp --dport 22 -j DROP
    #|-A INPUT ! -d 198.51.100.0/24 -p tcp --dport 22 -j ACCEPT
    #|-A V4_EXACT_EXCL ! -d 203.0.113.0/24 -p tcp --dport 22 -j ACCEPT
    #|-A V4_SUPER_EXCL ! -d 203.0.0.0/16 -p tcp --dport 22 -j ACCEPT
    #|-A V4_TRIM_MID ! -d 203.0.113.0/25 -j V4_TRIM_LEAF
    #|-A V4_TRIM_LEAF -d 203.0.113.0/25 -p tcp --dport 22 -j ACCEPT
    #|-A V4_TRIM_LEAF -d 203.0.113.128/25 -p tcp --dport 2375 -j ACCEPT
    #|-A V4_HOLE_MID ! -d 203.0.113.64/26 -j V4_HOLE_LEAF
    #|-A V4_HOLE_LEAF -d 203.0.113.64/26 -p tcp --dport 22 -j ACCEPT
    #|-A V4_HOLE_LEAF -d 203.0.113.0/26 -p tcp --dport 3306 -j ACCEPT
    #|-A V4_HOLE_LEAF -d 203.0.113.128/25 -p tcp --dport 6379 -j ACCEPT
    #|-A V4_DISJ ! -d 198.51.100.0/24 -p tcp --dport 5432 -j ACCEPT
    #|COMMIT
  let d_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(v4_src).policy,
  )
  // Expect ONLY 4 FW007 alerts (zero on V4_EXACT_EXCL, V4_SUPER_EXCL, occluded INPUT ! -d,
  // excluded half of V4_TRIM_LEAF, and excluded hole of V4_HOLE_LEAF!):
  // - V4_TRIM_LEAF: 2375/Docker
  // - V4_HOLE_LEAF: 3306/MySQL (left split) and 6379/Redis (right split)
  // - V4_DISJ: 5432/PostgreSQL
  assert_eq(d_v4.length(), 4)
  assert_eq(d_v4[0].chain, "V4_TRIM_LEAF")
  assert_true(d_v4[0].message.contains("2375/Docker"))
  assert_eq(d_v4[1].chain, "V4_HOLE_LEAF")
  assert_true(d_v4[1].message.contains("3306/MySQL"))
  assert_eq(d_v4[2].chain, "V4_HOLE_LEAF")
  assert_true(d_v4[2].message.contains("6379/Redis"))
  assert_eq(d_v4[3].chain, "V4_DISJ")
  assert_true(d_v4[3].message.contains("5432/PostgreSQL"))
  // 2. IPv6 (RFC 3849): complete exclusion, interior hole split, disjoint exclusion
  let v6_src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:V6_EXCL - [0:0]
    #|:V6_HOLE_MID - [0:0]
    #|:V6_HOLE_LEAF - [0:0]
    #|:V6_DISJ - [0:0]
    #|-A INPUT -d 2001:db8:1::/48 -j V6_EXCL
    #|-A INPUT -d 2001:db8::/32 -j V6_HOLE_MID
    #|-A INPUT -d 2001:db8:1::/48 -j V6_DISJ
    #|-A V6_EXCL ! -d 2001:db8::/32 -p tcp --dport 22 -j ACCEPT
    #|-A V6_HOLE_MID ! -d 2001:db8:1::/48 -j V6_HOLE_LEAF
    #|-A V6_HOLE_LEAF -d 2001:db8:1::/48 -p tcp --dport 22 -j ACCEPT
    #|-A V6_HOLE_LEAF -d 2001:db8:2::/48 -p tcp --dport 3306 -j ACCEPT
    #|-A V6_DISJ ! -d 2001:db8:2::/48 -p tcp --dport 6379 -j ACCEPT
    #|COMMIT
  let d_v6 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v6(v6_src).policy,
  )
  assert_eq(d_v6.length(), 2)
  assert_eq(d_v6[0].chain, "V6_HOLE_LEAF")
  assert_true(d_v6[0].message.contains("::/0"))
  assert_true(d_v6[0].message.contains("3306/MySQL"))
  assert_eq(d_v6[1].chain, "V6_DISJ")
  assert_true(d_v6[1].message.contains("::/0"))
  assert_true(d_v6[1].message.contains("6379/Redis"))
}

///|
test "analyzer deduplicates confirmed FW007 and gated FW008 strictly per (port, proto) channel (P1-3)" {
  // 1. Dual-transport 3389/RDP: TCP confirmed + UDP gated => BOTH FW007 (tcp) and FW008 (udp) emitted!
  let dual_proto =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SHARED - [0:0]
    #|-A INPUT -p tcp --dport 3389 -j SHARED
    #|-A INPUT -p udp --dport 3389 -m limit --limit 10/s -j SHARED
    #|-A SHARED -j ACCEPT
    #|COMMIT
  let d_dual = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(dual_proto).policy,
  )
  assert_eq(d_dual.length(), 2)
  assert_eq(d_dual[0].code, "FW007")
  assert_true(d_dual[0].message.contains("3389/RDP (tcp)"))
  assert_eq(d_dual[1].code, "FW008")
  assert_true(d_dual[1].message.contains("3389/RDP (udp)"))
  assert_true(d_dual[1].message.contains("limit"))
  // 2. Same port + same protocol (TCP 3389 direct + TCP 3389 gated) => deduplicated to ONLY FW007!
  let same_proto =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SHARED - [0:0]
    #|-A INPUT -p tcp --dport 3389 -j SHARED
    #|-A INPUT -p tcp --dport 3389 -m limit --limit 10/s -j SHARED
    #|-A SHARED -j ACCEPT
    #|COMMIT
  let d_same = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(same_proto).policy,
  )
  assert_eq(d_same.length(), 1)
  assert_eq(d_same[0].code, "FW007")
  assert_true(d_same[0].message.contains("3389/RDP (tcp)"))
  // 3. All 7 TCP sensitive ports confirmed + unknown-scope UDP path => unknown-scope FW008 STILL emitted
  //    (because channel #8 `3389/RDP (udp)` is not yet confirmed!)
  let tcp_all_plus_udp_unknown =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SHARED - [0:0]
    #|-A INPUT -p tcp -j SHARED
    #|-A INPUT -p udp -m bpf --bytecode "4,48 0 0 9,21 0 1 17,6 0 0 1,6 0 0 0" -j SHARED
    #|-A SHARED -j ACCEPT
    #|COMMIT
  let d_unk = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(tcp_all_plus_udp_unknown).policy,
  )
  assert_eq(d_unk.length(), 2)
  assert_eq(d_unk[0].code, "FW007")
  assert_true(d_unk[0].message.contains("3389/RDP (tcp)"))
  assert_eq(d_unk[1].code, "FW008")
  assert_true(
    d_unk[1].message.contains("unknown effective destination port scope"),
  )
  assert_true(d_unk[1].message.contains("bpf"))
  // 4. Default ACCEPT audit also separates 3389/RDP TCP (confirmed FW007) vs UDP (conditional FW008)
  let def_dual =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 3389 -j RETURN
    #|-A INPUT -p udp --dport 3389 -i eth0 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_def_dual = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(def_dual).policy,
  )
  assert_eq(d_def_dual.length(), 2)
  assert_eq(d_def_dual[0].code, "FW007")
  assert_true(d_def_dual[0].message.contains("3389/RDP (tcp)"))
  assert_eq(d_def_dual[1].code, "FW008")
  assert_true(d_def_dual[1].message.contains("3389/RDP (udp)"))
}

///|
test "analyzer inbound context budget reclaims subsumed slots independent of arrival order (P2-1)" {
  // Order A: broad `-p tcp -j TARGET` arrives BEFORE 35 narrow TCP jumps + 1 distinct UDP 3389 jump
  let sb_broad_first = StringBuilder::StringBuilder()
  sb_broad_first.write_string("*filter\n:INPUT DROP [0:0]\n:TARGET - [0:0]\n")
  sb_broad_first.write_string("-A INPUT -p tcp -j TARGET\n")
  for p in 8001..<=8035 {
    sb_broad_first.write_string("-A INPUT -p tcp --dport \{p} -j TARGET\n")
  }
  sb_broad_first.write_string("-A INPUT -p udp --dport 3389 -j TARGET\n")
  sb_broad_first.write_string("-A TARGET -j ACCEPT\nCOMMIT\n")
  // Order B: 35 narrow TCP jumps + 1 distinct UDP 3389 jump arrive FIRST (filling budget + deferred),
  //          then broad `-p tcp -j TARGET` arrives LAST and reclaims all 32 narrow slots + replays UDP 3389!
  let sb_narrow_first = StringBuilder::StringBuilder()
  sb_narrow_first.write_string("*filter\n:INPUT DROP [0:0]\n:TARGET - [0:0]\n")
  for p in 8001..<=8035 {
    sb_narrow_first.write_string("-A INPUT -p tcp --dport \{p} -j TARGET\n")
  }
  sb_narrow_first.write_string("-A INPUT -p udp --dport 3389 -j TARGET\n")
  sb_narrow_first.write_string("-A INPUT -p tcp -j TARGET\n")
  sb_narrow_first.write_string("-A TARGET -j ACCEPT\nCOMMIT\n")
  let d_a = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(sb_broad_first.to_string()).policy,
  )
  let d_b = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(sb_narrow_first.to_string()).policy,
  )
  // Both orders produce ONLY 1 FW007 exposing ALL 8 channels (including both TCP & UDP 3389/RDP)
  // and ZERO truncation FW008!
  assert_eq(d_a.length(), 1)
  assert_eq(d_b.length(), 1)
  assert_eq(d_a[0].code, "FW007")
  assert_eq(d_b[0].code, "FW007")
  assert_eq(d_a[0].message, d_b[0].message)
  assert_true(d_b[0].message.contains("22/SSH"))
  assert_true(d_b[0].message.contains("3389/RDP"))
  assert_false(d_b[0].message.contains("3389/RDP (tcp)"))
  assert_false(d_b[0].message.contains("3389/RDP (udp)"))
}

///|
test "analyzer default ACCEPT combines ret_def and ret_may for FW008 without double-counting (P1-1)" {
  // 1. Complementary 1/4 (0.0.0.0/2 exact RETURN) + 1/4 (64.0.0.0/2 opaque RETURN) = 1/2 => FW008!
  let comp_v4 =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j RETURN
    #|-A INPUT -s 64.0.0.0/2 -i eth0 -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_comp_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(comp_v4).policy,
  )
  assert_eq(d_comp_v4.length(), 1)
  assert_eq(d_comp_v4[0].code, "FW008")
  assert_eq(d_comp_v4[0].severity, Info)
  assert_eq(d_comp_v4[0].related_line, Some(4))
  assert_true(d_comp_v4[0].message.contains("22/SSH"))
  assert_false(d_comp_v4[0].message.contains("3306/MySQL"))
  // 2. Overlapping 1/4 + 1/4 on the SAME 0.0.0.0/2 src_ip (split by dst_ip) => union is still 1/4 < 1/2 => 0 diagnostics!
  let overlap_v4 =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s 0.0.0.0/2 -d 203.0.113.0/24 -p tcp --dport 22 -j RETURN
    #|-A INPUT -s 0.0.0.0/2 -i eth0 -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(overlap_v4).policy,
    ).length(),
    0,
  )
  // 3. Confirmed ret_def already >= 1/2 (0.0.0.0/1) + extra opaque 128.0.0.0/2 => FW007 takes priority!
  let def_wins =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s 0.0.0.0/1 -p tcp --dport 22 -j RETURN
    #|-A INPUT -s 128.0.0.0/2 -i eth0 -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_def = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(def_wins).policy,
  )
  assert_eq(d_def.length(), 1)
  assert_eq(d_def[0].code, "FW007")
  assert_true(d_def[0].message.contains("22/SSH"))
  // 4. Complementary 1/4 + 1/4 on IPv6 (::/2 exact + 4000::/2 opaque = ::/1) => FW008!
  let comp_v6 =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s ::/2 -p tcp --dport 22 -j RETURN
    #|-A INPUT -s 4000::/2 -i eth0 -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_comp_v6 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v6(comp_v6).policy,
  )
  assert_eq(d_comp_v6.length(), 1)
  assert_eq(d_comp_v6[0].code, "FW008")
  assert_true(d_comp_v6[0].message.contains("::/0"))
  assert_true(d_comp_v6[0].message.contains("22/SSH"))
}

///|
test "analyzer classifies interface constraints consistently across direct ACCEPT, call edges, and default policy (P1-2)" {
  let src =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:VPN_IN - [0:0]
    #|:CONTRA_NEG - [0:0]
    #|:CONTRA_DIFF - [0:0]
    #|:WILD_OK - [0:0]
    #|-A INPUT -i wg0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT ! -i eth0 -p tcp --dport 3306 -j ACCEPT
    #|-A FORWARD -o docker0 -p tcp --dport 6379 -j ACCEPT
    #|-A INPUT -p tcp --dport 5432 -j ACCEPT
    #|-A INPUT -i wg0 -j VPN_IN
    #|-A INPUT -i eth0 -j CONTRA_NEG
    #|-A INPUT -i eth0 -j CONTRA_DIFF
    #|-A INPUT -i eth+ -j WILD_OK
    #|-A VPN_IN -p tcp --dport 2375 -j ACCEPT
    #|-A CONTRA_NEG ! -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A CONTRA_DIFF -i wg0 -p tcp --dport 22 -j ACCEPT
    #|-A WILD_OK -i eth0 -p tcp --dport 27017 -j ACCEPT
    #|COMMIT
  let diags = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(src).policy,
  )
  // Expect 6 diagnostics (zero on CONTRA_NEG and CONTRA_DIFF!):
  // 1. INPUT line 8: FW008 (`22/SSH`, `[-i wg0]`)
  // 2. INPUT line 9: FW008 (`3306/MySQL`, `[! -i eth0]`)
  // 3. INPUT line 11: FW007 (`5432/PostgreSQL`, interface-free!)
  // 4. FORWARD line 10: FW008 (`6379/Redis`, `[-o docker0]`)
  // 5. VPN_IN line 16: FW008 (`2375/Docker`, `[-i wg0]` inherited from caller!)
  // 6. WILD_OK line 19: FW008 (`27017/MongoDB`, `[-i eth+, -i eth0]`)
  assert_eq(diags.length(), 6)
  assert_eq(diags[0].code, "FW008")
  assert_eq(diags[0].chain, "INPUT")
  assert_true(diags[0].message.contains("22/SSH"))
  assert_true(diags[0].message.contains("-i wg0"))
  assert_eq(diags[1].code, "FW008")
  assert_eq(diags[1].chain, "INPUT")
  assert_true(diags[1].message.contains("3306/MySQL"))
  assert_true(diags[1].message.contains("! -i eth0"))
  assert_eq(diags[2].code, "FW007")
  assert_eq(diags[2].chain, "INPUT")
  assert_true(diags[2].message.contains("5432/PostgreSQL"))
  assert_eq(diags[3].code, "FW008")
  assert_eq(diags[3].chain, "FORWARD")
  assert_true(diags[3].message.contains("6379/Redis"))
  assert_true(diags[3].message.contains("-o docker0"))
  assert_eq(diags[4].code, "FW008")
  assert_eq(diags[4].chain, "VPN_IN")
  assert_true(diags[4].message.contains("2375/Docker"))
  assert_true(diags[4].message.contains("-i wg0"))
  assert_eq(diags[5].code, "FW008")
  assert_eq(diags[5].chain, "WILD_OK")
  assert_true(diags[5].message.contains("27017/MongoDB"))
  assert_true(diags[5].message.contains("-i eth+"))
  assert_true(diags[5].message.contains("-i eth0"))
  // Verify `! -i lo` is Unrestricted on BOTH default ACCEPT and explicit ACCEPT
  let neg_lo_def =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT ! -i lo -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_neg_lo = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(neg_lo_def).policy,
  )
  assert_eq(d_neg_lo.length(), 1)
  assert_eq(d_neg_lo[0].code, "FW007")
  assert_true(d_neg_lo[0].message.contains("22/SSH"))
}

///|
test "analyzer consumes prior JUMP subchain termination summaries for subsequent explicit ACCEPT (P1-3)" {
  // 1. Full deny JUMP subchain blocks 22/SSH for BOTH subsequent direct ACCEPT and downstream JUMP target
  let full_deny =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:DENY_SSH - [0:0]
    #|:DOWNSTREAM - [0:0]
    #|-A INPUT -j DENY_SSH
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -j DOWNSTREAM
    #|-A DENY_SSH -p tcp --dport 22 -j DROP
    #|-A DOWNSTREAM -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(full_deny).policy,
    ).length(),
    0,
  )
  // 2. Full return JUMP subchain leaves subsequent explicit ACCEPT confirmed FW007
  let full_ret =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:PASS_SUB - [0:0]
    #|-A INPUT -j PASS_SUB
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|-A PASS_SUB -p tcp --dport 80 -j ACCEPT
    #|-A PASS_SUB -j RETURN
    #|COMMIT
  let d_ret = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(full_ret).policy,
  )
  assert_eq(d_ret.length(), 1)
  assert_eq(d_ret[0].code, "FW007")
  assert_true(d_ret[0].message.contains("22/SSH"))
  // 3. Partial/conditional JUMP subchain:
  //    - COND_SSH conditionally drops 22/SSH (`-m limit`) -> subsequent direct ACCEPT & DOWNSTREAM emit FW008!
  //    - PARTIAL_DST drops 3306/MySQL ONLY for `203.0.113.0/24` -> `-d 203.0.113.0/24` pruned (0 alerts),
  //      while `-d 198.51.100.0/24` still emits confirmed FW007!
  //    - Unrelated `5432/PostgreSQL` in DOWNSTREAM remains confirmed FW007!
  let partial_sub =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:COND_SSH - [0:0]
    #|:PARTIAL_DST - [0:0]
    #|:DOWNSTREAM - [0:0]
    #|-A INPUT -j COND_SSH
    #|-A INPUT -j PARTIAL_DST
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -d 203.0.113.0/24 -p tcp --dport 3306 -j ACCEPT
    #|-A INPUT -d 198.51.100.0/24 -p tcp --dport 3306 -j ACCEPT
    #|-A INPUT -j DOWNSTREAM
    #|-A COND_SSH -m limit --limit 5/s -p tcp --dport 22 -j DROP
    #|-A PARTIAL_DST -d 203.0.113.0/24 -p tcp --dport 3306 -j DROP
    #|-A DOWNSTREAM -p tcp --dport 22 -j ACCEPT
    #|-A DOWNSTREAM -p tcp --dport 5432 -j ACCEPT
    #|COMMIT
  let d_part = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(partial_sub).policy,
  )
  // Expect 3 diagnostics:
  // - INPUT line 8 (`22/SSH`): FW008 mentioning `COND_SSH` (NOT FW007!)
  // - INPUT line 10 (`-d 198.51.100.0/24 3306`): FW007 (`3306/MySQL`) (line 9 pruned!)
  // - DOWNSTREAM line 15 (`5432`): FW007 (`5432/PostgreSQL`)
  //   (Note: line 14 `DOWNSTREAM 22/SSH` is already terminated by INPUT line 8 exact `ACCEPT`!)
  assert_eq(d_part.length(), 3)
  assert_eq(d_part[0].code, "FW008")
  assert_eq(d_part[0].chain, "INPUT")
  assert_eq(d_part[0].line, 8)
  assert_true(d_part[0].message.contains("22/SSH"))
  assert_true(d_part[0].message.contains("COND_SSH"))
  assert_eq(d_part[1].code, "FW007")
  assert_eq(d_part[1].chain, "INPUT")
  assert_eq(d_part[1].line, 10)
  assert_true(d_part[1].message.contains("3306/MySQL"))
  assert_eq(d_part[2].code, "FW007")
  assert_eq(d_part[2].chain, "DOWNSTREAM")
  assert_true(d_part[2].message.contains("5432/PostgreSQL"))
  // Also verify cross-chain propagation when INPUT does NOT have a direct 22 ACCEPT before DOWNSTREAM:
  let cross_cond =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:COND_SSH - [0:0]
    #|:DOWNSTREAM - [0:0]
    #|-A INPUT -j COND_SSH
    #|-A INPUT -j DOWNSTREAM
    #|-A COND_SSH -m limit --limit 5/s -p tcp --dport 22 -j DROP
    #|-A DOWNSTREAM -p tcp --dport 22 -j ACCEPT
    #|-A DOWNSTREAM -p tcp --dport 5432 -j ACCEPT
    #|COMMIT
  let d_cross = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(cross_cond).policy,
  )
  assert_eq(d_cross.length(), 2)
  assert_eq(d_cross[0].code, "FW008")
  assert_eq(d_cross[0].chain, "DOWNSTREAM")
  assert_true(d_cross[0].message.contains("22/SSH"))
  assert_true(d_cross[0].message.contains("COND_SSH"))
  assert_eq(d_cross[1].code, "FW007")
  assert_eq(d_cross[1].chain, "DOWNSTREAM")
  assert_true(d_cross[1].message.contains("5432/PostgreSQL"))
}

///|
test "analyzer aggregates fragmented explicit ACCEPT coverage across IPv4 and IPv6 without merging DROP or double-counting (P1-1)" {
  // 1. IPv4: two definite 1/4 ACCEPT partitions combine to 1/2 => FW007 with contributing lines [3, 4]
  let split_acc_v4 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 64.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_split_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(split_acc_v4).policy,
  )
  assert_eq(d_split_v4.length(), 1)
  assert_eq(d_split_v4[0].code, "FW007")
  assert_eq(d_split_v4[0].line, 3)
  assert_eq(d_split_v4[0].related_line, Some(4))
  assert_true(d_split_v4[0].message.contains("22/SSH"))
  assert_true(d_split_v4[0].message.contains("3, 4"))
  // 2. IPv4: three 1/4 ACCEPT rules followed by catch-all ACCEPT (only 1/4 reaches line 6) => FW007!
  let catchall_v4 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 64.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 128.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_catch_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(catchall_v4).policy,
  )
  assert_eq(d_catch_v4.length(), 1)
  assert_eq(d_catch_v4[0].code, "FW007")
  assert_true(d_catch_v4[0].message.contains("22/SSH"))
  // 3. IPv4: replacing ACCEPT partitions with DROP/REJECT MUST NOT trigger FW007/FW008
  let drop_repl_v4 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j DROP
    #|-A INPUT -s 64.0.0.0/2 -p tcp --dport 22 -j REJECT
    #|-A INPUT -s 128.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(drop_repl_v4).policy,
    ).length(),
    0,
  )
  // 4. IPv4: overlapping 1/4 ACCEPTs on the SAME 0.0.0.0/2 src_ip MUST NOT double-count
  let overlap_v4 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 0.0.0.0/2 -d 203.0.113.0/24 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 0.0.0.0/2 -d 198.51.100.0/24 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(overlap_v4).policy,
    ).length(),
    0,
  )
  // 5. IPv4: definite 1/4 ACCEPT + conditional 1/4 ACCEPT => FW008 (never promoted to FW007)
  let mixed_v4 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 0.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 64.0.0.0/2 -i eth0 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_mixed_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(mixed_v4).policy,
  )
  assert_eq(d_mixed_v4.length(), 1)
  assert_eq(d_mixed_v4[0].code, "FW008")
  assert_true(d_mixed_v4[0].message.contains("22/SSH"))
  // 6. IPv6: split definite ACCEPT (::/2 + 4000::/2) => FW007, DROP replacement => 0, overlap => 0
  let split_acc_v6 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s ::/2 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 4000::/2 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_split_v6 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v6(split_acc_v6).policy,
  )
  assert_eq(d_split_v6.length(), 1)
  assert_eq(d_split_v6[0].code, "FW007")
  assert_true(d_split_v6[0].message.contains("::/0"))
  assert_true(d_split_v6[0].message.contains("22/SSH"))
  let drop_repl_v6 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s ::/2 -p tcp --dport 22 -j DROP
    #|-A INPUT -s 4000::/2 -p tcp --dport 22 -j DROP
    #|-A INPUT -s 8000::/2 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v6(drop_repl_v6).policy,
    ).length(),
    0,
  )
  let overlap_v6 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s ::/2 -d 2001:db8:1::/48 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s ::/2 -d 2001:db8:2::/48 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v6(overlap_v6).policy,
    ).length(),
    0,
  )
}

///|
test "analyzer carries exact per-channel surviving dst_ip and src_port regions across call edges (P1-2)" {
  // 1. IPv4 disjoint destination regions across call edge:
  //    203.0.113.0/24 is terminated in INPUT before `-j DOWNSTREAM` -> NO alert in DOWNSTREAM;
  //    198.51.100.0/24 survives independently -> confirmed FW007!
  let dst_v4 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:DOWNSTREAM - [0:0]
    #|-A INPUT -d 203.0.113.0/24 -p tcp --dport 22 -j DROP
    #|-A INPUT -j DOWNSTREAM
    #|-A DOWNSTREAM -d 203.0.113.0/24 -p tcp --dport 22 -j ACCEPT
    #|-A DOWNSTREAM -d 198.51.100.0/24 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_dst_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(dst_v4).policy,
  )
  assert_eq(d_dst_v4.length(), 1)
  assert_eq(d_dst_v4[0].code, "FW007")
  assert_eq(d_dst_v4[0].chain, "DOWNSTREAM")
  assert_eq(d_dst_v4[0].line, 7)
  assert_true(d_dst_v4[0].message.contains("22/SSH"))
  // 2. Mirrored disjoint source-port regions across call edge:
  //    sport 1000:2000 is dropped in INPUT -> NO alert in PORT_SUB;
  //    sport 3000:4000 survives -> confirmed FW007!
  let sport_v4 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:PORT_SUB - [0:0]
    #|-A INPUT -p tcp --sport 1000:2000 --dport 22 -j DROP
    #|-A INPUT -j PORT_SUB
    #|-A PORT_SUB -p tcp --sport 1000:2000 --dport 22 -j ACCEPT
    #|-A PORT_SUB -p tcp --sport 3000:4000 --dport 22 -j ACCEPT
    #|COMMIT
  let d_sport_v4 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(sport_v4).policy,
  )
  assert_eq(d_sport_v4.length(), 1)
  assert_eq(d_sport_v4[0].code, "FW007")
  assert_eq(d_sport_v4[0].chain, "PORT_SUB")
  assert_eq(d_sport_v4[0].line, 7)
  assert_true(d_sport_v4[0].message.contains("22/SSH"))
  // 3. IPv6 disjoint destination regions across call edge
  let dst_v6 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:V6_SUB - [0:0]
    #|-A INPUT -d 2001:db8:1::/48 -p tcp --dport 3306 -j DROP
    #|-A INPUT -j V6_SUB
    #|-A V6_SUB -d 2001:db8:1::/48 -p tcp --dport 3306 -j ACCEPT
    #|-A V6_SUB -d 2001:db8:2::/48 -p tcp --dport 3306 -j ACCEPT
    #|COMMIT
  let d_dst_v6 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v6(dst_v6).policy,
  )
  assert_eq(d_dst_v6.length(), 1)
  assert_eq(d_dst_v6[0].code, "FW007")
  assert_eq(d_dst_v6[0].chain, "V6_SUB")
  assert_eq(d_dst_v6[0].line, 7)
  assert_true(d_dst_v6[0].message.contains("3306/MySQL"))
}

///|
test "analyzer evaluates prior interface rules with 3-state entailment, contradiction, and unknown logic (P1-3)" {
  // 1. Exact, wildcard-prefix, and negated entailed prior DROPs completely prune later ACCEPTs (0 diagnostics!)
  let entailed_pruned =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SUB_EXACT - [0:0]
    #|:SUB_WILD - [0:0]
    #|:SUB_NEG - [0:0]
    #|:SUB_NEG_WILD - [0:0]
    #|-A INPUT -i eth0 -p tcp --dport 22 -j DROP
    #|-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -i eth+ -p tcp --dport 3306 -j DROP
    #|-A INPUT -i eth0 -p tcp --dport 3306 -j ACCEPT
    #|-A INPUT -i eth0 -j SUB_EXACT
    #|-A INPUT -i eth0 -j SUB_WILD
    #|-A INPUT -i wg0 -j SUB_NEG
    #|-A INPUT ! -i eth+ -j SUB_NEG_WILD
    #|-A SUB_EXACT -i eth0 -p tcp --dport 5432 -j DROP
    #|-A SUB_EXACT -p tcp --dport 5432 -j ACCEPT
    #|-A SUB_WILD -i eth+ -p tcp --dport 6379 -j DROP
    #|-A SUB_WILD -p tcp --dport 6379 -j ACCEPT
    #|-A SUB_NEG ! -i eth0 -p tcp --dport 2375 -j DROP
    #|-A SUB_NEG -p tcp --dport 2375 -j ACCEPT
    #|-A SUB_NEG_WILD ! -i eth0 -p tcp --dport 27017 -j DROP
    #|-A SUB_NEG_WILD -p tcp --dport 27017 -j ACCEPT
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(entailed_pruned).policy,
    ).length(),
    0,
  )
  // 2. Mutually exclusive prior interface DROP skips cleanly without polluting surviving path
  let disjoint_drop =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:ETH0_SUB - [0:0]
    #|-A INPUT -i eth0 -j ETH0_SUB
    #|-A ETH0_SUB -i wg0 -p tcp --dport 22 -j DROP
    #|-A ETH0_SUB ! -i eth0 -p tcp --dport 22 -j DROP
    #|-A ETH0_SUB -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_disj = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(disjoint_drop).policy,
  )
  assert_eq(d_disj.length(), 1)
  assert_eq(d_disj[0].code, "FW008")
  assert_eq(d_disj[0].chain, "ETH0_SUB")
  assert_true(d_disj[0].message.contains("22/SSH"))
  assert_true(d_disj[0].message.contains("[-i eth0]"))
  assert_false(d_disj[0].message.contains("DROP"))
  // 3. Undecidable narrower prior interface DROP (`eth0` inside `eth+`) and unmodeled `-m limit` still emit FW008
  let undecidable =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:WILD_SUB - [0:0]
    #|-A INPUT -i eth+ -j WILD_SUB
    #|-A WILD_SUB -i eth0 -p tcp --dport 22 -j DROP
    #|-A WILD_SUB -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -i wg0 -m limit --limit 5/s -p tcp --dport 3306 -j DROP
    #|-A INPUT -i wg0 -p tcp --dport 3306 -j ACCEPT
    #|COMMIT
  let d_unk = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(undecidable).policy,
  )
  assert_eq(d_unk.length(), 2)
  assert_eq(d_unk[0].code, "FW008")
  assert_true(d_unk[0].message.contains("3306/MySQL"))
  assert_eq(d_unk[1].code, "FW008")
  assert_true(d_unk[1].message.contains("22/SSH"))
  // 4. Complementary `-i eth0 -j DROP` + `! -i eth0 -j DROP` in default ACCEPT provably terminates all traffic
  let comp_iface_drop =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -i eth0 -j DROP
    #|-A INPUT ! -i eth0 -j DROP
    #|COMMIT
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(comp_iface_drop).policy,
    ).length(),
    0,
  )
}

///|
test "analyzer preserves explicitly port-scoped subchain ACCEPTs across opaque JUMP/GOTO edges without fabricating unconstrained services (P1-1)" {
  // 1. Opaque JUMP edge without `--dport` + subchain split 1/4 + 1/4 explicit `--dport 22` ACCEPTs
  //    => MUST emit FW008 (NOT FW007) for 22/SSH ONLY!
  let opaque_jump_explicit =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SUB - [0:0]
    #|-A INPUT -m limit --limit 10/s -j SUB
    #|-A SUB -s 0.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A SUB -s 64.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_jump = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(opaque_jump_explicit).policy,
  )
  assert_eq(d_jump.length(), 1)
  assert_eq(d_jump[0].code, "FW008")
  assert_eq(d_jump[0].severity, Info)
  assert_true(d_jump[0].message.contains("22/SSH"))
  assert_true(d_jump[0].message.contains("5, 6"))
  assert_true(d_jump[0].message.contains("INPUT:line 4 (SUB)"))
  assert_false(d_jump[0].message.contains("3306/MySQL"))
  // 2. Identical policy using `-g` (GOTO) instead of `-j` (JUMP) => same FW008 for 22/SSH ONLY!
  let opaque_goto_explicit =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SUB - [0:0]
    #|-A INPUT -m limit --limit 10/s -g SUB
    #|-A SUB -s 0.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A SUB -s 64.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_goto = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(opaque_goto_explicit).policy,
  )
  assert_eq(d_goto.length(), 1)
  assert_eq(d_goto[0].code, "FW008")
  assert_eq(d_goto[0].severity, Info)
  assert_true(d_goto[0].message.contains("22/SSH"))
  assert_true(d_goto[0].message.contains("5, 6"))
  assert_true(d_goto[0].message.contains("INPUT:line 4 (goto:SUB)"))
  assert_false(d_goto[0].message.contains("3306/MySQL"))
  // 3. 3-hop chain where intermediate hop constrains `--dport 22` and leaf splits bare ACCEPT
  let three_hop =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:MID - [0:0]
    #|:LEAF - [0:0]
    #|-A INPUT -m limit --limit 10/s -j MID
    #|-A MID -p tcp --dport 22 -j LEAF
    #|-A LEAF -s 0.0.0.0/2 -j ACCEPT
    #|-A LEAF -s 64.0.0.0/2 -j ACCEPT
    #|COMMIT
  let d_3hop = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(three_hop).policy,
  )
  assert_eq(d_3hop.length(), 1)
  assert_eq(d_3hop[0].code, "FW008")
  assert_true(d_3hop[0].message.contains("22/SSH"))
  assert_false(d_3hop[0].message.contains("3306/MySQL"))
  // 4. Unconstrained terminal ACCEPT rules (no `--dport`) behind opaque JUMP/GOTO edge
  //    MUST NOT fabricate unverified concrete services (only generic unknown-dst-port FW008)!
  let opaque_jump_unconstrained =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SUB - [0:0]
    #|-A INPUT -m bpf --bytecode "4,48 0 0 9,21 0 1 6,6 0 0 1,6 0 0 0" -j SUB
    #|-A SUB -s 0.0.0.0/2 -j ACCEPT
    #|-A SUB -s 64.0.0.0/2 -j ACCEPT
    #|COMMIT
  let d_unk_j = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(opaque_jump_unconstrained).policy,
  )
  assert_eq(d_unk_j.length(), 1)
  assert_eq(d_unk_j[0].code, "FW008")
  assert_true(
    d_unk_j[0].message.contains("unknown effective destination port scope"),
  )
  assert_false(d_unk_j[0].message.contains("22/SSH"))
  assert_false(d_unk_j[0].message.contains("3306/MySQL"))
  assert_false(d_unk_j[0].message.contains("3389/RDP"))
  let opaque_goto_unconstrained =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SUB - [0:0]
    #|-A INPUT -m bpf --bytecode "4,48 0 0 9,21 0 1 6,6 0 0 1,6 0 0 0" -g SUB
    #|-A SUB -s 0.0.0.0/2 -j ACCEPT
    #|-A SUB -s 64.0.0.0/2 -j ACCEPT
    #|COMMIT
  let d_unk_g = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(opaque_goto_unconstrained).policy,
  )
  assert_eq(d_unk_g.length(), 1)
  assert_eq(d_unk_g[0].code, "FW008")
  assert_true(
    d_unk_g[0].message.contains("unknown effective destination port scope"),
  )
  assert_false(d_unk_g[0].message.contains("22/SSH"))
  assert_false(d_unk_g[0].message.contains("5432/PostgreSQL"))
}

///|
test "analyzer promotes exhaustive complementary interface ACCEPTs to FW007 while keeping non-exhaustive or unmodeled branches FW008 (P1-2)" {
  // 1. Positive + negated complementary `-i eth0` and `! -i eth0` on identical L3/L4 => confirmed FW007!
  let comp_acc =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT ! -i eth0 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let p_comp = @moon_fwcheck.parse_iptables_v4(comp_acc).policy
  let d_comp = @moon_fwcheck.analyze_rules(p_comp)
  assert_eq(d_comp.length(), 1)
  assert_eq(d_comp[0].code, "FW007")
  assert_eq(d_comp[0].severity, Warning)
  assert_eq(d_comp[0].line, 3)
  assert_eq(d_comp[0].related_line, Some(4))
  assert_true(d_comp[0].message.contains("22/SSH"))
  assert_true(d_comp[0].message.contains("3, 4"))
  // Standalone analyze_chain_rules matches analyze_rules identically!
  let d_comp_single = @moon_fwcheck.analyze_chain_rules(
    "filter",
    p_comp.find_table("filter").unwrap().find_chain("INPUT").unwrap(),
  )
  assert_eq(d_comp_single, d_comp)
  // Wildcard superset `-i eth+` + `! -i eth0` is also exhaustive => confirmed FW007!
  let wild_exhaustive =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -i eth+ -p tcp --dport 22 -j ACCEPT
    #|-A INPUT ! -i eth0 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_wild_ex = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(wild_exhaustive).policy,
  )
  assert_eq(d_wild_ex.length(), 1)
  assert_eq(d_wild_ex[0].code, "FW007")
  assert_true(d_wild_ex[0].message.contains("22/SSH"))
  // Complementary across two subchains + multiport partial promotion (22 promoted, 3306 stays FW008)!
  let comp_multiport =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -i eth0 -p tcp -m multiport --dports 22,3306 -j ACCEPT
    #|-A INPUT ! -i eth0 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_mp = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(comp_multiport).policy,
  )
  assert_eq(d_mp.length(), 2)
  assert_eq(d_mp[0].code, "FW008")
  assert_eq(d_mp[0].line, 3)
  assert_true(d_mp[0].message.contains("3306/MySQL"))
  assert_false(d_mp[0].message.contains("22/SSH"))
  assert_eq(d_mp[1].code, "FW007")
  assert_true(d_mp[1].message.contains("22/SSH"))
  assert_false(d_mp[1].message.contains("3306/MySQL"))
  // Complementary RETURN on default ACCEPT => confirmed FW007!
  let comp_ret =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -i eth0 -p tcp --dport 22 -j RETURN
    #|-A INPUT ! -i eth0 -p tcp --dport 22 -j RETURN
    #|-A INPUT -j DROP
    #|COMMIT
  let d_ret = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(comp_ret).policy,
  )
  assert_eq(d_ret.length(), 1)
  assert_eq(d_ret[0].code, "FW007")
  assert_true(d_ret[0].message.contains("22/SSH"))
  // 2. Narrow prefix NOT exhaustive (`-i eth0` + `! -i eth+`, leaving `eth1` uncovered) => 0 FW007, ONLY FW008!
  let narrow_not_exhaustive =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT ! -i eth+ -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_narrow = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(narrow_not_exhaustive).policy,
  )
  assert_true(d_narrow.length() >= 1)
  for d in d_narrow {
    assert_eq(d.code, "FW008")
    assert_true(d.message.contains("22/SSH"))
  }
  // 3. One side still has an unmodeled extension (`-m limit`) => MUST NOT promote to FW007 (ONLY FW008)!
  let one_side_unmodeled =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT ! -i eth0 -m limit --limit 5/s -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_unmod = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(one_side_unmodeled).policy,
  )
  assert_true(d_unmod.length() >= 1)
  for d in d_unmod {
    assert_eq(d.code, "FW008")
    assert_true(d.message.contains("22/SSH"))
  }
  // 4. Disjoint L3 regions with complementary interfaces MUST NOT promote to FW007 (ONLY FW008)!
  let disjoint_l3 =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -s 0.0.0.0/2 -i eth0 -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -s 64.0.0.0/2 ! -i eth0 -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let d_disj_l3 = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(disjoint_l3).policy,
  )
  assert_eq(d_disj_l3.length(), 1)
  assert_eq(d_disj_l3[0].code, "FW008")
  assert_true(d_disj_l3[0].message.contains("22/SSH"))
}

///|
test "analyzer keeps conditional exposure outside complementary interface coverage" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:LEAF - [0:0]
    #|-A INPUT -d 192.0.2.1 -i eth0 -j LEAF
    #|-A INPUT -d 192.0.2.1 ! -i eth0 -j LEAF
    #|-A INPUT -d 198.51.100.1 -m limit --limit 5/s -j LEAF
    #|-A FORWARD -d 192.0.2.1 -o wg0 -j LEAF
    #|-A LEAF -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let diagnostics = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(rules).policy,
  )
  assert_eq(diagnostics.length(), 2)
  let gated = diagnostics[0]
  assert_eq(gated.code, "FW008")
  assert_eq(gated.chain, "LEAF")
  assert_eq(gated.line, 9)
  assert_true(gated.message.contains("22/SSH"))
  assert_true(gated.message.contains("limit"))
  assert_true(gated.message.contains("-o wg0"))
  assert_false(gated.message.contains("eth0"))
  assert_eq(diagnostics[1].code, "FW007")
  assert_eq(diagnostics[1].chain, "INPUT")
  assert_true(diagnostics[1].message.contains("22/SSH"))
}

///|
test "a shared leaf finding on INPUT cannot suppress aggregate evidence on FORWARD" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:LEAF - [0:0]
    #|-A INPUT -j LEAF
    #|-A FORWARD -s 0.0.0.0/2 -j LEAF
    #|-A FORWARD -s 64.0.0.0/2 -p tcp --dport 22 -j ACCEPT
    #|-A LEAF -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  for (condition, code) in [("", "FW007"), ("-i eth0 ", "FW008")] {
    let rules = source.replace(old="-A LEAF ", new="-A LEAF \{condition}")
    let parsed = @moon_fwcheck.parse_iptables_v4(rules)
    assert_eq(parsed.diagnostics, [])
    let diags = @moon_fwcheck.analyze_policy(parsed.policy)
    assert_eq(diags.map(d => (d.chain, d.code)), [
      ("LEAF", code),
      ("FORWARD", code),
    ])
    assert_true(diags[1].message.contains("22/SSH"))
    assert_eq(diags[1].line, 7)
    assert_eq(diags[1].related_line, Some(8))
  }
}

///|
test "a shared leaf with full INPUT coverage keeps the unknown FORWARD scope" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:FORWARD DROP [0:0]
    #|:LEAF - [0:0]
    #|-A INPUT -j LEAF
    #|-A FORWARD -m limit --limit 4/s -j LEAF
    #|-A LEAF -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  assert_eq(diags.map(d => d.code), ["FW007", "FW008"])
  assert_eq(diags[1].chain, "LEAF")
  assert_true(diags[1].message.contains("limit"))
  assert_true(
    diags[1].message.contains("unknown effective destination port scope"),
  )
}

///|
test "analyzer keeps caller port scope across unmodeled accepts" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:SUB - [0:0]
    #|-A INPUT -p tcp --dport 22 -j SUB
    #|-A SUB -m limit --limit 5/s -j ACCEPT
    #|COMMIT
  let diagnostics = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(rules).policy,
  )
  assert_eq(diagnostics.length(), 1)
  assert_eq(diagnostics[0].code, "FW008")
  assert_eq(diagnostics[0].chain, "SUB")
  assert_true(diagnostics[0].message.contains("[22/SSH]"))
  assert_true(diagnostics[0].message.contains("limit"))
  assert_false(
    diagnostics[0].message.contains("unknown effective destination port scope"),
  )
  let disjoint = rules.replace(old="--dport 22", new="--dport 9000:9100")
  assert_eq(
    @moon_fwcheck.analyze_rules(
      @moon_fwcheck.parse_iptables_v4(disjoint).policy,
    ),
    [],
  )
  // The same subchain can still be reached without an explicit bound.
  let mixed = rules
    .replace(old=":SUB - [0:0]", new=":FORWARD DROP [0:0]\n:SUB - [0:0]")
    .replace(old="-A SUB", new="-A FORWARD -j SUB\n-A SUB")
  let mixed_diagnostics = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(mixed).policy,
  )
  assert_eq(mixed_diagnostics.length(), 2)
  assert_eq(mixed_diagnostics[0].code, "FW008")
  assert_true(mixed_diagnostics[0].message.contains("[22/SSH]"))
  assert_eq(mixed_diagnostics[1].code, "FW008")
  assert_true(
    mixed_diagnostics[1].message.contains(
      "unknown effective destination port scope",
    ),
  )
}

///|
test "analyzer restores caller port scope for aggregate conditional coverage" {
  let rules =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:MID - [0:0]
    #|:LEAF - [0:0]
    #|-A INPUT -p tcp --dport 3306 -g MID
    #|-A MID -m limit --limit 5/s -j LEAF
    #|-A LEAF ! -s 192.0.2.0/24 -j ACCEPT
    #|COMMIT
  let diagnostics = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(rules).policy,
  )
  assert_eq(diagnostics.length(), 1)
  assert_eq(diagnostics[0].code, "FW008")
  assert_eq(diagnostics[0].chain, "INPUT")
  assert_eq(diagnostics[0].line, 7)
  assert_true(diagnostics[0].message.contains("[3306/MySQL]"))
  assert_true(diagnostics[0].message.contains("MID:line 6"))
  let opaque_caller = rules.replace(
    old="--dport 3306 -g MID",
    new="--dport 3306 -m limit --limit 3/s -g MID",
  )
  let opaque_diagnostics = @moon_fwcheck.analyze_rules(
    @moon_fwcheck.parse_iptables_v4(opaque_caller).policy,
  )
  assert_eq(opaque_diagnostics.length(), 1)
  assert_eq(opaque_diagnostics[0].code, "FW008")
  assert_true(opaque_diagnostics[0].message.contains("[3306/MySQL]"))
  assert_true(opaque_diagnostics[0].message.contains("INPUT:line 5"))
  assert_true(opaque_diagnostics[0].message.contains("MID:line 6"))
}

///|
test "analyzer indexes actual range and multiport intersections once per rule pair" {
  let rules =
    #|*filter
    #|:PORTS - [0:0]
    #|-A PORTS -p tcp -m multiport --dports 9100:9110,9200:9210 -j DROP
    #|-A PORTS -p tcp --dport 9103:9107 -j ACCEPT
    #|-A PORTS -p tcp -m multiport --dports 9108:9112,9208:9212 -j ACCEPT
    #|-A PORTS -p udp --dport 9108:9112 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(rules)
  assert_eq(parsed.diagnostics, [])
  let diagnostics = @moon_fwcheck.analyze_rules(parsed.policy)
  assert_eq(diagnostics.length(), 2)
  assert_eq(diagnostics[0].code, "FW001")
  assert_eq(diagnostics[0].line, 4)
  assert_eq(diagnostics[0].related_line, Some(3))
  assert_eq(diagnostics[1].code, "FW003")
  assert_eq(diagnostics[1].line, 5)
  assert_eq(diagnostics[1].related_line, Some(3))
}

///|
test "incomplete table downgrades definite exposure while complete table keeps FW007" {
  let source =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -s broken -j DROP
    #|COMMIT
    #|*security
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE005"])
  let filter = parsed.policy.find_table("filter").unwrap()
  assert_true(filter.committed)
  assert_true(filter.has_parse_errors)
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  let filter_fw007 = diags.filter(d => d.table == "filter" && d.code == "FW007")
  assert_eq(filter_fw007, [])
  let filter_notices = diags.filter(d => {
    d.table == "filter" && d.code == "FW008" && d.message.contains("incomplete")
  })
  assert_true(!filter_notices.is_empty())
  let filter_downgraded = diags.filter(d => {
    d.table == "filter" && d.code == "FW008" && d.message.contains("downgraded")
  })
  assert_true(!filter_downgraded.is_empty())
  let security_fw007 = diags.filter(d => {
    d.table == "security" && d.code == "FW007"
  })
  assert_eq(security_fw007.length(), 1)
  assert_true(security_fw007[0].message.contains("22/SSH"))
  let packet = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    49152,
    22,
  ).unwrap()
  assert_eq(
    @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "INPUT").outcome,
    IncompletePolicy(ParseErrors),
  )
  assert_eq(
    @moon_fwcheck.trace_packet(parsed.policy, packet, "security", "INPUT").outcome,
    RuleVerdict(Accept),
  )
}

///|
test "table missing COMMIT downgrades exposure and reports incomplete state" {
  let source =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE002"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_false(table.committed)
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  assert_eq(diags.filter(d => d.code == "FW007"), [])
  let notices = diags.filter(d => {
    d.code == "FW008" && d.message.contains("missing COMMIT")
  })
  assert_true(!notices.is_empty())
  let downgraded = diags.filter(d => {
    d.code == "FW008" && d.message.contains("downgraded")
  })
  assert_true(!downgraded.is_empty())
  let topology = @moon_fwcheck.analyze_topology(parsed.policy)
  let topology_notices = topology.filter(d => {
    d.code == "FW008" && d.message.contains("missing COMMIT")
  })
  assert_true(!topology_notices.is_empty())
  let packet = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    49152,
    22,
  ).unwrap()
  assert_eq(
    @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "INPUT").outcome,
    IncompletePolicy(MissingCommit),
  )
}

///|
test "topology downgrades missing target when chain declaration was rejected" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:WEB INVALID [0:0]
    #|-A INPUT -j WEB
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE003"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.has_parse_errors)
  let topo = @moon_fwcheck.analyze_table_topology(table)
  let policy = @moon_fwcheck.analyze_policy(parsed.policy)
  let topo_fw005 = topo.filter(d => d.code == "FW005")
  let policy_fw005 = policy.filter(d => d.code == "FW005")
  assert_eq(topo_fw005.length(), 1)
  assert_eq(policy_fw005.length(), 1)
  assert_eq(topo_fw005[0].severity, Info)
  assert_eq(policy_fw005[0], topo_fw005[0])
  assert_true(topo_fw005[0].message.contains("incomplete"))
  assert_true(topo_fw005[0].message.contains("manual review"))
  let is_notice = fn(d : @moon_fwcheck.Diagnostic) {
    d.code == "FW008" &&
    d.chain == "" &&
    d.message.contains("static analysis uses a partial AST")
  }
  assert_eq(topo.filter(is_notice).length(), 1)
  assert_eq(policy.filter(is_notice).length(), 1)
}

///|
test "topology downgrades unreachable chain when unique inbound edge was rejected" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:WEB - [0:0]
    #|-A INPUT -s broken -j WEB
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE005"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.has_parse_errors)
  let topo = @moon_fwcheck.analyze_table_topology(table)
  let policy = @moon_fwcheck.analyze_policy(parsed.policy)
  let topo_fw006 = topo.filter(d => d.code == "FW006")
  let policy_fw006 = policy.filter(d => d.code == "FW006")
  assert_eq(topo_fw006.length(), 1)
  assert_eq(policy_fw006.length(), 1)
  assert_eq(topo_fw006[0].severity, Info)
  assert_eq(policy_fw006[0], topo_fw006[0])
  assert_true(topo_fw006[0].message.contains("incomplete"))
  assert_true(topo_fw006[0].message.contains("manual review"))
  let is_notice = fn(d : @moon_fwcheck.Diagnostic) {
    d.code == "FW008" &&
    d.chain == "" &&
    d.message.contains("static analysis uses a partial AST")
  }
  assert_eq(topo.filter(is_notice).length(), 1)
  assert_eq(policy.filter(is_notice).length(), 1)
}

///|
test "complete table keeps definite missing-target topology error" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -j GHOST
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics, [])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_false(table.has_parse_errors)
  let topo = @moon_fwcheck.analyze_table_topology(table)
  let policy = @moon_fwcheck.analyze_policy(parsed.policy)
  let topo_fw005 = topo.filter(d => d.code == "FW005")
  let policy_fw005 = policy.filter(d => d.code == "FW005")
  assert_eq(topo_fw005.length(), 1)
  assert_eq(policy_fw005.length(), 1)
  assert_eq(topo_fw005[0].severity, Error)
  assert_eq(policy_fw005[0], topo_fw005[0])
  assert_false(topo_fw005[0].message.contains("incomplete"))
  let is_notice = fn(d : @moon_fwcheck.Diagnostic) {
    d.code == "FW008" &&
    d.chain == "" &&
    d.message.contains("static analysis uses a partial AST")
  }
  assert_eq(topo.filter(is_notice).length(), 0)
  assert_eq(policy.filter(is_notice).length(), 0)
}

///|
test "table-level incomplete notice uses empty chain regardless of chain order" {
  let source_a =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:EXTRA - [0:0]
    #|-A INPUT -s broken -j DROP
    #|COMMIT
  let source_b =
    #|*filter
    #|:EXTRA - [0:0]
    #|:INPUT DROP [0:0]
    #|-A INPUT -s broken -j DROP
    #|COMMIT
  let notices_a = @moon_fwcheck.analyze_policy(
    @moon_fwcheck.parse_iptables_v4(source_a).policy,
  ).filter(d => {
    d.code == "FW008" &&
    d.message.contains("static analysis uses a partial AST")
  })
  let notices_b = @moon_fwcheck.analyze_policy(
    @moon_fwcheck.parse_iptables_v4(source_b).policy,
  ).filter(d => {
    d.code == "FW008" &&
    d.message.contains("static analysis uses a partial AST")
  })
  assert_eq(notices_a.length(), 1)
  assert_eq(notices_b.length(), 1)
  assert_eq(notices_a[0].chain, "")
  assert_eq(notices_b[0].chain, "")
  assert_eq(notices_a[0].message, notices_b[0].message)
  let topo_a = @moon_fwcheck.analyze_table_topology(
    @moon_fwcheck.parse_iptables_v4(source_a).policy
    .find_table("filter")
    .unwrap(),
  ).filter(d => {
    d.code == "FW008" &&
    d.message.contains("static analysis uses a partial AST")
  })
  assert_eq(topo_a.length(), 1)
  assert_eq(topo_a[0].chain, "")
}

///|
test "invalid built-in Jump target does not add confirmed exposure" {
  let declared =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 22 -j OUTPUT
    #|-A INPUT -p tcp --dport 3306 -j ACCEPT
    #|-A OUTPUT -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let undeclared =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -p tcp --dport 22 -j OUTPUT
    #|-A INPUT -p tcp --dport 3306 -j ACCEPT
    #|COMMIT
  for source in [declared, undeclared] {
    let parsed = @moon_fwcheck.parse_iptables_v4(source)
    assert_eq(parsed.diagnostics, [])
    let diags = @moon_fwcheck.analyze_policy(parsed.policy)
    assert_eq(diags.filter(d => d.code == "FW005").length(), 1)
    let fw007 = diags.filter(d => d.code == "FW007")
    assert_eq(fw007.length(), 1)
    assert_eq(fw007[0].chain, "INPUT")
    assert_true(fw007[0].message.contains("3306/MySQL"))
    assert_false(fw007[0].message.contains("22/SSH"))
  }
}

///|
test "invalid built-in target flow is isolated as an invalid-target review path" {
  let source =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 22 -j OUTPUT
    #|-A OUTPUT -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  assert_eq(diags.filter(d => d.code == "FW005").length(), 1)
  let fw007_22 = diags.filter(d => {
    d.code == "FW007" && d.chain == "INPUT" && d.message.contains("22/SSH")
  })
  assert_eq(fw007_22, [])
  let invalid_review = diags.filter(d => {
    d.code == "FW008" &&
    d.message.contains("22/SSH") &&
    d.message.contains("invalid target 'OUTPUT'")
  })
  assert_true(!invalid_review.is_empty())
}

///|
test "invalid inbound edge never reaches an OUTPUT-only helper" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:OUTPUT ACCEPT [0:0]
    #|:HELPER - [0:0]
    #|-A INPUT -j OUTPUT
    #|-A OUTPUT -j HELPER
    #|-A HELPER -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics, [])
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  assert_eq(diags.map(d => d.code), ["FW005"])
}

///|
test "probe region overflow warns even if all surviving ACCEPT regions were discarded" {
  let sb = StringBuilder::StringBuilder()
  sb.write_string("*filter\n:INPUT DROP [0:0]\n")
  // Each nonadjacent address cuts another hole, forcing the last region
  // (including all of 128.0.0.0/1) beyond the 32-box evaluation limit.
  for i in 0..<32 {
    sb.write_string(
      "-A INPUT -s 10.0.0.\{2 * i + 1} -p tcp --dport 22 -j DROP\n",
    )
  }
  sb.write_string(
    "-A INPUT -s 128.0.0.0/1 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
  )
  let parsed = @moon_fwcheck.parse_iptables_v4(sb.to_string())
  assert_eq(parsed.diagnostics, [])
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  assert_eq(diags.map(d => d.code), ["FW008"])
  assert_true(diags[0].message.contains("region limit"))
  assert_true(diags[0].message.contains("22/SSH"))
  assert_false(diags[0].message.contains("3306/MySQL"))
}

///|
test "negated caller source is subtracted from surviving flow on Jump and Goto" {
  for
    (v6, excluded, dropped) in [
      (false, "0.0.0.0/1", "128.0.0.0/2"),
      (true, "::/1", "8000::/2"),
    ] {
    for call in ["-j", "-g"] {
      let source =
        $|*filter
        $|:INPUT DROP [0:0]
        $|:CHILD - [0:0]
        $|-A INPUT -s \{dropped} -p tcp --dport 22 -j DROP
        $|-A INPUT ! -s \{excluded} \{call} CHILD
        $|-A CHILD -p tcp --dport 22 -j ACCEPT
        $|-A CHILD -p tcp --dport 3306 -j ACCEPT
        $|COMMIT
      let parsed = if v6 {
        @moon_fwcheck.parse_iptables_v6(source)
      } else {
        @moon_fwcheck.parse_iptables_v4(source)
      }
      assert_eq(parsed.diagnostics, [])
      let diags = @moon_fwcheck.analyze_policy(parsed.policy)
      // Only a quarter of the address space reaches SSH. MySQL reaches half.
      assert_eq(diags.map(d => d.code), ["FW007"])
      assert_true(diags[0].message.contains("3306/MySQL"))
      assert_false(diags[0].message.contains("22/SSH"))
    }
  }
}

///|
test "IPv4-mapped IPv6 selectors trigger review without conflating the address families" {
  let parsed = @moon_fwcheck.parse_iptables_v6(
    (
      #|*filter
      #|:INPUT DROP [0:0]
      #|-A INPUT -s ::ffff:0:0/96 -p tcp --dport 22 -j ACCEPT
      #|-A INPUT ! -d ::ffff:ffff:ffff/128 -j LOG
      #|-A INPUT -s ::fffe:0:0/95 -j LOG
      #|-A INPUT -s ::/0 -j LOG
      #|COMMIT
    ),
  )
  assert_eq(parsed.diagnostics, [])
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  assert_eq(diags.map(d => (d.code, d.line)), [("FW008", 3), ("FW008", 4)])
  assert_true(
    diags.all(d => d.severity == Info && d.message.contains("::ffff:0:0/96")),
  )
  assert_eq(
    @moon_fwcheck.trace_packet(
      parsed.policy,
      trace_test_packet(22),
      "filter",
      "INPUT",
    ).outcome,
    FamilyMismatch,
  )
}

///|
test "parser rejects illegal Goto built-in target as PARSE004 and incomplete policy" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -g OUTPUT
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE004"])
  let table = parsed.policy.find_table("filter").unwrap()
  assert_true(table.has_parse_errors)
  let packet = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    49152,
    22,
  ).unwrap()
  assert_eq(
    @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "INPUT").outcome,
    IncompletePolicy(ParseErrors),
  )
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  assert_eq(diags.filter(d => d.code == "FW005"), [])
  assert_eq(diags.filter(d => d.code == "FW007"), [])
}
