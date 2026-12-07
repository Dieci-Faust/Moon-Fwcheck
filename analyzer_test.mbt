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
    #|-A INPUT -p tcp ! --dport 22 -j ACCEPT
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
  // - `! --dport 22` does NOT expose port 22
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
  assert_eq(diags.length(), 0)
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
}
