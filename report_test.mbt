///|
priv struct ReportFixture {
  parsed : @moon_fwcheck.ParseResult
  diagnostics : Array[@moon_fwcheck.Diagnostic]
  // Trace over the intentionally incomplete fixture table (a bad rule is omitted).
  trace : @moon_fwcheck.TraceResult
  // Same packet and rule path, but parsed from a complete table.
  clean_parsed : @moon_fwcheck.ParseResult
  clean_trace : @moon_fwcheck.TraceResult
}

///|
fn report_fixture(ctstate? : String) -> ReportFixture {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -i lan0 -j LOG
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|-A INPUT -p tcp --dport 22 -j DROP
    #|-A UNDECLARED -j DROP
    #|-A INPUT -m comment --comment "🧱" -s broken -j ACCEPT
    #|COMMIT
    #|*
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  let clean_source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -i lan0 -j LOG
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
    #|COMMIT
  let clean_parsed = @moon_fwcheck.parse_iptables_v4(clean_source)
  let packet = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    49152,
    22,
    in_iface="lan0",
    ctstate?,
  ).unwrap()
  {
    parsed,
    diagnostics: @moon_fwcheck.analyze_policy(parsed.policy),
    trace: @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "INPUT"),
    clean_parsed,
    clean_trace: @moon_fwcheck.trace_packet(
      clean_parsed.policy,
      packet,
      "filter",
      "INPUT",
    ),
  }
}

///|
fn report_member(value : Json, key : String) -> Json {
  match value {
    Object(fields) => fields[key]
    _ => abort("expected a report object with key '\{key}'")
  }
}

///|
fn report_items(value : Json) -> Array[Json] {
  match value {
    Array(items) => items
    _ => abort("expected a report array")
  }
}

///|
test "Text report includes parser diagnostics, related lines and the traced verdict" {
  let fixture = report_fixture()
  let parsed = fixture.parsed
  let diagnostics = fixture.diagnostics
  let trace = fixture.clean_trace
  assert_eq(trace.outcome, RuleVerdict(Accept))
  let report = @moon_fwcheck.render_report(
    Text,
    source_uri="fixtures/rules.v4",
    parse_diagnostics=parsed.diagnostics,
    diagnostics~,
    traces=[trace],
  )
  for code in ["PARSE001", "PARSE002", "PARSE003", "FW001", "FW008"] {
    assert_true(report.contains("[\{code}]"))
  }
  assert_true(report.contains("table '*filter' is incomplete"))
  assert_true(report.contains("fixtures/rules.v4"))
  assert_true(report.contains("related: line 4"))
  assert_true(report.contains("192.0.2.10:49152 -> 198.51.100.20:22 in=lan0"))
  assert_true(report.contains("INPUT 3:1 matched LOG"))
  assert_true(report.contains("Result ACCEPT (INPUT 4:1)"))
}

///|
test "M19 editing a returned selector cannot change a later packet trace" {
  let rules =
    #|*filter
    #|:INPUT DROP
    #|-A INPUT -m conntrack --ctstate NEW -j ACCEPT
    #|COMMIT
  let policy = @moon_fwcheck.parse_iptables_v4(rules).policy
  let rule = policy.tables[0].chains[0].rules[0]
  let ip = @moon_fwcheck.IpAddr::parse("192.0.2.1").unwrap()
  let packet = @moon_fwcheck.Packet::new(
    ip,
    ip,
    Tcp,
    42000,
    80,
    ctstate="RELATED",
  ).unwrap()
  let before = @moon_fwcheck.trace_packet(policy, packet, "filter", "INPUT")
  assert_eq(before.outcome, DefaultPolicy(Drop))
  let selector = rule.ctstate_selector().unwrap()
  selector.states.push("RELATED")
  assert_eq(
    @moon_fwcheck.trace_packet(policy, packet, "filter", "INPUT"),
    before,
  )
  assert_eq(rule.state_clauses[0].states, ["NEW"])
  assert_eq(rule.ctstate_selector().unwrap().states, ["NEW"])
}

///|
test "M19 reports retain explicit ctstate even for a policy without state rules" {
  let traces = [
    report_fixture().clean_trace,
    report_fixture(ctstate="RELATED").clean_trace,
  ]
  let text = @moon_fwcheck.render_report(Text, traces~)
  assert_true(text.contains(" in=lan0\n"))
  assert_true(text.contains(" in=lan0 ctstate=RELATED\n"))
  let json = @json.parse(@moon_fwcheck.render_report(Json, traces~))
  let sarif = @json.parse(@moon_fwcheck.render_report(Sarif, traces~))
  let paths = report_items(report_member(json, "traces"))
  let run = report_items(report_member(sarif, "runs"))[0]
  let results = report_items(report_member(run, "results"))
  assert_eq(paths.length(), 2)
  assert_eq(results.length(), 2)
  for i, path in paths {
    let pkt = report_member(path, "packet")
    assert_eq(
      report_member(report_member(results[i], "properties"), "packet"),
      pkt,
    )
    if i == 0 {
      assert_true(pkt is { "ctstate"? : None, .. })
    } else {
      assert_eq(report_member(pkt, "ctstate"), "RELATED")
    }
  }
}

///|
test "Text escapes terminal controls and forged newlines without changing JSON fields" {
  let raw = "bad\u{1b}\u{9b}\r\n[FW001]\u{202e}\u{2066}\u{2028}中文"
  let parsed = @moon_fwcheck.parse_iptables_v4(
    ":INPUT DROP\n-A INPUT -j bad\u{1b}\u{202e}\n",
  )
  let trace = @moon_fwcheck.trace_packet(
    parsed.policy,
    trace_test_packet(22),
    "filter",
    "INPUT",
  )
  let report = fn(format) {
    @moon_fwcheck.render_report(
      format,
      source_uri=raw,
      diagnostics=@moon_fwcheck.analyze_policy(parsed.policy),
      traces=[trace],
    )
  }
  let text = report(Text)
  assert_true(
    text.contains(
      "bad\\u{1b}\\u{9b}\\u{d}\\u{a}[FW001]\\u{202e}\\u{2066}\\u{2028}中文",
    ),
  )
  assert_false(text.contains("\u{1b}"))
  assert_false(text.contains("\u{202e}"))
  assert_eq(
    report_member(@json.parse(report(Json)), "sourceUri"),
    Json::string(raw),
  )
}

///|
test "JSON report round-trips every ASCII control character and preserves diagnostic and trace fields" {
  let fixture = report_fixture()
  let parsed = fixture.parsed
  let diagnostics = fixture.diagnostics
  let trace = fixture.clean_trace
  let message = "引号 \" 反斜杠 \\ 火墙 🧱 \u{0}\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}\u{7}\u{8}\u{9}\u{a}\u{b}\u{c}\u{d}\u{e}\u{f}\u{10}\u{11}\u{12}\u{13}\u{14}\u{15}\u{16}\u{17}\u{18}\u{19}\u{1a}\u{1b}\u{1c}\u{1d}\u{1e}\u{1f}"
  let synthetic = @moon_fwcheck.Diagnostic::new(
    "CUSTOM",
    Info,
    "filter",
    "TEST",
    2,
    @moon_fwcheck.SourceSpan::new(2, 3, 4),
    Some(1),
    None,
    message,
  )
  diagnostics.push(synthetic)
  let encoded = @moon_fwcheck.render_report(
    Json,
    source_uri="fixtures/rules.v4",
    parse_diagnostics=parsed.diagnostics,
    diagnostics~,
    traces=[trace],
  )
  assert_false(encoded.to_array().any(c => c.to_int() < 32))
  let result = @json.parse(encoded[:], reject_duplicate_keys=true)
  assert_eq(report_member(result, "sourceUri"), "fixtures/rules.v4")
  let issues = report_items(report_member(result, "diagnostics"))
  let shadow = issues[issues
    .search_by(d => report_member(d, "code") == "FW001")
    .unwrap()]
  assert_eq(report_member(shadow, "line"), 5)
  assert_eq(report_member(shadow, "relatedLine"), 4)
  assert_eq(report_member(report_member(shadow, "relatedSpan"), "line"), 4)
  assert_eq(
    report_member(issues[issues.length() - 1], "relatedSpan"),
    Json::null(),
  )
  assert_eq(
    report_member(issues[issues.length() - 1], "message"),
    Json::string(message),
  )
  let parse_issues = report_items(report_member(result, "parseDiagnostics"))
  assert_eq(parse_issues.map(d => report_member(d, "code")), [
    "PARSE001", "PARSE003", "PARSE005", "PARSE002",
  ])
  let path = report_items(report_member(result, "traces"))[0]
  assert_eq(report_member(report_member(path, "packet"), "inIface"), "lan0")
  assert_eq(
    report_member(report_member(path, "packet"), "outIface"),
    Json::null(),
  )
  assert_eq(report_member(path, "entryChain"), "INPUT")
  assert_eq(report_member(report_member(path, "outcome"), "verdict"), "ACCEPT")
  assert_eq(report_items(report_member(path, "steps")).length(), 2)
}

///|
test "SARIF assigns catalog indices and writes regions and related locations" {
  let fixture = report_fixture()
  let parsed = fixture.parsed
  let diagnostics = fixture.diagnostics
  let trace = fixture.clean_trace
  let line_only = @moon_fwcheck.Diagnostic::new(
    "CUSTOM",
    Info,
    "filter",
    "TEST",
    2,
    @moon_fwcheck.SourceSpan::new(2, 3, 4),
    Some(1),
    None,
    "Related line only",
  )
  diagnostics.push(line_only)
  let encoded = @moon_fwcheck.render_report(
    Sarif,
    source_uri="fixtures/rules.v4",
    parse_diagnostics=parsed.diagnostics,
    diagnostics~,
    traces=[trace],
  )
  let root = @json.parse(encoded[:], reject_duplicate_keys=true)
  assert_eq(report_member(root, "version"), "2.1.0")
  let run = report_items(report_member(root, "runs"))[0]
  assert_eq(report_member(run, "columnKind"), "unicodeCodePoints")
  let driver = report_member(report_member(run, "tool"), "driver")
  let rules = report_items(report_member(driver, "rules"))
  assert_eq(rules.map(rule => report_member(rule, "id")), [
    "PARSE001", "PARSE002", "PARSE003", "PARSE004", "PARSE005", "PARSE006", "FW001",
    "FW002", "FW003", "FW004", "FW005", "FW006", "FW007", "FW008", "TRACE001", "CUSTOM",
  ])
  let results = report_items(report_member(run, "results"))
  assert_eq(
    results.length(),
    parsed.diagnostics.length() + diagnostics.length() + 1,
  )
  assert_eq(report_member(results[0], "ruleId"), "PARSE001")
  assert_eq(report_member(results[0], "ruleIndex"), 0)
  let shadow = results[results
    .search_by(r => report_member(r, "ruleId") == "FW001")
    .unwrap()]
  assert_eq(report_member(shadow, "ruleIndex"), 6)
  let primary = report_items(report_member(shadow, "locations"))[0]
  let physical = report_member(primary, "physicalLocation")
  let artifact = report_member(physical, "artifactLocation")
  assert_eq(report_member(artifact, "uri"), "fixtures/rules.v4")
  let region = report_member(physical, "region")
  assert_eq(report_member(region, "startLine"), 5)
  assert_eq(report_member(region, "startColumn"), 1)
  let related = report_items(report_member(shadow, "relatedLocations"))[0]
  assert_eq(report_member(related, "id"), 1)
  let related_region = report_member(
    report_member(related, "physicalLocation"),
    "region",
  )
  assert_eq(report_member(related_region, "startLine"), 4)
  let custom = results[results
    .search_by(r => report_member(r, "ruleId") == "CUSTOM")
    .unwrap()]
  assert_eq(report_member(custom, "ruleIndex"), 15)
  assert_eq(report_member(custom, "level"), "note")
  let custom_primary = report_items(report_member(custom, "locations"))[0]
  assert_eq(
    report_member(report_member(custom_primary, "physicalLocation"), "region"),
    { "startLine": 2, "startColumn": 3, "endColumn": 7 },
  )
  let custom_related = report_items(report_member(custom, "relatedLocations"))[0]
  assert_eq(
    report_member(report_member(custom_related, "physicalLocation"), "region"),
    { "startLine": 1 },
  )
  let trace_result = results[results.length() - 1]
  assert_eq(report_member(trace_result, "ruleId"), "TRACE001")
  assert_eq(report_member(trace_result, "kind"), "informational")
  let flow = report_items(report_member(trace_result, "codeFlows"))[0]
  let thread = report_items(report_member(flow, "threadFlows"))[0]
  let steps = report_items(report_member(thread, "locations"))
  assert_eq(steps.map(step => report_member(step, "executionOrder")), [1, 2])
  let bad_ip = results[results
    .search_by(r => report_member(r, "ruleId") == "PARSE005")
    .unwrap()]
  let bad_ip_location = report_items(report_member(bad_ip, "locations"))[0]
  let bad_ip_region = report_member(
    report_member(bad_ip_location, "physicalLocation"),
    "region",
  )
  let prefix = "-A INPUT -m comment --comment \"🧱\" -s "
  let expected_start = prefix.to_array().length() + 1
  assert_eq(
    report_member(bad_ip_region, "startColumn"),
    Json::number(expected_start.to_double()),
  )
  assert_eq(
    report_member(bad_ip_region, "endColumn"),
    Json::number((expected_start + 6).to_double()),
  )
  let step_event = report_member(report_member(steps[0], "properties"), "event")
  assert_eq(report_member(report_member(step_event, "action"), "kind"), "log")
}

///|
test "structured reports retain trace uncertainty without emitting a verdict" {
  let fixture = report_fixture()
  let parsed = fixture.clean_parsed
  let packet = @moon_fwcheck.Packet::new(
    fixture.clean_trace.packet.src_ip,
    fixture.clean_trace.packet.dst_ip,
    Tcp,
    49152,
    22,
  ).unwrap()
  let trace = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet,
    "filter",
    "INPUT",
  )
  let missing = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet,
    "raw",
    "INPUT",
  )
  let encoded = @moon_fwcheck.render_report(Json, traces=[trace, missing])
  let paths = report_items(report_member(@json.parse(encoded[:]), "traces"))
  assert_eq(report_member(paths[0], "outcome"), {
    "kind": "uncertainMatch",
    "message": "match is uncertain",
  })
  let step = report_items(report_member(paths[0], "steps"))[0]
  assert_eq(report_member(report_member(step, "event"), "reasons"), [
    { "kind": "missingInputInterface" },
  ])
  assert_eq(report_member(paths[1], "stopSpan"), Json::null())
  let sarif = @moon_fwcheck.render_report(Sarif, traces=[trace, missing])
  let run = report_items(report_member(@json.parse(sarif[:]), "runs"))[0]
  let results = report_items(report_member(run, "results"))
  assert_eq(report_member(results[0], "kind"), "review")
  assert_eq(report_member(results[0], "level"), "none")
  let missing_location = report_items(report_member(results[1], "locations"))[0]
  assert_eq(report_member(missing_location, "physicalLocation"), {
    "artifactLocation": { "uri": "rules.iptables" },
  })
}

///|
test "reports mark an incomplete policy without a verdict" {
  let fixture = report_fixture()
  assert_eq(fixture.trace.outcome, IncompletePolicy(ParseErrors))
  assert_eq(fixture.trace.steps, [])
  let text = @moon_fwcheck.render_report(Text, traces=[fixture.trace])
  assert_true(text.contains("Result selected table is incomplete"))
  assert_false(text.contains("Result ACCEPT"))
  let json = @json.parse(
    @moon_fwcheck.render_report(Json, traces=[fixture.trace])[:],
  )
  let trace = report_items(report_member(json, "traces"))[0]
  assert_eq(report_member(trace, "outcome"), {
    "kind": "incompletePolicy",
    "message": "selected table is incomplete: parse errors may have omitted rules",
    "reason": "parseErrors",
  })
  let sarif = @json.parse(
    @moon_fwcheck.render_report(Sarif, traces=[fixture.trace])[:],
  )
  let run = report_items(report_member(sarif, "runs"))[0]
  let result = report_items(report_member(run, "results"))[0]
  assert_eq(report_member(result, "kind"), "review")
  assert_eq(report_member(result, "level"), "none")
  assert_eq(
    report_member(report_member(result, "message"), "text"),
    "Packet trace *filter/INPUT: selected table is incomplete: parse errors may have omitted rules",
  )
}

///|
test "token-less lexical errors suppress structured verdicts" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|"
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE001"])
  let packet = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    49152,
    443,
  ).unwrap()
  let trace = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet,
    "filter",
    "INPUT",
  )
  assert_eq(trace.outcome, IncompletePolicy(ParseErrors))
  let text = @moon_fwcheck.render_report(
    Text,
    parse_diagnostics=parsed.diagnostics,
    traces=[trace],
  )
  assert_true(text.contains("[PARSE001]"))
  assert_false(text.contains("Result ACCEPT"))
  let json = @json.parse(@moon_fwcheck.render_report(Json, traces=[trace])[:])
  let outcome = report_member(
    report_items(report_member(json, "traces"))[0],
    "outcome",
  )
  assert_eq(report_member(outcome, "kind"), "incompletePolicy")
  assert_eq(report_member(outcome, "reason"), "parseErrors")
  let sarif = @json.parse(@moon_fwcheck.render_report(Sarif, traces=[trace])[:])
  let run = report_items(report_member(sarif, "runs"))[0]
  let result = report_items(report_member(run, "results"))[0]
  assert_eq(report_member(result, "kind"), "review")
  assert_eq(report_member(result, "level"), "none")
}

///|
test "counter-prefixed bare rule errors suppress structured verdicts" {
  let source =
    #|[abc] -A INPUT -p tcp --dport 443 -j ACCEPT
    #|-A INPUT -p tcp --dport 8443 -j ACCEPT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics.map(d => d.code), ["PARSE002"])
  let packet = @moon_fwcheck.Packet::new(
    @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
    @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
    Tcp,
    49152,
    8443,
  ).unwrap()
  let trace = @moon_fwcheck.trace_packet(
    parsed.policy,
    packet,
    "filter",
    "INPUT",
  )
  assert_eq(trace.outcome, IncompletePolicy(ParseErrors))
  let json = @json.parse(@moon_fwcheck.render_report(Json, traces=[trace])[:])
  let outcome = report_member(
    report_items(report_member(json, "traces"))[0],
    "outcome",
  )
  assert_eq(report_member(outcome, "kind"), "incompletePolicy")
  assert_eq(report_member(outcome, "reason"), "parseErrors")
  let sarif = @json.parse(@moon_fwcheck.render_report(Sarif, traces=[trace])[:])
  let run = report_items(report_member(sarif, "runs"))[0]
  let result = report_items(report_member(run, "results"))[0]
  assert_eq(report_member(result, "kind"), "review")
  assert_eq(report_member(result, "level"), "none")
}

///|
test "reports render incomplete static tables as review instead of definite exposure" {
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
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  let text = @moon_fwcheck.render_report(Text, diagnostics=diags)
  assert_true(text.contains("[FW008]"))
  assert_true(text.contains("table '*filter' is incomplete"))
  assert_false(text.contains("[FW007] warning (*filter/"))
  assert_true(text.contains("[FW007] warning (*security/"))
  let json = @json.parse(
    @moon_fwcheck.render_report(Json, diagnostics=diags)[:],
  )
  let items = report_items(report_member(json, "diagnostics"))
  let filter_items = items.filter(item => {
    report_member(item, "table") == "filter"
  })
  assert_eq(
    filter_items.filter(item => report_member(item, "code") == "FW007").length(),
    0,
  )
  let filter_fw008 = filter_items.filter(item => {
    report_member(item, "code") == "FW008"
  })
  assert_true(!filter_fw008.is_empty())
  assert_eq(report_member(filter_fw008[0], "severity"), "info")
  let security_fw007 = items.filter(item => {
    report_member(item, "table") == "security" &&
    report_member(item, "code") == "FW007"
  })
  assert_eq(security_fw007.length(), 1)
  assert_eq(report_member(security_fw007[0], "severity"), "warning")
  let sarif = @json.parse(
    @moon_fwcheck.render_report(Sarif, diagnostics=diags)[:],
  )
  let run = report_items(report_member(sarif, "runs"))[0]
  let results = report_items(report_member(run, "results"))
  let filter_results = results.filter(r => {
    report_member(report_member(r, "properties"), "table") == "filter"
  })
  assert_eq(
    filter_results.filter(r => report_member(r, "ruleId") == "FW007").length(),
    0,
  )
  let filter_fw008_results = filter_results.filter(r => {
    report_member(r, "ruleId") == "FW008"
  })
  assert_true(!filter_fw008_results.is_empty())
  assert_eq(report_member(filter_fw008_results[0], "level"), "note")
  let security_fw007_results = results.filter(r => {
    report_member(report_member(r, "properties"), "table") == "security" &&
    report_member(r, "ruleId") == "FW007"
  })
  assert_eq(security_fw007_results.length(), 1)
  assert_eq(report_member(security_fw007_results[0], "level"), "warning")
}

///|
test "reports mark a table missing COMMIT as incomplete without FW007" {
  let source =
    #|*filter
    #|:INPUT ACCEPT [0:0]
    #|-A INPUT -p tcp --dport 22 -j ACCEPT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  let diags = @moon_fwcheck.analyze_policy(parsed.policy)
  let text = @moon_fwcheck.render_report(Text, diagnostics=diags)
  assert_true(text.contains("table '*filter' is incomplete (missing COMMIT)"))
  assert_false(text.contains("[FW007]"))
  let json = @json.parse(
    @moon_fwcheck.render_report(Json, diagnostics=diags)[:],
  )
  let items = report_items(report_member(json, "diagnostics"))
  assert_eq(
    items.filter(item => report_member(item, "code") == "FW007").length(),
    0,
  )
  assert_true(
    !items.filter(item => report_member(item, "code") == "FW008").is_empty(),
  )
  let sarif = @json.parse(
    @moon_fwcheck.render_report(Sarif, diagnostics=diags)[:],
  )
  let run = report_items(report_member(sarif, "runs"))[0]
  let results = report_items(report_member(run, "results"))
  assert_eq(
    results.filter(r => report_member(r, "ruleId") == "FW007").length(),
    0,
  )
  let fw008_results = results.filter(r => report_member(r, "ruleId") == "FW008")
  assert_true(!fw008_results.is_empty())
  assert_eq(report_member(fw008_results[0], "level"), "note")
}

///|
test "structured reports preserve FW006 warning severity" {
  let source =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:ORPHAN - [0:0]
    #|COMMIT
  let parsed = @moon_fwcheck.parse_iptables_v4(source)
  assert_eq(parsed.diagnostics, [])
  let diags = @moon_fwcheck.analyze_topology(parsed.policy)
  assert_eq(diags.length(), 1)
  assert_eq(diags[0].code, "FW006")
  assert_eq(diags[0].severity, Warning)
  let json = @json.parse(
    @moon_fwcheck.render_report(Json, diagnostics=diags)[:],
  )
  let item = report_items(report_member(json, "diagnostics"))[0]
  assert_eq(report_member(item, "severity"), "warning")
  let sarif = @json.parse(
    @moon_fwcheck.render_report(Sarif, diagnostics=diags)[:],
  )
  let run = report_items(report_member(sarif, "runs"))[0]
  let result = report_items(report_member(run, "results"))[0]
  assert_eq(report_member(result, "ruleId"), "FW006")
  assert_eq(report_member(result, "level"), "warning")
}

///|
fn report_string(value : Json) -> String {
  match value {
    String(text) => text
    _ => abort("expected a JSON string")
  }
}

///|
test "SARIF downgrades missing-data topology findings on incomplete tables" {
  let rejected_target =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:WEB INVALID [0:0]
    #|-A INPUT -j WEB
    #|COMMIT
  let diags_target = @moon_fwcheck.analyze_policy(
    @moon_fwcheck.parse_iptables_v4(rejected_target).policy,
  )
  let sarif_target = @json.parse(
    @moon_fwcheck.render_report(Sarif, diagnostics=diags_target)[:],
  )
  let run_target = report_items(report_member(sarif_target, "runs"))[0]
  let results_target = report_items(report_member(run_target, "results"))
  let fw005_target = results_target.filter(r => {
    report_member(r, "ruleId") == "FW005"
  })
  assert_eq(fw005_target.length(), 1)
  assert_eq(report_member(fw005_target[0], "level"), "note")
  let msg_target = report_string(
    report_member(report_member(fw005_target[0], "message"), "text"),
  )
  assert_true(msg_target.contains("incomplete"))
  assert_true(msg_target.contains("manual review"))
  let notices_target = results_target.filter(r => {
    report_member(r, "ruleId") == "FW008" &&
    report_member(report_member(r, "properties"), "chain") == ""
  })
  assert_eq(notices_target.length(), 1)
  let rejected_edge =
    #|*filter
    #|:INPUT DROP [0:0]
    #|:WEB - [0:0]
    #|-A INPUT -s broken -j WEB
    #|COMMIT
  let diags_edge = @moon_fwcheck.analyze_policy(
    @moon_fwcheck.parse_iptables_v4(rejected_edge).policy,
  )
  let sarif_edge = @json.parse(
    @moon_fwcheck.render_report(Sarif, diagnostics=diags_edge)[:],
  )
  let run_edge = report_items(report_member(sarif_edge, "runs"))[0]
  let results_edge = report_items(report_member(run_edge, "results"))
  let fw006_edge = results_edge.filter(r => {
    report_member(r, "ruleId") == "FW006"
  })
  assert_eq(fw006_edge.length(), 1)
  assert_eq(report_member(fw006_edge[0], "level"), "note")
  let msg_edge = report_string(
    report_member(report_member(fw006_edge[0], "message"), "text"),
  )
  assert_true(msg_edge.contains("incomplete"))
  assert_true(msg_edge.contains("manual review"))
  let complete_missing =
    #|*filter
    #|:INPUT DROP [0:0]
    #|-A INPUT -j GHOST
    #|COMMIT
  let diags_complete = @moon_fwcheck.analyze_policy(
    @moon_fwcheck.parse_iptables_v4(complete_missing).policy,
  )
  let sarif_complete = @json.parse(
    @moon_fwcheck.render_report(Sarif, diagnostics=diags_complete)[:],
  )
  let run_complete = report_items(report_member(sarif_complete, "runs"))[0]
  let results_complete = report_items(report_member(run_complete, "results"))
  let fw005_complete = results_complete.filter(r => {
    report_member(r, "ruleId") == "FW005"
  })
  assert_eq(fw005_complete.length(), 1)
  assert_eq(report_member(fw005_complete[0], "level"), "error")
  let msg_complete = report_string(
    report_member(report_member(fw005_complete[0], "message"), "text"),
  )
  assert_false(msg_complete.contains("incomplete"))
}
