///|
let probe =
  #|{"src":"192.0.2.1","dst":"198.51.100.2","proto":"udp","sport":0,"dport":65535}

///|
test "validate the whole list before replay and identify an invalid query" {
  let q = parse_queries("[\{probe},\{probe}]", false, max_packets=2)
  assert_eq(q.length(), 2)
  assert_eq(q[0].packet.src_port, 0)
  assert_eq(q[0].packet.dst_port, 65535)
  assert_eq(q[0].chain, "INPUT")
  assert_eq(q[0].max_steps, 10000)
  for
    replacement in [
      "65536", "-1", "0.99999999999999999", "65535.00000000000001", "-1e-600", "1e3",
      "null", "\"22\"", "1,\"chain\":\"\"", "1,\"inIface\":\"eth 0\"", "1,\"maxSteps\":100001",
      "1,\"maxSteps\":0", "1,\"table\":\"nat\"", "1,\"chan\":\"FORWARD\"",
    ] {
    let bad = probe.replace_all(old="65535", new=replacement)
    let message = try {
      ignore(parse_queries("[\{probe},\{bad}]", false, max_packets=2))
      ""
    } catch {
      Invalid(reason) => reason
    }
    assert_true(message.has_prefix("packets[1]"))
  }
  for
    bad in [
      "[]",
      "[\{probe},\{probe}]",
      probe,
      "[\{probe}]".replace_all(old="65535", new="0,\"dport\":1"),
      "[\{probe}]".replace_all(old="udp", new="esp"),
      "[\{probe}]".replace_all(old="udp", new="any"),
      "[\{probe}]".replace_all(old="192.0.2.1", new="2001:db8::1"),
    ] {
    assert_true(
      (Some(parse_queries(bad, false, max_packets=1)) catch { _ => None })
      is None,
    )
  }
}

///|
test "report sizes count UTF-8 across both sides and reject partial results" {
  let queries = parse_queries("[\{probe}]", false, max_packets=1)
  let parsed = @lib.parse_iptables_v4("-A INPUT -j DROP")
  fn output(
    format : @lib.ReportFormat,
    max_bytes : Int32,
  ) -> String raise CompareError {
    evaluate(
      parsed,
      parsed,
      queries,
      left_uri="月.v4",
      right_uri="月.v4",
      left_index=None,
      right_index=None,
      max_total_steps=2,
      max_bytes~,
      format~,
    ).text
  }
  for format in [@lib.ReportFormat::Json, Sarif] {
    let text = output(format, 100000)
    let size = @utf8.encode(text).length()
    assert_eq(output(format, size), text)
    assert_true((Some(output(format, size - 1)) catch { _ => None }) is None)
  }
}

///|
test "reports preserve escaped trace data and the original SARIF step order" {
  let q = parse_queries("[\{probe}]", false, max_packets=1)[0]
  let uri = "dir/%25file.v4"
  let parsed = @lib.parse_iptables_v4("-A INPUT -j LOG\n-A INPUT -j DROP")
  let other = { ..q, chain: "no\",\\\"properties\\\":{🙂", }
  let queries = [q, other, q]
  let expected = queries.map(query => {
    @lib.trace_packet(parsed.policy, query.packet, "filter", query.chain)
  })
  for format in [@lib.ReportFormat::Json, Sarif] {
    let rendered = evaluate(
      parsed,
      parsed,
      queries,
      left_uri=uri,
      right_uri=uri,
      left_index=None,
      right_index=None,
      max_total_steps=8,
      max_bytes=100000,
      format~,
    )
    assert_true(rendered.undecided)
    let batch = @json.parse(rendered.text, reject_duplicate_keys=true)
    let single = @json.parse(
      @lib.render_report(format, source_uri=uri, traces=expected),
    )
    match (batch, single) {
      ({ "packets": Array(items), .. }, { "traces": Array(traces), .. }) => {
        assert_eq(items.length(), 3)
        for i, item in items {
          guard item is { "left": a, "right": b, .. } else {
            fail("missing traces")
          }
          assert_eq(a, traces[i])
          assert_eq(b, traces[i])
        }
      }
      (
        { "runs": Array(runs), .. },
        { "runs": [{ "results": Array(want), .. }], .. },
      ) => {
        assert_eq(runs.length(), 2)
        for run in runs {
          guard run is { "results": Array(results), .. } else {
            fail("missing results")
          }
          assert_eq(results.length(), 3)
          for i, result in results {
            guard result is { "properties": Object(props), .. } else {
              fail("missing properties")
            }
            assert_eq(props["packetIndex"], @json.to_json(i))
            for
              key in [
                "packetIndex", "side", "tableIndex", "sourceUri", "classification",
                "firstDifference",
              ] {
              props.remove(key)
            }
            assert_eq(result, want[i])
          }
        }
      }
      _ => fail("reports have different formats")
    }
  }
}
