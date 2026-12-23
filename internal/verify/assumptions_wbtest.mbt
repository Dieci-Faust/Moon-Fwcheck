///|
test "implicit default assumptions depend on the verdict and survive insertion" {
  let fragment =
    #|-A INPUT -p tcp --dport 22 -j DROP
    #|-I INPUT 1 -p tcp --dport 23 -j ACCEPT
  let requests = [22, 23, 24].map(port => {
    demand(input_packet(port), Exact(Accept))
  })
  for explicit in [false, true] {
    let rules = if explicit {
      "*filter\n:INPUT ACCEPT\n" + fragment + "\nCOMMIT"
    } else {
      fragment
    }
    let result = evaluate(
      @lib.parse_iptables_v4(rules),
      requests,
      source_uri="p.v4",
      table_index=None,
      max_total_steps=50,
      max_bytes=100000,
    )
    guard parse_verification_report(result.text)
      is { "checks": Array(items), .. } else {
      fail("missing packet checks")
    }
    for i, item in items {
      guard item is Object(fields) else { fail("missing packet check") }
      if !explicit && i == 2 {
        assert_true(item is { "assumptions": ["implicitDefaultAccept"], .. })
      } else {
        assert_false(fields.contains("assumptions"))
      }
    }
  }
}

///|
test "report entry and literal interface assumptions once per range" {
  let rules = "-A INPUT -p tcp --dport 22 -j DROP\n-A OUTPUT -j DROP"
  let input =
    #|[
    #|  {"src":"203.0.113.9","dst":"198.51.100.20","proto":"tcp","sport":0,"dport":[21,23],"expect":"DROP","outIface":"eth+"},
    #|  {"src":"203.0.113.9","dst":"198.51.100.20","proto":"udp","sport":0,"dport":22,"expect":"DROP","chain":"OUTPUT","inIface":"eth0"}
    #|]
  let result = evaluate_ranges(
    @lib.parse_iptables_v4(rules),
    parse_ranges(input, false, max_ranges=2),
    source_uri="p.v4",
    table_index=None,
    max_total_steps=50,
    max_bytes=100000,
  )
  assert_true(
    parse_verification_report(result.text)
    is {
      "checks": [
        {
          "status": "VIOLATED",
          "assumptions": [
            "implicitDefaultAccept",
            "inputWithOutputInterface",
            "literalInterfacePlus",
          ],
          ..
        },
        { "status": "PROVEN", "assumptions": ["outputWithInputInterface"], .. },
      ],
      ..
    },
  )
}
