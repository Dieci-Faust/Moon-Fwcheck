///|
let m12_json =
  #|{"src":"203.0.113.9/24","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[22,443]}

///|
test "M12.3 one IPv4 TCP range normalizes before opening either policy" {
  let query = parse_comparison_query(m12_json)
  assert_eq(
    query.region.src,
    @lib.IpRange::parse_cidr("203.0.113.0/24").unwrap(),
  )
  assert_eq(
    query.region.dst,
    @lib.IpRange::parse_cidr("198.51.100.20/32").unwrap(),
  )
  assert_eq(query.region.sport, @lib.PortRange::single(42000).unwrap())
  assert_eq(query.region.dport, @lib.PortRange::new(22, 443).unwrap())
  assert_eq(
    (query.max_regions, query.max_total_steps, query.max_steps),
    (256, 50000, 10000),
  )
  for (count, total, steps) in [(0, 0, 1), (256, 50000, 100000)] {
    let raw = m12_json.replace(
      old="\"tcp\"",
      new="\"6\",\"maxRegions\":\{count},\"maxTotalSteps\":\{total},\"maxSteps\":\{steps}",
    )
    let custom = parse_comparison_query(raw)
    assert_eq(custom.region, query.region)
    assert_eq(
      (custom.max_regions, custom.max_total_steps, custom.max_steps),
      (count, total, steps),
    )
  }
}

///|
test "M12.3 range fields are mandatory and no implicit query changes are allowed" {
  let bad = [
    "",
    "[]",
    "{}",
    "[\{m12_json}]",
    m12_json + "{}",
    m12_json.replace(old="/24", new="/33"),
    m12_json.replace(old="198.51.100.20", new="::1"),
    m12_json.replace(old="tcp", new="icmp"),
    m12_json.replace(old="\"proto\":\"tcp\",", new=""),
    m12_json.replace(old="\"sport\":42000,", new=""),
    m12_json.replace(old=",\"dport\":[22,443]", new=""),
    m12_json.replace(old="42000", new="null"),
    m12_json.replace(old="42000", new="4.2e4"),
    m12_json.replace(old="[22,443]", new="[22,21]"),
    m12_json.replace(old="[22,443]", new="[-0,65535]"),
    m12_json.replace(old="[22,443]", new="[0,65536]"),
  ]
  for
    field in [
      "\"src\":\"192.0.2.1\"", "\"chain\":\"input\"", "\"expect\":\"ACCEPT\"", "\"outIface\":\"eth0\"",
      "\"family\":\"ipv4\"", "\"maxSteps\":null", "\"maxSteps\":0", "\"maxSteps\":100001",
      "\"maxTotalSteps\":50001", "\"maxTotalSteps\":1e1", "\"maxRegions\":257", "\"maxRegions\":-1",
      "\"maxRegions\":-0", "\"maxRegions\":1.0000000000000001", "\"maxRegions\":4294967296",
      "\"maxRegions\":0,\"maxRegions\":1",
    ] {
    bad.push(m12_json.replace(old="{", new="{\{field},"))
  }
  for text in bad {
    if (Some(parse_comparison_query(text)) catch { Invalid(_) => None })
      is Some(_) {
      fail("accepted invalid range \{text}")
    }
  }
}

///|
test "M12.3 distinguish a typo in each budget from a valid zero limit" {
  for
    (name, raw, bounds) in [
      ("maxSteps", "100001", "1..100000"),
      ("maxTotalSteps", "50001", "0..50000"),
      ("maxRegions", "257", "0..256"),
    ] {
    let input = m12_json.replace(old="{", new="{\"\{name}\":\{raw},")
    let error = try {
      ignore(parse_comparison_query(input))
      ""
    } catch {
      Invalid(message) => message
    }
    assert_eq(error, "\{name} must be in \{bounds}")
  }
}

///|
test "M12.4 numeric tokens supplied by a caller must contain digits" {
  assert_false(@compare.is_decimal(Json::number(0.0, repr="")))
  assert_true(@compare.is_decimal(Json::number(0.0, repr="0")))
}
