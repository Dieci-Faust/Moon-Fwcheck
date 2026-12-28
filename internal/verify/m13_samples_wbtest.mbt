///|
fn M13Domain::query(q : M13Domain) -> Json {
  {
    "src": Json::string("\{m11_dotted(q.src.0)}/\{q.src.1}"),
    "dst": Json::string("\{m11_dotted(q.dst.0)}/\{q.dst.1}"),
    "proto": "tcp",
    "sport": @json.to_json([q.sport.0, q.sport.1]),
    "dport": @json.to_json([q.dport.0, q.dport.1]),
  }
}

///|
// Recover coordinates from the ordinal independently of the nested loops.
// Mask host bits without relying on m11_block's interval arithmetic.
fn m13_check_rows(sample : M13Case, checksum : UInt32) -> String raise {
  let q = sample.domain
  let rows = sample.rows()
  assert_eq(Some(rows.length()), q.size())
  let ns = q.sport.1 - q.sport.0 + 1
  let nd = q.dport.1 - q.dport.0 + 1
  let hosts = 1 << (32 - q.dst.1)
  let src = q.src.0 & (0xffffffffU << (32 - q.src.1))
  let dst = q.dst.0 & (0xffffffffU << (32 - q.dst.1))
  let actions = StringBuilder()
  for i, row in rows {
    let p = row.point
    errdefer println(
      "\{sample.name}[\{i}] TCP \{m11_dotted(p.src)}:\{p.sport} -> \{m11_dotted(p.dst)}:\{p.dport}",
    )
    assert_eq(p.src, src + (i / nd / ns / hosts).reinterpret_as_uint())
    assert_eq(p.dst, dst + (i / nd / ns % hosts).reinterpret_as_uint())
    assert_eq(p.sport, q.sport.0 + i / nd % ns)
    assert_eq(p.dport, q.dport.0 + i % nd)
    assert_eq(row.left, m13_reference(sample.left.model, p))
    assert_eq(row.right, m13_reference(sample.right.model, p))
    actions.write_char(
      match (row.left, row.right) {
        (Deny, Deny) => '.'
        (Permit, Deny) => 'L'
        (Deny, Permit) => 'R'
        (Permit, Permit) => 'B'
      },
    )
  }
  let mask = actions.to_string()
  let payload : Json = {
    "name": Json::string(sample.name),
    "left": Json::string(sample.left.text),
    "right": Json::string(sample.right.text),
    "range": q.query(),
    "actions": Json::string(mask),
  }
  let line = payload.stringify()
  if @env.get_env_var("FWCHECK_M13_DUMP") == Some("1") {
    println(line)
  }
  // FNV-1a detects fixture drift (including an address shift that leaves
  // all four action counts unchanged). Never use it to decide a packet.
  let mut h = 2166136261U
  for byte in @utf8.encode(line) {
    h = (h ^ byte.to_uint()) * 16777619U
  }
  assert_eq(h, checksum)
  mask
}

///|
test "M13.1 hand answers pin each packet and direction" {
  let checksums = [
    0xe83d6566U, 0x28fb72c7U, 0x366f3e4cU, 0xe2a31a7eU, 0x97b36834U, 0x510f9b89U,
    0xb28f110dU, 0xc559bef2U,
  ]
  let hand = m13_hand()
  assert_eq(hand.length(), 8)
  assert_eq(checksums.length(), hand.length())
  let mut total = 0
  for i, pair in hand {
    let (sample, expected) = pair
    errdefer println(sample.name)
    assert_eq(m13_check_rows(sample, checksums[i]), expected)
    total += expected.length()
  }
  assert_eq(total, 356)
}

///|
test "M13.1 seeded packets match the ordered integer reference" {
  let checksums = [
    0x87462bd7U, 0x3b91ba04U, 0xfbda30ecU, 0x136ef2abU, 0x8a40b514U, 0x0f948f5dU,
    0x00166220U, 0xe25ca3efU, 0x69d8b409U, 0xe02bf0b3U, 0x3eeb0111U, 0x4d44cb87U,
    0x0990fa35U, 0xb4bc9201U, 0xbb4e9023U, 0x6c0c1d03U, 0x29b32acbU, 0x10b568ebU,
    0xb3c48adcU, 0x9aa6ae39U, 0xb4fa82f8U, 0x70f4e883U, 0x5b534c4bU, 0x20aeed64U,
    0xfc989b26U, 0x5cd2887cU, 0xa8207cb6U, 0x65fbaefdU, 0xcf9369caU, 0x33a78cdfU,
    0x7dbd6778U, 0x8c2b44e0U,
  ]
  let generated = m13_generated()
  assert_eq(generated.length(), 32)
  assert_eq(checksums.length(), generated.length())
  let counts = [0, 0, 0, 0]
  for i, sample in generated {
    errdefer println(sample.name)
    assert_eq(sample.name, "seeded-\{i}")
    let mask = m13_check_rows(sample, checksums[i])
    assert_eq(mask.length(), 256)
    for c in mask {
      let slot = match c {
        '.' => 0
        'R' => 1
        'L' => 2
        'B' => 3
        _ => fail("unexpected action pair")
      }
      counts[slot] += 1
    }
  }
  assert_eq(counts, [1816, 2200, 2336, 1840])
}

///|
// One-way sanity check only: parsing cannot supply a point, predicate or
// expected answer to the independent tests above. Includes shadowed rules.
fn m13_check_inputs(sample : M13Case) -> Unit raise {
  fn fixture(p : M13Policy, uri : String) -> M11Fixture raise {
    m11_fixture(uri, p.text, p.model.rules, fallback=p.model.fallback)
  }
  errdefer println(sample.name)
  let q = sample.domain
  let parsed = parse_comparison_query(q.query().stringify()).region
  guard parsed.src is V4(s) && parsed.dst is V4(d) else {
    fail("expected IPv4")
  }
  assert_eq((s.start, s.end), m11_block(q.src.0, q.src.1))
  assert_eq((d.start, d.end), m11_block(q.dst.0, q.dst.1))
  assert_eq((parsed.sport.start, parsed.sport.end), q.sport)
  assert_eq((parsed.dport.start, parsed.dport.end), q.dport)
  let left = fixture(sample.left, "left")
  let right = fixture(sample.right, "right")
  ignore(m11_pair(left, right, 1, all_addresses=true))
}

///|
test "M13.1 raw policies and ranges agree with the independent inputs" {
  let all = m13_hand().map(pair => pair.0) + m13_generated()
  for sample in all {
    m13_check_inputs(sample)
  }
}
