///|
fn histogram(rows : Array[Point]) -> Map[String, Int32] {
  let counts : Map[String, Int32] = Map([])
  for row in rows {
    let key = StringBuilder()
    for side in [row.left, row.right] {
      for hit in side.matches {
        key.write_char(if hit { '1' } else { '0' })
      }
    }
    let bits = key.to_string()
    counts[bits] = counts.get(bits).unwrap_or(0) + 1
  }
  counts
}

///|
fn stop(side : Answer) -> (String, Int32, Int32) {
  (side.verdict, side.line, side.steps)
}

///|
test "M23 all rule bits survive first-match termination" {
  let a = answer([(true, "ACCEPT"), (true, "DROP")], start=3, policy=2)
  assert_eq(a.matches, [true, true])
  assert_eq(stop(a), ("ACCEPT", 3, 1))
}

///|
test "M23 port groups keep the hole and the two change directions" {
  let rows = ports()
  assert_eq(rows.length(), 32)
  assert_eq(histogram(rows), { "00": 18, "01": 6, "10": 2, "11": 6 })
  // Columns are ports 21-24. Projecting the newly allowed ports onto
  // all eight sources would incorrectly include .2:24 and .3:24.
  let table = ["0101", "0101", "0000", "0000", "0101", "0101", "0101", "0101"]
  for i, p in rows {
    assert_eq(p.src, "192.0.2.\{i / 4}")
    assert_eq(p.dport, 21 + i % 4)
    let before = if i % 4 == 1 { ("ACCEPT", 3, 1) } else { ("DROP", 2, 2) }
    let after = if table[i / 4][i % 4] == '1' {
      ("ACCEPT", 3, 1)
    } else {
      ("DROP", 2, 2)
    }
    assert_eq(stop(p.left), before)
    assert_eq(stop(p.right), after)
  }
}

///|
test "M23 SSH separates the retained source from both disjoint intervals" {
  let rows = ssh()
  assert_eq(rows.length(), 256)
  assert_eq(histogram(rows), { "001000": 255, "001001": 1 })
  for i, p in rows {
    assert_eq(p.src, "192.0.2.\{i}")
    assert_eq(stop(p.left), ("ACCEPT", 8, 3))
    assert_eq(
      stop(p.right),
      if i == 10 {
        ("ACCEPT", 8, 3)
      } else {
        ("DROP", 3, 4)
      },
    )
  }
}

///|
test "M23 negation keeps membership distinct from terminal actions" {
  let rows = negated()
  assert_eq(rows.length(), 4096)
  assert_eq(histogram(rows), { "0000": 4091, "1010": 4, "0101": 1 })
  for i, p in rows {
    assert_eq(p.src, "192.0.2.\{i / 512}")
    assert_eq(p.dst, "198.51.100.\{i / 64 % 8}")
    assert_eq(p.sport, 1000 + i / 8 % 8)
    assert_eq(p.dport, 2000 + i % 8)
    // Independent ordinals in a four-digit base-8 domain.
    match i {
      73 | 585 | 1097 | 1609 => {
        assert_eq(stop(p.left), ("ACCEPT", 3, 1))
        assert_eq(stop(p.right), ("ACCEPT", 3, 1))
      }
      3510 => {
        assert_eq(stop(p.left), ("ACCEPT", 4, 2))
        assert_eq(stop(p.right), ("DROP", 4, 2))
      }
      _ => {
        assert_eq(stop(p.left), ("DROP", 2, 3))
        assert_eq(stop(p.right), ("DROP", 2, 3))
      }
    }
  }
}
