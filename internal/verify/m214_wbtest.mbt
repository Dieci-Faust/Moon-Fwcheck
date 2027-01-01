///|
test "M21.4 malformed COMMIT and trailing errors stay on their own side" {
  let broken = @utf8.encode(
    "*filter\r\n:INPUT DROP\r\nCOMMIT \"broken\r\nbad\r\nCOMMIT\r\nbad\r\n",
  )
  let bare = @utf8.encode(":INPUT DROP\nCOMMIT\n")
  for side in [Left, Right] {
    let result = if side == Left {
      m11_preflight(broken, other=bare)
    } else {
      m11_preflight(bare, other=broken)
    }
    guard result is InvalidPolicies(ds) else { fail("expected two bad inputs") }
    assert_eq(ds.length(), 4)
    let offset = if side == Left { 0 } else { 1 }
    let implicit = ds[if side == Left { 3 } else { 0 }]
    assert_eq(implicit.code, "implicitFilter")
    assert_eq(implicit.table_index, Some(0))
    assert_eq(implicit.span, Some(@lib.SourceSpan::new(1, 1, 6)))
    assert_true(implicit.side != side)
    for i, line in [3, 4, 6] {
      let d = ds[offset + i]
      assert_eq(d.side, side)
      assert_eq(d.source_uri, if side == Left { "a" } else { "b" })
      assert_eq(d.code, if i == 0 { "PARSE001" } else { "PARSE002" })
      assert_eq(d.table_index, if line == 6 { None } else { Some(0) })
      let span = if i == 0 {
        @lib.SourceSpan::new(line, 8, 7)
      } else {
        @lib.SourceSpan::new(line, 1, 3)
      }
      assert_eq(d.span, Some(span))
    }
  }
}

///|
test "M21.4 byte rejection does not suppress the other scan at zero fuel" {
  let bad = @utf8.encode(
    "*filter\n:INPUT DROP\n-A INPUT !-s 192.0.2.1 -j DROP\nCOMMIT\n",
  )
  for bytes in [b"\xff", b"*filter\r:INPUT DROP\n", b"\x00"] {
    guard m11_preflight(bytes, other=bad) is InvalidPolicies(ds) else {
      fail("expected both input and syntax diagnostics")
    }
    assert_eq(ds.length(), 2)
    assert_eq(ds[0].side, Left)
    assert_eq(ds[0].code, if bytes == b"\xff" { "encoding" } else { "input" })
    assert_eq(ds[0].table_index, None)
    assert_eq(ds[0].span, None)
    assert_eq(ds[1].side, Right)
    assert_eq(ds[1].code, "missingSeparator")
    assert_eq(ds[1].span, Some(@lib.SourceSpan::new(3, 10, 1)))
  }
}
