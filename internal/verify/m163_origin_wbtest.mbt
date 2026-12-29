///|
// Neither a missing slot nor zero shared fuel should hide a bad selection.
fn m163_reject_origin(pair : PreparedComparison) -> Unit raise {
  let packet = pair.region.comparison_packet(
    pair.proto,
    pair.in_iface,
    out_iface?=pair.out_iface,
  )
  for bad in [pair, { ..pair, max_regions: 0, max_total_steps: 0, }] {
    assert_true(
      (Some(bad.trace_regions()) catch { Invalid(_) => None }) is None,
    )
    assert_true(
      (Some(bad.evaluate_packet(Left, packet)) catch { Invalid(_) => None })
      is None,
    )
  }
}

///|
test "M16.3.2 an empty OUTPUT cannot replace the admitted INPUT with the same default" {
  let other =
    #|*filter
    #|:INPUT DROP
    #|:FORWARD DROP
    #|:OUTPUT DROP
    #|:X -
    #|-A INPUT -j ACCEPT
    #|COMMIT
  let pair = m162_pair(empty_input, other)
  let cells = pair.trace_regions()
  assert_eq(
    summarize_comparison(pair.region, cells, prepared=pair),
    (Different(0), 2),
  )
  for chain in ["OUTPUT", "FORWARD", "X", "MISSING"] {
    let origin = { ..pair.right.origin, chain, }
    m163_reject_origin({ ..pair, right: { ..pair.right, origin, }, })
  }
}

///|
test "M16.3.2 flat input retains its source, table, selection index and declaration spans" {
  guard prepare_sample("# header\n" + empty_input, empty_input) is Ready(pair) else {
    fail("expected two flat IPv4 policies")
  }
  let a = pair.left
  let b = pair.right
  assert_not_eq(a.origin.table_span, b.origin.table_span)
  assert_not_eq(a.origin.chain_span, b.origin.chain_span)
  assert_eq(
    summarize_comparison(pair.region, pair.trace_regions(), prepared=pair),
    (Equivalent, 2),
  )
  for
    origin in [
      { ..a.origin, table: "nat", },
      { ..a.origin, table_index: 1, },
      { ..a.origin, table_span: b.origin.table_span, },
      { ..a.origin, chain_span: b.origin.chain_span, },
      { ..a.origin, source_uri: "other", },
    ] {
    m163_reject_origin({ ..pair, left: { ..a, origin, }, })
  }
  // Replacing the selection must fail even when its new index is copied to origin.
  let text = "*nat\n:INPUT DROP\nCOMMIT\n" + a.text
  let policy = @lib.parse_iptables_v4(text).policy
  let original = @compare.select_table(policy, "filter", Some(1)).unwrap()
  m163_reject_origin({ ..pair, left: { ..a, original, }, })
  let origin = { ..a.origin, table_index: 1, }
  m163_reject_origin({ ..pair, left: { ..a, original, origin, }, })
  // A shared URI alone does not bind an admitted input to the left side.
  let renamed = { ..b, origin: { ..b.origin, side: Left, }, }
  m163_reject_origin({ ..pair, left: renamed, })
}

///|
test "M16.3.2 flat and indexed policies keep their admitted default actions" {
  let allowed = m11_text("-A INPUT -j RETURN").replace(
    old="INPUT DROP",
    new="INPUT ACCEPT",
  )
  let pair = m162_pair(empty_input, allowed)
  assert_eq(
    summarize_comparison(pair.region, pair.trace_regions(), prepared=pair),
    (Different(0), 2),
  )
  m163_reject_origin({ ..pair, left: { ..pair.left, fallback: Accept, }, })
  m163_reject_origin({ ..pair, right: { ..pair.right, fallback: Drop, }, })
}
