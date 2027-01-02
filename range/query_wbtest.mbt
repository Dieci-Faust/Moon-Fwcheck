///|
// A short completed comparison cannot distinguish the default budgets
// from larger allowances. Check them before either policy is read.
test "omitted native options fix the same context and limits as compare-range" {
  let q = Query::new(
      src="203.0.113.9",
      dst="198.51.100.20",
      sport=@fw.PortRange::single(42000).unwrap(),
      dport=@fw.PortRange::any(),
    ).unwrap().request
  assert_eq((q.ipv6, q.proto, q.chain), (false, Tcp, "INPUT"))
  assert_eq((q.in_iface, q.out_iface, q.ctstate), (None, None, None))
  assert_eq(
    (q.max_regions, q.max_total_steps, q.max_steps),
    (256, 50000, 10000),
  )
}
