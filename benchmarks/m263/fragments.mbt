///|
// Staged only in the experimental verify package. A strict interior hit
// implies both neighbors exist, even across a carry or borrow in IPv6.
fn split_source(
  domain : @lib.IpRange,
  excluded : @lib.IpRange,
) -> (@lib.IpRange, @lib.IpRange)? {
  match (domain, excluded) {
    (V4(d), V4(x)) if d.start < x.start && x.end < d.end =>
      Some(
        (
          V4(@lib.Ipv4Range::new(d.start, x.start - 1U).unwrap()),
          V4(@lib.Ipv4Range::new(x.end + 1U, d.end).unwrap()),
        ),
      )
    (V6(d), V6(x)) if d.start < x.start && x.end < d.end =>
      Some(
        (
          V6(@lib.Ipv6Range::new(d.start, previous_ipv6(x.start)).unwrap()),
          V6(@lib.Ipv6Range::new(next_ipv6(x.end), d.end).unwrap()),
        ),
      )
    _ => None
  }
}

///|
// A provider index denotes one call domain, not one source line.
// Keep the original selector for all axes and for global fallback.
// Only the sweep sees the replacement ranges. A second reference to
// the same cut cannot add a boundary or execute a rule a second time.
fn PreparedComparison::trace_fragment_regions(
  self : PreparedComparison,
  scan_limit~ : Int32 = LocalScanLimit,
) -> Array[ComparisonCell] raise VerifyError {
  let mut fallback = false
  let remainders = []
  let extra = []
  self.trace_partition(
    (r, cuts, limit) => {
      // Flat providers can follow the last callback. Check the final
      // count before extending this traversal's private provider array.
      if fallback || cuts.length() + extra.length() > scan_limit {
        return partition(r, cuts, limit)
      }
      for (i, src) in extra {
        remainders.push((cuts.length(), src))
        cuts.push(cuts[i])
      }
      local_partition(r, cuts, limit, scan_limit, remainders~)
    },
    on_cut=(rule, domain, index) => {
      if fallback ||
        index + extra.length() >= scan_limit ||
        rule.negate_dst_ip ||
        rule.negate_src_port {
        fallback = true
      } else if rule.negate_src_ip {
        let excluded = rule.match_space.src_ip
        if local_source_remainder(domain, excluded) is Some(live) {
          remainders.push((index, live))
        } else if split_source(domain, excluded) is Some((left, right)) {
          remainders.push((index, left))
          extra.push((index, right))
        } else {
          fallback = true
        }
      }
    },
  )
}

///|
pub fn ComparisonQuery::compare_fragment_bytes(
  self : ComparisonQuery,
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
  self.compare_with(left, right, left_uri~, right_uri~, pair => {
    pair.trace_fragment_regions()
  })
}
