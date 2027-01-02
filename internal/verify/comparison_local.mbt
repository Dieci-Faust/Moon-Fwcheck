///|
// Bound extra selector visits, not the size of the input or the report.
// Each visit may inspect a bounded multiport list. A switch in the middle
// of the traversal must preserve every prefix already emitted.
const LocalScanLimit : Int32 = 65536

///|
// Each cursor belongs to exactly one increasing traversal of a partitioned
// axis. Charge once for all starts, then only for rechecking live intervals.
// Sort cut providers privately. The evaluator still reads both policies in
// their original order. No end+1 sentinel is needed, even at the IPv6 maximum.
fn[T] sweep(
  events : Array[(T, @lib.MatchSpace)],
  compare_start : (T, T) -> Int32,
  before : (T, T) -> Bool,
  reserve : (Int32) -> Bool,
) -> (T) -> Array[@lib.MatchSpace]? {
  events.sort_by((a, b) => compare_start(a.0, b.0))
  let mut index = 0
  let mut live : Array[(T, @lib.MatchSpace)] = []
  band => {
    guard reserve(live.length()) else { return None }
    live = live.filter(e => !before(e.0, band))
    while index < events.length() {
      let e = events[index]
      if before(band, e.0) {
        break
      }
      if !before(e.0, band) {
        live.push(e)
      }
      index += 1
    }
    Some(live.map(e => e.1))
  }
}

///|
fn address_cursor(
  cuts : Array[@lib.MatchSpace],
  axis : Axis[@lib.IpRange],
  field : (@lib.MatchSpace) -> @lib.IpRange,
  reserve : (Int32) -> Bool,
) -> (@lib.IpRange) -> Array[@lib.MatchSpace]? {
  // No transitions means no possible narrowing inside this band.
  if axis.length == 1 {
    return _ => Some(cuts)
  }
  if axis.length == 2 || cuts.length() <= 1 {
    return band => {
      if reserve(cuts.length()) {
        Some(cuts.filter(m => field(m).overlaps(band)))
      } else {
        None
      }
    }
  }
  if !reserve(cuts.length()) {
    return _ => None
  }
  sweep(
    cuts.map(m => (field(m), m)),
    (a, b) => {
      match (a, b) {
        (V4(x), V4(y)) => Compare::compare(x.start, y.start)
        (V6(x), V6(y)) => Compare::compare(x.start, y.start)
        (V4(_), V6(_)) => -1
        (V6(_), V4(_)) => 1
      }
    },
    (a, b) => {
      match (a, b) {
        (V4(x), V4(y)) => x.end < y.start
        (V6(x), V6(y)) => x.end < y.start
        (V4(_), V6(_)) => true
        (V6(_), V4(_)) => false
      }
    },
    reserve,
  )
}

///|
fn sport_cursor(
  cuts : Array[@lib.MatchSpace],
  axis : Axis[@lib.PortRange],
  reserve : (Int32) -> Bool,
) -> (@lib.PortRange) -> Array[@lib.MatchSpace]? {
  if axis.length == 1 {
    return _ => Some(cuts)
  }
  if axis.length == 2 || cuts.length() <= 1 {
    return band => {
      if reserve(cuts.length()) {
        let ports = @lib.PortSet::from_range(band)
        Some(cuts.filter(m => m.src_port.overlaps(ports)))
      } else {
        None
      }
    }
  }
  // One index entry per provider, including multiport rules. Charging
  // every interval up front could exhaust the cap on out-of-query ports.
  // A bounding interval only selects candidates. Retest the original
  // set on each band to exclude holes before introducing dport cuts.
  guard reserve(cuts.length()) else { return _ => None }
  let mut holes = false
  let events = cuts.map(m => {
    let ranges = m.src_port.ranges()
    if ranges.length() == 1 {
      (ranges[0], m)
    } else {
      holes = true
      let span = @lib.PortRange::new(
        ranges[0].start,
        ranges[ranges.length() - 1].end,
      ).unwrap()
      (span, m)
    }
  })
  let candidates = sweep(
    events,
    (a, b) => a.start.compare(b.start),
    (a, b) => a.end < b.start,
    reserve,
  )
  if !holes {
    return candidates
  }
  band => {
    guard candidates(band) is Some(live) else { return None }
    let ports = @lib.PortSet::from_range(band)
    Some(live.filter(m => m.src_port.overlaps(ports)))
  }
}

///|
priv struct GlobalInnerAxes {
  dst : Axis[@lib.IpRange]
  sport : Axis[@lib.PortRange]
  dport : Axis[@lib.PortRange]
}

///|
// Keep D minus S only if it is one closed interval. A disjoint exclusion
// is true throughout D, even if CutDomain::cuts used D as a placeholder.
// Empty differences are normally removed earlier by tuple_coverage.
fn local_source_remainder(
  domain : @lib.IpRange,
  excluded : @lib.IpRange,
) -> @lib.IpRange? {
  guard domain.same_family(excluded) else { return None }
  guard domain.intersect(excluded) is Some(hit) else { return Some(domain) }
  match (domain, hit) {
    (V4(d), V4(s)) if s.start == d.start && s.end < d.end =>
      Some(V4(@lib.Ipv4Range::new(s.end + 1U, d.end).unwrap()))
    (V4(d), V4(s)) if s.end == d.end && d.start < s.start =>
      Some(V4(@lib.Ipv4Range::new(d.start, s.start - 1U).unwrap()))
    (V6(d), V6(s)) if s.start == d.start && s.end < d.end =>
      Some(V6(@lib.Ipv6Range::new(next_ipv6(s.end), d.end).unwrap()))
    (V6(d), V6(s)) if s.end == d.end && d.start < s.start =>
      Some(V6(@lib.Ipv6Range::new(d.start, previous_ipv6(s.start)).unwrap()))
    _ => None
  }
}

///|
fn local_partition(
  r : Region,
  cuts : Array[@lib.MatchSpace],
  limit : Int32,
  scan_limit : Int32,
  remainders~ : Array[(Int32, @lib.IpRange)] = [],
) -> (Array[Region], Array[Region]) {
  if limit <= 0 || cuts.is_empty() || cuts.length() > scan_limit {
    return partition(r, cuts, limit)
  }
  let mut remaining = scan_limit
  let mut global : GlobalInnerAxes? = None
  fn reserve(count : Int32) -> Bool {
    if global is Some(_) || count > remaining {
      return false
    }
    remaining -= count
    true
  }
  fn fallback() -> GlobalInnerAxes {
    if global is Some(axes) {
      return axes
    }
    // Materialize the original inner axes only once. Never truncate a
    // filter or discard local axes already on the traversal stack.
    let axes : GlobalInnerAxes = {
      dst: address_axis(cuts, r.dst, source=false),
      sport: port_axis(cuts, r.sport, source=true),
      dport: port_axis(cuts, r.dport, source=false),
    }
    global = Some(axes)
    axes
  }
  // Retain the original source boundaries and all fallback axes. Only
  // the candidate cursor uses the live side of a negated source test.
  let sources = address_axis(cuts, r.src, source=true)
  let candidates = if remainders.is_empty() {
    cuts
  } else {
    let live = cuts.copy()
    for (i, src) in remainders {
      let m = cuts[i]
      live[i] = @lib.MatchSpace::from_port_sets(
        src,
        m.dst_ip,
        m.proto,
        m.src_port,
        m.dst_port,
      ).unwrap()
    }
    live
  }
  let by_source = address_cursor(candidates, sources, m => m.src_ip, reserve)
  partition_prefix(
    r,
    limit,
    sources,
    src => {
      guard by_source(src) is Some(live) else {
        return (_ => None, fallback().dst)
      }
      let dst = address_axis(live, r.dst, source=false)
      (address_cursor(live, dst, m => m.dst_ip, reserve), dst)
    },
    (by_src, dst) => {
      guard by_src(dst) is Some(live) else {
        return (_ => None, fallback().sport)
      }
      let sports = port_axis(live, r.sport, source=true)
      // A fixed destination port cannot be split by any source port.
      if r.dport.start == r.dport.end {
        return (_ => Some([]), sports)
      }
      (sport_cursor(live, sports, reserve), sports)
    },
    (by_dst, sport) => {
      guard by_dst(sport) is Some(live) else { return fallback().dport }
      port_axis(live, r.dport, source=false)
    },
  )
}

///|
// Record by cut index: the same rule can be reached with different bounds.
// An unsupported projection on either side keeps the original global grid.
fn PreparedComparison::trace_legacy_local_regions(
  self : PreparedComparison,
  scan_limit~ : Int32 = LocalScanLimit,
) -> Array[ComparisonCell] raise VerifyError {
  let mut use_global = false
  let remainders = []
  self.trace_partition(
    (r, cuts, limit) => {
      if use_global {
        partition(r, cuts, limit)
      } else {
        local_partition(r, cuts, limit, scan_limit, remainders~)
      }
    },
    on_cut=(rule, src, index) => {
      if use_global ||
        index >= scan_limit ||
        rule.negate_dst_ip ||
        rule.negate_src_port {
        use_global = true
      } else if rule.negate_src_ip {
        match local_source_remainder(src, rule.match_space.src_ip) {
          Some(live) => remainders.push((index, live))
          None => use_global = true
        }
      }
    },
  )
}

///|
fn PreparedComparison::trace_local_regions(
  self : PreparedComparison,
  scan_limit~ : Int32 = LocalScanLimit,
) -> Array[ComparisonCell] raise VerifyError {
  self.trace_legacy_local_regions(scan_limit~)
}

///|
/// Historical local cuts from before the adaptive production grid.
pub fn ComparisonQuery::compare_legacy_local_bytes(
  self : ComparisonQuery,
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
  self.compare_with(left, right, left_uri~, right_uri~, pair => {
    pair.trace_legacy_local_regions()
  })
}

///|
/// Opt in to local cuts. Cell numbers and budget-limited results are grid-specific.
pub fn ComparisonQuery::compare_local_bytes(
  self : ComparisonQuery,
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
  self.compare_with(left, right, left_uri~, right_uri~, pair => {
    pair.trace_local_regions()
  })
}
