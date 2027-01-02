///|
// Production local cuts use this entry. A clipped cut can be a placeholder,
// so keep the actual exclusion and its incoming domain, keyed by provider.
priv struct Exclusion {
  index : Int32
  domain : @lib.IpRange
  excluded : @lib.IpRange
}

///|
// A sufficient condition for a source-independent inner grid. Destination
// and source port must each form one band. For every destination-port cut,
// track the source addresses still lacking a provider. A positive covering
// the query clears the gap. Full-domain negatives intersect it with their
// excluded ranges. Ignore other providers as witnesses, but keep their cuts.
fn shared_port_cuts(
  r : Region,
  cuts : Array[@lib.MatchSpace],
  exclusions : Array[Exclusion],
  work : Int32,
) -> Array[@lib.MatchSpace]? {
  let gaps : Map[Int32, @lib.IpRange?] = Map([])
  let witnesses = []
  let sports = @lib.PortSet::from_range(r.sport)
  let mut cursor = 0
  let mut covered : @lib.PortSet? = None
  let mut remaining = work - cuts.length()
  if remaining < 0 {
    return None
  }
  for i, m in cuts {
    if !m.dst_ip.contains(r.dst) || !m.src_port.contains(sports) {
      return None
    }
    let negative = cursor < exclusions.length() && exclusions[cursor].index == i
    if negative {
      cursor += 1
    }
    let ports = m.dst_port
    if ports.is_any() || (covered is Some(known) && ports == known) {
      continue
    }
    let runs = ports.ranges()
    remaining -= runs.length()
    if remaining < 0 {
      return None
    }
    let mut added = false
    let mut complete = true
    fn visit(start : Int32) -> Bool {
      guard r.dport.start < start && start <= r.dport.end else { return true }
      let gap = match gaps.get(start) {
        Some(None) => return true
        Some(Some(gap)) => gap
        None => {
          if gaps.length() == 256 {
            return false
          }
          added = true
          r.src
        }
      }
      let next = if negative {
        let entry = exclusions[cursor - 1]
        if entry.domain == r.src {
          gap.intersect(entry.excluded)
        } else {
          Some(gap)
        }
      } else if m.src_ip.contains(r.src) {
        None
      } else {
        Some(gap)
      }
      gaps[start] = next
      if next is Some(_) {
        complete = false
      }
      true
    }
    for band in runs {
      if !visit(band.start) || !visit(band.end + 1) {
        return None
      }
    }
    if added {
      witnesses.push(m)
    }
    if complete {
      covered = Some(ports)
    }
  }
  for _, gap in gaps {
    if gap is Some(_) {
      return None
    }
  }
  Some(witnesses)
}

///|
// A strict interior hit implies both neighbors exist, even across a carry
// or borrow in IPv6. Production keeps this helper next to the adaptive grid.
fn split_source_interval(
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
fn ip_range_key(range : @lib.IpRange) -> String {
  match range {
    V4(v) => "4:\{v.start}:\{v.end}"
    V6(v) => "6:\{v.start.hi}:\{v.start.lo}:\{v.end.hi}:\{v.end.lo}"
  }
}

///|
fn group_key(negative : Bool, space : @lib.MatchSpace) -> String {
  "\{negative}|\{ip_range_key(space.src_ip)}|\{space.dst_port.to_string()}"
}

///|
// An almost-shared grid still needs local cuts. Compress repeated
// providers, never repeated instructions. Pool one lookup per provider
// across the input, including visits to groups in each band.
priv struct WeightedCut {
  space : @lib.MatchSpace
  negative : Bool
  mut weight : Int32
}

///|
fn grouped_port_grid(
  r : Region,
  cuts : Array[@lib.MatchSpace],
  exclusions : Array[Exclusion],
  limit : Int32,
  scan_limit : Int32,
) -> (Array[Region], Array[Region])? {
  let starts = cuts.length() + exclusions.length()
  if exclusions.is_empty() || starts > scan_limit {
    return None
  }
  let groups : Array[WeightedCut] = []
  // Lookup cost is one charged visit per provider, independent of the
  // first-appearance order. The previous linear scan made a late hot key
  // exhaust the budget on scattered groups.
  let index : Map[String, Int32] = Map([])
  let mut work = 16 * cuts.length()
  let sports = @lib.PortSet::from_range(r.sport)
  let mut cursor = 0
  for i, m in cuts {
    if !m.dst_ip.contains(r.dst) || !m.src_port.contains(sports) {
      return None
    }
    let negative = cursor < exclusions.length() && exclusions[cursor].index == i
    if negative {
      let entry = exclusions[cursor]
      if entry.domain != r.src || m.src_ip != entry.excluded {
        return None
      }
      cursor += 1
    }
    if work == 0 {
      return None
    }
    work -= 1
    let key = group_key(negative, m)
    match index.get(key) {
      Some(slot) => groups[slot].weight += 1
      None => {
        if negative && split_source_interval(r.src, m.src_ip) is None {
          return None
        }
        index[key] = groups.length()
        groups.push({ space: m, negative, weight: 1, })
      }
    }
  }
  if groups.length() == cuts.length() {
    return None
  }
  let reps = groups.map(g => g.space)
  let sources = address_axis(reps, r.src, source=true)
  // Reserve even unvisited bands. A miss leaves the fragment sweep intact.
  if sources.length > work / groups.length() {
    return None
  }
  let destinations = address_axis([], r.dst, source=false)
  let ports = port_axis([], r.sport, source=true)
  let all_ports = port_axis(reps, r.dport, source=false)
  // A strict interior exclusion implies >= 3 bands, so M26.3 uses
  // sweep(), charging both fragment starts, then the PREVIOUS live set.
  // At most one of a negative provider's two pieces is live per band.
  let mut remaining = scan_limit - starts
  let mut previous = 0
  Some(
    partition_prefix(
      r,
      limit,
      sources,
      src => {
        if previous > remaining {
          return (all_ports, destinations)
        }
        remaining -= previous
        previous = 0
        let active = []
        for g in groups {
          if g.space.src_ip.overlaps(src) != g.negative {
            active.push(g.space)
            previous += g.weight
          }
        }
        (port_axis(active, r.dport, source=false), destinations)
      },
      (by_src, _) => (by_src, ports),
      (by_src, _) => by_src,
    ),
  )
}

///|
// The extra probe has its own bound. Never debit the M26.3 sweep on a miss:
// that would move the first fallback and change budget-limited evidence.
fn PreparedComparison::trace_adaptive_regions(
  self : PreparedComparison,
  scan_limit~ : Int32 = LocalScanLimit,
  on_choice? : (Bool) -> Unit,
  on_group? : () -> Unit,
) -> Array[ComparisonCell] raise VerifyError {
  let mut fallback = false
  let exclusions = []
  self.trace_partition(
    (r, cuts, limit) => {
      let global = fallback || cuts.length() > scan_limit
      let shared = if global || exclusions.is_empty() {
        None
      } else {
        shared_port_cuts(r, cuts, exclusions, LocalScanLimit)
      }
      if on_choice is Some(record) {
        record(shared is Some(_))
      }
      if global {
        return partition(r, cuts, limit)
      }
      if shared is Some(witnesses) {
        // Keep all original source boundaries. One provider introducing
        // each distinct port cut suffices, even across multiple chains.
        let sources = address_axis(cuts, r.src, source=true)
        let destinations = address_axis([], r.dst, source=false)
        let sports = port_axis([], r.sport, source=true)
        let dports = port_axis(witnesses, r.dport, source=false)
        return partition_prefix(
          r,
          limit,
          sources,
          _ => ((), destinations),
          (_, _) => ((), sports),
          (_, _) => dports,
        )
      }
      if grouped_port_grid(r, cuts, exclusions, limit, scan_limit) is Some(grid) {
        if on_group is Some(record) {
          record()
        }
        return grid
      }
      let remainders = []
      let extra = []
      for entry in exclusions {
        let { index, domain, excluded, } = entry
        if local_source_remainder(domain, excluded) is Some(live) {
          remainders.push((index, live))
        } else if split_source_interval(domain, excluded) is Some((left, right)) {
          if cuts.length() + extra.length() >= scan_limit {
            return partition(r, cuts, limit)
          }
          remainders.push((index, left))
          remainders.push((cuts.length() + extra.length(), right))
          extra.push(cuts[index])
        } else {
          return partition(r, cuts, limit)
        }
      }
      for m in extra {
        cuts.push(m)
      }
      local_partition(r, cuts, limit, scan_limit, remainders~)
    },
    on_cut=(rule, domain, index) => {
      if fallback ||
        index >= scan_limit ||
        rule.negate_dst_ip ||
        rule.negate_src_port {
        fallback = true
      } else if rule.negate_src_ip {
        exclusions.push({ index, domain, excluded: rule.match_space.src_ip, })
      }
    },
  )
}

///|
pub fn ComparisonQuery::compare_adaptive_bytes(
  self : ComparisonQuery,
  left : Bytes,
  right : Bytes,
  left_uri~ : String,
  right_uri~ : String,
) -> Result[ComparisonReport, ReadOnlyArray[PolicyDiagnostic]] raise VerifyError {
  self.compare_with(left, right, left_uri~, right_uri~, pair => {
    pair.trace_adaptive_regions()
  })
}
