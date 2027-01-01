///|
/// Traces stop before the first rule in an incomplete table. Keep duplicate
/// chains separate so a terminal rule in one cannot hide cuts in another.
fn partition_index(table : @lib.Table?) -> Map[String, Array[@lib.Chain]] {
  let index : Map[String, Array[@lib.Chain]] = Map([])
  if table is Some(t) && t.committed && !t.has_parse_errors {
    for chain in t.chains {
      match index.get(chain.name) {
        None => index[chain.name] = [chain]
        Some(previous) => previous.push(chain)
      }
    }
  }
  index
}

///|
/// Same direction as trace_interface_matches. Only a rule can supply a
/// wildcard. A missing interface is unknown except for the empty prefix.
fn interface_matches(
  pattern : String?,
  negated : Bool,
  actual : String?,
) -> Bool? {
  match (pattern, actual) {
    (None, _) => Some(true)
    (Some("+"), _) => Some(!negated)
    (Some(_), None) => None
    (Some(p), Some(name)) => {
      let matches = match p.strip_suffix("+") {
        Some(prefix) => name.has_prefix(prefix)
        None => p == name
      }
      Some(matches != negated)
    }
  }
}

///|
priv enum Coverage {
  Outside
  Partial
  Whole
}

///|
/// Negating a selector exchanges full coverage and disjointness. Partial
/// overlap still needs both interval boundaries, even for a discrete set.
fn coverage(contains : Bool, overlaps : Bool, negated : Bool) -> Coverage {
  if overlaps && !contains {
    Partial
  } else if contains == negated {
    Outside
  } else {
    Whole
  }
}

///|
fn ip_coverage(
  addresses : @lib.IpRange,
  requested : @lib.IpRange,
  negated : Bool,
) -> Coverage {
  // Address-family mismatches cannot be inverted by negation.
  if !addresses.same_family(requested) {
    Outside
  } else {
    coverage(
      addresses.contains(requested),
      addresses.overlaps(requested),
      negated,
    )
  }
}

///|
fn port_coverage(
  ports : @lib.PortSet,
  requested : @lib.PortSet,
  negated : Bool,
  proto : @lib.Protocol,
) -> Coverage {
  if !proto.supports_ports() {
    // As in match_port_set, the placeholder zero is not a real port.
    if ports.is_any() && !negated {
      Whole
    } else {
      Outside
    }
  } else {
    coverage(ports.contains(requested), ports.overlaps(requested), negated)
  }
}

///|
// A conservative upper bound on packets entering a chain. A port set can
// have holes, unlike a report rectangle. This never changes the original
// rules used for tracing.
priv struct CutDomain {
  src : @lib.IpRange
  dst : @lib.IpRange
  sports : @lib.PortSet
  dports : @lib.PortSet
}

///|
fn CutDomain::contains(self : CutDomain, other : CutDomain) -> Bool {
  self.src.contains(other.src) &&
  self.dst.contains(other.dst) &&
  self.sports.contains(other.sports) &&
  self.dports.contains(other.dports)
}

///|
// Compute a complement in 0..65535 before intersecting. Two negated
// multiport lists of 15 singletons can already produce 31 runs. Cap
// propagation at 32, falling back to the parent rather than dropping runs.
fn called_ports(
  current : @lib.PortSet,
  selector : @lib.PortSet,
  negated : Bool,
) -> @lib.PortSet {
  if selector.is_any() {
    return current
  }
  let allowed = if negated {
    let gaps = []
    let mut start = 0
    for r in selector.ranges() {
      if start < r.start {
        gaps.push(@lib.PortRange::new(start, r.start - 1).unwrap())
      }
      start = r.end + 1
    }
    if start <= 65535 {
      gaps.push(@lib.PortRange::new(start, 65535).unwrap())
    }
    @lib.PortSet::from_ranges(gaps).unwrap()
  } else {
    selector
  }
  match current.intersect(allowed) {
    Some(ports) if ports.ranges().length() <= 32 => ports
    _ => current
  }
}

///|
// Only called for reachable, modeled jump/goto edges. A negated address
// may split a range in two, so retain its parent bound.
fn CutDomain::called(self : CutDomain, rule : @lib.Rule) -> CutDomain {
  let m = rule.match_space
  {
    src: if rule.negate_src_ip {
      self.src
    } else {
      self.src.intersect(m.src_ip).unwrap()
    },
    dst: if rule.negate_dst_ip {
      self.dst
    } else {
      self.dst.intersect(m.dst_ip).unwrap()
    },
    sports: called_ports(self.sports, m.src_port, rule.negate_src_port),
    dports: called_ports(self.dports, m.dst_port, rule.negate_dst_port),
  }
}

///|
// Inside the call domain D, testing S and testing S intersect D produce
// the same transitions, even for a negated test. A constant axis needs
// no new cuts. D's boundaries have already been added at the call site.
fn CutDomain::cuts(self : CutDomain, m : @lib.MatchSpace) -> @lib.MatchSpace {
  fn clip(selector : @lib.PortSet, domain : @lib.PortSet) -> @lib.PortSet {
    if selector.is_any() || domain.is_any() {
      return selector
    }
    if selector.contains(domain) {
      return @lib.PortSet::any()
    }
    // Repeated calls into a shared chain often clip the same contained
    // selector. Reuse the immutable set, but keep every cut and its cost.
    if domain.contains(selector) {
      return selector
    }
    match selector.intersect(domain) {
      Some(ports) => ports
      None => @lib.PortSet::any()
    }
  }
  fn address(selector : @lib.IpRange, domain : @lib.IpRange) -> @lib.IpRange {
    if selector.contains(domain) {
      domain
    } else if domain.contains(selector) {
      selector
    } else {
      domain.intersect(selector).unwrap_or(domain)
    }
  }
  @lib.MatchSpace::from_port_sets(
    address(m.src_ip, self.src),
    address(m.dst_ip, self.dst),
    m.proto,
    clip(m.src_port, self.sports),
    clip(m.dst_port, self.dports),
  ).unwrap()
}

///|
/// Coverage here means "not ruled out", including UncertainMatch. As in
/// trace_tuple_status, an ambiguous selector cannot exclude a packet, but
/// a mismatch on any other selector can. Keep --ports independent.
fn tuple_coverage(
  rule : @lib.Rule,
  domain : CutDomain,
  proto : @lib.Protocol,
) -> Coverage {
  if rule.match_space.proto.contains(proto) == rule.negate_proto &&
    !rule.unmodeled_flags.any(f => f == "-p" || f == "--protocol") {
    return Outside
  }
  let m = rule.match_space
  let mut src = ip_coverage(m.src_ip, domain.src, rule.negate_src_ip)
  let mut dst = ip_coverage(m.dst_ip, domain.dst, rule.negate_dst_ip)
  let mut sport = port_coverage(
    m.src_port,
    domain.sports,
    rule.negate_src_port,
    proto,
  )
  let mut dport = port_coverage(
    m.dst_port,
    domain.dports,
    rule.negate_dst_port,
    proto,
  )
  for flag in rule.unmodeled_flags {
    match flag {
      "-s" | "--source" | "--src" => src = Whole
      "-d" | "--destination" | "--dst" => dst = Whole
      "--sport" | "--source-port" | "--sports" | "--source-ports" =>
        sport = Whole
      "--dport" | "--destination-port" | "--dports" | "--destination-ports" =>
        dport = Whole
      _ => ()
    }
  }
  if src is Outside || dst is Outside || sport is Outside || dport is Outside {
    Outside
  } else if src is Partial ||
    dst is Partial ||
    sport is Partial ||
    dport is Partial {
    Partial
  } else {
    Whole
  }
}

///|
/// Overapproximate the chains that a trace can visit. The only edges into
/// new chains are jumps and gotos. Returns resume a chain already visited.
fn cut_spaces(
  index : Map[String, Array[@lib.Chain]],
  req : RangeRequirement,
) -> Array[@lib.MatchSpace] {
  let region = req.region
  let root : CutDomain = {
    src: region.src,
    dst: region.dst,
    sports: @lib.PortSet::from_range(region.sport),
    dports: @lib.PortSet::from_range(region.dport),
  }
  let spaces = []
  collect_chain_cuts(
    index,
    root,
    req.chain,
    req.proto,
    req.in_iface,
    req.out_iface,
    spaces,
  )
  spaces
}

///|
// Both single-policy verification and two-policy comparison use the
// same reachability bounds. The expected verdict plays no part here.
fn collect_chain_cuts(
  index : Map[String, Array[@lib.Chain]],
  root : CutDomain,
  entry : String,
  proto : @lib.Protocol,
  in_iface : String?,
  out_iface : String?,
  spaces : Array[@lib.MatchSpace],
  ctstate? : String,
  on_cut? : (@lib.Rule, @lib.IpRange, Int32) -> Unit,
) -> Unit {
  let pending = [(entry, root)]
  let seen = Map([(entry, [root])])
  // A later caller may reach packets absent from the first call. Keep
  // two distinct incoming bounds, then revisit with the entire request.
  // This caps work at three scans per chain even for cyclic call graphs.
  fn enqueue(target : String, incoming : CutDomain) -> Unit {
    match seen.get(target) {
      None => seen[target] = [incoming]
      Some(previous) => {
        if previous.any(d => d.contains(incoming)) {
          return
        }
        if previous.length() == 2 {
          seen[target] = [root]
          pending.push((target, root))
          return
        }
        previous.push(incoming)
      }
    }
    pending.push((target, incoming))
  }
  while pending.pop() is Some((name, domain)) {
    guard index.get(name) is Some(chains) else { continue }
    for chain in chains {
      // Remember just the most recent exact terminal. Testing all earlier
      // terminals for containment here would be quadratic on long chains.
      let mut shadow : @lib.MatchSpace? = None
      for rule in chain.rules {
        let scope = tuple_coverage(rule, domain, proto)
        if scope is Outside {
          continue
        }
        let inbound = interface_matches(
          rule.in_iface,
          rule.negate_in_iface,
          in_iface,
        )
        let outbound = interface_matches(
          rule.out_iface,
          rule.negate_out_iface,
          out_iface,
        )
        if inbound == Some(false) || outbound == Some(false) {
          continue
        }
        // The supplied state is constant over every rectangle. A mismatch
        // contributes no cuts and cannot stop the scan. A matching jump
        // must still expose its child's boundaries. Without a state, keep
        // single-policy verification's conservative UncertainMatch stop.
        let mut unresolved = rule.has_unmodeled_match
        if unresolved &&
          ctstate is Some(state) &&
          rule.ctstate_selector() is Some(clause) {
          if !clause.states.contains(state) {
            continue
          }
          unresolved = false
        }
        let exact = rule.is_exact_match_space() &&
          rule.unmodeled_flags.is_empty()
        if exact && shadow is Some(prior) && prior.contains(rule.match_space) {
          continue
        }
        if scope is Partial {
          let m = rule.match_space
          spaces.push(if name == entry { m } else { domain.cuts(m) })
          // Give local filtering the original selector and this call's bound.
          // The shared array can already include flat cuts from the other side.
          if on_cut is Some(visit) {
            visit(rule, domain.src, spaces.length() - 1)
          }
        }
        // A possible UncertainMatch needs its own cuts, but never takes
        // the action. Invalid targets likewise stop at the calling rule.
        let mut stops = rule.action.terminates_current_chain()
        if unresolved || inbound is None || outbound is None {
          stops = true
        } else if rule.action.target_chain() is Some(target) {
          if @lib.is_builtin_chain_in_table("filter", target) ||
            !index.contains(target) ||
            target == name {
            stops = true
          } else {
            // A typed caller can append ambiguous flags while leaving
            // has_unmodeled_match false. Never intersect stale selectors.
            let child = if scope is Whole || !rule.unmodeled_flags.is_empty() {
              domain
            } else {
              domain.called(rule)
            }
            enqueue(target, child)
          }
        }
        // A successful Jump can return to the following rule. A Goto
        // replaces this frame, so its continuation is in a caller instead.
        if scope is Whole && stops {
          break
        }
        if stops && exact {
          shadow = Some(rule.match_space)
        }
      }
    }
  }
}

///|
/// A closed interval partition. Build a single interval or the remaining
/// suffix on demand, without constructing the full Cartesian product.
priv struct Axis[T] {
  length : Int32
  part : (Int32) -> T
  tail : (Int32) -> T
}

///|
/// Clip every rule interval to [lo, hi]. Membership, including negated
/// membership, is constant between consecutive cuts. Only advance an end
/// below hi, so even a full address space needs no out-of-range sentinel.
fn[A : Compare, T] split_axis(
  spaces : Array[@lib.MatchSpace],
  lo : A,
  hi : A,
  intervals : (@lib.MatchSpace, (A, A) -> Unit) -> Unit,
  next : (A) -> A,
  previous : (A) -> A,
  make : (A, A) -> T,
) -> Axis[T] {
  let starts = [lo]
  fn cut(start : A, end : A) -> Unit {
    if lo < start && start <= hi {
      starts.push(start)
    }
    if lo <= end && end < hi {
      starts.push(next(end))
    }
  }
  for space in spaces {
    intervals(space, cut)
  }
  starts.sort()
  starts.dedup()
  {
    length: starts.length(),
    part: i => {
      let end = match starts.get(i + 1) {
        Some(start) => previous(start)
        None => hi
      }
      make(starts[i], end)
    },
    tail: i => make(starts[i], hi),
  }
}

///|
/// Both partitioning and cover validation advance only below the domain end.
fn next_ipv6(n : @lib.Ipv6Addr) -> @lib.Ipv6Addr {
  if n.lo == 0xffff_ffff_ffff_ffffUL {
    @lib.Ipv6Addr::new(n.hi + 1UL, 0UL)
  } else {
    @lib.Ipv6Addr::new(n.hi, n.lo + 1UL)
  }
}

///|
// Call only above the lower bound, including when borrowing across a /64.
fn previous_ipv6(n : @lib.Ipv6Addr) -> @lib.Ipv6Addr {
  if n.lo == 0UL {
    @lib.Ipv6Addr::new(n.hi - 1UL, 0xffff_ffff_ffff_ffffUL)
  } else {
    @lib.Ipv6Addr::new(n.hi, n.lo - 1UL)
  }
}

///|
fn address_axis(
  spaces : Array[@lib.MatchSpace],
  bounds : @lib.IpRange,
  source~ : Bool,
) -> Axis[@lib.IpRange] {
  fn field(space : @lib.MatchSpace) -> @lib.IpRange {
    if source {
      space.src_ip
    } else {
      space.dst_ip
    }
  }
  match bounds {
    V4(r) =>
      split_axis(
        spaces,
        r.start,
        r.end,
        (space, cut) => if field(space) is V4(raw) { cut(raw.start, raw.end) },
        n => n + 1U,
        n => n - 1U,
        (a, b) => V4(@lib.Ipv4Range::new(a, b).unwrap()),
      )
    V6(r) =>
      split_axis(
        spaces,
        r.start,
        r.end,
        (space, cut) => if field(space) is V6(raw) { cut(raw.start, raw.end) },
        next_ipv6,
        previous_ipv6,
        (a, b) => V6(@lib.Ipv6Range::new(a, b).unwrap()),
      )
  }
}

///|
fn port_axis(
  spaces : Array[@lib.MatchSpace],
  bounds : @lib.PortRange,
  source~ : Bool,
) -> Axis[@lib.PortRange] {
  split_axis(
    spaces,
    bounds.start,
    bounds.end,
    (space, cut) => {
      let ports = if source { space.src_port } else { space.dst_port }
      if !ports.is_any() {
        for raw in ports.ranges() {
          cut(raw.start, raw.end)
        }
      }
    },
    n => n + 1,
    n => n - 1,
    (a, b) => @lib.PortRange::new(a, b).unwrap(),
  )
}

///|
/// In lexicographic order, the complement of any visited prefix fits in
/// four disjoint rectangles. For each outer axis restore all inner bounds.
fn partition(
  region : Region,
  spaces : Array[@lib.MatchSpace],
  limit : Int32,
) -> (Array[Region], Array[Region]) {
  if limit <= 0 {
    return ([], [region])
  }
  if spaces.is_empty() {
    return ([region], [])
  }
  let sources = address_axis(spaces, region.src, source=true)
  let destinations = address_axis(spaces, region.dst, source=false)
  let sports = port_axis(spaces, region.sport, source=true)
  let dports = port_axis(spaces, region.dport, source=false)
  partition_prefix(
    region,
    limit,
    sources,
    _ => ((), destinations),
    (_, _) => ((), sports),
    (_, _) => dports,
  )
}

///|
// Ask for inner axes only along the assigned prefix. The global grid
// reuses three fixed axes. A local grid can pass down surviving selectors.
// Each tail uses its own prefix's cuts and restores all inner bounds.
fn[T, U] partition_prefix(
  region : Region,
  limit : Int32,
  sources : Axis[@lib.IpRange],
  after_src : (@lib.IpRange) -> (T, Axis[@lib.IpRange]),
  after_dst : (T, @lib.IpRange) -> (U, Axis[@lib.PortRange]),
  after_sport : (U, @lib.PortRange) -> Axis[@lib.PortRange],
) -> (Array[Region], Array[Region]) {
  let parts : Array[Region] = []
  for i in 0..<sources.length {
    let src = (sources.part)(i)
    let (by_src, destinations) = after_src(src)
    for j in 0..<destinations.length {
      let dst = (destinations.part)(j)
      let (by_dst, sports) = after_dst(by_src, dst)
      for k in 0..<sports.length {
        let sport = (sports.part)(k)
        let dports = after_sport(by_dst, sport)
        for l in 0..<dports.length {
          if parts.length() == limit {
            let rest : Array[Region] = [
              { src, dst, sport, dport: (dports.tail)(l), },
            ]
            if k + 1 < sports.length {
              rest.push({ ..region, src, dst, sport: (sports.tail)(k + 1), })
            }
            if j + 1 < destinations.length {
              rest.push({ ..region, src, dst: (destinations.tail)(j + 1), })
            }
            if i + 1 < sources.length {
              rest.push({ ..region, src: (sources.tail)(i + 1), })
            }
            return (parts, rest)
          }
          parts.push({ src, dst, sport, dport: (dports.part)(l), })
        }
      }
    }
  }
  (parts, [])
}
