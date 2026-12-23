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
/// Coverage here means "not ruled out", including UncertainMatch. As in
/// trace_tuple_status, an ambiguous selector cannot exclude a packet, but
/// a mismatch on any other selector can. Keep --ports independent.
fn tuple_coverage(
  rule : @lib.Rule,
  req : RangeRequirement,
  sports : @lib.PortSet,
  dports : @lib.PortSet,
) -> Coverage {
  let proto = req.proto
  if rule.match_space.proto.contains(proto) == rule.negate_proto &&
    !rule.unmodeled_flags.any(f => f == "-p" || f == "--protocol") {
    return Outside
  }
  let m = rule.match_space
  let mut src = ip_coverage(m.src_ip, req.region.src, rule.negate_src_ip)
  let mut dst = ip_coverage(m.dst_ip, req.region.dst, rule.negate_dst_ip)
  let mut sport = port_coverage(m.src_port, sports, rule.negate_src_port, proto)
  let mut dport = port_coverage(m.dst_port, dports, rule.negate_dst_port, proto)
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
  let sports = @lib.PortSet::from_range(region.sport)
  let dports = @lib.PortSet::from_range(region.dport)
  let spaces = []
  let pending = [req.chain]
  let seen = Map([(req.chain, true)])
  while pending.pop() is Some(name) {
    guard index.get(name) is Some(chains) else { continue }
    for chain in chains {
      for rule in chain.rules {
        let scope = tuple_coverage(rule, req, sports, dports)
        if scope is Outside {
          continue
        }
        let inbound = interface_matches(
          rule.in_iface,
          rule.negate_in_iface,
          req.in_iface,
        )
        let outbound = interface_matches(
          rule.out_iface,
          rule.negate_out_iface,
          req.out_iface,
        )
        if inbound == Some(false) || outbound == Some(false) {
          continue
        }
        if scope is Partial {
          spaces.push(rule.match_space)
        }
        // A possible UncertainMatch needs its own cuts, but never takes
        // the action. Invalid targets likewise stop at the calling rule.
        let mut stops = rule.action.terminates_current_chain()
        if rule.has_unmodeled_match || inbound is None || outbound is None {
          stops = true
        } else if rule.action.target_chain() is Some(target) {
          if @lib.is_builtin_chain_in_table("filter", target) ||
            !index.contains(target) ||
            target == name {
            stops = true
          } else if !seen.contains(target) {
            seen[target] = true
            pending.push(target)
          }
        }
        // A successful Jump can return to the following rule. A Goto
        // replaces this frame, so its continuation is in a caller instead.
        if scope is Whole && stops {
          break
        }
      }
    }
  }
  spaces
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
        n => {
          if n.lo == 0xffff_ffff_ffff_ffffUL {
            @lib.Ipv6Addr::new(n.hi + 1UL, 0UL)
          } else {
            @lib.Ipv6Addr::new(n.hi, n.lo + 1UL)
          }
        },
        n => {
          if n.lo == 0UL {
            @lib.Ipv6Addr::new(n.hi - 1UL, 0xffff_ffff_ffff_ffffUL)
          } else {
            @lib.Ipv6Addr::new(n.hi, n.lo - 1UL)
          }
        },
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
  let parts : Array[Region] = []
  for i in 0..<sources.length {
    let src = (sources.part)(i)
    for j in 0..<destinations.length {
      let dst = (destinations.part)(j)
      for k in 0..<sports.length {
        let sport = (sports.part)(k)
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
