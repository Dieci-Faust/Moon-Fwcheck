///|
/// Structured interface match constraint (`-i`, `! -i`, `-o`, `! -o`) shared across
/// explicit exposure checks, inbound call contexts, and control-flow evaluation (P1-2, P1-3).
#derive(Eq)
priv struct IfaceConstraint {
  is_out : Bool
  name : String
  negated : Bool
}

///|
/// External traffic can never satisfy None. An empty list matches every
/// interface, and a nonempty list must be checked against the current path.
fn Rule::inbound_ifaces(
  self : Rule,
  entry_chain : String,
) -> Array[IfaceConstraint]? {
  let constraints : Array[IfaceConstraint] = []
  match self.in_iface {
    Some("lo") => if !self.negate_in_iface { return None }
    Some("+") => if self.negate_in_iface { return None }
    Some(name) =>
      constraints.push({ is_out: false, name, negated: self.negate_in_iface, })
    None => ()
  }
  match self.out_iface {
    Some("+") if entry_chain == "INPUT" =>
      if !self.negate_out_iface {
        return None
      }
    Some("+") if entry_chain == "FORWARD" =>
      if self.negate_out_iface {
        return None
      }
    Some(name) =>
      constraints.push({ is_out: true, name, negated: self.negate_out_iface, })
    None => ()
  }
  Some(constraints)
}

///|
/// Returns `true` if `path_ifaces` entails every constraint in `required`.
fn ifaces_entail_all(
  path_ifaces : Array[IfaceConstraint],
  required : Array[IfaceConstraint],
) -> Bool {
  for r in required {
    if !path_entails_iface(path_ifaces, r) {
      return false
    }
  }
  true
}

///|
/// Returns `true` if `path_ifaces` logically entails `target` (supports exact match, `+` wildcard
/// prefix subsumption, and negated interface entailment, P1-3).
fn path_entails_iface(
  path_ifaces : Array[IfaceConstraint],
  target : IfaceConstraint,
) -> Bool {
  for p in path_ifaces {
    if p.is_out != target.is_out {
      continue
    }
    if !target.negated {
      // Positive target `-i pat` is entailed by positive path `-i p` when `pat` covers `p`.
      if !p.negated && iface_pattern_covers(target.name, p.name) {
        return true
      }
    } else {
      // Negated target `! -i pat` is entailed by:
      // 1. Negated path `! -i p` whose excluded pattern `p` covers `pat` (e.g. `!eth+` => `!eth0`), OR
      // 2. Positive path `-i p` disjoint from `pat` (e.g. `-i wg0` => `! -i eth0`).
      if p.negated && iface_pattern_covers(p.name, target.name) {
        return true
      }
      if !p.negated && !iface_patterns_overlap(p.name, target.name) {
        return true
      }
    }
  }
  false
}

///|
/// Formats an `IfaceConstraint` in canonical `iptables` syntax (e.g. `"-i eth0"`, `"! -o docker0"`).
fn format_iface_constraint(c : IfaceConstraint) -> String {
  let flag = if c.is_out { "-o" } else { "-i" }
  if c.negated {
    "! \{flag} \{c.name}"
  } else {
    "\{flag} \{c.name}"
  }
}

///|
/// Formats an array of `IfaceConstraint`s into human-readable condition strings.
fn format_iface_constraint_list(cs : Array[IfaceConstraint]) -> Array[String] {
  let out : Array[String] = []
  for c in cs {
    out.push(format_iface_constraint(c))
  }
  out
}

///|
/// Returns `true` if `iptables` interface pattern `pat` (supporting trailing `+` wildcard)
/// covers every interface matched by `other`.
fn iface_pattern_covers(pat : String, other : String) -> Bool {
  if pat == other {
    return true
  }
  if pat.has_suffix("+") {
    let prefix = pat[0:pat.length() - 1].to_owned()
    other.has_prefix(prefix)
  } else {
    false
  }
}

///|
/// Returns `true` if two positive `iptables` interface patterns can match a common interface.
fn iface_patterns_overlap(a : String, b : String) -> Bool {
  iface_pattern_covers(a, b) || iface_pattern_covers(b, a)
}

///|
/// Merges `added` interface constraints onto `existing`, returning `None` if contradictory
/// (e.g. `-i eth0` combined with `! -i eth0`, or `-i eth0` combined with disjoint `-i wg0`).
fn merge_iface_constraints(
  existing : Array[IfaceConstraint],
  added : Array[IfaceConstraint],
) -> Array[IfaceConstraint]? {
  let mut out = existing.copy()
  for c in added {
    for e in out {
      if e.is_out != c.is_out {
        continue
      }
      if e.name == c.name && e.negated != c.negated {
        return None
      }
      if !e.negated && !c.negated && !iface_patterns_overlap(e.name, c.name) {
        return None
      }
      if !e.negated && c.negated && iface_pattern_covers(c.name, e.name) {
        return None
      }
      if e.negated && !c.negated && iface_pattern_covers(e.name, c.name) {
        return None
      }
    }
    if path_entails_iface(out, c) {
      continue
    }
    // Remove weaker existing constraints now strictly entailed by `c` (keeps canonical minimal set).
    let stronger = [c]
    out = out.filter(e => !path_entails_iface(stronger, e))
    out.push(c)
  }
  out.sort_by(fn(a, b) {
    if a.is_out != b.is_out {
      if a.is_out {
        1
      } else {
        -1
      }
    } else if a.negated != b.negated {
      if a.negated {
        1
      } else {
        -1
      }
    } else {
      a.name.compare(b.name)
    }
  })
  Some(out)
}

///|
/// Check channel eligibility before considering the entry hook's interfaces.
fn rule_can_match_probe_l4(
  rule : Rule,
  target_proto : Protocol,
  port : Int32,
) -> Bool {
  if is_established_return_heuristic(rule) {
    return false
  }
  if rule.negate_src_ip && rule.match_space.src_ip.is_any() {
    return false
  }
  if rule.negate_dst_ip && rule.match_space.dst_ip.is_any() {
    return false
  }
  if intersect_effective_protocol(
      target_proto,
      rule.match_space.proto,
      rule.negate_proto,
    )
    is None {
    return false
  }
  match narrow_modeled_dst_ports(PortSet::any(), rule) {
    Some(ps) => ps.contains_port(port)
    None => false
  }
}

///|
/// Keep paths split by interface separate from whole matches. Only the
/// former acquire the current rule as evidence for a conditional result.
priv struct ProbeSplit {
  hit : Array[ProbeBox]
  split_hit : Array[ProbeBox]
  miss : Array[ProbeBox]
  split_miss : Array[ProbeBox]
  mut overflow : Bool
}

///|
fn ProbeSplit::has_match(self : ProbeSplit) -> Bool {
  !self.hit.is_empty() || !self.split_hit.is_empty()
}

///|
/// A conjunction has only one continuing path. At each constraint, its
/// complement goes to the skipped bucket and only the positive path continues.
fn ProbeSplit::split_ifaces(
  self : ProbeSplit,
  box : ProbeBox,
  required : Array[IfaceConstraint],
) -> Unit {
  let mut path = box.ifaces
  for c in required {
    let inverse = { ..c, negated: !c.negated, }
    if merge_iface_constraints(path, [inverse]) is Some(ifaces) {
      self.keep(self.split_miss, { ..box, ifaces, })
    }
    guard merge_iface_constraints(path, [c]) is Some(next) else { return }
    path = next
  }
  self.keep(self.split_hit, { ..box, ifaces: path, })
}

///|
/// Keep filling all four buckets after any one reaches the limit.
fn ProbeSplit::keep(
  self : ProbeSplit,
  bucket : Array[ProbeBox],
  box : ProbeBox,
) -> Unit {
  if push_bounded_box(bucket, box) {
    self.overflow = true
  }
}

///|
/// Partition by source, destination and source port in that order. The
/// original order determines which regions survive a full bucket.
fn split_probe_boxes(
  boxes : Array[ProbeBox],
  rule : Rule,
  required : Array[IfaceConstraint],
) -> ProbeSplit {
  let result : ProbeSplit = {
    hit: [],
    split_hit: [],
    miss: [],
    split_miss: [],
    overflow: false,
  }
  let space = rule.match_space
  for b in boxes {
    if !required.is_empty() &&
      merge_iface_constraints(b.ifaces, required) is None {
      result.keep(result.miss, b)
      continue
    }
    let split = !ifaces_entail_all(b.ifaces, required)
    for src_ip in narrow_ip_range(b.src_ip, space.src_ip, !rule.negate_src_ip) {
      result.keep(result.miss, { ..b, src_ip, })
    }
    for src_ip in narrow_ip_range(b.src_ip, space.src_ip, rule.negate_src_ip) {
      for dst_ip in narrow_ip_range(b.dst_ip, space.dst_ip, !rule.negate_dst_ip) {
        result.keep(result.miss, { ..b, src_ip, dst_ip, })
      }
      for dst_ip in narrow_ip_range(b.dst_ip, space.dst_ip, rule.negate_dst_ip) {
        if narrow_port_set(b.src_port, space.src_port, !rule.negate_src_port)
          is Some(src_port) {
          result.keep(result.miss, { ..b, src_ip, dst_ip, src_port, })
        }
        guard narrow_port_set(b.src_port, space.src_port, rule.negate_src_port)
          is Some(src_port) else {
          continue
        }
        let hit = { ..b, src_ip, dst_ip, src_port, }
        if split {
          result.split_ifaces(hit, required)
        } else {
          result.keep(result.hit, hit)
        }
      }
    }
  }
  result
}

///|
/// Intersects the surviving boxes with a target region. Subtract a caller's
/// negated source CIDR here so excluded addresses stay excluded in child chains.
fn intersect_boxes_with_target(
  boxes : Array[ProbeBox],
  dst_ip : IpRange,
  src_port : PortSet,
  extra_ifaces : Array[IfaceConstraint],
  exclude_src? : IpRange,
) -> (Array[ProbeBox], Bool) {
  let out : Array[ProbeBox] = []
  let mut overflow = false
  for b in boxes {
    guard merge_iface_constraints(b.ifaces, extra_ifaces) is Some(ifaces) else {
      continue
    }
    guard b.dst_ip.intersect(dst_ip) is Some(di) else { continue }
    guard b.src_port.intersect(src_port) is Some(sp) else { continue }
    let sources = match exclude_src {
      Some(excluded) => subtract_ip_range(b.src_ip, excluded)
      None => [b.src_ip]
    }
    for src_ip in sources {
      if push_bounded_box(out, { src_ip, dst_ip: di, src_port: sp, ifaces, }) {
        overflow = true
      }
    }
  }
  (out, overflow)
}

///|
/// Both a call edge and a direct ACCEPT narrow the same inbound context.
/// Source eligibility is checked by the caller. A negated destination can
/// leave two intervals, each with its own initially empty override list.
fn InboundContext::intersect_rule(
  self : InboundContext,
  rule : Rule,
  unmodeled : Array[String],
) -> Array[InboundContext] {
  guard rule.inbound_ifaces(self.entry_chain) is Some(required) else {
    return []
  }
  guard merge_iface_constraints(self.iface_constraints, required)
    is Some(ifaces) else {
    return []
  }
  let space = rule.match_space
  let destinations = narrow_ip_range(
    self.dst_ip,
    space.dst_ip,
    rule.negate_dst_ip,
  )
  guard !destinations.is_empty() else { return [] }
  guard intersect_effective_protocol(self.proto, space.proto, rule.negate_proto)
    is Some(proto) else {
    return []
  }
  guard narrow_port_set(self.src_port, space.src_port, rule.negate_src_port)
    is Some(src_port) else {
    return []
  }
  guard narrow_modeled_dst_ports(self.dst_port, rule) is Some(dst_port) else {
    return []
  }
  let conditions = merge_flow_reasons(
    self.caller_conditions,
    merge_flow_reasons(unmodeled, format_iface_constraint_list(required)),
  )
  destinations.map(dst_ip => {
    entry_chain: self.entry_chain,
    dst_ip,
    proto,
    src_port,
    dst_port,
    explicit_dst: self.explicit_dst || rule.has_explicit_dst_port,
    has_unmodeled_match: self.has_unmodeled_match || rule.has_unmodeled_match,
    iface_constraints: ifaces,
    caller_conditions: conditions,
    channel_overrides: [],
  })
}

///|
fn InboundContext::allows(
  self : InboundContext,
  channel : SensitiveChannelKey,
) -> Bool {
  self.proto.contains(channel.proto) &&
  self.dst_port.contains_port(channel.port)
}

///|
/// Keep local truncation separate from an earlier overflow: only the former
/// adds a new region-limit reason when propagating a call.
fn InboundContext::survivors(
  self : InboundContext,
  flow : ProbeFlow,
  exclude_src? : IpRange,
) -> (Array[ProbeBox], Array[ProbeBox], Bool) {
  let (exact, ov1) = intersect_boxes_with_target(
    flow.exact.boxes,
    self.dst_ip,
    self.src_port,
    self.iface_constraints,
    exclude_src?,
  )
  let (possible, ov2) = intersect_boxes_with_target(
    flow.possible.boxes,
    self.dst_ip,
    self.src_port,
    self.iface_constraints,
    exclude_src?,
  )
  (exact, possible, ov1 || ov2)
}

///|
/// Carry only changes to the default traffic region across a JUMP or GOTO.
fn narrow_context_by_rule(
  ctx : InboundContext,
  rule : Rule,
  channels : Array[SensitiveChannelKey],
  ch_states : Array[ChainFlowState],
  any_src : IpRange,
) -> Array[InboundContext] {
  if is_established_return_heuristic(rule) {
    return []
  }
  // A positive source must be worldwide. A negated subnet instead removes
  // that subnet from the surviving boxes before entering the child.
  let source = rule.match_space.src_ip
  let exclude_src = if rule.negate_src_ip {
    if source.is_any() {
      return []
    }
    Some(source)
  } else {
    if !source.is_any() {
      return []
    }
    None
  }
  let paths = ctx.intersect_rule(rule, collect_unmodeled_condition_list(rule))
  for path in paths {
    let full_box : ProbeBox = {
      src_ip: any_src,
      dst_ip: path.dst_ip,
      src_port: path.src_port,
      ifaces: path.iface_constraints,
    }
    for i, ch in channels {
      if !path.allows(ch) {
        continue
      }
      let st = ch_states[i]
      let (exact, possible, clipped) = path.survivors(
        st.remaining,
        exclude_src?,
      )
      let overflow = st.overflow_may_return || clipped
      if exact == [full_box] && possible.is_empty() && !overflow {
        continue
      }
      let reasons = st.remaining.possible.reasons
      path.channel_overrides.push({
        port: ch.port,
        proto: ch.proto,
        rem_def: exact,
        iface_reasons: if has_conditional_iface_boxes(exact) {
          st.remaining.exact.reasons
        } else {
          []
        },
        rem_may: possible,
        may_reasons: if clipped {
          merge_flow_reasons(reasons, [flow_region_limit_reason])
        } else if possible.is_empty() && !overflow {
          []
        } else {
          reasons
        },
        overflow,
      })
    }
  }
  paths
}
