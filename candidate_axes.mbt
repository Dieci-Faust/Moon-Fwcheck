///|
/// The same port axis must be used for every insertion and query in an index.
priv struct CandidateAxes {
  source_ports : Bool
  destination_ip : Bool
}

///|
let default_axes : CandidateAxes = {
  source_ports: false,
  destination_ip: false,
}

///|
/// Keep the existing indexes for small or heterogeneous chains. If a primary
/// key is constant (apart from wildcards), count disjoint neighbours on the
/// other axis. This is a cost heuristic only: queries still use exact sets.
fn choose_candidate_axes(rules : Array[Rule]) -> CandidateAxes {
  if rules.length() < 64 {
    return default_axes
  }
  let mut common_ports : PortSet? = None
  let mut common_src : IpRange? = None
  let mut consider_ports = true
  let mut consider_ip = true
  let mut port_splits = 0
  let mut ip_splits = 0
  for i, rule in rules {
    let m = rule.match_space
    if consider_ports {
      if !m.dst_port.is_any() {
        if common_ports is Some(ports) {
          if ports != m.dst_port {
            consider_ports = false
          }
        } else {
          common_ports = Some(m.dst_port)
        }
      }
      if i > 0 {
        let prev = rules[i - 1].match_space
        // Credit a source-port split only when the original IP index groups
        // this pair together. Wide ranges can replicate an IP trie many times.
        if m.src_ip == prev.src_ip &&
          (!m.src_ip.is_any() || m.dst_ip == prev.dst_ip) &&
          !m.src_port.overlaps(prev.src_port) {
          port_splits += 1
        }
      }
    }
    if consider_ip && !m.src_ip.is_any() {
      if common_src is Some(src) {
        if src != m.src_ip {
          consider_ip = false
        }
      } else {
        common_src = Some(m.src_ip)
      }
      if i > 0 && !m.dst_ip.overlaps(rules[i - 1].match_space.dst_ip) {
        ip_splits += 1
      }
    }
    if !consider_ports && !consider_ip {
      return default_axes
    }
  }
  let source_ports = consider_ports && port_splits > rules.length() / 2
  let destination_ip = consider_ip && ip_splits > rules.length() / 2
  { source_ports, destination_ip, }
}

///|
/// Read the canonical ranges in place. Never mutate or expose the backing array.
fn RuleCandidateIndex::ports(self : RuleCandidateIndex, rule : Rule) -> PortSet {
  if self.axes.source_ports {
    rule.match_space.src_port
  } else {
    rule.match_space.dst_port
  }
}
