///|
/// Repeating an address or port selector removes its usable bound, even
/// if the last spelling is negated. Keep the flag as evidence of ambiguity.
priv enum RuleSelector[T] {
  Unset
  Selected(T, Bool)
  Repeated
}

///|
fn[T] RuleSelector::add(
  self : RuleSelector[T],
  opt : RuleOption,
  value : T,
  unmodeled_flags : Array[String],
) -> RuleSelector[T] {
  if self is Unset {
    return Selected(value, opt.negated)
  }
  push_unique_string(unmodeled_flags, opt.flag)
  Repeated
}

///|
fn[T] RuleSelector::value_or(self : RuleSelector[T], fallback : T) -> T {
  match self {
    Selected(value, _) => value
    Unset | Repeated => fallback
  }
}

///|
fn[T] RuleSelector::negated(self : RuleSelector[T]) -> Bool {
  self is Selected(_, true)
}

///|
fn RuleDraft::read_address(
  self : RuleDraft,
  opt : RuleOption,
  arg : (String, SourceSpan),
  is_ipv6~ : Bool,
  source~ : Bool,
) -> Unit raise RuleParseError {
  let (raw, span) = arg
  let address = match parse_family_cidr(raw, is_ipv6) {
    Some(range) => range
    None => {
      let side = if source { "source" } else { "destination" }
      raise rule_error(
        "PARSE005",
        span,
        "invalid \{family_label(is_ipv6)} \{side} CIDR '\{raw}'",
      )
    }
  }
  if source {
    self.src_ip = self.src_ip.add(opt, address, self.unmodeled_flags)
  } else {
    self.dst_ip = self.dst_ip.add(opt, address, self.unmodeled_flags)
  }
}

///|
/// Parses a CIDR strictly within the expected IP family (prevents IPv4/IPv6 mixups).
fn parse_family_cidr(s : String, is_ipv6 : Bool) -> IpRange? {
  if is_ipv6 {
    match Ipv6Cidr::parse(s) {
      Some(c) => Some(V6(c.to_range()))
      None => None
    }
  } else {
    match Ipv4Cidr::parse(s) {
      Some(c) => Some(V4(c.to_range()))
      None => None
    }
  }
}

///|
/// Human-readable IP family name for diagnostics.
fn family_label(is_ipv6 : Bool) -> String {
  if is_ipv6 {
    "IPv6"
  } else {
    "IPv4"
  }
}

///|
fn RuleDraft::read_protocol(
  self : RuleDraft,
  opt : RuleOption,
  arg : (String, SourceSpan),
) -> Unit raise RuleParseError {
  let (raw, span) = arg
  let protocol = match Protocol::parse(raw) {
    Some(p) => p
    None => raise rule_error("PARSE006", span, "invalid protocol '\{raw}'")
  }
  if self.proto is Some(previous) {
    self.repeated_proto = true
    push_unique_string(self.unmodeled_flags, opt.flag)
    // Transport modules require agreement across all protocol selectors.
    if previous != protocol {
      self.proto = Some(Any)
    }
  } else {
    self.proto = Some(protocol)
  }
  if !(protocol is (Tcp | Udp)) {
    self.non_transport_proto = true
  }
  self.negate_proto = self.negate_proto || opt.negated
}

///|
fn RuleDraft::read_port(
  self : RuleDraft,
  opt : RuleOption,
  arg : (String, SourceSpan),
  source~ : Bool,
  multi~ : Bool,
) -> Unit raise RuleParseError {
  let (raw, span) = arg
  let side = if source { "source" } else { "destination" }
  let ports = if multi {
    match parse_iptables_multiport_list(raw) {
      Ok(ports) => ports
      Err(reason) =>
        raise rule_error(
          "PARSE006",
          span,
          "invalid multiport \{side} port list '\{raw}': \{reason}",
        )
    }
  } else {
    match PortRange::parse(raw) {
      Some(range) => PortSet::from_range(range)
      None =>
        raise rule_error(
          "PARSE006",
          span,
          "invalid \{side} port range '\{raw}'",
        )
    }
  }
  let previous = if source { self.src_port } else { self.dst_port }
  let selector = previous.add(opt, ports, self.unmodeled_flags)
  if multi {
    // Classify the multiport option at the point where it occurs. A later
    // single-port selector may make the field ambiguous independently.
    if selector is Repeated {
      self.opaque_multiport = true
    } else {
      self.modeled_multiport = true
    }
  }
  if source {
    self.src_port = selector
  } else {
    self.dst_port = selector
  }
}

///|
/// Either endpoint can match --ports. Validate its syntax but keep this
/// disjunction opaque in the product-shaped match space.
fn RuleDraft::read_either_port(
  self : RuleDraft,
  opt : RuleOption,
  arg : (String, SourceSpan),
) -> Unit raise RuleParseError {
  let (raw, span) = arg
  if parse_iptables_multiport_list(raw) is Err(reason) {
    raise rule_error(
      "PARSE006",
      span,
      "invalid multiport port list '\{raw}': \{reason}",
    )
  }
  self.opaque_multiport = true
  push_unique_string(self.unmodeled_flags, opt.flag)
}

///|
/// Parses an `iptables` `multiport` comma-separated port/range list while enforcing the
/// `xt_multiport` kernel limit of at most 15 port slots **before** interval coalescing
/// (each single port consumes 1 slot; each `start:end` range consumes 2 slots).
fn parse_iptables_multiport_list(raw : String) -> Result[PortSet, String] {
  let ranges : Array[PortRange] = []
  let mut slots = 0
  for part in raw.split(",") {
    let item = part.to_owned()
    if item.length() == 0 {
      return Err("empty entry in port list")
    }
    match PortRange::parse(item) {
      Some(pr) => {
        // Count the original syntax even when the endpoints coincide.
        slots += if item.contains(":") || item.contains("-") { 2 } else { 1 }
        if slots > 15 {
          return Err("exceeds iptables multiport 15-port slot limit")
        }
        ranges.push(pr)
      }
      None => return Err("malformed port or range '\{item}'")
    }
  }
  match PortSet::from_ranges(ranges) {
    Some(ps) => Ok(ps)
    None => Err("empty port list")
  }
}

///|
fn RuleDraft::read_interface(
  self : RuleDraft,
  opt : RuleOption,
  name : String,
) -> Unit raise RuleParseError {
  let inbound = opt.flag is ("-i" | "--in-interface")
  if (inbound && self.in_iface is Some(_)) ||
    (!inbound && self.out_iface is Some(_)) {
    raise rule_error(
      "PARSE004",
      opt.span,
      "duplicate interface selector '\{opt.flag}'",
    )
  }
  if inbound {
    self.in_iface = Some(name)
    self.negate_in_iface = opt.negated
  } else {
    self.out_iface = Some(name)
    self.negate_out_iface = opt.negated
  }
}
