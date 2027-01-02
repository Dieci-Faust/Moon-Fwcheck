///|
/// Transports supported by range comparison.
pub(all) enum Transport {
  Tcp
  Udp
}

///|
/// Built-in filter entry shared by both policies.
pub(all) enum Chain {
  Input
  Output
  Forward
}

///|
/// One fixed connection state for every packet in the range.
pub(all) enum CtState {
  New
  Established
  Related
}

///|
/// A validated range. Each comparison starts with the original budgets.
struct Query {
  request : @verify.ComparisonQuery
}

///|
/// Use an address or CIDR for each endpoint and closed port intervals.
/// Defaults to IPv4 TCP INPUT with 256 regions, 50000 total steps and
/// 10000 steps per trace. INPUT accepts only in_iface, OUTPUT only
/// out_iface and FORWARD accepts both. A missing state stays unspecified.
pub fn Query::new(
  src~ : String,
  dst~ : String,
  sport~ : @fw.PortRange,
  dport~ : @fw.PortRange,
  ipv6~ : Bool = false,
  proto~ : Transport = Tcp,
  chain~ : Chain = Input,
  in_iface? : String,
  out_iface? : String,
  ctstate? : CtState,
  max_regions~ : Int32 = @verify.DefaultComparisonRegions,
  max_total_steps~ : Int32 = @verify.DefaultComparisonTotalSteps,
  max_steps~ : Int32 = @verify.DefaultComparisonSteps,
) -> Result[Query, Failure] {
  let request = @verify.comparison_query(
    src,
    dst,
    (sport.start, sport.end),
    (dport.start, dport.end),
    max_regions,
    max_total_steps,
    max_steps,
    ipv6~,
    proto=match proto {
      Tcp => Tcp
      Udp => Udp
    },
    chain=match chain {
      Input => "INPUT"
      Output => "OUTPUT"
      Forward => "FORWARD"
    },
    in_iface?,
    out_iface?,
    ctstate?=ctstate.map(fn(state) {
      match state {
        New => "NEW"
        Established => "ESTABLISHED"
        Related => "RELATED"
      }
    }),
  ) catch {
    Invalid(message) => return Err(InvalidQuery(message))
  }
  Ok({ request, })
}
