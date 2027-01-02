///|
priv struct Query {
  packet : @lib.Packet
  table : String
  chain : String
  max_steps : Int32
}

///|
priv struct Options {
  file : String
  ipv6 : Bool
  format : @lib.ReportFormat
  fail_on : @lib.Severity?
  query : Query?
}

///|
priv struct CompareOptions {
  left : String
  right : String
  packets : String
  left_index : Int32?
  right_index : Int32?
  ipv6 : Bool
  format : @lib.ReportFormat
  fail_on : @lib.Severity?
}

///|
priv struct VerifyOptions {
  file : String
  requirements : String
  ranges : Bool
  table_index : Int32?
  ipv6 : Bool
  fail_on : @lib.Severity?
}

///|
const DefaultRangePartition : String = "global"

///|
priv enum RangePartition {
  Global
  Local
  Adaptive
}

///|
priv enum Request {
  Display(String)
  Run(Options)
  TracePath(String, String)
  Compare(CompareOptions)
  CompareRange(String, String, String, Bool, RangePartition, Bool)
  Verify(VerifyOptions)
}

///|
priv suberror CliError {
  Invalid(String)
  Usage(String)
}

///|
fn command() -> @argparse.Command {
  let file = @argparse.PositionArg(
    "FILE",
    num_args=@argparse.ValueRange::single(),
    about="Read UTF-8 rules from FILE or - for stdin.",
  )
  let family = @argparse.OptionArg("family", about="ipv4 or ipv6", default_values=[
    "ipv4",
  ])
  let fail_on = @argparse.OptionArg(
    "fail-on",
    about="Exit 1 at or above info, warning or error.",
    default_values=["none"],
  )
  let common : Array[@argparse.OptionArg] = [
    family,
    OptionArg("format", about="text, json or sarif", default_values=["text"]),
    fail_on,
  ]
  let left = @argparse.PositionArg(
    "LEFT",
    num_args=@argparse.ValueRange::single(),
    about="Left UTF-8 rules file.",
  )
  let right = @argparse.PositionArg(
    "RIGHT",
    num_args=@argparse.ValueRange::single(),
    about="Right UTF-8 rules file.",
  )
  @argparse.Command(
    "moon-fwcheck",
    version=@lib.version(),
    about="Analyze iptables-save or ip6tables-save policies offline.",
    subcommand_required=true,
    subcommands=[
      Command(
        "analyze",
        about="Report static findings.",
        positionals=[file],
        options=common,
      ),
      Command(
        "trace",
        about="Report static findings and trace one packet.",
        positionals=[file],
        options=[
          ..common,
          OptionArg("src", about="Source IP", required=true),
          OptionArg("dst", about="Destination IP", required=true),
          OptionArg(
            "proto",
            about="Concrete protocol name or number",
            required=true,
          ),
          OptionArg("sport", about="TCP/UDP source port (required)"),
          OptionArg("dport", about="TCP/UDP destination port (required)"),
          OptionArg(
            "in-iface",
            about="Literal input interface. Use --in-iface=-eth0 for a leading dash.",
          ),
          OptionArg(
            "out-iface",
            about="Literal output interface. Use --out-iface=-eth0 for a leading dash.",
          ),
          OptionArg(
            "ctstate",
            about="One fixed connection state (NEW, ESTABLISHED or RELATED). Omit if unknown.",
          ),
          OptionArg("table", default_values=["filter"]),
          OptionArg("chain", default_values=["INPUT"]),
          OptionArg("max-steps", about="Trace budget (1-100000)", default_values=[
            "10000",
          ]),
        ],
      ),
      Command(
        "trace-path",
        about="Trace one inbound IPv4 TCP/UDP packet from nat/PREROUTING through a supplied route to filter/INPUT or FORWARD. Use - for at most one input. Exit 3 if undecided.",
        positionals=[
          file,
          PositionArg(
            "QUERY",
            num_args=@argparse.ValueRange::single(),
            about="UTF-8 JSON object (1 MiB). Supply firstPacketOfNewConnection=true, packet (src, dst, proto, sport, dport, optional inIface) and route (kind local or forward, post-NAT dst, optional outIface for forwarding). Optional maxSteps (1-100000, default 10000) covers both tables.",
          ),
        ],
        options=[OptionArg("format", about="json", default_values=["json"])],
      ),
      Command(
        "compare",
        about="Trace the same packets through two filter tables. Use - for at most one input. By default each file uses its first filter table.",
        positionals=[
          left,
          right,
          PositionArg(
            "PACKETS",
            num_args=@argparse.ValueRange::single(),
            about="UTF-8 JSON array of 1 to 256 queries (1 MiB). Supply src, dst, proto and, for TCP/UDP, sport and dport. Optional fields include chain, inIface, outIface and maxSteps.",
          ),
        ],
        options=[
          family,
          OptionArg("format", about="json or sarif", default_values=["json"]),
          fail_on,
          OptionArg(
            "left-table-index",
            about="Zero-based filter table index in LEFT.",
          ),
          OptionArg(
            "right-table-index",
            about="Zero-based filter table index in RIGHT.",
          ),
        ],
      ),
      Command(
        "compare-range",
        about="Compare final actions on one TCP or UDP range at the same filter chain in both policies. Use IPv4 (default) or IPv6 for the range and both policies. Use - for at most one input. Exit 0 if equivalent, 4 if different, 3 if unknown, 2 on error.",
        positionals=[
          left,
          right,
          PositionArg(
            "RANGE",
            num_args=@argparse.ValueRange::single(),
            about="One UTF-8 JSON object (1 MiB). Supply src and dst (addresses or CIDRs matching --family), proto (tcp or udp), sport and dport (port or inclusive [lo,hi]). Optional chain is INPUT (default), OUTPUT or FORWARD. Supply inIface for -i (INPUT or FORWARD) and outIface for -o (OUTPUT or FORWARD). Optional ctstate fixes one state for both policies (NEW, ESTABLISHED or RELATED). Optional maxRegions (0-256, default 256), maxTotalSteps (0-50000, default 50000) and maxSteps per side per packet (1-100000, default 10000).",
          ),
        ],
        options=[
          family,
          OptionArg(
            "format",
            about="json (default) or compact-json (versioned, side-specific step references, may increase size).",
            default_values=["json"],
          ),
          OptionArg(
            "partition",
            about="global, local or adaptive. Local and adaptive cuts can improve coverage on correlated rules. Cell indices, budget usage and report sizes can change.",
            default_values=[DefaultRangePartition],
          ),
        ],
      ),
      Command(
        "verify",
        about="Check expected verdicts on one filter table. Use - for at most one input. The batch shares 50000 steps across all queries. Exit 4 for a violation, 3 if undecided without a violation.",
        positionals=[
          file,
          PositionArg(
            "REQUIREMENTS",
            num_args=@argparse.ValueRange::single(),
            about="UTF-8 JSON array (1 MiB). Supply src, dst, proto, expect (ACCEPT, DROP, REJECT or NO_ACCEPT) and, for TCP/UDP, sport and dport. Optional fields include chain, inIface, outIface and maxSteps.",
          ),
        ],
        options=[
          family,
          OptionArg("format", about="json", default_values=["json"]),
          OptionArg(
            "mode",
            about="packets (1 to 256 concrete queries) or ranges (1 to 16 queries allowing CIDRs and inclusive [lo,hi] port intervals).",
            default_values=["packets"],
          ),
          fail_on,
          OptionArg(
            "table-index",
            about="Zero-based decimal table index in FILE. Leading zeros are allowed. Defaults to the first filter table.",
          ),
        ],
      ),
    ],
  )
}

///|
fn decimal(
  value : String,
  name : String,
  min : Int32,
  max : Int32,
) -> Int32 raise CliError {
  let error = Invalid("--\{name} must be a decimal integer in \{min}..\{max}")
  guard value.iter().all(c => c >= '0' && c <= '9') else { raise error }
  let n = @string.parse_int(value, radix=10) catch { _ => raise error }
  guard min <= n && n <= max else { raise error }
  n
}

///|
fn parse_query(m : @argparse.Matches, ipv6 : Bool) -> Query raise CliError {
  guard @lib.IpAddr::parse(m.values["src"][0]) is Some(src) else {
    raise Invalid("invalid --src address")
  }
  guard @lib.IpAddr::parse(m.values["dst"][0]) is Some(dst) else {
    raise Invalid("invalid --dst address")
  }
  guard (src is V6(_)) == ipv6 && (dst is V6(_)) == ipv6 else {
    raise Invalid("both packet addresses must match --family")
  }
  guard @lib.Protocol::parse(m.values["proto"][0]) is Some(proto) &&
    proto != Any else {
    raise Invalid("--proto must name a concrete protocol")
  }
  fn port(name : String) -> Int32 raise CliError {
    match (proto.supports_ports(), m.values.get(name)) {
      (true, Some(values)) => decimal(values[0], name, 0, 65535)
      (true, None) => raise Invalid("--\{name} is required for TCP/UDP")
      (false, Some(_)) => raise Invalid("--\{name} only applies to TCP/UDP")
      (false, None) => 0
    }
  }
  let ctstate = m.values.get("ctstate").map(values => values[0])
  if ctstate is Some(state) && !@lib.is_ctstate(state) {
    raise Invalid("--ctstate must be NEW, ESTABLISHED or RELATED")
  }
  let packet = @lib.Packet::new(
    src,
    dst,
    proto,
    port("sport"),
    port("dport"),
    in_iface?=m.values.get("in-iface").map(values => values[0]),
    out_iface?=m.values.get("out-iface").map(values => values[0]),
    ctstate?,
  )
  guard packet is Some(packet) else {
    raise Invalid(
      "invalid packet protocol for selected address family or empty interface",
    )
  }
  {
    packet,
    table: m.values["table"][0],
    chain: m.values["chain"][0],
    max_steps: decimal(m.values["max-steps"][0], "max-steps", 1, 100000),
  }
}

///|
fn parse_args(argv : ArrayView[String]) -> Request raise CliError {
  let cmd = command()
  if argv.is_empty() {
    return Display(cmd.render_help())
  }
  // argparse and filesystem errors can echo arguments to the terminal.
  for arg in argv {
    if arg.any(@terminal.is_control) {
      raise Invalid("control characters in arguments are not supported")
    }
  }
  let (name, m) = match cmd.parse_outcome(argv~) {
    Help(text) | Version(text) => return Display(text)
    // Every argument was checked above, so the newlines here come from argparse.
    Failed(err) => raise Usage(err.to_string())
    Parsed({ subcommand: Some(sub), .. }) => sub
    Parsed(_) =>
      raise Invalid(
        "expected analyze, trace, trace-path, compare, compare-range or verify",
      )
  }
  for key, values in m.values {
    if values[0].is_empty() {
      raise Invalid("empty value for \{key}")
    }
  }
  if name == "trace-path" {
    let file = m.values["FILE"][0]
    let query = m.values["QUERY"][0]
    if file == "-" && query == "-" {
      raise Invalid("only one trace-path input may use stdin")
    }
    guard m.values["format"][0] == "json" else {
      raise Invalid("trace-path --format must be json")
    }
    return TracePath(file, query)
  }
  let ipv6 = match m.values["family"][0] {
    "ipv4" => false
    "ipv6" => true
    _ => raise Invalid("--family must be ipv4 or ipv6")
  }
  if name == "compare-range" {
    let left = m.values["LEFT"][0]
    let right = m.values["RIGHT"][0]
    let range = m.values["RANGE"][0]
    if [left, right, range].filter(path => path == "-").length() > 1 {
      raise Invalid("only one compare-range input may use stdin")
    }
    let compact = match m.values["format"][0] {
      "json" => false
      "compact-json" => true
      _ => raise Invalid("compare-range --format must be json or compact-json")
    }
    let partition : RangePartition = match m.values["partition"][0] {
      "global" => Global
      "local" => Local
      "adaptive" => Adaptive
      _ => raise Invalid("--partition must be global, local or adaptive")
    }
    return CompareRange(left, right, range, ipv6, partition, compact)
  }
  let format : @lib.ReportFormat = match m.values["format"][0] {
    "json" => Json
    _ if name == "verify" => raise Invalid("verify --format must be json")
    "sarif" => Sarif
    _ if name == "compare" =>
      raise Invalid("compare --format must be json or sarif")
    "text" => Text
    _ => raise Invalid("--format must be text, json or sarif")
  }
  let fail_on : @lib.Severity? = match m.values["fail-on"][0] {
    "none" => None
    "error" => Some(Error)
    "warning" => Some(Warning)
    "info" => Some(Info)
    _ => raise Invalid("--fail-on must be none, error, warning or info")
  }
  fn index(key : String) -> Int32? raise CliError {
    match m.values.get(key) {
      None => None
      Some(values) => Some(decimal(values[0], key, 0, 2147483647))
    }
  }
  if name == "verify" {
    let file = m.values["FILE"][0]
    let requirements = m.values["REQUIREMENTS"][0]
    if file == "-" && requirements == "-" {
      raise Invalid("only one verify input may use stdin")
    }
    return Verify({
      file,
      requirements,
      ranges: match m.values["mode"][0] {
        "packets" => false
        "ranges" => true
        _ => raise Invalid("verify --mode must be packets or ranges")
      },
      table_index: index("table-index"),
      ipv6,
      fail_on,
    })
  }
  if name == "compare" {
    let left = m.values["LEFT"][0]
    let right = m.values["RIGHT"][0]
    let packets = m.values["PACKETS"][0]
    if [left, right, packets].filter(path => path == "-").length() > 1 {
      raise Invalid("only one compare input may use stdin")
    }
    return Compare({
      left,
      right,
      packets,
      left_index: index("left-table-index"),
      right_index: index("right-table-index"),
      ipv6,
      format,
      fail_on,
    })
  }
  let query = if name == "trace" { Some(parse_query(m, ipv6)) } else { None }
  Run({ file: m.values["FILE"][0], ipv6, format, fail_on, query, })
}
