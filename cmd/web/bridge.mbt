///|
#derive(@json.FromJson)
priv struct Request {
  rules : String
  family : String
  format : String?
  packet : Probe?
}

///|
#derive(@json.FromJson)
priv struct Probe {
  src : String
  dst : String
  proto : String
  sport : Int32?
  dport : Int32?
  inIface : String?
  outIface : String?
  table : String?
  tableIndex : Int32?
  chain : String?
}

///|
priv suberror RequestError {
  Invalid(String)
}

///|
/// JS entry point. An invalid request has only an "error" field. A malformed
/// *policy* still gets the core's parse diagnostics and partial topology.
#export_name("run")
pub fn run(request : String) -> String {
  evaluate(request) catch {
    Invalid(message) => {
      let error : Json = { "error": Json::string(message) }
      error.stringify()
    }
  }
}

///|
fn evaluate(request : String) -> String raise RequestError {
  // The input envelope may contain a six-character JSON escape for every byte.
  guard request.length() <= 2 * 1024 * 1024 else {
    raise Invalid("请求过大")
  }
  let req : Request = @json.from_json(
    @json.parse(request, reject_duplicate_keys=true),
  ) catch {
    _ => raise Invalid("请检查 JSON 请求中的字段和数据类型")
  }
  let format : @lib.ReportFormat = match req.format {
    None | Some("json") => Json
    Some("sarif") => Sarif
    _ => raise Invalid("报告格式请选择 JSON 或 SARIF")
  }
  let rules = checked_rules(req.rules)
  let parsed = match req.family {
    "ipv4" => @lib.parse_iptables_v4(rules)
    "ipv6" => @lib.parse_iptables_v6(rules)
    _ => raise Invalid("地址族请选择 IPv4 或 IPv6")
  }
  let policy = parsed.policy
  if parsed.diagnostics.is_empty() &&
    policy.tables.all(t => t.chains.is_empty()) {
    raise Invalid("请先输入规则")
  }
  let tables = Json::array(policy.tables.map(table_graph))
  let traces = match req.packet {
    Some(probe) => [probe.trace(policy)]
    None => []
  }
  // Both fragments are serialized JSON. Avoid parsing and serializing a
  // potentially large SARIF report a second time in the worker.
  let report = @lib.render_report(
    format,
    parse_diagnostics=parsed.diagnostics,
    diagnostics=@lib.analyze_policy(policy),
    traces~,
  )
  "{\"report\":\{report},\"tables\":\{tables.stringify()}}"
}

///|
fn checked_rules(raw : String) -> String raise RequestError {
  guard @utf8.encode(raw).length() <= 256 * 1024 else {
    raise Invalid("规则文件不能超过 256 KiB")
  }
  let rules = raw.strip_prefix("\u{FEFF}").unwrap_or(raw[:]).to_owned()
  let mut lines = 0
  let mut width = 0
  let mut cr = false
  for c in rules {
    if c == '\n' && cr {
      cr = false
      continue
    }
    if width == 0 {
      lines += 1
      if lines > 2000 {
        raise Invalid("规则不能超过 2000 行")
      }
    }
    cr = c == '\r'
    if cr || c == '\n' {
      width = 0
    } else {
      if c == '\u0000' {
        raise Invalid("规则中不能包含 NUL 字符")
      }
      width += 1
      if width > 16384 {
        raise Invalid("单行不能超过 16384 个字符")
      }
    }
  }
  rules
}

///|
fn check_name(name : String) -> Unit raise RequestError {
  guard !name.is_empty() &&
    name.char_length() <= 128 &&
    !name.any(c => @terminal.is_control(c) || c == ' ' || c == '\t' || c == ']') else {
    raise Invalid(
      "表、链、目标、选项或接口名称须为 1 到 128 个字符，不能包含控制字符、空白或 ']'",
    )
  }
}

///|
fn Probe::trace(
  self : Probe,
  policy : @lib.PolicyFile,
) -> @lib.TraceResult raise RequestError {
  guard @lib.IpAddr::parse(self.src) is Some(src) &&
    @lib.IpAddr::parse(self.dst) is Some(dst) &&
    (src is V6(_)) == policy.is_ipv6 &&
    (dst is V6(_)) == policy.is_ipv6 else {
    raise Invalid("源地址和目的地址必须与所选地址族一致")
  }
  guard @lib.Protocol::parse(self.proto) is Some(proto) && proto != Any else {
    raise Invalid("请输入具体的协议名或协议号")
  }
  let (sport, dport) = match (proto.supports_ports(), self.sport, self.dport) {
    (true, Some(s), Some(d)) if s >= 0 && s <= 65535 && d >= 0 && d <= 65535 =>
      (s, d)
    (true, _, _) =>
      raise Invalid(
        "TCP 和 UDP 的源端口、目的端口须为 0 到 65535 的整数",
      )
    (false, None, None) => (0, 0)
    _ => raise Invalid("仅 TCP 和 UDP 支持端口")
  }
  let table = self.table.unwrap_or("filter")
  let chain = self.chain.unwrap_or("INPUT")
  check_name(table)
  check_name(chain)
  if self.inIface is Some(name) {
    check_name(name)
  }
  if self.outIface is Some(name) {
    check_name(name)
  }
  guard @lib.Packet::new(
      src,
      dst,
      proto,
      sport,
      dport,
      in_iface?=self.inIface,
      out_iface?=self.outIface,
    )
    is Some(packet) else {
    raise Invalid("协议和地址族不匹配")
  }
  if self.tableIndex is Some(index) {
    guard policy.tables.get(index) is Some(selected) && selected.name == table else {
      raise Invalid(
        "所选规则表的序号与名称不匹配，请重新分析",
      )
    }
    // The library looks up the first occurrence by name. Expose the requested
    // table there for this synchronous trace only, preserving its original
    // parse flags and restoring the request's policy before static analysis.
    if index != 0 {
      policy.tables.swap(0, index)
      defer policy.tables.swap(0, index)
      return @lib.trace_packet(policy, packet, table, chain)
    }
  }
  @lib.trace_packet(policy, packet, table, chain)
}

///|
/// Preserve invalid edges so the graph can show where a jump failed. An
/// extension name denotes a jump target only if a chain with that name exists.
fn table_graph(table : @lib.Table) -> Json raise RequestError {
  check_name(table.name)
  let chains : Array[Json] = []
  let edges : Array[Json] = []
  let names = Map::from_iter(table.chains.iter().map(c => (c.name, true)))
  for chain in table.chains {
    check_name(chain.name)
    chains.push({
      "name": Json::string(chain.name),
      "line": Json::number(chain.span.line.to_double()),
      "builtin": Json::boolean(chain.is_builtin_entry(table.name)),
      "policy": Json::string(chain.default_policy.to_string()),
      "count": Json::number(chain.rules.length().to_double()),
    })
    for rule in chain.rules {
      for flag in rule.unmodeled_flags {
        check_name(flag)
      }
      for mod_name in rule.unmodeled_modules {
        check_name(mod_name)
      }
      if rule.in_iface is Some(name) {
        check_name(name)
      }
      if rule.out_iface is Some(name) {
        check_name(name)
      }
      guard rule.action.target_chain() is Some(target) else { continue }
      check_name(target)
      if rule.action is Jump(_) &&
        !names.contains(target) &&
        @lib.is_builtin_target_extension(target) {
        continue
      }
      edges.push({
        "from": Json::string(chain.name),
        "to": Json::string(target),
        "line": Json::number(rule.line.to_double()),
        "kind": Json::string(
          if rule.action is Jump(_) {
            "jump"
          } else {
            "goto"
          },
        ),
      })
    }
  }
  {
    "name": Json::string(table.name),
    "line": Json::number(table.span.line.to_double()),
    "chains": Json::array(chains),
    "edges": Json::array(edges),
  }
}
