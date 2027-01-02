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
  guard request.length() <= 5 * 1024 * 1024 else {
    raise Invalid("请求过大")
  }
  let input = @json.parse(
    request,
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    _ => raise Invalid("请检查 JSON 请求中的字段和数据类型")
  }
  if input is { "operation": operation, .. } {
    if operation is String("range") {
      return range_request(input)
    }
    guard operation is String("compare") else { raise Invalid("未知操作") }
    return compare_request(input)
  }
  guard request.length() <= 2 * 1024 * 1024 else {
    raise Invalid("请求过大")
  }
  let req : Request = @json.from_json(input) catch {
    _ => raise Invalid("请检查 JSON 请求中的字段和数据类型")
  }
  let format = report_format(req.format)
  let parsed = parse_rules(req.rules, req.family)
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
fn report_format(format : String?) -> @lib.ReportFormat raise RequestError {
  match format {
    None | Some("json") => Json
    Some("sarif") => Sarif
    _ => raise Invalid("报告格式请选择 JSON 或 SARIF")
  }
}

///|
fn parse_rules(
  raw : String,
  family : String,
) -> @lib.ParseResult raise RequestError {
  let rules = checked_rules(raw)
  let parsed = match family {
    "ipv4" => @lib.parse_iptables_v4(rules)
    "ipv6" => @lib.parse_iptables_v6(rules)
    _ => raise Invalid("地址族请选择 IPv4 或 IPv6")
  }
  for table in parsed.policy.tables {
    check_name(table.name)
    for chain in table.chains {
      check_name(chain.name)
      for rule in chain.rules {
        rule.unmodeled_flags.each(check_name)
        rule.unmodeled_modules.each(check_name)
        check_optional_name(rule.in_iface)
        check_optional_name(rule.out_iface)
        check_optional_name(rule.action.target_chain())
      }
    }
  }
  parsed
}

///|
fn checked_rules(raw : String) -> String raise RequestError {
  ignore(checked_rule_bytes(raw))
  raw.strip_prefix("\u{FEFF}").unwrap_or(raw[:]).to_owned()
}

///|
fn checked_rule_bytes(raw : String) -> Bytes raise RequestError {
  let bytes = @utf8.encode(raw)
  guard bytes.length() <= 256 * 1024 else {
    raise Invalid("规则文件不能超过 256 KiB")
  }
  match @terminal.check_input(bytes, max_lines=2000) {
    Some(TooManyLines) => raise Invalid("规则不能超过 2000 行")
    Some(LineTooLong) =>
      raise Invalid("单行不能超过 10238 个 UTF-8 字节")
    Some(BareCr) =>
      raise Invalid(
        "规则中含有单独的 CR，请改用 LF 或 CRLF 换行",
      )
    Some(ContainsNul) => raise Invalid("规则中不能包含 NUL 字符")
    None => bytes
  }
}

///|
fn check_name(name : String) -> Unit raise RequestError {
  guard !name.is_empty() &&
    @terminal.check_name(name) is None &&
    !name.contains("]") else {
    raise Invalid(
      "表、链、目标、选项或接口名称须为 1 到 128 个字符，不能包含控制字符、空白或 ']'",
    )
  }
}

///|
fn check_optional_name(name : String?) -> Unit raise RequestError {
  if name is Some(value) {
    check_name(value)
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
  check_optional_name(self.inIface)
  check_optional_name(self.outIface)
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
  guard @compare.select_table(policy, table, self.tableIndex) is Some(selected) else {
    raise Invalid(
      "所选规则表的序号与名称不匹配，请重新分析",
    )
  }
  selected.trace({ packet, chain, max_steps: 10000, })
}

///|
/// Preserve invalid edges so the graph can show where a jump failed. An
/// extension name denotes a jump target only if a chain with that name exists.
fn table_graph(table : @lib.Table) -> Json {
  let chains : Array[Json] = []
  let edges : Array[Json] = []
  let names = Map::from_iter(table.chains.iter().map(c => (c.name, true)))
  for chain in table.chains {
    chains.push({
      "name": Json::string(chain.name),
      "line": Json::number(chain.span.line.to_double()),
      "builtin": Json::boolean(chain.is_builtin_entry(table.name)),
      "policy": Json::string(chain.default_policy.to_string()),
      "count": Json::number(chain.rules.length().to_double()),
    })
    for rule in chain.rules {
      guard rule.action.target_chain() is Some(target) else { continue }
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
