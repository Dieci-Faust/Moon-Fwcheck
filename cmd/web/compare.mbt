///|
#derive(@json.FromJson)
priv struct Source {
  rules : String
  sourceUri : String
  tableIndex : Int32?
}

///|
/// The bridge takes URI references, not filesystem paths. Keep valid escapes
/// unchanged. A colon in the first path segment must introduce a scheme.
fn valid_source_uri(uri : String) -> Bool {
  if uri.is_empty() || uri.char_length_ge(129) {
    return false
  }
  let mut escapes = 0
  let mut fragment = false
  for c in uri {
    if escapes > 0 {
      guard c.is_ascii_hexdigit() else { return false }
      escapes -= 1
    } else if c == '%' {
      escapes = 2
    } else if c == '#' && !fragment {
      fragment = true
    } else if !c.is_ascii_alphabetic() &&
      !c.is_ascii_digit() &&
      !"-._~:/?@!$&'()*+,;=".contains_char(c) {
      return false
    }
  }
  guard escapes == 0 else { return false }
  let path = uri[:].split_once("#").map(parts => parts.0).unwrap_or(uri[:])
  let path = path.split_once("?").map(parts => parts.0).unwrap_or(path)
  let body = match path.split_once(":") {
    Some((scheme, rest)) if !scheme.contains("/") =>
      lexmatch scheme {
        re"^[a-zA-Z][a-zA-Z0-9+.\-]*$" => rest
        _ => return false
      }
    _ => path
  }
  if body.strip_prefix("//") is Some(authority_path) {
    let authority = authority_path
      .split_once("/")
      .map(parts => parts.0)
      .unwrap_or(authority_path)
    let host = authority
      .split_once("@")
      .map(parts => parts.1)
      .unwrap_or(authority)
    if host.contains("@") {
      return false
    }
    if host.split_once(":") is Some((_, port)) {
      return port.iter().all(c => c.is_ascii_digit())
    }
  }
  true
}

///|
fn source(input : Json) -> Source raise RequestError {
  guard input is Object(fields) else {
    raise Invalid("请提供规则和来源")
  }
  for key, _ in fields {
    guard key is ("rules" | "sourceUri" | "tableIndex") else {
      raise Invalid("每侧只接受 rules、sourceUri 和 tableIndex")
    }
  }
  if fields.get("tableIndex") is Some(index) && !@compare.is_decimal(index) {
    raise Invalid("表序号须为非负十进制整数")
  }
  let source : Source = @json.from_json(input) catch {
    _ => raise Invalid("请检查规则、来源和表序号")
  }
  guard valid_source_uri(source.sourceUri) else {
    raise Invalid(
      "sourceUri 须为 1 至 128 个字符的 URI 引用，请对中文、空格等使用百分号编码",
    )
  }
  source
}

///|
fn batch(input : Json, ipv6 : Bool) -> Array[@compare.Query] raise RequestError {
  // Accept raw editor text so duplicate keys are caught before JS can drop them.
  let text = match input {
    String(s) => s
    _ => input.stringify()
  }
  guard @utf8.encode(text).length() <= 256 * 1024 else {
    raise Invalid("查询列表不能超过 256 KiB")
  }
  let queries = try {
    match input {
      String(_) => {
        let raw = text.strip_prefix("\u{FEFF}").unwrap_or(text[:])
        @compare.parse_queries(raw.to_owned(), ipv6, max_packets=64)
      }
      _ => @compare.queries_from_json(input, ipv6, max_packets=64)
    }
  } catch {
    @compare.Invalid(message) =>
      raise Invalid("查询列表有误，\{message}")
  }
  for i, q in queries {
    try {
      check_name(q.chain)
      check_optional_name(q.packet.in_iface)
      check_optional_name(q.packet.out_iface)
    } catch {
      Invalid(message) => raise Invalid("packets[\{i}] \{message}")
    }
  }
  queries
}

///|
fn compare_request(input : Json) -> String raise RequestError {
  guard input is Object(fields) &&
    input
    is {
      "operation": "compare",
      "family": String(family),
      "left": lhs,
      "right": rhs,
      "packets": packets,
      "format"? : format,
      ..
    } else {
    raise Invalid("对比需要相同地址族的两份规则和一组查询")
  }
  for key, _ in fields {
    guard key
      is ("operation" | "family" | "left" | "right" | "packets" | "format") else {
      raise Invalid("请检查对比请求中的字段名")
    }
  }
  guard family is ("ipv4" | "ipv6") else {
    raise Invalid("地址族请选择 IPv4 或 IPv6")
  }
  let format = match format {
    Some(String(name)) => report_format(Some(name))
    None => @lib.ReportFormat::Json
    _ => raise Invalid("报告格式请选择 JSON 或 SARIF")
  }
  let queries = batch(packets, family == "ipv6")
  let tables : Array[Json] = []
  fn prepare(
    side : String,
    src : Source,
  ) -> @lib.ParseResult raise RequestError {
    let parsed = parse_rules(src.rules, family) catch {
      Invalid(message) => raise Invalid("\{side} · \{message}")
    }
    if parsed.diagnostics.is_empty() && parsed.policy.tables.is_empty() {
      raise Invalid("\{side} · 请先输入规则")
    }
    for i, t in parsed.policy.tables {
      if t.name == "filter" {
        tables.push({
          "side": Json::string(side),
          "index": @json.to_json(i),
          "name": "filter",
          "line": @json.to_json(t.span.line),
        })
      }
    }
    parsed
  }
  let a = source(lhs)
  let b = source(rhs)
  let left = prepare("left", a)
  let right = prepare("right", b)
  let prefix = "{\"tables\":\{Json::array(tables).stringify()},\"report\":"
  let result = @compare.evaluate(
    left,
    right,
    queries,
    left_uri=a.sourceUri,
    right_uri=b.sourceUri,
    left_index=a.tableIndex,
    right_index=b.tableIndex,
    format~,
    max_total_steps=30000,
    max_bytes=12 * 1024 * 1024 - prefix.length() - 1,
  ) catch {
    @compare.Invalid(message) =>
      raise Invalid("无法完成对比，\{message}")
  }
  "\{prefix}\{result.text}}"
}
