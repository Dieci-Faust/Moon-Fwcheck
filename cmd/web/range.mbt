///|
// The built-in examples vary only two axes. Keep their finite-domain counts
// separate from the verbatim CLI report. Never truncate a wider address space.
fn range_size(r : @verify.Region) -> Int32 raise RequestError {
  guard r.src is V4(s) &&
    r.dst is V4(d) &&
    d.start == d.end &&
    r.sport.start == r.sport.end &&
    s.end - s.start < 256U &&
    r.dport.end - r.dport.start < 16 else {
    raise Invalid(
      "范围演示只支持固定目的地址和源端口，最多 256 个 IPv4 来源和 16 个目的端口",
    )
  }
  ((s.end - s.start).reinterpret_as_int() + 1) *
  (r.dport.end - r.dport.start + 1)
}

///|
fn range_allows(t : @lib.TraceResult) -> Bool raise RequestError {
  match t.outcome {
    RuleVerdict(Accept) | DefaultPolicy(Accept) => true
    RuleVerdict(Drop) | DefaultPolicy(Drop) => false
    _ => raise Invalid("范围演示仅支持 ACCEPT 和 DROP")
  }
}

///|
fn range_request(input : Json) -> String raise RequestError {
  guard input is Object(fields) &&
    fields.length() == 4 &&
    input
    is {
      "operation": "range",
      "left": String(a),
      "right": String(b),
      "query": String(raw),
      ..
    } &&
    @utf8.encode(raw).length() <= 16384 else {
    raise Invalid("请为范围演示提供两份规则和一份查询")
  }
  // compare_bytes decodes one leading BOM itself. The JSON parser, unlike
  // the CLI's UTF-8 reader, receives text and strips none.
  let left = checked_rule_bytes(a)
  let right = checked_rule_bytes(b)
  let query = raw.strip_prefix("\u{FEFF}").unwrap_or(raw[:]).to_owned()
  try {
    let q = @verify.parse_comparison_query(query)
    ignore(range_size(q.region))
    guard q.chain == "INPUT" &&
      q.proto is Tcp &&
      q.max_total_steps <= 50000 &&
      q.max_regions <= 256 else {
      raise Invalid("请使用演示的 TCP INPUT 查询与预算")
    }
    let result = q.compare_bytes(
      left,
      right,
      left_uri="before.v4",
      right_uri="after.v4",
    )
    guard result is Ok(report) else {
      raise Invalid("范围演示规则未通过输入检查")
    }
    let meta : Array[Json] = []
    for cell in report.cells {
      let kind = match cell.evidence {
        Both(old, new) => {
          let l = range_allows(old)
          let r = range_allows(new)
          if l == r {
            "same"
          } else if l {
            "lost"
          } else {
            "gained"
          }
        }
        StepBudget(_, _) => "unknown"
        _ => raise Invalid("超出演示支持的规则或预算类型")
      }
      meta.push({
        "kind": Json::string(kind),
        "size": @json.to_json(range_size(cell.region)),
      })
    }
    let text = @verify.render_comparison(result, max_bytes=1024 * 1024)
    "{\"tables\":[],\"report\":\{text},\"regions\":\{Json::array(meta).stringify()}}"
  } catch {
    @verify.Invalid(message) => raise Invalid("无法比较范围，\{message}")
    RequestError::Invalid(message) => raise Invalid(message)
    _ => raise Invalid("无法生成范围演示报告")
  }
}
