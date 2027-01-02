///|
// The workbench varies only two axes. Keep its finite-domain counts
// separate from the verbatim CLI report. Never truncate a wider address space.
fn range_size(r : @verify.Region) -> Int32 raise RequestError {
  guard r.src is V4(s) &&
    r.dst is V4(d) &&
    d.start == d.end &&
    r.sport.start == r.sport.end &&
    s.end - s.start < 256U &&
    r.dport.end - r.dport.start < 16 else {
    raise Invalid(
      "请固定目的地址和源端口，最多比较 256 个 IPv4 来源和 16 个目的端口",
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
    _ => raise Invalid("范围比较只能判定 ACCEPT 和 DROP")
  }
}

///|
// Parser messages can contain tokens from the policy. Give the caller a
// location and a diagnostic code without copying those tokens into the UI.
fn range_input_error(d : @verify.PolicyDiagnostic) -> String {
  let side = match d.side {
    Left => "左版"
    Right => "右版"
  }
  let location = match d.span {
    Some(at) => "第 \{at.line} 行"
    None => ""
  }
  let hint = match d.code {
    "missingFilter" | "implicitFilter" => "请提供完整的 *filter 表"
    "missingInput" | "missingDefault" => "请声明 INPUT 链和默认策略"
    "PARSE002" => "请检查表头和 COMMIT，只能有一张 *filter 表"
    _ => "请检查规则格式"
  }
  "\{side}\{location} · \{d.code} · \{hint}"
}

///|
fn range_request(input : Json) -> String raise RequestError {
  guard input is Object(fields) &&
    (
      fields.length() == 4 ||
      (fields.length() == 5 && fields.contains("expect"))
    ) &&
    input
    is {
      "operation": "range",
      "left": String(a),
      "right": String(b),
      "query": String(raw),
      ..
    } &&
    @utf8.encode(raw).length() <= 16384 else {
    raise Invalid(
      "请提供两份规则和一份不超过 16 KiB 的范围查询",
    )
  }
  let review = range_review(fields.get("expect"))
  // compare_bytes decodes one leading BOM itself. The JSON parser, unlike
  // the CLI's UTF-8 reader, receives text and strips none.
  let left = checked_rule_bytes(a) catch {
    Invalid(message) => raise Invalid("左版 · \{message}")
  }
  let right = checked_rule_bytes(b) catch {
    Invalid(message) => raise Invalid("右版 · \{message}")
  }
  let query = raw.strip_prefix("\u{FEFF}").unwrap_or(raw[:]).to_owned()
  try {
    let q = @verify.parse_comparison_query(query)
    ignore(range_size(q.region))
    guard q.chain == "INPUT" &&
      q.proto is Tcp &&
      q.max_total_steps <= 50000 &&
      q.max_regions <= 256 else {
      raise Invalid(
        "范围比较只接受 IPv4 TCP INPUT 查询，最多 256 格、50000 步",
      )
    }
    let result = q.compare_bytes(
      left,
      right,
      left_uri="before.v4",
      right_uri="after.v4",
    )
    let report = match result {
      Ok(report) => report
      Err(errors) => {
        guard errors.length() > 0 else {
          raise Invalid("规则未通过输入检查")
        }
        raise Invalid(range_input_error(errors[0]))
      }
    }
    let meta : Array[Json] = []
    for i, cell in report.cells {
      let size = range_size(cell.region)
      let kind = match cell.evidence {
        Both(old, new) => {
          let l = range_allows(old)
          let r = range_allows(new)
          if review is Some(check) {
            check.observe(i, size, l, r)
          }
          if l == r {
            "same"
          } else if l {
            "lost"
          } else {
            "gained"
          }
        }
        // Keep the exact reason and any diagnostics in the CLI report.
        // An unsupported policy is unknown over the entire domain.
        StepBudget(_, _) | StepLimit(_, _) | RegionLimit | Unsupported(_) => {
          if review is Some(check) {
            check.unknown += size
          }
          "unknown"
        }
      }
      meta.push({ "kind": Json::string(kind), "size": @json.to_json(size) })
    }
    let text = @verify.render_comparison(result, max_bytes=1024 * 1024) catch {
      @verify.Invalid(_) =>
        raise Invalid(
          "无法生成完整报告（上限 1 MiB），请缩小范围或精简规则",
        )
    }
    let extra = match review {
      None => ""
      Some(check) => ",\"review\":\{check.json().stringify()}"
    }
    "{\"tables\":[],\"report\":\{text},\"regions\":\{Json::array(meta).stringify()}\{extra}}"
  } catch {
    @verify.Invalid(message) => raise Invalid("无法比较范围，\{message}")
    RequestError::Invalid(message) => raise Invalid(message)
    _ => raise Invalid("无法生成范围比较报告")
  }
}
