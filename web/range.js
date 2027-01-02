const rangeLabels = {lost:"收回放行", gained:"新增放行", same:"动作未变", unknown:"未知"};
const rangePresets = new WeakSet();

// The two bundled examples have flat INPUT chains. Check every directive
// before allowing selection, even for a path not shown initially.
function validRangeTrace(t, source) {
  if (t.entryChain !== "INPUT" || t.stopChain !== "INPUT" || t.table !== "filter" ||
      !["ACCEPT","DROP"].includes(t.outcome.verdict) || !t.steps.length ||
      !sameField(t.steps.at(-1).span, t.stopSpan)) return false;
  const lines = source.split("\n");
  const rules = lines.flatMap((line,i) => line.startsWith("-A INPUT ") ? [i+1] : []);
  return t.steps.every(({chain,span,event}, i) => {
    const last = i === t.steps.length - 1;
    if (chain !== "INPUT" || span.column !== 1) return false;
    if (last && t.outcome.kind === "defaultPolicy")
      return i === rules.length && span.length === 6 &&
        lines[span.line-1]?.startsWith(":INPUT " + t.outcome.verdict + " ") &&
        sameField(event, {kind:"endOfChain"});
    const action = event.action?.kind;
    return span.line === rules[i] && span.length === 2 &&
      ["accept","drop"].includes(action) && lines[span.line-1].endsWith("-j " + action.toUpperCase()) &&
      (!last || (t.outcome.kind === "ruleVerdict" && action === t.outcome.verdict.toLowerCase())) &&
      sameField(event, {kind:last ? "matched" : "skipped", action:{kind:action}});
  });
}

// The form accepts a host or /24–/32, so both endpoints share three octets.
// The engine performs policy analysis. These bounds only check form input
// and bind the reply to the requested region before rendering it.
function ipv4Parts(address) {
  const parts = address.split(".");
  if (parts.length === 4 && parts.every(s => /^(0|[1-9]\d{0,2})$/.test(s) && +s <= 255))
    return parts;
}

function sourceBounds(src) {
  const [host, prefix = "32", ...extra] = src.split("/");
  const parts = ipv4Parts(host);
  if (!parts || extra.length || !/^(2[4-9]|3[0-2])$/.test(prefix)) return null;
  const count = 2 ** (32 - Number(prefix)), low = Math.floor(Number(parts.pop()) / count) * count;
  return {low, high:low+count-1, address:i => parts.join(".") + "." + i};
}

function rangeSpan(lines, span) {
  return Number.isInteger(span?.line) && span.line >= 1 && span.line <= lines.length &&
    Number.isInteger(span.column) && span.column > 0 && Number.isInteger(span.length) &&
    span.length > 0 && span.column + span.length - 1 <= lines[span.line-1].length;
}

// Bind the displayed action and chain to the instruction at this span.
// Field boundaries matter: a quoted comment can contain a different "-j".
// Parse each referenced line once. Only MoonBit evaluates match conditions.
function rangeDirective(line) {
  const fields = line.match(/"(?:\\.|[^"\\])*"|\[[^\]]*\]|[^ \t"\[]+/gsu) || [];
  if (fields[0]?.startsWith("[")) fields.shift();
  const [op,chain] = fields;
  if (!op) return null;
  const column = line.indexOf(op) + 1, length = [...op].length;
  if (op.startsWith(":")) return {column,length,chain:op.slice(1),policy:chain};
  if (!["-A","--append","-I","--insert"].includes(op)) return null;
  const i = fields.findIndex(word => ["-j","--jump","-g","--goto"].includes(word));
  if (i < 0 || !fields[i+1]) return null;
  const raw = fields[i+1];
  const target = raw.startsWith('"') ? raw.slice(1,-1).replace(/\\(.)/gsu,"$1") : raw;
  const action = ["-g","--goto"].includes(fields[i]) ? {kind:"goto",target}
    : ["ACCEPT","DROP","RETURN"].includes(target) ? {kind:target.toLowerCase()} : {kind:"jump",target};
  return {column,length,chain,action};
}

// A user chain can return to its caller or use the entry's default policy.
// In particular the last instruction need not be the reported stop line.
function validEditorTrace(t, directive) {
  const {outcome,stopSpan} = t;
  if (t.table !== "filter" || t.entryChain !== "INPUT" || t.steps[0]?.chain !== "INPUT" ||
      !["ACCEPT","DROP"].includes(outcome.verdict)) return false;
  if (outcome.kind === "defaultPolicy") {
    const stop = directive(stopSpan);
    if (t.stopChain !== "INPUT" || stop?.chain !== "INPUT" || stop.policy !== outcome.verdict) return false;
  } else if (outcome.kind !== "ruleVerdict") return false;
  return t.steps.every(({chain,span,event},i) => {
    const source = directive(span);
    if (!source || source.chain !== chain) return false;
    if (event.kind === "endOfChain")
      return source.policy !== undefined && sameField(event,{kind:"endOfChain"});
    if (!["skipped","matched"].includes(event.kind) || !sameField(source.action,event.action)) return false;
    const action = event.action.kind;
    if (event.kind === "skipped") return t.steps[i+1]?.chain === chain;
    if (action === "jump" || action === "goto") return t.steps[i+1]?.chain === event.action.target;
    return action === "return" || i === t.steps.length-1;
  });
}

function rangeDirectives(lines) {
  const cache = new Map();
  return span => {
    if (!rangeSpan(lines,span)) return null;
    if (!cache.has(span.line)) cache.set(span.line,rangeDirective(lines[span.line-1]));
    const rule = cache.get(span.line);
    return rule?.column === span.column && rule.length === span.length ? rule : null;
  };
}

function validInterruption(cell, lines, budget, steps, index, diagnostics) {
  const {reason, leftSteps:l, rightSteps:r} = cell;
  if (cell.left !== null || cell.right !== null || !reason) return false;
  const {side, span, kind} = reason;
  if (kind === "regionLimit" || kind === "unsupported") {
    if (side !== null || span !== null || l+r !== 0) return false;
    return kind === "regionLimit" ? index >= budget.maxRegions : diagnostics.length > 0;
  }
  if (!sides.includes(side) || (side === "left" ? r !== 0 : l === 0)) return false;
  const charged = side === "left" ? l : r;
  if (charged ? !rangeSpan(lines[side],span) : span !== null) return false;
  if (kind === "stepLimit") return charged === budget.maxSteps;
  return kind === "stepBudget" && steps === budget.maxTotalSteps && charged < budget.maxSteps;
}

function validRange({report, regions, tables, review}, input, trace) {
  const {model, cells, budget, region, diagnostics} = report;
  const query = JSON.parse(input.query);
  const {low,high,address} = sourceBounds(query.src);
  const [lo,hi] = Array.isArray(query.dport) ? query.dport : [query.dport,query.dport];
  const fixed = r => sameField(r?.dst, [query.dst, query.dst]) &&
    sameField(r?.sport, [query.sport, query.sport]);
  if (tables.length || report.leftUri !== "before.v4" || report.rightUri !== "after.v4" ||
      model?.family !== "ipv4" || model.proto !== "tcp" || model.chain !== "INPUT" ||
      model.table !== "filter" || model.inIface !== query.inIface ||
      model.outIface !== undefined || model.ctstate !== undefined ||
      !fixed(region) || !sameField(region.src, [address(low), address(high)]) ||
      !sameField(region.dport, [lo, hi]) || budget?.maxTotalSteps !== (query.maxTotalSteps ?? 50000) ||
      budget.maxSteps !== 10000 || budget.maxRegions !== 256 ||
      !Array.isArray(cells) || !Array.isArray(regions) || cells.length !== regions.length ||
      cells.length > budget.maxRegions + 4 || !Array.isArray(diagnostics)) return false;
  const lines = {left:input.left.split("\n"),right:input.right.split("\n")};
  const directives = {left:rangeDirectives(lines.left),right:rangeDirectives(lines.right)};
  const demo = rangePresets.has(input);
  if (diagnostics.length && (demo || cells.length !== 1 || cells[0].reason?.kind !== "unsupported" ||
      !diagnostics.every(d => sides.includes(d.side) && d.sourceUri === report[d.side+"Uri"] &&
        typeof d.code === "string" && typeof d.message === "string" &&
        (d.span === null || rangeSpan(lines[d.side],d.span))))) return false;

  // Check every source/port coordinate once before displaying weighted counts.
  const covered = new Set();
  let first = null, unknown = false, steps = 0, used = 0;
  for (const [i, cell] of cells.entries()) {
    const {region:r, left, right, reason, leftSteps, rightSteps} = cell;
    const [from,to] = r.src.map(ip => Number(ip.split(".").at(-1)));
    const [start,end] = r.dport;
    const {size, kind} = regions[i];
    if (!fixed(r) || !sameField(r.src,[address(from),address(to)]) || !sameField(r.dport,[start,end]) ||
        ![from,to,start,end,leftSteps,rightSteps].every(Number.isInteger) ||
        leftSteps < 0 || rightSteps < 0 || leftSteps > budget.maxSteps || rightSteps > budget.maxSteps ||
        from < low || to > high || from > to || start < lo || end > hi || start > end ||
        size !== (to - from + 1) * (end - start + 1)) return false;
    for (let a = from; a <= to; a++) for (let p = start; p <= end; p++) {
      const key = a * 65536 + p;
      if (covered.has(key)) return false;
      covered.add(key);
    }
    steps += leftSteps + rightSteps;
    if (reason?.kind !== "regionLimit" && reason?.kind !== "unsupported") used++;
    if (kind === "unknown") {
      if (!validInterruption(cell, lines, budget, steps, i, diagnostics)) return false;
      if (demo && (reason.kind !== "stepBudget" || reason.span !== null ||
          (reason.side === "right" && leftSteps !== 2))) return false;
      unknown = true;
      continue;
    }
    if (reason !== null || leftSteps !== left.steps.length || rightSteps !== right.steps.length ||
        !sameField(left.packet, right.packet) ||
        !matchesProbe(left.packet, {...query,src:r.src[0],dport:start})) return false;
    for (const side of sides) {
      const t = cell[side];
      if (!trace(t) || !matchesPath(t,budget.maxSteps) ||
          !(demo ? validRangeTrace(t,input[side]) : validEditorTrace(t,directives[side]))) return false;
    }
    const a = left.outcome.verdict, b = right.outcome.verdict;
    if (kind !== (a === b ? "same" : a === "ACCEPT" ? "lost" : "gained")) return false;
    if (a !== b && first === null) first = i;
  }
  return covered.size === (high-low+1)*(hi-lo+1) && steps === budget.stepsUsed &&
    steps <= budget.maxTotalSteps && used === budget.regionsUsed && used <= budget.maxRegions &&
    first === report.firstDifference && validReview(review, input.expect, cells, regions) &&
    report.verdict === (first !== null ? "DIFFERENT" : unknown ? "UNKNOWN" : "EQUIVALENT");
}

function locateRange(side, line, label) {
  const link = el("button", label ?? ("编辑" + sideName[side] + "第 " + line + " 行"));
  if (label) link.setAttribute("aria-label", (side === "left" ? "旧版" : "新版") + "第 " + line + " 行，" + label + "，定位原文");
  link.onclick = () => {
    editRangeRules(false, side);
    locate(line,$(side+"Rules"));
  };
  return link;
}

function rangePath(pair, input, sample, diagnostics) {
  const detail = el("div", undefined, "range-path");
  if (pair.reason) {
    const {kind,side,span} = pair.reason;
    if (kind === "unsupported") {
      const d = diagnostics[0];
      const hint = {
        action:"规则动作超出支持范围，请检查目标或用户链。",
        interface:"请检查入接口及规则方向。若规则使用 -i，请填写入接口。",
        state:"简单的 conntrack 条件可用命令行指定固定状态。其他状态写法或附加条件仍可能无法判定。",
        table:"每版只保留一张 filter 表。请在副本里移除 raw、nat 等其他表。",
        protocol:"规则含有不支持的协议。",
        unmodeled:"规则含有暂不支持的匹配条件。", cycle:"用户链存在循环。"
      }[d.code] || "当前查询无法完整解释规则。";
      detail.append(el("b","当前条件无法判定，整个查询范围仍未知。"),
        el("p", sideName[d.side] + (d.span ? " · L"+d.span.line : "") + " · " + d.code + " · " + hint));
      if (d.span && !rangePresets.has(input)) detail.append(locateRange(d.side,d.span.line));
    } else if (kind === "regionLimit") {
      detail.append(el("b","已达到 256 格上限，本区间未检查。"),el("p","请缩小来源网段或目的端口区间。"));
    } else {
      const waiting = side === "left" ? "旧版" : "新版";
      detail.append(el("b", (kind === "stepLimit" ? "单包步数达到上限" : "共享步数用尽") +
        " · " + waiting + "未完成" + (span ? " · L"+span.line : "")),
        el("p", "本格旧版消耗 " + pair.leftSteps + " 步，新版消耗 " + pair.rightSteps +
          " 步。缺少完整的双侧轨迹，不能推断动作。"));
    }
    return detail;
  }
  const p = pair.left.packet;
  detail.append(el("b", (sample ? "样本" : "代表包") + "　" + p.sourceIp + ":" + p.sourcePort +
    " → " + p.destinationIp + ":" + p.destinationPort + (p.inIface ? " · " + p.inIface : "")));
  for (const side of sides) {
    const t = pair[side], source = input[side].split("\n");
    const box = el("section"), verdict = el("strong", t.outcome.verdict);
    verdict.dataset.result = t.outcome.verdict;
    const title = el("h3", side === "left" ? "旧版" : "新版");
    title.append(verdict, el("span", (t.outcome.kind === "defaultPolicy" ? "默认策略" : "规则命中") +
      " · L" + t.stopSpan.line));
    box.append(title);
    function row(line,label,stop) {
      const item = el("div");
      if (stop) item.dataset.stop = t.outcome.verdict;
      const title = "L" + line + " · " + label;
      item.append(rangePresets.has(input) ? el("span",title) : locateRange(side,line,title), el("code", source[line-1]));
      box.append(item);
    }
    for (const step of t.steps)
      row(step.span.line,stepTitle(step.event),step === t.steps.at(-1) && sameField(step.span,t.stopSpan));
    if (!sameField(t.steps.at(-1).span,t.stopSpan)) row(t.stopSpan.line,"默认策略",true);
    detail.append(box);
  }
  return detail;
}

function showRange({report, regions, review}, input, samples, custom = false) {
  const counts = {lost:0, gained:0, same:0, unknown:0};
  for (const region of regions) counts[region.kind] += region.size;
  const total = counts.lost + counts.gained + counts.same + counts.unknown;
  const {budget, verdict, firstDifference:first} = report;
  const output = $("rangeOutput"), detail = el("div"), choices = [];
  detail.setAttribute("aria-live","polite");
  function choice(parent, pair, title, label, kind, sample = false) {
    const button = el("button");
    choices.push(button);
    button.dataset.change = kind;
    button.append(el("b", title), el("span", label));
    button.onclick = event => {
      for (const item of choices) item.setAttribute("aria-pressed", String(item === button));
      detail.replaceChildren(rangePath(pair, input, sample, report.diagnostics));
      // Keep the overview in place on first render. A user selecting an
      // unknown interval should see why it was left undecided, even on mobile.
      if (event && pair.reason) detail.scrollIntoView({block:"nearest"});
    };
    parent.append(button);
  }
  const grid = el("div", undefined, samples ? "range-ssh" : "range-ports");
  if (review) output.append(reviewSummary(review, report, total, !!samples));
  if (counts.unknown) output.append(unfinished(report.cells, counts, budget));
  if (samples) {
    const probes = el("div", undefined, "range-samples");
    for (const pair of samples.packets) {
      const p = pair.left.packet;
      choice(probes, pair, p.sourceIp + " → " + p.destinationPort,
        comparisonLabels[pair.classification], pair.classification, true);
    }
    const heading = el("div", undefined, "range-source");
    const edit = el("button", "编辑这组 SSH 规则");
    edit.id = "editRangeSSH";
    edit.onclick = () => editRangeRules(true);
    heading.append(el("h3", "全网段 · 192.0.2.0/24 → TCP 22"), edit);
    output.append(el("h3", "抽样 · " + samples.summary.same + " / " + samples.packets.length +
      " 个包的路径和裁决相同（来源 → 目的端口）"), probes,
      heading,
      el("p", "第 8 行把允许来源从 /24 收窄为 .10/32。四个样本里只有 .10 来自这个网段，恰好保留放行。若要保留整个管理网，请将新版第 8 行改回 192.0.2.0/24 后复查。"));
  } else {
    if (custom) {
      grid.classList.add("range-custom");
      if (comparison && !compareFailed && comparison.input.family === "ipv4" &&
          sides.every(side => comparison.input[side].rules === input[side]))
        output.append(sampleReach(comparison.report, report));
    }
    const totals = el("div", undefined, "range-counts");
    for (const key of ["gained", "lost", "same", "unknown"]) {
      const item = el("span", rangeLabels[key] + " " + counts[key]);
      item.className = key;
      totals.append(item);
    }
    if (custom) {
      const adjust = el("button", "调整范围和步数");
      adjust.onclick = () => {
        $("rangeForm").scrollIntoView({block:"start"});
        $(report.cells.some(cell => cell.reason?.kind === "stepBudget") ? "rangeSteps" : "rangeSrc").focus();
      };
      totals.append(adjust);
    }
    const q = JSON.parse(input.query);
    output.append(el("h3", (custom ? interval(...report.region.src) : q.src) + " → TCP " + interval(...report.region.dport) +
      (q.inIface ? " · 入接口 " + q.inIface : "") + " · " + total + " 个组合"), totals);
  }
  const offset = choices.length;
  for (const [i, cell] of report.cells.entries()) {
    const {kind, size} = regions[i], [a,b] = cell.region.src;
    const span = custom ? interval(a,b) : interval(...[a,b].map(s => s.slice(s.lastIndexOf("."))));
    choice(grid, cell, (first === i ? "首差 " : "") + span + (samples ? "" : " → " + interval(...cell.region.dport)),
      rangeLabels[kind] + " " + size, kind);
  }
  const selected = review?.right.first ?? review?.left?.first ?? first ?? regions.findIndex(r => r.kind === "unknown");
  const status = samples ? counts.lost + " 个来源失去 SSH 放行" :
    verdict === "UNKNOWN" ? "尚未发现差异，仍有 " + counts.unknown + " 个未知" :
    verdict === "EQUIVALENT" ? total + " 个组合动作全部相同" :
    counts.unknown ? "已发现差异，仍有 " + counts.unknown + " 个未知" : "已发现差异，" + total + " 个组合全部判定";
  const summary = custom && verdict === "DIFFERENT"
    ? "收回放行 " + counts.lost + " · 新增放行 " + counts.gained + " · 未知 " + counts.unknown : status;
  $("rangeState").textContent = summary + " · " + verdict;
  if (!samples && !custom) output.append(el("p", "同一组规则，只改变检查步数。依次选 12、13、41 步，对比新增放行、收回放行和未知。已确认的差异不会因增加步数而消失。"));
  output.append(grid, el("p", budget.stepsUsed + " 步 · 已分配 " + budget.regionsUsed +
    " 格。选择" + (samples ? "样本或区间" : "任意一格") + "查看证据。"), detail);
  const why = el("details", undefined, "review-why");
  why.append(el("summary","一个代表包为什么能说明整个区间？"),
    el("p","在支持的规则内，先按两版中可能改变匹配结果的地址和端口边界切开范围。同一格里的包对每个条件的判断相同，逐条走过的规则也就相同。两版都走到明确动作后，才能给整格计数。"),
    el("p","步数按两版实际走过的规则和链尾计算。中断时整格标为未知。这里的数量是来源地址与目的端口的组合数，不代表在线设备数。"));
  output.append(why);
  const initial = choices[offset + Math.max(0,selected)];
  initial.onclick();
  if (custom) {
    output.append(reviewFiles(input, report));
    offerReviewAgain(input);
    grid.scrollTop = initial.offsetTop - grid.offsetTop;
    const dialog = $("rangeDemo");
    if (detail.getBoundingClientRect().bottom > dialog.getBoundingClientRect().bottom ||
        $("rangeState").getBoundingClientRect().top < dialog.querySelector("header").getBoundingClientRect().bottom)
      $("rangeState").scrollIntoView({block:"start"});
  }
}

function runRange(steps) {
  const ssh = steps === undefined;
  const data = ssh ? rangeExamples.ssh : rangeExamples.ports;
  const {left,right} = data;
  const input = {operation:"range", left, right, query:ssh ? data.query : data.queries[steps]};
  if (ssh) input.expect = "ACCEPT";
  rangePresets.add(input);
  rangeMode(ssh ? "rangeSSH" : "rangePorts");
  for (const b of $("rangeBudget").querySelectorAll("button"))
    b.setAttribute("aria-pressed", String(b.value === steps));
  $("rangeState").textContent = "正在比较两版规则…";
  const compare = samples => request("范围比较", input, result => showRange(result, input, samples));
  if (!ssh) return compare();
  request("范围比较", {operation:"compare", family:"ipv4", packets:data.packets,
    left:{rules:left, sourceUri:"before.v4"}, right:{rules:right, sourceUri:"after.v4"}},
    ({report}) => {
      if (!report.packets.every(pair => sides.every(side => validRangeTrace(pair[side], data[side]))))
        return requestFailed("范围比较", "样本路径与规则不符。");
      compare(report);
    });
}

// A demo never reads the editors. A custom submission snapshots both sides
// together and leaves their packet list, selections and export data alone.
function editorRange() {
  if ($("compareFamily").value !== "ipv4") throw Error("当前是 IPv6。请在双版对比中改用 IPv4 规则。");
  const left = $("leftRules").value, right = $("rightRules").value;
  if (!left.trim() || !right.trim()) throw Error("请先编辑左右两版规则，或载入 SSH 示例。");
  const src = $("rangeSrc").value.trim(), dst = $("rangeDst").value.trim();
  if (!sourceBounds(src)) throw Error("请填 IPv4 来源地址或 /24 至 /32 的网段，最多 256 个来源。");
  if (!ipv4Parts(dst)) throw Error("请填一个 IPv4 目的地址。");
  const port = s => /^(0|[1-9]\d{0,4})$/.test(s) && +s <= 65535;
  const sport = $("rangeSport").value.trim(), ports = $("rangeDport").value.trim().split("-");
  if (!port(sport)) throw Error("请填一个 0 至 65535 的源端口。");
  if (ports.length > 2 || !ports.every(port) || +ports[0] > +ports.at(-1) || +ports.at(-1) - +ports[0] >= 16)
    throw Error("目的端口须在 0 至 65535 之间，最多连续 16 个。请填单个数字或区间，如 21-24。");
  const steps = $("rangeSteps").value.trim();
  if (!port(steps) || +steps > 50000) throw Error("共享步数须为 0 至 50000 的整数。");
  const query = {src, dst, proto:"tcp", sport:+sport, dport:[+ports[0], +ports.at(-1)],
    inIface:$("rangeIface").value.trim() || undefined, maxTotalSteps:+steps};
  const input = {operation:"range", left, right, query:JSON.stringify(query)};
  const expect = $("rangeExpect").value;
  if (expect) input.expect = expect;
  return input;
}

function clearRange(message = "") {
  if (job?.operation === "范围比较") {
    cancel();
    renderStatus();
  }
  $("rangeOutput").replaceChildren();
  $("rangeState").textContent = message;
}

function rangeMode(active) {
  clearRange();
  for (const button of $("rangeCases").children)
    button.setAttribute("aria-pressed",String(button.id === active));
  $("rangeBudget").hidden = active !== "rangePorts";
  $("rangeForm").hidden = active !== "rangeCustom";
}

function customRange() {
  rangeMode("rangeCustom");
  const ready = sides.every(side => $(side+"Rules").value.trim());
  $("rangeSource").textContent = ready ? $("compareSourceName").textContent + " · 旧版 → 新版" : "先准备两版规则";
  if (!ready) $("rangeState").textContent = "粘贴两版规则，或载入 SSH 示例后修改第 8 行。";
  else if ($("compareFamily").value !== "ipv4") $("rangeState").textContent = "当前为 IPv6，请先改用 IPv4 规则。";
}

$("rangeForm").oninput = () => {
  rangeEdited = true;
  $("reviewAgain").hidden = true;
  clearRange();
};
$("rangeForm").onsubmit = e => {
  e.preventDefault();
  let input;
  try {
    input = editorRange();
  } catch (error) {
    clearRange(error.message);
    return;
  }
  clearRange("正在检查两版规则…");
  request("范围比较", input, result => showRange(result,input,null,true));
};

let rangeFocus;
function editRangeRules(load, focusSide = load ? "right" : "left") {
  if (load && (compareEdited || rangeEdited)
      && !confirm("用 SSH 示例替换两版规则、测试包和范围查询？")) return;
  clearRange();
  $("rangeDemo").close();
  if ($("comparison").hidden) setComparing(true);
  if (load) {
    resetComparison();
    const q = JSON.parse(rangeExamples.ssh.query);
    for (const key of ["Src","Dst","Sport","Dport"]) $("range"+key).value = q[key.toLowerCase()];
    $("rangeExpect").value = "ACCEPT";
    for (const side of sides) {
      const field = $(side+"Rules");
      field.value = rangeExamples.ssh[side];
      field.oninput();
    }
    $("comparePackets").value = rangeExamples.ssh.packets;
    markExample();
    offerReviewAgain(editorRange());
    runComparison(false,true);
  }
  const field = $(focusSide+"Rules");
  field.focus();
  field.scrollIntoView({block:"nearest"});
}
$("rangeEdit").onclick = () => editRangeRules(false);
$("rangeLoad").onclick = () => editRangeRules(true);
$("rangeCustom").onclick = customRange;

function openRange(custom = false, trigger) {
  if (!current && job?.operation === "追踪") pendingExampleTrace = true;
  pause();
  sourceVersion++;
  clearFeedback();
  cancel();
  renderStatus();
  rangeFocus = trigger || $(custom ? "compareRange" : "tryRange");
  $("rangeDemo").showModal();
  $("rangeDemo").scrollTop = 0;
  if (custom) customRange();
  else runRange();
  $(custom ? "rangeSrc" : "rangeSSH").focus({preventScroll:true});
}
$("rangeSSH").onclick = () => runRange();
$("rangePorts").onclick = () => runRange("12");
for (const button of $("rangeBudget").querySelectorAll("button"))
  button.onclick = () => runRange(button.value);
$("tryRange").onclick = () => openRange();
$("startExample").onclick = e => openRange(false, e.currentTarget);
$("compareRange").onclick = () => openRange(true);
$("rangeDemo").onclose = () => {
  if ($("rangeDemo").open) return;
  clearRange();
  // close fires asynchronously. Never interrupt a paste or a tab to the
  // other editor after focus was restored by the browser or editRangeRules.
  if (document.activeElement === document.body) rangeFocus.focus({preventScroll:true});
  if (pendingExampleTrace && !$("single").hidden) {
    pendingExampleTrace = false;
    analyze(true);
  }
};
