// The dialog only sends the bundled inputs. It never copies editor contents,
// and closing it leaves the single and comparison reports intact.
const rangeLabels = {lost:"收回放行", gained:"新增放行", same:"动作未变", unknown:"未知"};

// Both bundled examples use flat INPUT rules. Bind each displayed step to
// its directive, including the chain declaration for the default policy.
// Validate all paths before any button can render them, even unselected ones.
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

function validRange({report, regions}, input, trace) {
  const {model, cells, budget, region} = report;
  const query = JSON.parse(input.query);
  const ssh = input.query === rangeExamples.ssh.query;
  const address = i => "192.0.2." + i;
  const last = ssh ? 255 : 7, lo = ssh ? 22 : 21, hi = ssh ? 22 : 24;
  const fixed = r => sameField(r?.dst, [query.dst, query.dst]) &&
    sameField(r?.sport, [query.sport, query.sport]);
  if (report.leftUri !== "before.v4" || report.rightUri !== "after.v4" ||
      model?.family !== "ipv4" || model.proto !== "tcp" || model.chain !== "INPUT" ||
      model.table !== "filter" || model.inIface !== query.inIface ||
      model.outIface !== undefined || model.ctstate !== undefined ||
      !fixed(region) || !sameField(region.src, [address(0), address(last)]) ||
      !sameField(region.dport, [lo, hi]) || budget?.maxTotalSteps !== (query.maxTotalSteps ?? 50000) ||
      budget.maxSteps !== 10000 || budget.maxRegions !== 256 ||
      !Array.isArray(cells) || !Array.isArray(regions) || cells.length !== regions.length ||
      cells.length !== budget.regionsUsed || !Array.isArray(report.diagnostics) || report.diagnostics.length)
    return false;
  // Check every source/port coordinate once before displaying the weighted
  // counts. Only the worker matches rules and determines the verdict.
  const covered = new Set();
  let first = null, unknown = false, steps = 0;
  for (const [i, cell] of cells.entries()) {
    const {region:r, left, right, reason, leftSteps, rightSteps} = cell;
    const [from,to] = r.src.map(ip => Number(ip.split(".").at(-1)));
    const [start,end] = r.dport;
    const {size, kind} = regions[i];
    if (!fixed(r) || !sameField(r.src,[address(from),address(to)]) || !sameField(r.dport,[start,end]) ||
        ![from,to,start,end,leftSteps,rightSteps].every(Number.isInteger) ||
        leftSteps < 0 || rightSteps < 0 || from < 0 || to > last || from > to ||
        start < lo || end > hi || start > end || size !== (to - from + 1) * (end - start + 1)) return false;
    for (let a = from; a <= to; a++) for (let p = start; p <= end; p++) {
      const key = a * 65536 + p;
      if (covered.has(key)) return false;
      covered.add(key);
    }
    steps += leftSteps + rightSteps;
    if (kind === "unknown") {
      if (reason?.kind !== "stepBudget" || reason.span !== null || left !== null || right !== null ||
          steps !== budget.maxTotalSteps || rightSteps !== 0 ||
          (reason.side === "left" ? leftSteps !== 0 : reason.side !== "right" || leftSteps !== 2)) return false;
      unknown = true;
      continue;
    }
    if (unknown || reason !== null || leftSteps !== left.steps.length || rightSteps !== right.steps.length ||
        !sameField(left.packet, right.packet) ||
        !matchesProbe(left.packet, {...query,src:r.src[0],dport:start})) return false;
    for (const side of sides) {
      const t = cell[side];
      if (!trace(t) || !matchesPath(t, budget.maxSteps) || !validRangeTrace(t, input[side])) return false;
    }
    const a = left.outcome.verdict, b = right.outcome.verdict;
    if (kind !== (a === b ? "same" : a === "ACCEPT" ? "lost" : "gained")) return false;
    if (a !== b && first === null) first = i;
  }
  return covered.size === (last + 1) * (hi - lo + 1) && steps === budget.stepsUsed &&
    steps <= budget.maxTotalSteps && first === report.firstDifference &&
    report.verdict === (first !== null ? "DIFFERENT" : unknown ? "UNKNOWN" : "EQUIVALENT");
}

function rangePath(pair, input, sample) {
  const detail = el("div", undefined, "range-path");
  if (pair.reason) {
    const waiting = pair.reason.side === "left" ? "旧版" : "新版";
    detail.append(el("b", "共享步数用尽 · " + waiting + "未完成"),
      el("p", "本格旧版消耗 " + pair.leftSteps + " 步，新版消耗 " + pair.rightSteps +
        " 步。缺少完整的双侧轨迹，不能推断动作。试试提高预算。"));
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
    for (const step of t.steps) {
      const line = step.span.line;
      const row = el("div");
      if (line === t.stopSpan.line) row.dataset.stop = t.outcome.verdict;
      row.append(el("span", "L" + line + " · " + stepTitle(step.event)), el("code", source[line-1]));
      box.append(row);
    }
    detail.append(box);
  }
  return detail;
}

function showRange({report, regions}, input, samples) {
  const counts = {lost:0, gained:0, same:0, unknown:0};
  for (const region of regions) counts[region.kind] += region.size;
  const {budget, verdict, firstDifference:first} = report;
  const output = $("rangeOutput"), detail = el("div"), choices = [];
  detail.setAttribute("aria-live","polite");
  function choice(parent, pair, title, label, kind, sample = false) {
    const button = el("button");
    choices.push(button);
    button.dataset.change = kind;
    button.append(el("b", title), el("span", label));
    button.onclick = () => {
      for (const item of choices) item.setAttribute("aria-pressed", String(item === button));
      detail.replaceChildren(rangePath(pair, input, sample));
    };
    parent.append(button);
  }
  const grid = el("div", undefined, samples ? "range-ssh" : "range-ports");
  if (samples) {
    const probes = el("div", undefined, "range-samples");
    for (const pair of samples.packets) {
      const p = pair.left.packet;
      choice(probes, pair, p.sourceIp + " → " + p.destinationPort,
        comparisonLabels[pair.classification], pair.classification, true);
    }
    output.append(el("h3", "抽样 · " + samples.summary.same + " / " + samples.packets.length +
      " 个包的路径和裁决相同（来源 → 目的端口）"), probes,
      el("h3", "全网段 · 192.0.2.0/24 → TCP 22"),
      el("p", "第 8 行把允许来源从 /24 收窄为 .10/32。四个样本里只有 .10 来自这个网段，恰好保留放行。"));
  } else {
    const totals = el("div", undefined, "range-counts");
    for (const key of ["gained", "lost", "same", "unknown"])
      totals.append(el("span", rangeLabels[key] + " " + counts[key]));
    output.append(el("h3", "192.0.2.0/29 × TCP 21–24 · 入接口 eth1"), totals);
  }
  const offset = choices.length;
  for (const [i, cell] of report.cells.entries()) {
    const {kind, size} = regions[i], [a,b] = cell.region.src.map(s => s.slice(s.lastIndexOf(".")));
    const span = a === b ? a : a + "–" + b;
    choice(grid, cell, (first === i ? "首差 " : "") + span + (samples ? "" : " → " + cell.region.dport[0]),
      rangeLabels[kind] + " " + size, kind);
  }
  const selected = first ?? regions.findIndex(r => r.kind === "unknown");
  const status = samples ? counts.lost + " 个来源失去 SSH 放行" :
    verdict === "UNKNOWN" ? "尚未发现差异，仍有 " + counts.unknown + " 个未知" :
    verdict === "EQUIVALENT" ? "32 个组合动作全部相同" :
    counts.unknown ? "已发现差异，仍有 " + counts.unknown + " 个未知" : "已发现差异，32 个组合全部判定";
  $("rangeState").textContent = status + " · " + verdict;
  if (!samples && counts.unknown) output.append(el("p", first === null
    ? "未发现差异也不能判定等价。再给一步，能确认哪一格？"
    : "一个反例足以证明两版有差异。其余未知区域仍可能包含收回放行的包。"));
  output.append(grid, el("p", budget.stepsUsed + " 步 · " + budget.regionsUsed +
    " 格。选择" + (samples ? "样本或区间" : "任意一格") + "查看双侧证据。"), detail);
  choices[offset + Math.max(0,selected)].click();
}

function runRange(steps) {
  const ssh = steps === undefined;
  const data = ssh ? rangeExamples.ssh : rangeExamples.ports;
  const {left,right} = data;
  const input = {operation:"range", left, right, query:ssh ? data.query : data.queries[steps]};
  $("rangeSSH").setAttribute("aria-pressed", String(ssh));
  $("rangePorts").setAttribute("aria-pressed", String(!ssh));
  $("rangeBudget").hidden = ssh;
  for (const b of $("rangeBudget").querySelectorAll("button"))
    b.setAttribute("aria-pressed", String(b.value === steps));
  $("rangeState").textContent = "正在比较两版规则…";
  $("rangeOutput").replaceChildren();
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

function openRange() {
  if (!current && job?.operation === "追踪") pendingExampleTrace = true;
  pause();
  sourceVersion++;
  $("rangeDemo").showModal();
  $("rangeDemo").scrollTop = 0;
  $("rangeSSH").focus({preventScroll:true});
  runRange();
}
$("rangeSSH").onclick = () => runRange();
$("rangePorts").onclick = () => runRange("12");
for (const button of $("rangeBudget").querySelectorAll("button"))
  button.onclick = () => runRange(button.value);
$("tryRange").onclick = openRange;
$("rangeDemo").onclose = () => {
  if ($("rangeDemo").open) return;
  if (job?.operation === "范围比较") cancel();
  $("rangeOutput").replaceChildren();
  renderStatus();
  $("tryRange").focus({preventScroll:true});
  if (pendingExampleTrace && !$("single").hidden) {
    pendingExampleTrace = false;
    analyze(true);
  }
};
