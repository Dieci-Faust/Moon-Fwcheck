// Keep the two views' reports and inputs separate. Only the active view
// owns a worker, so cancellation and late responses follow request() in app.js.
const sides = ["left", "right"];
const sideName = {left:"左版", right:"右版"};
const comparisonLabels = {verdictChanged:"裁决改变", pathChanged:"路径改变", same:"相同", undecided:"未裁决"};
let comparison, compareFailed = false, guidedDemo = false, compareEdited = false;
let builtInPackets = false;
const sampleSides = new Set();
let rangeEdited = false;

function markExample() {
  for (const side of sides) sampleSides.add(side);
  compareEdited = false;
  builtInPackets = true;
  describeInputs();
}

function describeInputs() {
  const empty = sides.filter(side => !$(side+"Rules").value.trim());
  $("compareSourceName").textContent = empty.length === 2 ? "空白对比" :
    empty.length ? "待填" + sideName[empty[0]] : sampleSides.size === 2 ? "内置示例" :
    sampleSides.size ? (sampleSides.has("left") ? "旧版" : "新版") + "仍为示例" : "当前编辑内容";
  $("packetSource").textContent = (builtInPackets ? "示例包" :
    $("comparePackets").value.trim() ? "自填包" : "未填测试包") + " · JSON 数组，1–64 个包";
}

function renderCompareStatus(busy) {
  $("compareRun").disabled = busy;
  $("compareFormats").disabled = $("compareCopy").disabled = busy || !comparison;
  const progress = busy && !$("comparison").hidden;
  const errors = comparison && sides.some(side => comparison.report[side].parseDiagnostics.length);
  const [message, css] = progress ? ["正在" + job.operation + "…", ""]
    : compareFailed ? ["对比失败", "failed"]
    : errors ? ["有解析错误", "ready has-errors"]
    : comparison ? ["对比完成", "ready"] : ["等待对比", ""];
  $("compareState").textContent = message;
  $("compareState").className = css;
}

// The bridge returns canonical protocol names/numbers and IPv6 text. Use the
// browser's IPv6 serializer to compare addresses, including dotted tails.
const protocolNames = new Map(Object.entries({
  1:"icmp", 6:"tcp", 17:"udp", 58:"icmpv6", "ipv6-icmp":"icmpv6",
  igmp:"2", ipencap:"4", dccp:"33", gre:"47", esp:"50", ah:"51",
  ospf:"89", vrrp:"112", sctp:"132", udplite:"136"
}));
function matchesProbe(packet, probe) {
  const address = ip => ip.includes(":") ? new URL("http://[" + ip + "]/").hostname : ip;
  const proto = probe.proto.toLowerCase();
  return packet && address(packet.sourceIp) === address(probe.src) &&
    address(packet.destinationIp) === address(probe.dst) &&
    packet.protocol === (protocolNames.get(proto) ?? proto) &&
    packet.sourcePort === (probe.sport ?? 0) && packet.destinationPort === (probe.dport ?? 0) &&
    packet.inIface === (probe.inIface ?? null) && packet.outIface === (probe.outIface ?? null);
}

// Compare small structured fields emitted in the same order by both renderers.
const sameField = (a, b) => JSON.stringify(a) === JSON.stringify(b);
function matchesPath({steps, outcome, stopChain, stopSpan}, limit) {
  const last = steps.at(-1), event = last?.event;
  if (outcome.kind === "missingTable") return !last && stopSpan === null;
  if (!Number.isInteger(stopSpan?.line)) return false;
  if (["missingEntryChain","incompletePolicy","familyMismatch"].includes(outcome.kind)) return !last;
  if (!last || steps.length > limit) return false;
  switch (outcome.kind) {
    case "stepLimit": return steps.length === limit;
    case "noDefaultPolicy":
    case "defaultPolicy": return event.kind === "endOfChain" ||
      (event.kind === "matched" && event.action.kind === "return");
    case "uncertainMatch": return event.kind === "uncertain" && Array.isArray(event.reasons) && event.reasons.length;
    case "ruleVerdict": return event.kind === "matched" && event.action.kind === outcome.verdict.toLowerCase() &&
      stopChain === last.chain && sameField(last.span, stopSpan);
    case "loop": case "missingTarget": case "invalidTarget": case "unmodeledTarget":
      return event.kind === "matched" && typeof outcome.target === "string" && event.action.target === outcome.target;
    default: return false;
  }
}

// Check internal consistency of the supplied evidence. Rule matching stays
// in MoonBit. Source spans and display messages do not define a difference.
function matchesDifference({left, right, classification, firstDifference:diff}) {
  let i = 0;
  while (i < left.steps.length && i < right.steps.length &&
    left.steps[i].chain === right.steps[i].chain && sameField(left.steps[i].event, right.steps[i].event)) i++;
  const a = left.outcome, b = right.outcome;
  const equal = i === left.steps.length && i === right.steps.length &&
    left.stopChain === right.stopChain && a.kind === b.kind && a.verdict === b.verdict &&
    a.target === b.target && a.reason === b.reason;
  const expected = !a.verdict || !b.verdict ? "undecided" : a.verdict !== b.verdict ? "verdictChanged"
    : equal ? "same" : "pathChanged";
  return classification === expected && (equal ? diff === null : diff?.index === i);
}

function validComparison({report, tables}, input, diagnostic, trace) {
  const packets = JSON.parse(input.packets.replace(/^\uFEFF/, ""));
  if (!Array.isArray(packets) || !Array.isArray(report.packets) || !report.packets.length || report.packets.length !== packets.length ||
      !tables.every(t => sides.includes(t?.side) && t.name === "filter" &&
        Number.isInteger(t.index) && t.index >= 0 && Number.isInteger(t.line))) return false;
  for (const side of sides) {
    const meta = report[side], choices = tables.filter(t => t.side === side);
    const index = input[side].tableIndex ?? choices[0]?.index ?? null;
    if (meta?.sourceUri !== input[side].sourceUri || meta.tableIndex !== index ||
        (index !== null && !choices.some(t => t.index === index)) ||
        ![meta.parseDiagnostics, meta.diagnostics].every(list => Array.isArray(list) && list.every(diagnostic)))
      return false;
  }
  const counts = Object.fromEntries(Object.keys(comparisonLabels).map(k => [k, 0]));
  for (const [i, pair] of report.packets.entries()) {
    if (pair?.index !== i || !Object.hasOwn(counts, pair.classification)) return false;
    counts[pair.classification]++;
    const diff = pair.firstDifference, probe = packets[i];
    if (!matchesProbe(pair.left.packet, probe) || !sameField(pair.left.packet, pair.right.packet)) return false;
    for (const side of sides) {
      const t = pair[side];
      if (!trace(t) || t.table !== "filter" || t.entryChain !== (probe.chain ?? "INPUT") ||
          !matchesPath(t, probe.maxSteps ?? 10000)) return false;
      if (diff !== null) {
        if (!Number.isInteger(diff?.index) || diff.index < 0 || diff.index > t.steps.length) return false;
        const step = t.steps[diff.index];
        if (diff[side]?.kind !== (step ? "step" : "stop") ||
            !sameField(diff[side].span, step ? step.span : t.stopSpan)) return false;
      }
    }
    if (!matchesDifference(pair)) return false;
  }
  return Object.keys(counts).every(k => report.summary?.[k] === counts[k]);
}

function matchesLocation(location, uri, span) {
  const physical = location?.physicalLocation, region = physical?.region;
  if (physical?.artifactLocation?.uri !== uri) return false;
  return span?.line > 0 ? region?.startLine === span.line &&
    (!(span.column > 0) || (region.startColumn === span.column && region.endColumn === span.column + span.length))
    : region === undefined;
}

function matchesCodeFlow(result, trace, uri) {
  if (!trace.steps.length) return result.codeFlows === undefined;
  const flows = result.codeFlows, threads = flows?.[0]?.threadFlows, locations = threads?.[0]?.locations;
  return Array.isArray(flows) && flows.length === 1 && Array.isArray(threads) && threads.length === 1 &&
    Array.isArray(locations) && locations.length === trace.steps.length && locations.every((entry, i) => {
      const step = trace.steps[i];
      return entry?.executionOrder === i + 1 && matchesLocation(entry.location, uri, step.span) &&
        entry.properties?.chain === step.chain && sameField(entry.properties.event, step.event);
    });
}

// Each trace in each run must correspond to the already displayed batch,
// including when both inputs have identical table names and packet tuples.
function validCompareSarif(report) {
  if (!comparison || report.version !== "2.1.0" || !Array.isArray(report.runs) ||
      report.runs.length !== 2) return false;
  const batch = comparison.report;
  return sides.every((side, index) => {
    const run = report.runs[index];
    if (!run?.tool?.driver?.name || run.properties?.side !== side ||
        run.properties.sourceUri !== batch[side].sourceUri || run.properties.tableIndex !== batch[side].tableIndex ||
        !Array.isArray(run.results) ||
        !run.results.every(r => typeof r?.ruleId === "string" && typeof r.message?.text === "string")) return false;
    const {sourceUri, tableIndex, parseDiagnostics, diagnostics} = batch[side];
    const findings = [...parseDiagnostics, ...diagnostics];
    if (run.results.length !== findings.length + batch.packets.length) return false;
    return run.results.every((r, k) => {
      const d = findings[k], i = k - findings.length;
      if (d) return r.ruleId === d.code && r.message.text === d.message &&
        r.level === (d.severity === "info" ? "note" : d.severity) &&
        matchesLocation(r.locations?.[0], sourceUri, d.span) &&
        (!(d.relatedLine > 0) || matchesLocation(r.relatedLocations?.[0], sourceUri, d.relatedSpan ?? {line:d.relatedLine}));
      const p = r.properties, pair = batch.packets[i], trace = pair[side];
      return r.ruleId === "TRACE001" && p?.side === side && p.packetIndex === i && p.classification === pair.classification &&
        p.tableIndex === tableIndex && p.sourceUri === sourceUri && p.table === trace.table && p.entryChain === trace.entryChain &&
        p.stopChain === trace.stopChain && sameField(p.stopSpan, trace.stopSpan) &&
        matchesLocation(r.locations?.[0], sourceUri, trace.stopSpan) && matchesCodeFlow(r, trace, sourceUri) &&
        sameField(p.firstDifference, pair.firstDifference) && sameField(p.packet, trace.packet) && sameField(p.outcome, trace.outcome);
    });
  });
}

function compareLocation(side, label, span, onSelect) {
  const link = el(span ? "button" : "span", label + (span ? " · L" + span.line : ""));
  if (span) link.onclick = event => {
    onSelect();
    const input = $(side + "Rules");
    if (!event.detail) input.focus({preventScroll:true});
    input.scrollIntoView({block:"nearest"});
  };
  return link;
}

function comparePath(pair, side, seek) {
  const trace = pair[side], {outcome, stopSpan, stopChain} = trace;
  const path = el("div", undefined, "compared-path");
  path.dataset.side = side;
  const title = el("div", undefined, "path-title");
  const stop = compareLocation(side, (outcome.verdict ? "最终裁决" : "停止位置") + " · " + stopChain,
    stopSpan, () => seek());
  stop.className = "compare-stop";
  const verdict = el("strong", outcome.verdict || "未裁决");
  verdict.dataset.result = verdict.textContent;
  title.append(el("b", sideName[side]), verdict, stop);
  path.append(title);
  if (outcome.kind !== "ruleVerdict") path.append(el("p", traceReason(trace)));
  const diff = pair.firstDifference;
  if (diff) {
    const step = trace.steps[diff.index];
    const title = "首次不同 · " + (step ? "第 " + (diff.index + 1) + " 步 · " + stepTitle(step.event) : "停止");
    const button = compareLocation(side, title, diff[side].span, () => seek(diff.index));
    button.className = "compare-difference";
    path.append(button);
  } else path.append(el("span", "没有不同的步骤或结束方式", "compare-equal"));
  path.append(el("div", undefined, "compare-steps"));
  return path;
}

function revealCompareStep(list) {
  const item = list.querySelector("[aria-current]") || list.lastElementChild;
  list.scrollLeft = item.offsetLeft - list.clientWidth / 2 + item.offsetWidth / 2;
}
const compareResize = new ResizeObserver(entries => {
  for (const {target} of entries) if (target.isConnected) revealCompareStep(target);
});

function compareReplay(pair, atEnd) {
  const panel = el("div", undefined, "replay");
  const {packet:p, entryChain} = pair.left;
  const ports = /^(tcp|udp)$/i.test(p.protocol);
  const endpoint = (ip, port) => !ports ? ip : (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + port;
  const tuple = [entryChain, p.protocol.toUpperCase(),
    endpoint(p.sourceIp,p.sourcePort) + " → " + endpoint(p.destinationIp,p.destinationPort),
    p.inIface && "入 " + p.inIface, p.outIface && "出 " + p.outIface].filter(Boolean).join(" · ");
  const controls = el("div", undefined, "compare-controls");
  const prev = el("button"), next = el("button"), counter = el("span");
  for (const [button, label, sign] of [[prev,"上一步","prev"],[next,"下一步","next"]]) {
    button.setAttribute("aria-label", label);
    button.append(icon(sign));
  }
  controls.append(el("b", tuple), prev, counter, next);
  const count = Math.max(pair.left.steps.length, pair.right.steps.length);
  const initial = atEnd ? Math.max(0,count-1) : pair.firstDifference?.index ?? 0;
  const paths = sides.map(side => comparePath(pair, side, seek));
  panel.append(controls, ...paths);
  function syncLines(index) {
    for (const side of sides) {
      const trace = pair[side], input = $(side + "Rules");
      const span = trace.steps[index]?.span ?? trace.stopSpan;
      if (span) locate(span.line, input);
      else highlight(0, input);
    }
  }
  // A stop can have a different source line from the last step (RETURN).
  // Keep its own cursor instead of clamping it to that last step.
  function seek(index = count) {
    prev.disabled = index === 0;
    next.disabled = index >= Math.max(count - 1, initial);
    counter.textContent = !count ? "无步骤" : index === count ? "停止" : (index + 1) + " / " + count;
    prev.onclick = () => seek(index - 1);
    next.onclick = () => seek(index + 1);
    for (const [i, side] of sides.entries()) {
      const trace = pair[side], list = paths[i].querySelector(".compare-steps");
      // Keep long chains out of the DOM. Both sides use the same step number.
      const start = Math.max(0, index - 12), steps = trace.steps.slice(start, start + 25);
      list.replaceChildren();
      for (const [offset, step] of steps.entries()) {
        const pos = start + offset;
        const button = el("button", step.chain + " · L" + step.span.line);
        button.append(el("small", stepTitle(step.event)));
        button.dataset.kind = step.event.kind;
        if (pos === index) button.setAttribute("aria-current", "step");
        button.onclick = () => seek(pos);
        list.append(button);
      }
      const active = trace.steps[index];
      if (!active) list.append(el("span", trace.steps.length ? "已停止" : "未执行任何规则"));
      if (panel.isConnected) revealCompareStep(list);
    }
    if (panel.isConnected) syncLines(index);
  }
  // Build both step lists while detached. The observer centers the current
  // event when the successful view receives its first layout.
  seek(initial);
  return {panel, locateInitial:() => syncLines(initial)};
}

function comparisonView(report, guided, canCheckRange, ssh) {
  const view = document.createDocumentFragment();
  // Whole-file diagnostics can coexist with identical paths in a valid filter table.
  const notices = el("div", undefined, "compare-diagnostics");
  for (const side of sides) {
    const {parseDiagnostics, diagnostics} = report[side];
    for (const [label, list] of [["解析错误", parseDiagnostics], ["静态诊断", diagnostics]]) {
      if (!list.length) continue;
      const first = list[0];
      const link = compareLocation(side, sideName[side] + label + " " + list.length + " · " + first.code,
        first.span, () => locate(first.span.line, $(side + "Rules")));
      link.title = "定位首条" + label + " · " + first.message;
      link.dataset.severity = first.severity;
      notices.append(link);
    }
  }
  if (notices.childElementCount) view.append(notices);
  const totals = el("div", undefined, "compare-totals");
  for (const [kind, title] of Object.entries(comparisonLabels)) {
    const count = el("span", title + " ");
    count.dataset.classification = kind;
    count.append(el("b", report.summary[kind]));
    totals.append(count);
  }
  if (report.summary.same === report.packets.length) {
    const scope = el("span", "样本相同，不能据此判断整个网段。", "compare-scope");
    if (canCheckRange && sides.every(side => !report[side].parseDiagnostics.length)) {
      const next = el("button", "比较范围");
      next.setAttribute("aria-haspopup", "dialog");
      next.setAttribute("aria-controls", "rangeDemo");
      next.onclick = () => openRange(true, next);
      scope.append(next);
    }
    totals.append(scope);
  }
  // The built-in comparison ends with the management SSH probe.
  const initialPacket = guided || ssh ? 3 : 0;
  const packets = el("div", undefined, "compare-packets"), detail = el("div");
  for (const pair of report.packets) {
    const p = pair.left.packet;
    const protocol = p.protocol.toUpperCase() + (/^(tcp|udp)$/i.test(p.protocol) ? "/" + p.destinationPort : "");
    const button = el("button");
    button.dataset.classification = pair.classification;
    button.append(el("b", (pair.index+1) + " · " + protocol), el("span", comparisonLabels[pair.classification]), el("small", p.sourceIp));
    button.onclick = () => {
      const {panel, locateInitial} = compareReplay(pair, ssh && pair.index === initialPacket);
      detail.replaceChildren(panel);
      if (guided && pair.index === initialPacket) {
        detail.prepend(el("p", "两版都放行管理网 SSH。依次点右版「首次不同」和「最终裁决」，对照第 6、8 行。", "demo-hint"));
      }
      for (const item of packets.children) item.setAttribute("aria-pressed", String(item === button));
      if (detail.isConnected) {
        observeCompareSteps();
        locateInitial();
      }
      return locateInitial;
    };
    packets.append(button);
  }
  view.append(totals, packets, detail);
  const selected = packets.children[initialPacket];
  return {view, locateInitial:selected.onclick(), selected};
}

function observeCompareSteps() {
  compareResize.disconnect();
  for (const list of $("compareResults").querySelectorAll(".compare-steps")) compareResize.observe(list);
}

function compareTables(side, tables) {
  const choices = tables.filter(t => t.side === side);
  if (!choices.length) return [new Option("无 filter 表", "")];
  return choices.map(t => new Option("filter · L" + t.line, t.index));
}
function saveComparisonView() {
  const results = $("compareResults"), nodes = [...results.childNodes];
  const restore = sides.map(side => {
    const select = $(side + "Table"), options = [...select.options], input = $(side + "Rules");
    const {selectedIndex, disabled} = select;
    const {scrollLeft, scrollTop, selectionStart, selectionEnd} = input;
    const line = Number(input.nextElementSibling.querySelector(".current")?.textContent ?? 0);
    return () => {
      select.replaceChildren(...options);
      select.selectedIndex = selectedIndex;
      select.disabled = disabled;
      input.setSelectionRange(selectionStart,selectionEnd);
      input.scrollLeft = scrollLeft;
      input.scrollTop = scrollTop;
      syncScroll(input);
      highlight(line, input);
    };
  });
  return () => {
    results.replaceChildren(...nodes);
    for (const reset of restore) reset();
    observeCompareSteps();
  };
}
function runComparison(guided = false, ssh = false) {
  if (!sides.every(side => $(side+"Rules").value.trim())) {
    $(sides.find(side => !$(side+"Rules").value.trim())+"Rules").focus();
    return toast("请先粘贴两版规则，或点「载入示例」。");
  }
  if (!$("comparePackets").value.trim()) {
    $("queries").open = true;
    $("comparePackets").focus();
    return toast("抽样需要测试包。检查整个网段请点「比较范围」。");
  }
  const input = {operation:"compare", family:$("compareFamily").value, packets:$("comparePackets").value};
  for (const side of sides) {
    const table = $(side + "Table").value;
    input[side] = {rules:$(side + "Rules").value, sourceUri:side + "." + input.family.slice(-2)};
    if (table !== "") input[side].tableIndex = Number(table);
  }
  request("对比", input, ({report, tables}) => {
    // Construct both paths first. A rendering exception must not replace a
    // previous pair, its selected packet, or either of its export sources.
    const canCheckRange = input.family === "ipv4" &&
      sides.every(side => tables.filter(t => t.side === side && t.name === "filter").length === 1);
    const {view, locateInitial, selected} = comparisonView(report, guided, canCheckRange, ssh);
    const choices = sides.map(side => compareTables(side, tables));
    const restore = saveComparisonView();
    try {
      for (const [i, side] of sides.entries()) {
        const select = $(side + "Table");
        select.replaceChildren(...choices[i]);
        select.value = report[side].tableIndex ?? "";
        select.disabled = choices[i].length < 2;
      }
      $("compareResults").replaceChildren(view);
      observeCompareSteps();
      locateInitial();
      if (guided) {
        selected.focus({preventScroll:true});
        $("compareOutput").scrollIntoView({block:"center"});
      }
    } catch (error) {
      restore();
      throw error;
    }
    comparison = {input, report};
    compareFailed = false;
  });
}
function invalidateComparison() {
  cancel();
  clearFeedback();
  comparison = null;
  compareFailed = false;
  compareEdited = true;
  describeInputs();
  compareResize.disconnect();
  for (const side of sides) highlight(0, $(side + "Rules"));
  $("compareResults").replaceChildren();
  renderStatus();
}

for (const side of sides) {
  const panel = $("compareSource").content.firstElementChild.cloneNode(true);
  const input = panel.querySelector("textarea"), select = panel.querySelector("select");
  panel.querySelector("h2").textContent = side === "left" ? "旧版规则" : "新版规则";
  input.id = side + "Rules";
  input.setAttribute("aria-label", sideName[side] + "规则");
  select.id = side + "Table";
  select.setAttribute("aria-label", sideName[side] + " filter 表");
  select.onchange = invalidateComparison;
  input.onscroll = () => syncScroll(input);
  input.oninput = () => {
    sampleSides.delete(side);
    invalidateComparison();
    if (!$("reviewAgain").hidden) $("reviewAgain").dataset.edited = "true";
    select.replaceChildren(new Option("首张 filter 表", ""));
    select.disabled = true;
    paintSource(input);
  };
  panel.querySelector("button").onclick = () => {
    if (input.value === editor.value || !confirm("用单版编辑器中的规则替换" + sideName[side] + "？")) return;
    input.value = editor.value;
    input.oninput();
  };
  $("reviewAgain").before(panel);
}
describeInputs();
function resetComparison() {
  $("rangeForm").reset();
  rangeEdited = false;
  $("reviewAgain").hidden = true;
  $("compareFamily").value = "ipv4";
  $("queries").open = false;
  guidedDemo = builtInPackets = false;
}
function blankComparison() {
  if ((compareEdited || rangeEdited) && !confirm("清空两版规则、抽样包和范围设置？单版内容会保留。")) return;
  if ($("comparison").hidden) setComparing(true);
  resetComparison();
  $("comparePackets").value = "";
  for (const side of sides) {
    const field = $(side+"Rules");
    field.value = "";
    field.oninput();
  }
  compareEdited = false;
  $("leftRules").focus();
}
$("compareBlank").onclick = blankComparison;
$("startReview").onclick = () => {
  if (!compareEdited && !rangeEdited) blankComparison();
  else setComparing(true);
};
function compareDemo(guided = false) {
  if ((compareEdited || rangeEdited) && !confirm("用内置示例替换两版规则和测试包，并重置范围设置？")) return;
  if ($("guide").open) $("guide").close();
  if ($("comparison").hidden) setComparing(true);
  resetComparison();
  $("leftRules").value = samples["ai-order.v4"];
  $("rightRules").value = $("leftRules").value.replace("-m multiport --dports 22,443,6379", "--dport 443");
  for (const side of sides) $(side + "Rules").oninput();
  $("comparePackets").value = "[\n  " + [6379,443,22,22].map((dport,i) =>
    JSON.stringify({src:i === 3 ? "192.0.2.10" : "203.0.113.9", dst:"198.51.100.20", proto:"tcp", sport:42000, dport})
  ).join(",\n  ") + "\n]";
  guidedDemo = guided;
  markExample();
  runComparison(guided);
}
$("tryDemo").onclick = $("guideDemo").onclick = () => compareDemo(true);
$("compareDemo").onclick = () => compareDemo();
$("compareRun").onclick = () => runComparison();
$("comparePackets").oninput = () => {
  builtInPackets = false;
  invalidateComparison();
};
$("compareFamily").onchange = () => {
  $("reviewAgain").hidden = true;
  invalidateComparison();
};
$("comparison").onkeydown = e => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    $("compareRun").click();
  }
};
$("compareCopy").onclick = () => share("json", false, comparison);
for (const button of $("compareExports").children)
  button.onclick = () => share(button.value, button.hasAttribute("data-save"), comparison);
function setComparing(comparing) {
  // A trace without an earlier analysis is an auto-started example.
  if (comparing && !current && job?.operation === "追踪") pendingExampleTrace = true;
  pause();
  sourceVersion++;
  cancel();
  clearFeedback();
  $("single").hidden = comparing;
  $("start").hidden = comparing;
  $("comparison").hidden = !comparing;
  $("mode").querySelector("span").textContent = comparing ? "返回单版" : "双版对比";
  renderStatus();
}
$("mode").onclick = () => {
  const comparing = $("comparison").hidden;
  setComparing(comparing);
  if (comparing && !comparison && !compareEdited && !compareFailed && builtInPackets)
    runComparison(guidedDemo);
  if (!comparing && pendingExampleTrace) {
    pendingExampleTrace = false;
    analyze(true);
  }
};
