let family = "ipv4", original = "", current, job, failedOperation;
let sourceVersion = 0, feedbackVersion = 0;
const workerURL = URL.createObjectURL(new Blob([workerSource], {type:"text/javascript"}));
function clearFeedback() {
  // A clipboard permission prompt can outlive the report it was opened for.
  feedbackVersion++;
  $("toast").hidden = true;
}
// A running job temporarily covers the last analysis or trace status.
// Exports only read that state, even if their own worker fails.
function renderStatus() {
  const busy = Boolean(job);
  renderCompareStatus(busy);
  $("analyze").disabled = $("trace").disabled = busy;
  $("formats").disabled = $("copy").disabled = busy || !current;
  const [message, css] = job ? ["正在" + job.operation + "…", ""]
    : failedOperation ? [failedOperation + "失败", "failed"]
    : current ? ["分析完成", "ready"]
    : ["等待分析", ""];
  $("state").textContent = message;
  $("state").className = css;
}
function cancel() {
  if (!job) return;
  job.worker?.terminate();
  clearTimeout(job.timer);
  job = null;
}
// Check data used by the UI before replacing any part of the last report.
// The bridge returns one trace only when the request included a packet.
function validReply(data, input) {
  const {report, tables} = data || {};
  if (!report || !Array.isArray(tables) || data.error !== undefined) return false;
  const text = value => typeof value === "string";
  const list = (items, check) => Array.isArray(items) && items.every(check);
  if (input.format === "sarif") {
    if (input.operation === "compare") return validCompareSarif(report);
    const run = report.runs?.[0];
    return report.version === "2.1.0" && Array.isArray(report.runs) &&
      report.runs.length === 1 && text(run?.tool?.driver?.name) &&
      list(run.results, r => text(r?.ruleId) && text(r.message?.text));
  }
  const located = item => Number.isInteger(item?.span?.line);
  const diagnostic = d => located(d) && text(d.message) && text(d.code) &&
    Object.hasOwn(levels, d.severity);
  const table = t => text(t?.name) && list(t.chains, c => text(c?.name)) &&
    list(t.edges, e => text(e?.from) && text(e.to));
  const step = s => located(s) && text(s.chain) && text(s.event?.kind) &&
    (s.event.kind === "endOfChain" || text(s.event.action?.kind));
  const trace = t => {
    const outcome = t?.outcome;
    if (!text(outcome?.kind) || !text(outcome.message) || !text(t.stopChain)) return false;
    const decided = outcome.kind === "ruleVerdict" || outcome.kind === "defaultPolicy";
    if (decided ? !["ACCEPT","DROP","REJECT"].includes(outcome.verdict) : outcome.verdict !== undefined)
      return false;
    return list(t.steps, step);
  };
  if (input.operation === "compare") return validComparison(data, input, diagnostic, trace);
  if (input.operation === "range") return validRange(data, input, trace);
  return tables.every(table) && list(report.parseDiagnostics, diagnostic) &&
    list(report.diagnostics, diagnostic) && list(report.traces, trace) &&
    report.traces.length === (input.packet ? 1 : 0);
}
function requestFailed(operation, message) {
  if (operation === "范围比较") {
    $("rangeOutput").replaceChildren();
    $("rangeState").textContent = message + ($("rangeForm").hidden ? " 点击上方示例重试。" : " 请检查规则与查询后重试。");
    const location = /^(左|右)版第 (\d+) 行 · /.exec(message);
    if (location && !$("rangeForm").hidden) {
      const side = location[1] === "左" ? "left" : "right";
      const line = Number(location[2]);
      if (line > 0 && line <= $(side+"Rules").value.split("\n").length)
        $("rangeOutput").append(locateRange(side,line));
    }
    $("rangeState").scrollIntoView({block:"nearest"});
    return;
  }
  if (operation === "导出") return toast("导出失败：" + message);
  if (operation === "对比") {
    compareFailed = true;
    return toast(message);
  }
  failedOperation = current ? operation : "分析";
  if (!current) {
    $("findings").replaceChildren(el("div", message, "empty"));
    $("graph").replaceChildren(el("div", "分析失败，暂无拓扑", "empty"));
  }
  toast(message);
}
function request(operation, input, done) {
  clearFeedback();
  cancel();
  const task = {operation};
  job = task;
  renderStatus();
  const finish = data => {
    if (job !== task) return;
    cancel();
    try {
      if (typeof data?.error === "string" && data.error) {
        requestFailed(operation, data.error);
      } else if (!validReply(data, input)) {
        requestFailed(operation, "请求或报告格式无效，请检查规则格式。");
      } else {
        done(data);
      }
    } catch {
      requestFailed(operation, "无法显示报告，请重试。");
    } finally {
      // A successful analysis may already have started a follow-up trace.
      renderStatus();
    }
  };
  const unavailable = () => finish({error:"无法运行离线引擎，请用支持 Web Worker 的浏览器打开。"});
  try {
    task.worker = new Worker(workerURL);
    task.timer = setTimeout(() => finish({error:"计算超时，请缩小输入或使用命令行。"}), 10000);
    task.worker.onmessage = ({data}) => finish(data);
    task.worker.onmessageerror = () => finish(null);
    task.worker.onerror = unavailable;
    task.worker.postMessage(input);
  } catch { unavailable(); }
}
function options(id, values, selected) {
  const select = $(id);
  select.replaceChildren(...values.map(value => new Option(value,value)));
  if (values.includes(selected)) select.value = selected;
}
function displayTable(chainName, result = current) {
  const table = result.tables[$("table").selectedIndex];
  const names = table?.chains.map(c => c.name) || [];
  options("chain", names, names.includes(chainName) ? chainName : "INPUT");
  $("table").disabled = !result.tables.length;
  $("chain").disabled = !names.length;
  drawTable(table, result.report.parseDiagnostics.length > 0);
}
function tableStartLine(table) {
  if (typeof table?.line === "number") return table.line;
  let min = Infinity;
  for (const c of table?.chains || []) {
    if (typeof c?.line === "number" && c.line < min) min = c.line;
  }
  return min === Infinity ? null : Math.max(1, min - 1);
}
function selectTable(tableName, targetLine) {
  const select = $("table");
  const tables = current?.tables || [];
  let chosen = tables.findIndex(t => t.name === tableName);
  if (typeof targetLine === "number") {
    // Walking backwards keeps the next known table boundary in one pass.
    let end = Infinity;
    for (let i = tables.length - 1; i >= 0; i--) {
      const start = tableStartLine(tables[i]);
      if (tables[i].name === tableName && targetLine >= (start ?? 1) && targetLine < end) chosen = i;
      if (start !== null) end = start;
    }
  }
  if (chosen < 0 || chosen === select.selectedIndex) return;
  select.selectedIndex = chosen;
  select.onchange();
}
// Hold the old nodes until the synchronous render succeeds. Reusing them on
// failure preserves handlers, expanded groups and the selected playback step.
function saveReportView() {
  const panels = ["findings","totals","table","chain","graph","graphNote",
    "steps","verdict","counter","reason"].map(id => {
    const node = $(id);
    const children = Array.from(node.childNodes);
    const {scrollLeft, scrollTop, selectedIndex} = node;
    return () => {
      node.replaceChildren(...children);
      if (selectedIndex !== undefined) node.selectedIndex = selectedIndex;
      node.scrollLeft = scrollLeft;
      node.scrollTop = scrollTop;
    };
  });
  const controls = ["table","chain","expand","back","play","next"].map(id => [$(id), $(id).disabled]);
  const hidden = ["controls","graphNote","reason"].map(id => [$(id), $(id).hidden]);
  const verdict = $("verdict");
  const attributes = ["title","data-result"].map(name => [name, verdict.getAttribute(name)]);
  const line = activeLine, steps = pathSteps, index = cursor;
  return () => {
    pathSteps = steps;
    cursor = index;
    for (const restore of panels) restore();
    for (const [node, value] of controls) node.disabled = value;
    for (const [node, value] of hidden) node.hidden = value;
    for (const [name, value] of attributes) {
      if (value === null) verdict.removeAttribute(name);
      else verdict.setAttribute(name, value);
    }
    highlight(line);
  };
}
function analyze(withTrace, afterAnalysis) {
  const input = { rules:editor.value, family };
  const table = $("table").value, chain = $("chain").value;
  const tableIndex = $("table").selectedIndex;
  if (withTrace) {
    try { input.packet = readPacket(); }
    catch (error) { toast(error.message); return; }
    // Only a populated selector belongs to this policy. An example can
    // request its initial trace before its tables have been loaded.
    if (current?.tables[tableIndex]?.name === input.packet.table) {
      input.packet.tableIndex = tableIndex;
    }
  }
  pause();
  const operation = withTrace ? "追踪" : "分析";
  request(operation, input, data => {
    const restore = saveReportView();
    let findings;
    try {
      findings = renderFindings(data.report, data.tables);
      const names = data.tables.map(t => t.name);
      options("table", names, names.includes(table) ? table : "filter");
      // Preserve the inspected occurrence after refreshing the report.
      if (new Set(names).size < names.length) {
        for (const [i, option] of Array.from($("table").options).entries())
          option.text = (i + 1) + " · " + names[i];
        if (names[tableIndex] === table) $("table").selectedIndex = tableIndex;
      }
      displayTable(chain, data);
      renderTrace(data.report.traces[0]);
      markLines(findings);
    } catch (error) {
      restore();
      markLines(current?.findings || []);
      throw error;
    }
    failedOperation = null;
    current = { ...data, input, findings };
    afterAnalysis?.();
  });
}
function invalidate() {
  sourceVersion++;
  clearFeedback();
  cancel();
  current = failedOperation = null;
  renderStatus();
  markLines([]);
  $("totals").replaceChildren();
  $("findings").replaceChildren(el("div", "请分析当前规则", "empty"));
  $("table").disabled = $("chain").disabled = $("expand").disabled = true;
  $("graph").replaceChildren(el("div","等待分析","empty"));
  $("graphNote").hidden = true;
  renderTrace();
}
function showInterfaces() {
  const summary = [["入", "inIface"], ["出", "outIface"]]
    .filter(([, id]) => $(id).value.trim())
    .map(([label, id]) => label + " " + $(id).value.trim()).join(" · ");
  $("ifaceSummary").textContent = summary || "接口设置";
  $("advanced").title = summary ? "接口设置 · " + summary : "接口设置";
}
function invalidatePacket() {
  clearFeedback();
  cancel();
  if (current) {
    delete current.input.packet;
    current.report.traces = [];
    if (failedOperation === "追踪") failedOperation = null;
  }
  renderStatus();
  renderTrace();
  showInterfaces();
  $("sport").disabled = $("dport").disabled = !["TCP","UDP"].includes($("proto").value);
}
$("table").onchange = () => {
  invalidatePacket();
  if (current) displayTable("INPUT");
};
$("packet").oninput = invalidatePacket;
$("packet").onkeydown = e => {
  if (e.key === "Enter" && !e.isComposing && e.target.matches("input")) $("trace").click();
};
$("analyze").onclick = () => analyze(false);
// Refresh entry choices when an edit may have replaced the table or chain.
$("trace").onclick = () => current ? analyze(true) : analyze(false, () => analyze(true));
editor.oninput = () => { invalidate(); paintSource(); };

function setFamily(value) {
  family = value;
  for (const id of ["ipv4", "ipv6"]) $(id).setAttribute("aria-pressed", String(family === id));
  $("src").value = family === "ipv4" ? "203.0.113.9" : "2001:db8:1::9";
  $("dst").value = family === "ipv4" ? "198.51.100.20" : "2001:db8::20";
  if ($("proto").value.includes("ICMP")) $("proto").value = family === "ipv4" ? "ICMP" : "IPv6-ICMP";
}
for (const id of ["ipv4", "ipv6"]) $(id).onclick = () => {
  if (family === id) return;
  invalidate();
  setFamily(id);
  analyze(false);
};

let pendingExampleTrace = false;
function load(name, source, example, deferTrace = false) {
  if (editor.value !== original && !confirm("当前规则有未保存的修改。确定替换吗？")) return;
  invalidate();
  $("filename").textContent = name;
  editor.value = source;
  original = editor.value;
  editor.setSelectionRange(0,0);
  editor.scrollTop = editor.scrollLeft = 0;
  paintSource();
  setFamily(/\.v6$/i.test(name) ? "ipv6" : /\.v4$/i.test(name) ? "ipv4" : family);
  const [, , port = 22, incoming = "", outgoing = ""] = example || [];
  $("proto").value = "TCP";
  $("sport").disabled = $("dport").disabled = false;
  $("sport").value = "42000";
  $("dport").value = String(port);
  $("inIface").value = incoming;
  $("outIface").value = outgoing;
  showInterfaces();
  options("table", ["filter"], "filter");
  options("chain", [outgoing ? "FORWARD" : "INPUT"]);
  pendingExampleTrace = deferTrace;
  if (!deferTrace) analyze(Boolean(example));
}
for (const example of examples) {
  const [name,title] = example, button = el("button",title);
  button.append(el("small",name.endsWith(".v6") ? "IPv6" : "IPv4"));
  button.onclick = () => { closeMenus(); load(name, samples[name], example); };
  $("samples").append(button);
}
// Textareas silently convert a bare CR into LF. Reject it while we still
// have the original file or the plain text provided by the browser.
function rejectBareCR(source) {
  if (!/\r(?!\n)/.test(source)) return false;
  toast("规则中含有单独的 CR，请改用 LF 或 CRLF 换行");
  return true;
}
function checkRuleTransfer(event) {
  const transfer = event.clipboardData || event.dataTransfer;
  if (transfer && rejectBareCR(transfer.getData("text/plain")))
    event.preventDefault();
}
for (const input of document.querySelectorAll("textarea.rules")) {
  input.addEventListener("paste", checkRuleTransfer);
  input.addEventListener("drop", checkRuleTransfer);
}
async function openFile(file) {
  if (!file) return;
  clearFeedback();
  const version = ++sourceVersion;
  if (file.size > 256 * 1024) return toast("规则文件不能超过 256 KiB");
  try {
    const bytes = await file.arrayBuffer();
    if (version !== sourceVersion) return;
    // Keep the BOM for the bridge to count it once against the first line.
    const source = new TextDecoder("utf-8",{fatal:true, ignoreBOM:true}).decode(bytes);
    if (rejectBareCR(source)) return;
    if (source.includes("\0")) return toast("规则不能包含 NUL 字符");
    load(file.name,source);
  } catch {
    if (version === sourceVersion) toast("请打开有效的 UTF-8 文本文件。");
  }
}
$("import").onclick = () => $("file").click();
$("file").onchange = () => { openFile($("file").files[0]); $("file").value = ""; };
$("codebox").ondragover = e => {
  if (!e.dataTransfer.types.includes("Files")) return;
  e.preventDefault();
  $("codebox").classList.add("drag");
};
$("codebox").ondragleave = () => $("codebox").classList.remove("drag");
$("codebox").ondrop = e => {
  if (!e.dataTransfer.files.length) return;
  e.preventDefault();
  $("codebox").classList.remove("drag");
  openFile(e.dataTransfer.files[0]);
};
$("saveRules").onclick = () => download("rules." + (family === "ipv4" ? "v4" : "v6"),editor.value,"text/plain;charset=utf-8");

function share(format, save, result = current) {
  closeMenus();
  if (!result || job) return;
  async function exportReport(report, version) {
    const batch = result.input.operation === "compare";
    const content = JSON.stringify(report,null,batch ? 0 : 2);
    if (batch && new TextEncoder().encode(content).byteLength > 12 * 1024 * 1024) {
      toast("导出失败：报告超过 12 MiB，请缩小批次。");
      return;
    }
    const name = batch ? "moon-fwcheck-compare" : "moon-fwcheck";
    if (save) return download(name + "." + format,content,"application/json");
    try {
      await navigator.clipboard.writeText(content);
      if (version !== feedbackVersion) return;
      toast("已复制 " + format.toUpperCase() + " 报告，分享前请确认已脱敏。");
    } catch {
      if (version !== feedbackVersion) return;
      details("复制报告","浏览器未开放剪贴板，请按 Ctrl / ⌘ + C 复制选中的报告。",content);
    }
  }
  function deliver({report}) {
    const version = feedbackVersion;
    exportReport(report, version).catch(() => {
      if (version === feedbackVersion) toast("导出失败：无法保存报告，请重试。");
    });
  }
  if (format === "json") {
    clearFeedback();
    deliver(result);
  } else request("导出", {...result.input,format}, deliver);
}
$("copy").onclick = () => share("json",false);
for (const button of $("exports").children)
  button.onclick = () => share(button.dataset.format,button.hasAttribute("data-save"));

// The comparison can copy the single editor before its first visit. Only
// defer the worker, never its source. Later hash changes cannot reset edits.
const startInDemo = location.hash === "#demo";
const startInRange = location.hash === "#range";
load(examples[0][0], samples[examples[0][0]], examples[0], startInDemo || startInRange);
if (startInDemo) compareDemo(true);
if (startInRange) openRange();
