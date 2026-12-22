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
function request(operation, input, done) {
  clearFeedback();
  cancel();
  const task = {operation};
  job = task;
  renderStatus();
  const finish = data => {
    if (job !== task) return;
    cancel();
    done(data && typeof data === "object" ? data : {error:"请求或报告格式无效，请检查规则格式。"});
    renderStatus();
  };
  const unavailable = () => finish({error:"无法运行离线引擎，请用支持 Web Worker 的浏览器打开。"});
  try {
    task.worker = new Worker(workerURL);
    task.timer = setTimeout(() => finish({error:"计算超时，请缩小输入或使用命令行。"}), 10000);
    task.worker.onmessage = ({data}) => finish(data);
    task.worker.onerror = unavailable;
    task.worker.postMessage(input);
  } catch { unavailable(); }
}
function options(id, values, selected) {
  const select = $(id);
  select.replaceChildren(...values.map(value => new Option(value,value)));
  if (values.includes(selected)) select.value = selected;
}
function displayTable(chainName) {
  const table = current.tables[$("table").selectedIndex];
  const names = table?.chains.map(c => c.name) || [];
  options("chain", names, names.includes(chainName) ? chainName : "INPUT");
  $("table").disabled = !current.tables.length;
  $("chain").disabled = !names.length;
  drawTable(table, current.report.parseDiagnostics.length > 0);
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
    if (data.error) {
      failedOperation = current ? operation : "分析";
      if (!current) {
        $("findings").replaceChildren(el("div", data.error, "empty"));
        $("graph").replaceChildren(el("div", "分析失败，暂无拓扑", "empty"));
      }
      return toast(data.error);
    }
    failedOperation = null;
    current = { ...data, input };
    renderFindings(data.report, data.tables);
    const names = data.tables.map(t => t.name);
    options("table", names, names.includes(table) ? table : "filter");
    // Preserve the inspected occurrence after refreshing the report.
    if (new Set(names).size < names.length) {
      for (const [i, option] of Array.from($("table").options).entries())
        option.text = (i + 1) + " · " + names[i];
      if (names[tableIndex] === table) $("table").selectedIndex = tableIndex;
    }
    displayTable(chain);
    renderTrace(data.report.traces[0]);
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

function load(name, source, example) {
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
  analyze(Boolean(example));
}
for (const example of examples) {
  const [name,title] = example, button = el("button",title);
  button.append(el("small",name.endsWith(".v6") ? "IPv6" : "IPv4"));
  button.onclick = () => { closeMenus(); load(name, samples[name], example); };
  $("samples").append(button);
}
async function openFile(file) {
  if (!file) return;
  clearFeedback();
  const version = ++sourceVersion;
  if (file.size > 256 * 1024) return toast("规则文件不能超过 256 KiB");
  try {
    const bytes = await file.arrayBuffer();
    if (version !== sourceVersion) return;
    const source = new TextDecoder("utf-8",{fatal:true}).decode(bytes);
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

function share(format, save) {
  closeMenus();
  if (!current || job) return;
  async function deliver({report, error}) {
    if (error) return toast("导出失败：" + error);
    const version = feedbackVersion;
    const content = JSON.stringify(report,null,2);
    if (save) return download("moon-fwcheck." + format,content,"application/json");
    try {
      await navigator.clipboard.writeText(content);
      if (version !== feedbackVersion) return;
      toast("已复制 " + format.toUpperCase() + " 报告，分享前请确认已脱敏。");
    } catch {
      if (version !== feedbackVersion) return;
      details("复制报告","浏览器未开放剪贴板，请按 Ctrl / ⌘ + C 复制选中的报告。",content);
    }
  }
  if (format === "json") {
    clearFeedback();
    deliver(current);
  } else request("导出", {...current.input,format}, deliver);
}
$("copy").onclick = () => share("json",false);
for (const button of $("exports").children)
  button.onclick = () => share(button.dataset.format,button.hasAttribute("data-save"));

load(examples[0][0], samples[examples[0][0]], examples[0]);
