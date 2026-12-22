let family = "ipv4", original = "", current, job;
let sourceVersion = 0, feedbackVersion = 0;
let lastState = ["等待分析", ""];
const workerURL = URL.createObjectURL(new Blob([workerSource], {type:"text/javascript"}));
function clearFeedback() {
  // A clipboard permission prompt can outlive the report it was opened for.
  feedbackVersion++;
  $("toast").hidden = true;
}
function status(message, css = "", persist = true) {
  $("state").textContent = message;
  $("state").className = css;
  if (persist) lastState = [message, css];
}
function cancel() {
  if (!job) return;
  job.worker.terminate();
  clearTimeout(job.timer);
  job = null;
  $("analyze").disabled = $("trace").disabled = false;
  $("formats").disabled = $("copy").disabled = !current;
  status(lastState[0], lastState[1], false);
}
function request(input, done, operation) {
  clearFeedback();
  cancel();
  const fail = message => {
    cancel();
    // Exporting reads the last report. Its result cannot change the status
    // of the original analysis or of a later, unsuccessful trace.
    if (operation === "导出") return toast("导出失败：" + message);
    if (!current) {
      status("分析失败", "failed");
      $("findings").replaceChildren(el("div", message, "empty"));
      $("graph").replaceChildren(el("div", "分析失败，暂无拓扑", "empty"));
    } else {
      status(operation + "失败", "failed");
    }
    toast(message);
  };
  try {
    const worker = new Worker(workerURL);
    job = {worker, timer:setTimeout(() => fail("计算超时，请缩小输入或使用命令行。"), 10000)};
    status("正在" + operation + "…", "", false);
    $("analyze").disabled = $("trace").disabled = $("formats").disabled = $("copy").disabled = true;
    worker.onmessage = ({data}) => {
      if (job?.worker !== worker) return;
      if (!data || typeof data !== "object") return fail("请求或报告格式无效，请检查规则格式。");
      if (data.error) return fail(data.error);
      cancel();
      done(data);
    };
    worker.onerror = () => {
      if (job?.worker === worker) fail("无法运行离线引擎，请用支持 Web Worker 的浏览器打开。");
    };
    worker.postMessage(input);
  } catch { fail("无法运行离线引擎，请用支持 Web Worker 的浏览器打开。"); }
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
  let chosen = -1;
  if (typeof targetLine === "number" && tables.length) {
    for (let i = 0; i < tables.length; i++) {
      if (tables[i].name !== tableName) continue;
      const start = tableStartLine(tables[i]) ?? 1;
      let nextStart = Infinity;
      for (let j = i + 1; j < tables.length; j++) {
        const candidate = tableStartLine(tables[j]);
        if (candidate !== null) { nextStart = candidate; break; }
      }
      if (targetLine >= start && targetLine < nextStart) { chosen = i; break; }
      if (chosen < 0) chosen = i;
    }
  } else {
    chosen = tables.findIndex(t => t.name === tableName);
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
  request(input, data => {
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
    status("分析完成", "ready");
    $("formats").disabled = $("copy").disabled = false;
    afterAnalysis?.();
  }, withTrace ? "追踪" : "分析");
}
function invalidate() {
  sourceVersion++;
  clearFeedback();
  cancel();
  current = null;
  status("等待分析");
  markLines([]);
  $("totals").replaceChildren();
  $("findings").replaceChildren(el("div", "请分析当前规则", "empty"));
  $("formats").disabled = $("copy").disabled = true;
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
    if (!job && $("state").textContent === "追踪失败") status("分析完成", "ready");
  }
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
  clearFeedback();
  async function deliver({report}) {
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
  if (format === "json") deliver(current);
  else request({...current.input,format}, deliver, "导出");
}
$("copy").onclick = () => share("json",false);
for (const button of $("exports").children)
  button.onclick = () => share(button.dataset.format,button.hasAttribute("data-save"));

load(examples[0][0], samples[examples[0][0]], examples[0]);
