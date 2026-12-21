const titles = {
  PARSE001:"词法错误", PARSE002:"表或指令不完整", PARSE003:"链声明有误",
  PARSE004:"规则语法有误", PARSE005:"地址格式有误", PARSE006:"协议或端口有误",
  FW001:"规则被遮蔽", FW002:"冗余规则", FW003:"规则部分冲突", FW004:"链跳转形成环路",
  FW005:"跳转目标无效", FW006:"孤立链", FW007:"敏感端口暴露", FW008:"需要人工复核"
};
const levels = { error:"错误", warning:"警告", info:"提示" };
function explain(d) {
  const chain = d.chain || "";
  const ref = d.relatedLine;
  const ports = d.message.match(/sensitive port\(s\) \[([^\]]+)\]/)?.[1];
  if (d.severity === "info" || d.code.startsWith("PARSE")) return d.message;
  if (d.code === "FW001") return chain + " 链的这条规则被第 " + ref + " 行完全覆盖，无法生效。";
  if (d.code === "FW002") return "第 " + ref + " 行已经覆盖了这条规则，且动作相同。";
  if (d.code === "FW003") return "与第 " + ref + " 行的部分匹配范围重叠，但裁决不同。";
  if (d.code === "FW004") return d.message.split(": ").at(-1).replaceAll(" -> ", " → ");
  if (d.code === "FW006") return "没有内置入口可以到达 " + chain + " 链。";
  if (d.code === "FW007" && ports) return chain + " 链对大范围来源放行了 " + ports + "。";
  return d.message;
}
function navigateToLine(line, event) {
  locate(line);
  // Keyboard and assistive activations transfer focus to the selected line.
  // Pointer taps shouldn't pop up the on-screen keyboard during inspection.
  if (event.detail === 0) editor.focus({preventScroll:true});
  if (matchMedia("(max-width:980px)").matches) $("editor").scrollIntoView({block:"center"});
  // The editor itself can be taller than a landscape viewport.
  const row = $("gutter").children[line - 1]?.getBoundingClientRect();
  if (row && (row.top < 0 || row.bottom > innerHeight))
    window.scrollBy(0, (row.top + row.bottom - innerHeight) / 2);
}
const GATED_FW008_RE = /^worldwide ACCEPT \((0\.0\.0\.0\/0|::\/0)\) touching sensitive port\(s\) \[([^\[\]]+)\] is gated by unmodeled condition\(s\) \[([^\r\n]+)\]; manual review required to rule out bypass$/;
const SERVICE_TOKEN_RE = /^\d+\/[^,\[\]]+$/;
function parseGatedFw008(d, tableCounts, incompleteTables) {
  if (d.code !== "FW008" || d.severity !== "info") return null;
  if (!d.table || !d.chain || tableCounts.get(d.table) !== 1 || incompleteTables.has(d.table)) return null;
  const match = GATED_FW008_RE.exec(d.message);
  if (!match) return null;
  const [, cidr, rawPorts, conditions] = match;
  const parts = rawPorts.split(",").map(s => s.trim()).filter(Boolean);
  if (!parts.length || !parts.every(s => SERVICE_TOKEN_RE.test(s))) return null;
  const key = JSON.stringify([d.table, d.chain, "gated-accept", cidr, [...new Set(parts)].sort()]);
  return { key, table: d.table, chain: d.chain, cidr, services: rawPorts.trim(), conditions: conditions.trim() };
}
function groupFindings(sorted, tables) {
  const tableCounts = new Map();
  for (const t of tables) {
    if (t?.name) tableCounts.set(t.name, (tableCounts.get(t.name) || 0) + 1);
  }
  const incompleteTables = new Set();
  for (const d of sorted) {
    if (d.code === "FW008" && d.table && (
      (d.chain === "" && d.message.startsWith("table '*" + d.table + "' is incomplete (")) ||
      d.message.startsWith("table '*" + d.table + "' is incomplete; exposure finding downgraded")
    )) {
      incompleteTables.add(d.table);
    }
  }
  const entries = [];
  const groups = new Map();
  for (const d of sorted) {
    const parsed = parseGatedFw008(d, tableCounts, incompleteTables);
    if (!parsed) {
      entries.push({ kind:"single", d });
      continue;
    }
    let group = groups.get(parsed.key);
    if (!group) {
      group = { kind:"group", ...parsed, items:[] };
      groups.set(parsed.key, group);
      entries.push(group);
    }
    group.items.push({ d, conditions:parsed.conditions });
  }
  return entries.map(entry =>
    entry.kind === "group" && entry.items.length === 1 ? { kind:"single", d:entry.items[0].d } : entry
  );
}
function renderFindingRow(d, options = {}) {
  const row = el("div", undefined, options.isChild ? "finding child" : "finding");
  row.dataset.severity = d.severity;
  const text = el("div");
  const title = d.severity === "info" ? titles.FW008 : titles[d.code];
  const heading = el("h3");
  heading.append(el("b", d.code), title);
  if (options.isChild) {
    if (options.conditions) heading.append(el("span", "条件：" + options.conditions, "finding-cond"));
    if (d.relatedLine != null) heading.append(el("span", "关联 L" + d.relatedLine, "finding-rel"));
  }
  const summary = el("p", options.isChild ? d.message : explain(d));
  text.append(heading, summary);
  const button = el("button", "L" + d.span.line, "goto");
  button.title = "定位第 " + d.span.line + " 行 · " + summary.textContent;
  button.append(icon("link"));
  button.onclick = event => {
    pause();
    if (d.table) {
      const sameNameCount = (current?.tables || []).filter(t => t.name === d.table).length;
      if ($("table").value !== d.table || sameNameCount > 1) selectTable(d.table, d.span.line);
    }
    navigateToLine(d.span.line, event);
  };
  const extra = el("button", undefined, "icon");
  extra.title = "查看详细诊断";
  extra.setAttribute("aria-label", extra.title);
  extra.append(icon("info"));
  extra.onclick = () => details(d.code + " · " + title,
    [d.table, d.chain, "第 " + d.span.line + " 行", d.relatedLine && "关联第 " + d.relatedLine + " 行"]
      .filter(Boolean).join(" / ") + "\n\n" + d.message);
  row.append(icon(d.severity), text, button, extra);
  return row;
}
function renderFindingGroup(group) {
  const wrapper = el("details", undefined, "finding-group");
  wrapper.dataset.severity = "info";
  const summary = el("summary", undefined, "finding-summary");
  const text = el("div");
  const heading = el("h3");
  heading.append(el("b", "FW008"), titles.FW008, el("span", group.items.length + " 条", "group-count"));
  const desc = group.chain + " 链（" + group.cidr + "）涉及 " + group.services + " · 展开查看每条规则的条件与定位";
  const line = el("p", desc);
  line.title = desc;
  text.append(heading, line);
  const toggle = icon("down");
  toggle.classList.add("chevron");
  summary.append(icon("info"), text, toggle);
  const children = el("div", undefined, "finding-children");
  for (const item of group.items) children.append(renderFindingRow(item.d, { isChild:true, conditions:item.conditions }));
  wrapper.append(summary, children);
  return wrapper;
}
function renderFindings(report, tables = []) {
  const container = $("findings");
  container.replaceChildren();
  $("totals").replaceChildren();
  const diagnostics = [...report.parseDiagnostics, ...report.diagnostics];
  const sorted = [];
  for (const [severity, label] of Object.entries(levels)) {
    const items = diagnostics.filter(d => d.severity === severity);
    if (!items.length) continue;
    sorted.push(...items);
    const badge = el("span");
    badge.dataset.severity = severity;
    badge.append(icon(severity), el("b", items.length), label);
    $("totals").append(badge);
  }
  markLines(sorted);
  if (!sorted.length) container.append(el("div", "未发现已知规则问题", "empty"));
  const entries = groupFindings(sorted, tables);
  // Dense conflict reports can contain thousands of rows.
  let start = 0;
  function more() {
    const chunk = entries.slice(start, start + 100);
    for (const entry of chunk) {
      container.append(entry.kind === "group" ? renderFindingGroup(entry) : renderFindingRow(entry.d));
    }
    start += chunk.length;
    const remaining = entries.slice(start).reduce((sum, entry) => sum + (entry.kind === "group" ? entry.items.length : 1), 0);
    if (remaining > 0) {
      const next = el("button", "查看更多（还剩 " + remaining + " 条）");
      next.onclick = () => { next.remove(); more(); };
      container.append(next);
    }
  }
  more();
  container.scrollTop = 0;
}

function drawTable(table, incomplete) {
  const graph = $("graph");
  graph.replaceChildren();
  $("graphNote").hidden = true;
  $("expand").disabled = !table?.chains.length;
  if (!table?.chains.length) {
    graph.append(el("div", "没有可展示的链", "empty"));
    return;
  }
  const {width, height, nodes, edges, omitted} = layoutGraph(table);
  const scene = svg("svg", {viewBox:"0 0 " + width + " " + height, "aria-label":"跳转关系"});
  if (width <= 600) scene.classList.add("compact");
  scene.style.setProperty("--scene-width", width + "px");
  scene.style.setProperty("--scene-height", height + "px");
  const defs = svg("defs");
  scene.append(defs);
  for (const [name,color] of [["edge","#6994b3"],["bad","#ff808b"]]) {
    const pin = svg("marker", {id:name, markerWidth:7, markerHeight:7, refX:6, refY:3, orient:"auto"});
    pin.append(svg("path", { d:"M0 0 L6 3 L0 6 Z", fill:color }));
    defs.append(pin);
    for (const edge of edges) {
      if ((edge.cycle || edge.invalid ? "bad" : "edge") !== name) continue;
      const line = svg("path",{d:edge.d, stroke:color, "stroke-width":1.6, fill:"none",
        "marker-end":"url(#" + name + ")"});
      if (edge.kind === "goto" || edge.invalid) line.setAttribute("stroke-dasharray","5 4");
      const label = svg("title");
      label.textContent = edge.from + " → " + edge.to + " · " + edge.kind + " · L" + edge.line;
      line.append(label);
      scene.append(line);
    }
  }
  for (const node of nodes) {
    const states = ["builtin","cycle","orphan","missing"].filter(k => node[k]);
    const group = svg("g", { class:"node " + states.join(" "), transform:"translate(" + node.x + " " + node.y + ")",
      tabindex:0, role:"button", "aria-label":node.name + " L" + node.line, "data-chain":node.name });
    const title = svg("title");
    title.textContent = node.name + " · L" + node.line + (node.missing ? " · 目标不存在" : " · " + node.count + " 条规则");
    const text = svg("text", {y:4.5});
    const name = Array.from(node.name);
    text.textContent = name.length > 13 ? name.slice(0,12).join("") + "…" : node.name;
    group.append(title, svg("rect", { x:-58,y:-19,rx:8,width:116,height:38 }), text);
    group.onclick = event => {
      pause();
      if ($("zoom").open) $("zoom").close();
      navigateToLine(node.line, event);
    };
    group.onkeydown = e => { if (["Enter"," "].includes(e.key)) { e.preventDefault(); group.onclick(e); } };
    scene.append(group);
  }
  graph.append(scene);
  centerGraph();
  const notes = [];
  if (incomplete) notes.push("存在解析错误，拓扑仅供定位");
  if (omitted) notes.push("仅绘制前 32 个节点、64 条边以内的子图");
  $("graphNote").textContent = notes.join(" · ");
  $("graphNote").hidden = !notes.length;
}
// Moving the plot into or out of the dialog resets its scroll position.
// Keep the active chain (or first entry) visible without scrolling the page.
function centerGraph() {
  const graph = $("graph");
  const target = graph.querySelector(".node.active") || graph.querySelector(".node");
  if (!target) return;
  const frame = graph.getBoundingClientRect();
  const node = target.getBoundingClientRect();
  graph.scrollTop += node.top - frame.top + (node.height - frame.height)/2;
  graph.scrollLeft += node.left - frame.left + (node.width - frame.width)/2;
}
new ResizeObserver(centerGraph).observe($("graph"));
$("expand").onclick = () => {
  $("zoomBody").append($("plot"));
  $("zoom").showModal();
  centerGraph();
};
$("zoom").onclose = () => {
  $("topology").append($("plot"));
  centerGraph();
};
