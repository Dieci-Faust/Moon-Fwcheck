let playing, pathSteps = [], cursor = -1;
function pause() {
  clearInterval(playing);
  playing = null;
  $("play").replaceChildren(icon("run"));
  $("play").title = "播放路径";
  $("play").setAttribute("aria-label", "播放路径");
}
function revealStep() {
  const list = $("steps");
  const selected = list.querySelector(".current");
  if (!selected) return;
  const offset = selected.getBoundingClientRect().left - list.getBoundingClientRect().left;
  if (offset < 0 || offset + selected.offsetWidth > list.clientWidth)
    list.scrollLeft += offset - Math.max(0, (list.clientWidth - selected.offsetWidth)/2);
}
// Resizing or changing orientation can hide the selected step without a click.
new ResizeObserver(revealStep).observe($("steps"));
function stepTitle(event) {
  const label = { matched:"命中", skipped:"跳过", endOfChain:"到达链尾", uncertain:"条件未知" }[event.kind];
  return [label, event.action?.kind.toUpperCase(), event.action?.target].filter(Boolean).join(" ");
}
function traceReason(trace) {
  const {outcome, steps} = trace;
  const why = { defaultPolicy:"采用入口链默认策略",
    incompletePolicy:outcome.reason === "missingCommit" ? "规则表缺少 COMMIT" : "规则表不完整，请先修复解析错误",
    loop:"检测到环路", missingTarget:"跳转目标不存在", invalidTarget:"跳转目标无效",
    unmodeledTarget:"暂不支持此目标", stepLimit:"已达到步数上限",
    missingTable:"找不到规则表", missingEntryChain:"找不到入口链",
    uncertainMatch:"匹配条件未知", noDefaultPolicy:"入口链没有默认策略" };
  const reasons = (steps.at(-1)?.event.reasons || []).map(r => ({
    missingInputInterface:"请填写入接口", missingOutputInterface:"请填写出接口",
    unmodeledMatch:"未建模的匹配条件 " + (r.conditions || []).join(" ")
  })[r.kind]);
  return [why[outcome.kind] || outcome.message, outcome.target, ...reasons].filter(Boolean).join(" · ");
}
function jumpTo(index, focusLine = true) {
  const current = pathSteps[index];
  if (!current) return;
  cursor = index;
  const list = $("steps");
  // Render a moving window, even when the engine used all 10,000 steps.
  if (!list.querySelector('[data-index="' + index + '"]')) {
    const start = Math.max(0, index - 30);
    list.replaceChildren();
    pathSteps.slice(start, start + 80).forEach((step, i) => {
      const button = el("button", step.chain);
      button.dataset.kind = step.event.kind;
      button.dataset.index = start + i;
      button.append(el("small", "L" + step.span.line), el("em", stepTitle(step.event)));
      button.onclick = () => { pause(); jumpTo(start + i); };
      if (i) list.append(icon("arrow"));
      list.append(button);
    });
  }
  const selected = list.querySelector('[data-index="' + index + '"]');
  const previous = list.querySelector(".current");
  previous?.classList.remove("current");
  previous?.removeAttribute("aria-current");
  selected.classList.add("current");
  selected.setAttribute("aria-current", "step");
  $("back").disabled = !index;
  $("next").disabled = index === pathSteps.length-1;
  $("counter").textContent = (index + 1) + " / " + pathSteps.length;
  revealStep();
  for (const node of document.querySelectorAll(".node"))
    node.classList.toggle("active", node.dataset.chain === current.chain);
  if (focusLine) locate(current.span.line);
  if ($("next").disabled) pause();
}
$("back").onclick = () => { pause(); jumpTo(cursor-1); };
$("next").onclick = () => { pause(); jumpTo(cursor+1); };
$("play").onclick = () => {
  if (playing) return pause();
  if (cursor === pathSteps.length-1) jumpTo(0);
  $("play").replaceChildren(icon("pause"));
  $("play").title = "暂停";
  $("play").setAttribute("aria-label", "暂停");
  playing = setInterval(() => jumpTo(cursor+1), 850);
};
function renderTrace(trace) {
  pause();
  highlight(0);
  document.querySelectorAll(".node.active").forEach(node => node.classList.remove("active"));
  pathSteps = trace?.steps || [];
  cursor = -1;
  $("steps").replaceChildren();
  $("verdict").textContent = "";
  $("verdict").removeAttribute("title");
  delete $("verdict").dataset.result;
  $("reason").hidden = true;
  $("controls").hidden = !pathSteps.length;
  if (!trace) {
    $("steps").textContent = "设置数据包参数，开始追踪后可逐步查看匹配路径。";
    return;
  }
  const {outcome,stopChain,stopSpan} = trace;
  const final = outcome.verdict || "未裁决";
  $("verdict").textContent = final;
  $("verdict").dataset.result = final;
  const where = stopChain + (stopSpan ? " · L" + stopSpan.line : "");
  $("verdict").title = where + " · " + outcome.message;
  $("play").disabled = pathSteps.length < 2;
  if (pathSteps.length) jumpTo(pathSteps.length - 1, false);
  else $("steps").textContent = "未执行任何规则";
  if (!outcome.verdict || outcome.kind === "defaultPolicy") {
    $("reason").textContent = where + " · " + traceReason(trace);
    $("reason").hidden = false;
  }
}
function readPacket() {
  const packet = {
    table:$("table").value || "filter", chain:$("chain").value || "INPUT",
    src:$("src").value.trim(), dst:$("dst").value.trim(), proto:$("proto").value.toLowerCase()
  };
  for (const id of ["inIface","outIface"]) {
    if ($(id).value.trim()) packet[id] = $(id).value.trim();
  }
  if (["tcp","udp"].includes(packet.proto)) {
    for (const id of ["sport","dport"]) {
      const value = $(id).value.trim();
      if (!/^(0|[1-9][0-9]{0,4})$/.test(value) || Number(value) > 65535)
        throw new Error("请填写 0 到 65535 的十进制端口，不能带前导零。");
      packet[id] = Number(value);
    }
  }
  return packet;
}
$("advanced").onclick = () => {
  $("interfaces").hidden = !$("interfaces").hidden;
  $("advanced").setAttribute("aria-expanded", String(!$("interfaces").hidden));
};
