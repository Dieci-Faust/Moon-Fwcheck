// Bind the MoonBit summary to the same weighted, validated cells that will
// be shown to the reader. No rule matching or second budget in the UI.
function validReview(review, expect, cells, regions) {
  if (!expect) return review === undefined;
  if (review?.expect !== expect || !["ACCEPT","DROP","PRESERVE"].includes(expect)) return false;
  const unknown = regions.reduce((n,r) => n + (r.kind === "unknown" ? r.size : 0), 0);
  if (review.unknown !== unknown) return false;
  return sides.every(side => {
    const result = review[side];
    if (expect === "PRESERVE" && side === "left") return result === null;
    let first = null, violations = 0;
    for (const [i, cell] of cells.entries()) {
      if (cell.reason) continue;
      const required = expect === "PRESERVE" ? cell.left.outcome.verdict : expect;
      if (cell[side].outcome.verdict !== required) {
        first ??= i;
        violations += regions[i].size;
      }
    }
    return result?.violations === violations && result.first === first &&
      result.status === (violations ? "VIOLATED" : unknown ? "UNKNOWN" : "MET");
  });
}

const reviewGoal = {ACCEPT:"全部放行", DROP:"全部丢弃", PRESERVE:"放行和丢弃保持不变"};
const interval = (a,b) => a === b ? String(a) : a + "–" + b;

function reviewSummary({expect,left,right,unknown}, {cells,region}, total, demo) {
  const card = el("div", undefined, "review-summary");
  card.dataset.status = right.status;
  const unit = region.dport[0] === region.dport[1] ? "个来源" : "个组合";
  const label = result => result.violations ? (unknown ? "至少有 " : "有 ") + result.violations + " " + unit + "不符合"
    : result.status === "UNKNOWN" ? "暂无法确认" : "全部符合";
  const heading = el("div");
  heading.append(el("b", "新版" + label(right)),
    el("span", "已判 " + (total - unknown) + " / " + total + " · 未知 " + unknown));
  card.append(heading, el("p", (demo ? "示例要求 · 管理网 SSH " : "要求 · ") + reviewGoal[expect] +
    (left ? "　旧版" + label(left) : "（与旧版比较）")));
  const witness = right.first ?? left?.first;
  if (witness != null) {
    const cell = cells[witness];
    const stop = t => t.outcome.verdict + (t.outcome.kind === "defaultPolicy" ? " 默认" : " 命中") +
      " L" + t.stopSpan.line;
    card.append(el("p", (right.violations ? "首个不符合区间" : "旧版首个不符合区间") + "　" +
      interval(...cell.region.src) + " → TCP " + interval(...cell.region.dport) +
      "　" + stop(cell.left) + " → " + stop(cell.right), "review-witness"));
  }
  if (right.violations && !demo)
    card.append(el("p", "请先核对下方新版路径，点行号回到规则。修正后按原范围复查。"));
  else if (right.status === "MET")
    card.append(el("p", "本次指定的范围符合要求。其他网段和端口需另行检查。"));
  return card;
}

function unfinished(cells, counts, budget) {
  const reasons = new Set(cells.map(c => c.reason?.kind));
  const help = [];
  if (reasons.has("stepBudget")) help.push(budget.maxTotalSteps < 50000 ?
    "共享步数用尽，增加步数后复查" : "共享步数用尽，请分段检查");
  if (reasons.has("regionLimit")) help.push("达到格数上限，请缩小范围");
  if (reasons.has("stepLimit")) help.push("单包路径过长，请用命令行调整单包步数");
  if (reasons.has("unsupported")) help.push("当前条件无法判定，先看下方原因，增加步数无效");
  return el("p", "还有 " + counts.unknown + " 个组合缺少完整证据。未知不能当作放行或丢弃。" +
    help.join("。") + "。", "review-unknown");
}

// A sample with identical source and destination can still exercise a
// different chain, interface or port. Count only probes in the actual query.
function sampleReach(batch, report) {
  const {region,model} = report;
  const inside = batch.packets.filter(({left:t}) => {
    const p = t.packet;
    const last = ip => Number(ip.split(".").at(-1));
    return t.entryChain === model.chain && p.protocol === model.proto &&
      p.destinationIp === region.dst[0] && p.sourcePort === region.sport[0] &&
      p.inIface === (model.inIface ?? null) && p.outIface === null &&
      p.destinationPort >= region.dport[0] && p.destinationPort <= region.dport[1] &&
      p.sourceIp.split(".").slice(0,3).join(".") === region.src[0].split(".").slice(0,3).join(".") &&
      last(p.sourceIp) >= last(region.src[0]) && last(p.sourceIp) <= last(region.src[1]);
  }).length;
  return el("p", "上次抽样 · " + batch.summary.same + " / " + batch.packets.length +
    " 个包路径和动作相同。全部样本中有 " + inside + " 个落在本次范围内。");
}

function reviewFiles(input, report) {
  const section = el("details", undefined, "review-files");
  section.append(el("summary","保存证据，供离线复算"),
    el("p","以下文件含地址或规则原文，请仅保存在可信设备。分别保存到同一空目录。"));
  const buttons = el("div");
  const failure = el("p");
  failure.setAttribute("role","status");
  for (const [name, text] of [["before.v4", input.left], ["after.v4", input.right],
    ["query.json", input.query], ["report.json", JSON.stringify(report)]]) {
    const button = el("button", name);
    button.onclick = async () => {
      failure.textContent = "";
      try {
        await download(name, text, name.endsWith(".json") ? "application/json" : "text/plain;charset=utf-8");
      } catch {
        failure.textContent = name + " 下载失败，请检查浏览器设置后重试。";
      }
    };
    buttons.append(button);
  }
  section.append(buttons, failure, el("p", "将源码中的 scripts/check_m25.py 放在同一目录，核对两份原文与查询后运行"),
    el("code", "python -IB check_m25.py before.v4 after.v4 query.json report.json"),
    el("p", "检查器仅复算支持的小范围规则及比较报告，不核验上线要求。超出支持范围或检查失败时不能算作通过。"));
  return section;
}

function offerReviewAgain(input) {
  const q = JSON.parse(input.query);
  const panel = $("reviewAgain");
  panel.hidden = false;
  delete panel.dataset.edited;
  panel.querySelector("span").textContent = q.src + " → " + q.dst + " TCP " +
    interval(...q.dport) + " · 源端口 " + q.sport + (q.inIface ? " · " + q.inIface : "") +
    " · " + q.maxTotalSteps + " 步 · " + (reviewGoal[input.expect] ?? "只看变化");
  panel.querySelector("button").onclick = event => {
    openRange(true, event.currentTarget);
    $("rangeForm").requestSubmit();
  };
}
