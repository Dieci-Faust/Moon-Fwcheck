// The visible syntax layer and gutter never receive user-supplied markup.
const editor = $("rules");
let activeLine = 0;
const tokenPattern = /"[^"\n]*"|#[^\n]*|\S+/gu;
const tone = token => {
  if (token[0] === "#") return "comment";
  if (token === "COMMIT" || token[0] === "*") return "mark";
  if (token === "ACCEPT") return "allow";
  if (token === "DROP" || token === "REJECT") return "deny";
  if (token[0] === "-") return "opt";
  if (/^[\d[]/.test(token)) return "num";
  if (/^:?[A-Z]/.test(token)) return "name";
};

function syncScroll() {
  $("paint").style.transform = "translate(" + -editor.scrollLeft + "px," + -editor.scrollTop + "px)";
  $("gutter").style.transform = "translateY(" + -editor.scrollTop + "px)";
}
function position() {
  const before = editor.value.slice(0, editor.selectionStart);
  const row = before.split("\n").length;
  const column = Array.from(before.slice(before.lastIndexOf("\n")+1)).length + 1;
  $("position").textContent = "行 " + row + "，列 " + column;
}
function highlight(line) {
  for (const layer of [$("paint"), $("gutter")]) {
    layer.children[activeLine-1]?.classList.remove("current");
    layer.children[line-1]?.classList.add("current");
  }
  activeLine = line;
}
function paintSource() {
  const lines = editor.value.split("\n");
  $("lines").textContent = lines.length + " 行";
  $("paint").replaceChildren();
  $("gutter").replaceChildren();
  if (lines.length > 2001 || editor.value.length > 262144) {
    $("codebox").classList.add("plain");
    return;
  }
  $("codebox").classList.remove("plain");
  const markup = [], gutter = [];
  for (const [i, line] of lines.entries()) {
    let tail = 0, html = "";
    for (const match of line.matchAll(tokenPattern)) {
      const token = match[0], style = tone(token);
      const text = token.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
      html += line.slice(tail, match.index) + (style ? '<span class="' + style + '">' + text + '</span>' : text);
      tail = match.index + token.length;
    }
    markup.push("<div>" + html + line.slice(tail) + "</div>");
    gutter.push("<div>" + (i+1) + "</div>");
  }
  $("paint").innerHTML = markup.join("");
  $("gutter").innerHTML = gutter.join("");
  activeLine = 0;
  syncScroll();
  position();
}
function markLines(findings) {
  for (const layer of [$("paint"), $("gutter")]) {
    for (const old of layer.querySelectorAll("[data-severity]")) old.removeAttribute("data-severity");
    for (const d of findings) {
      const row = layer.children[d.span.line-1];
      if (row && !row.dataset.severity) row.dataset.severity = d.severity;
    }
  }
}
function locate(line) {
  if (!line) return;
  const lines = editor.value.split("\n");
  if (line > lines.length) return;
  const offset = lines.slice(0, line-1).reduce((sum, value) => sum + value.length + 1, 0);
  editor.setSelectionRange(offset, offset);
  const height = parseFloat(getComputedStyle(editor).lineHeight);
  editor.scrollTop = Math.max(0, height * (line - 0.5) + 10 - editor.clientHeight/2);
  editor.scrollLeft = 0;
  syncScroll();
  highlight(line);
  position();
}
editor.onscroll = syncScroll;
editor.onkeyup = editor.onselect = position;
editor.onclick = () => { highlight(0); position(); };
editor.onkeydown = e => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    $("analyze").click();
  }
};
