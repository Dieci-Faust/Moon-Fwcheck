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

function syncScroll(input) {
  input.previousElementSibling.style.transform = "translate(" + -input.scrollLeft + "px," + -input.scrollTop + "px)";
  input.nextElementSibling.style.transform = "translateY(" + -input.scrollTop + "px)";
}
function position() {
  const before = editor.value.slice(0, editor.selectionStart);
  const row = before.split("\n").length;
  const column = Array.from(before.slice(before.lastIndexOf("\n")+1)).length + 1;
  $("position").textContent = "行 " + row + "，列 " + column;
}
function highlight(line, input = editor) {
  for (const layer of [input.previousElementSibling, input.nextElementSibling]) {
    layer.querySelector(".current")?.classList.remove("current");
    layer.children[line-1]?.classList.add("current");
  }
  if (input === editor) activeLine = line;
}
function paintSource(input = editor) {
  const lines = input.value.split("\n");
  if (input === editor) {
    $("lines").textContent = lines.length + " 行";
    position();
    activeLine = 0;
  }
  const paint = input.previousElementSibling, numbers = input.nextElementSibling;
  paint.replaceChildren();
  numbers.replaceChildren();
  const plain = lines.length > 2001 || input.value.length > 262144;
  input.parentElement.classList.toggle("plain", plain);
  if (plain) return;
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
  paint.innerHTML = markup.join("");
  numbers.innerHTML = gutter.join("");
  syncScroll(input);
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
function locate(line, input = editor) {
  if (!line) return;
  const lines = input.value.split("\n");
  if (line > lines.length) return;
  const offset = lines.slice(0, line-1).reduce((sum, value) => sum + value.length + 1, 0);
  input.setSelectionRange(offset, offset);
  const height = parseFloat(getComputedStyle(input).lineHeight);
  input.scrollTop = Math.max(0, height * (line - 0.5) + 10 - input.clientHeight/2);
  input.scrollLeft = 0;
  syncScroll(input);
  highlight(line, input);
  if (input === editor) position();
}
editor.onscroll = () => syncScroll(editor);
editor.onkeyup = editor.onselect = position;
editor.onclick = () => { highlight(0); position(); };
editor.onkeydown = e => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    $("analyze").click();
  }
};
