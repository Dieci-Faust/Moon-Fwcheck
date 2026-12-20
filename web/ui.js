// Capture a clean page before importing or displaying any local policy data.
const offlinePage = "<!doctype html>\n" + document.documentElement.outerHTML;
const $ = id => document.getElementById(id);
function el(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  if (className) item.className = className;
  return item;
}
function svg(tag, attrs = {}) {
  const item = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) item.setAttribute(key, value);
  return item;
}
const paths = {
  shield:"M12 2 21 6v6c0 5-5 8-9 10-4-2-9-5-9-10V6z M8 12l3 3 5-6",
  download:"M12 3v12 M7 10l5 5 5-5 M4 15v5h16v-5",
  help:"M22 12a10 10 0 1 1-20 0a10 10 0 1 1 20 0 M9 9a3 3 0 1 1 4 3c-1 .4-1 1-1 2 M12 17v.1",
  code:"M7 6l-6 6 6 6 M17 6l6 6-6 6 M14 3l-4 18",
  open:"M2 19V5h7l2 3h9v3 M2 19l3-8h17l-3 8z",
  layers:"M2 7l10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5",
  down:"M6 9l6 6 6-6",
  run:"M6 4l13 8-13 8z",
  pause:"M7 5h3v14H7z M14 5h3v14h-3z",
  file:"M5 2h9l5 5v15H5z M14 2v6h5 M9 12h6 M9 16h6",
  pulse:"M2 12h5l3-9 4 18 3-9h5",
  copy:"M9 9h12v12H9z M5 15H3V3h12v2",
  network:"M9 2h6v6H9z M3 16h6v6H3z M15 16h6v6h-6z M12 8v4 M6 16v-4h12v4",
  expand:"M8 4H4v4 M16 4h4v4 M8 20H4v-4 M16 20h4v-4",
  route:"M8 6a3 3 0 1 1-6 0a3 3 0 1 1 6 0 M22 18a3 3 0 1 1-6 0a3 3 0 1 1 6 0 M8 6h10a3 3 0 0 1 0 6H6a3 3 0 0 0 0 6h10",
  tune:"M3 7h4m4 0h10 M3 17h10m4 0h4 M11 7a2 2 0 1 1-4 0a2 2 0 1 1 4 0 M17 17a2 2 0 1 1-4 0a2 2 0 1 1 4 0",
  send:"M3 10 21 3l-7 18-3-8z M11 13 21 3",
  arrow:"M3 12h18m-6-6 6 6-6 6",
  prev:"M15 5l-7 7 7 7", next:"M9 5l7 7-7 7", close:"M5 5l14 14 M19 5 5 19",
  warning:"M12 2 1 21h22z M12 9v5 M12 17v.1",
  error:"M22 12a10 10 0 1 1-20 0a10 10 0 1 1 20 0 M9 9l6 6 M15 9l-6 6",
  info:"M22 12a10 10 0 1 1-20 0a10 10 0 1 1 20 0 M12 8v.1 M12 11v6",
  link:"M7 17 17 7 M8 7h9v9"
};
function icon(name) {
  const item = svg("svg", { viewBox:"0 0 24 24", class:"ico", "aria-hidden":true, "data-name":name });
  const path = svg("path", { d: paths[name] });
  if (["run", "pause"].includes(name)) path.setAttribute("fill", "currentColor");
  item.append(path);
  return item;
}
for (const item of document.querySelectorAll("[data-icon]")) item.replaceWith(icon(item.dataset.icon));

let toastTimer;
function toast(message) {
  $("toast").textContent = message;
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $("toast").hidden = true; }, 3800);
}
function details(title, body, report) {
  $("detailTitle").textContent = title;
  $("detailBody").textContent = body;
  $("manual").hidden = !report;
  $("manual").value = report || "";
  $("detail").showModal();
  if (report) $("manual").select();
}
function closeMenus(restoreFocus = true) {
  for (const menu of document.querySelectorAll(".menu:not([hidden])")) {
    const trigger = menu.previousElementSibling;
    const hadFocus = menu.contains(document.activeElement);
    menu.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
    if (restoreFocus && hadFocus) trigger.focus({preventScroll:true});
  }
}
for (const menu of document.querySelectorAll(".menu")) {
  const button = menu.previousElementSibling;
  const drop = menu.parentElement;
  drop.addEventListener("focusout", e => {
    // Keep the menu open while tabbing through its items. An empty related
    // target can be a pointer press before click, so let click handle it.
    if (e.relatedTarget && !drop.contains(e.relatedTarget)) closeMenus(false);
  });
  button.onclick = () => {
    const open = menu.hidden;
    closeMenus(false);
    menu.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
  };
}
document.addEventListener("click", e => { if (!e.target.closest(".drop")) closeMenus(false); });
document.addEventListener("keydown", e => { if (e.key === "Escape") closeMenus(); });
$("help").onclick = () => $("guide").showModal();
for (const button of document.querySelectorAll("[data-close]")) button.onclick = () => button.closest("dialog").close();

function download(name, content, type) {
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([content], {type}));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
$("saveApp").onclick = () => download("moon-fwcheck.html", offlinePage, "text/html;charset=utf-8");
