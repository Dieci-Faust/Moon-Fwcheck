// Optional browser acceptance test. The distributed HTML has no npm dependencies.
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs/promises");
const { pathToFileURL } = require("node:url");
const { createServer } = require("node:http");
const { once } = require("node:events");
const { chromium } = require("playwright");

// Continue with the SSH example after the normal browser smoke test.
async function checkInteractions(page) {
  const ready = () => page.waitForSelector("#state.ready");
  const press = key => page.keyboard.press(key);
  const click = selector => page.locator(selector).click();
  const focused = selector => page.locator(selector).evaluate(el => el === document.activeElement);
  const viewport = (width, height) => page.setViewportSize({width, height});
  const stepVisible = () => page.waitForFunction(() => {
    const list = document.querySelector("#steps").getBoundingClientRect();
    const step = document.querySelector('#steps [aria-current="step"]')?.getBoundingClientRect();
    return step && step.left >= list.left - 1 && step.right <= list.right + 1;
  });
  const visibleNode = async () => {
    await page.locator("#graph").scrollIntoViewIfNeeded();
    await page.waitForFunction(() => {
      const node = document.querySelector("#graph .node.active") || document.querySelector("#graph .node");
      const r = node.getBoundingClientRect();
      return document.elementFromPoint(r.left + r.width/2, r.top + r.height/2)?.closest(".node") === node;
    });
  };
  await viewport(1280, 720);
  await viewport(320, 568);
  await stepVisible();
  assert(await page.isVisible("#saveApp"));
  await click("#expand");
  await visibleNode();
  await page.locator('#zoom .node[data-chain="ADMIN"]').press("Enter");
  assert(await focused("#rules"));
  assert.equal(await page.textContent("#gutter .current"), "6");
  await viewport(1280, 390);
  await page.press("#formats", "Enter");
  await press("Tab");
  assert(await focused("#exports button:first-child"));
  await press("Escape");
  assert(await focused("#formats"));
  await press("Enter");
  for (let i = 0; i < 4; i++) await press("Tab");
  assert(await page.isHidden("#exports"));
  assert(await focused(".finding:first-child .goto"));
  await press("Enter");
  assert(await focused("#rules"));
  const row = await page.locator("#gutter .current").boundingBox();
  assert(row.y >= 0 && row.y + row.height <= 390);

  // Only text inputs submit the packet. Clearing a bad packet clears its error.
  await viewport(1280, 820);
  await page.fill("#src", "bad");
  await page.press("#src", "Enter");
  await page.waitForSelector("#toast:not([hidden])");
  await page.waitForSelector("#state.failed");
  assert.equal(await page.textContent("#state"), "追踪失败");
  await page.fill("#src", "203.0.113.9");
  await page.press("#proto", "Enter");
  await press("Escape");
  await ready();
  assert.equal(await page.textContent("#verdict"), "");
  await page.press("#src", "Enter");
  await ready();
  assert.equal(await page.textContent("#verdict"), "ACCEPT");
  assert(await page.isHidden("#toast"));

  // Hold only the permission response, then change the packet before rejecting.
  await page.evaluate(() => {
    navigator.clipboard.writeText = () => new Promise((_, reject) => { window.deny = reject; });
  });
  await click("#copy");
  await page.fill("#dport", "80");
  await click("#trace");
  await ready();
  assert.equal(await page.textContent("#verdict"), "DROP");
  await page.evaluate(() => window.deny(new Error("blocked")));
  assert(await page.isHidden("#detail"));
  await click("#copy");
  await page.evaluate(() => window.deny(new Error("blocked")));
  await page.waitForSelector("#manual");
  assert.equal(JSON.parse(await page.inputValue("#manual")).traces[0].outcome.verdict, "DROP");
  await press("Escape");
  await page.evaluate(() => {
    navigator.clipboard.writeText = async value => { window.copiedReport = value; };
  });

  // Invalid files must leave the last source, trace and exported report intact.
  const file = (name, rules) => page.setInputFiles("#file", {
    name, mimeType:"text/plain", buffer:Buffer.from(rules)
  });
  const first = "\uFEFF#" + "月".repeat(3411) + " ";
  const tail = "\r\n*filter\r\n:INPUT DROP [0:0]\r\nCOMMIT";
  assert.equal(Buffer.byteLength(first), 10238);
  await file("exact.v4", first + tail);
  await page.waitForFunction(() => document.querySelector("#filename").textContent === "exact.v4");
  await ready();
  await click("#trace");
  await ready();
  const previous = await copyReport(page, "json");
  assert.equal(JSON.parse(previous).traces[0].outcome.verdict, "DROP");
  for (const [name, rules, message] of [
    ["bare.v4", "# hidden\r-A INPUT -j ACCEPT", "单独的 CR"],
    ["nul.v4", "# hidden\0" + tail, "NUL"],
    ["invalid.v4", Buffer.concat([Buffer.from([0x23, 0xff]), Buffer.from(tail)]), "有效的 UTF-8"],
  ]) {
    await file(name, rules);
    await page.waitForFunction(expected =>
      document.querySelector("#toast:not([hidden])")?.textContent.includes(expected), message);
    assert.equal(await page.textContent("#filename"), "exact.v4");
    assert.equal(await page.inputValue("#rules"), first + tail.replaceAll("\r\n", "\n"));
    assert.equal(await page.textContent("#state"), "分析完成");
    assert.equal(await page.textContent("#verdict"), "DROP");
    assert.equal(await copyReport(page, "json"), previous);
  }
  for (const selector of ["#rules", "#leftRules", "#rightRules"]) {
    const blocked = await page.locator(selector).evaluate(input => {
      const result = [];
      for (const type of ["paste", "drop"]) {
        for (const ending of ["\r", "\r\n", "\n"]) {
          const data = new DataTransfer();
          data.setData("text/plain", "# hidden" + ending + "-A INPUT -j ACCEPT");
          const event = type === "paste"
            ? new ClipboardEvent(type, {cancelable:true, clipboardData:data})
            : new DragEvent(type, {cancelable:true, dataTransfer:data});
          result.push(!input.dispatchEvent(event));
        }
      }
      return result;
    });
    assert.deepEqual(blocked, [true, false, false, true, false, false]);
  }
  await file("over.v4", first + "x" + tail);
  await page.waitForSelector("#state.failed");
  assert.match(await page.textContent("#findings"), /10238 个 UTF-8 字节/);
  assert(await page.isDisabled("#copy"));
  console.log("PASS rule imports: BOM, byte limits, CRLF, bare CR, NUL, invalid UTF-8 and report retention");

  // A delayed read must not replace a newer import, example or manual edit.
  await page.evaluate(() => {
    const read = File.prototype.arrayBuffer;
    File.prototype.arrayBuffer = function() {
      if (this.name !== "slow.v4") return read.call(this);
      return read.call(this).then(bytes => new Promise(resolve => {
        window.finishRead = () => { delete window.finishRead; resolve(bytes); };
      }));
    };
  });
  const delay = async () => {
    await file("slow.v4", "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT");
    await page.waitForFunction(() => !!window.finishRead);
  };
  await delay();
  await file("new.v4", "*filter\n:INPUT DROP [0:0]\nCOMMIT");
  await page.waitForFunction(() => document.querySelector("#filename").textContent === "new.v4");
  await ready();
  await click("#trace");
  await ready();
  await page.evaluate(() => window.finishRead());
  assert.equal(await page.textContent("#filename"), "new.v4");
  assert.equal(await page.textContent("#verdict"), "DROP");
  await delay();
  await click("#examples");
  await click("#samples button:first-child");
  await ready();
  await page.evaluate(() => window.finishRead());
  assert.equal(await page.textContent("#filename"), "ssh-shadow.v4");

  await delay();
  const repeated = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n*filter\n:OUTPUT ACCEPT [0:0]\nCOMMIT";
  await page.fill("#rules", repeated);
  await page.evaluate(() => window.finishRead());
  assert.equal(await page.inputValue("#rules"), repeated);
  await click("#analyze");
  await ready();
  assert.equal(new Set(await page.locator("#table option").allTextContents()).size, 2);
  await page.selectOption("#table", {index:1});
  await click("#trace");
  await ready();
  assert.equal(await page.inputValue("#chain"), "OUTPUT");
  assert.equal(await page.textContent("#verdict"), "未裁决");

  // Crossing the line limit switches to plain text and invalidates the report.
  // Correcting it should restore syntax, navigation and the final trace step.
  const long = "*filter\n:INPUT DROP [0:0]\n" + "-A INPUT -j LOG\n".repeat(120) + "COMMIT\n";
  // Chromium can spend over six seconds inserting 2,001 lines on a CI
  // runner. Give only this paste extra time, before analysis is requested.
  await page.fill("#rules", long + "#\n".repeat(1878), {timeout:20000});
  assert.equal(await page.textContent("#position"), "行 2002，列 1");
  assert.equal(await page.locator("#codebox.plain").count(), 1);
  await click("#analyze");
  await page.waitForSelector("#state.failed");
  assert.match(await page.textContent("#findings"), /规则不能超过 2000 行/);
  assert(await page.isDisabled("#copy"));
  assert(await page.isDisabled("#expand"));
  assert.match(await page.textContent("#graph"), /分析失败/);
  await page.fill("#rules", long);
  assert.equal(await page.locator("#codebox.plain").count(), 0);
  assert.equal(await page.locator("#paint > div").count(), long.split("\n").length);
  await click("#trace");
  await page.waitForSelector("#verdict[data-result=DROP]");
  assert(await page.isEnabled("#expand"));
  assert.equal(await page.textContent("#counter"), "121 / 121");
  await stepVisible();
  assert(await page.isHidden("#toast"));

  // A tall, truncated graph must open on a reachable node at phone widths.
  const chains = Array.from({length:36}, (_, i) => ":C" + i + " - [0:0]");
  await viewport(320, 700);
  await page.fill("#rules", ["*filter", ":INPUT ACCEPT [0:0]", ...chains, "-A INPUT -j C1", "COMMIT"].join("\n"));
  await click("#analyze");
  await ready();
  assert.equal(await page.locator("#graph .node").count(), 32);
  for (const width of [320, 375]) {
    await viewport(width, 700);
    await visibleNode();
    await click("#expand");
    await visibleNode();
    await press("Escape");
    await page.waitForSelector("#topology #plot");
    await visibleNode();
  }
  console.log("PASS keyboard navigation, delayed imports and clipboard, error recovery, duplicate tables, mobile graph and steps");
}

async function startCopy(page, format) {
  await page.evaluate(() => { delete window.copiedReport; });
  if (format === "json") return page.locator("#copy").click();
  await page.locator("#formats").click();
  await page.locator("[data-format=sarif]:not([data-save])").click();
}

async function copyReport(page, format) {
  await startCopy(page, format);
  await page.waitForFunction(() => typeof window.copiedReport === "string");
  return page.evaluate(() => window.copiedReport);
}

async function checkFw008Grouping(page, download) {
  const ready = () => page.waitForSelector("#state.ready");
  const text = sel => page.locator(sel).textContent();
  const click = sel => page.locator(sel).click();
  const focused = sel => page.locator(sel).evaluate(el => el === document.activeElement);
  const example = async (title, verdict) => {
    await click("#examples");
    await page.locator("#samples button").filter({hasText:title}).click();
    await ready();
    assert.equal(await text("#verdict"), verdict, title);
  };
  const copy = format => copyReport(page, format);
  const save = async format => {
    await click("#formats");
    return download("[data-format=" + format + "][data-save]");
  };

  const accept = dialog => dialog.accept();
  page.on("dialog", accept);
  try {
    // Positive case: Docker dual-bridge folds matching FW008s while preserving raw totals,
  // per-rule interface conditions, navigation, keyboard access, and untouched exports.
  await page.setViewportSize({width:1280, height:820});
  await example("跨桥", "DROP");
  assert.equal(await text("#totals"), "2提示");
  assert.equal(await page.locator('#gutter [data-severity="info"]').count(), 2);
  assert.equal(await page.locator(".finding-group").count(), 1);
  assert.equal(await page.locator(".finding-group").evaluate(el => el.open), false);
  const summary = await text(".finding-summary");
  assert.match(summary, /FW008/);
  assert.match(summary, /2 条/);
  assert.match(summary, /22\/SSH/);
  assert.equal(await page.locator(".finding.child").first().isVisible(), false);

  // Capture both complete reports before expanding.
  const jsonText = await copy("json");
  const sarifText = await save("sarif");

  // Expand with keyboard, inspect both children, jump with click and Enter.
  await page.locator(".finding-summary").focus();
  await page.keyboard.press("Enter");
  assert.equal(await page.locator(".finding-group").evaluate(el => el.open), true);
  assert.equal(await page.locator(".finding.child").count(), 2);
  assert.equal(await page.locator(".finding.child").nth(0).isVisible(), true);
  assert.equal(await page.locator(".finding.child").nth(1).isVisible(), true);
  assert.match(await page.locator(".finding.child").nth(0).textContent(), /br-app/);
  assert.match(await page.locator(".finding.child").nth(1).textContent(), /br-db/);
  await click(".finding.child:nth-child(1) .goto");
  assert.equal(await text("#gutter .current"), "14");
  assert.match(await text("#paint .current"), /br-app/);
  await click(".finding.child:nth-child(2) .icon");
  await page.waitForSelector("#detail[open]");
  assert.match(await text("#detailBody"), /br-db/);
  assert.match(await text("#detailBody"), /manual review required to rule out bypass/);
  await page.keyboard.press("Escape");
  await page.locator(".finding.child:nth-child(2) .goto").press("Enter");
  assert(await focused("#rules"));
  assert.equal(await text("#gutter .current"), "17");
  assert.match(await text("#paint .current"), /br-db/);

  // Switching the export channel and expanding the group changes no bytes.
  assert.equal(await save("json"), jsonText);
  assert.equal(await copy("sarif"), sarifText);
  const json = JSON.parse(jsonText);
  assert.equal(json.diagnostics.length, 2);
  assert.deepEqual(json.diagnostics.map(d => d.line), [14, 17]);
  assert.match(json.diagnostics[0].message, /br-app/);
  assert.match(json.diagnostics[1].message, /br-db/);
  const sarif = JSON.parse(sarifText);
  const fw008Results = sarif.runs[0].results.filter(r => r.ruleId === "FW008");
  assert.equal(fw008Results.length, 2);
  assert.deepEqual(fw008Results.map(r => r.locations[0].physicalLocation.region.startLine), [14, 17]);

  // Fail a single export, then retry against the same analysis and trace.
  await page.evaluate(() => {
    const send = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function() {
      Worker.prototype.postMessage = send;
      throw new Error("TEST_WORKER_FAILURE");
    };
  });
  await startCopy(page, "sarif");
  await page.waitForSelector("#toast:not([hidden])");
  assert.match(await text("#toast"), /^导出失败：无法运行离线引擎/);
  assert.equal(await page.evaluate(() => window.copiedReport), undefined);
  assert.equal(await text("#state.ready"), "分析完成");
  assert.equal(await text("#verdict"), "DROP");
  assert.equal(await copy("sarif"), sarifText);
  assert.equal(await text("#state.ready"), "分析完成");
  assert.equal(await text("#verdict"), "DROP");
  assert.match(await text("#toast"), /已复制 SARIF/);

  // Narrow screen: expand, collapse, jump back to editor, no horizontal overflow.
  await page.setViewportSize({width:320, height:568});
  assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth));
  await click(".finding-summary");
  assert.equal(await page.locator(".finding-group").evaluate(el => el.open), false);
  await click(".finding-summary");
  assert.equal(await page.locator(".finding-group").evaluate(el => el.open), true);
  await click(".finding.child:nth-child(1) .goto");
  assert.equal(await text("#gutter .current"), "14");
  assert(await page.locator("#editor").isVisible());
  assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth));

  // Re-running the same policy must replace the previously expanded group.
  await click("#analyze");
  await ready();
  assert.equal(await page.locator(".finding-group").count(), 1);
  assert.equal(await page.locator(".finding-group").evaluate(el => el.open), false);
  assert.equal(await page.locator(".finding.child").count(), 2);
  assert.equal(await text("#totals"), "2提示");

  // Negative case 1: different chains stay in separate groups.
  await page.setViewportSize({width:1280, height:820});
  await page.fill("#rules", [
    "*filter",
    ":INPUT DROP [0:0]",
    ":FORWARD DROP [0:0]",
    "-A INPUT -i br-a ! -o br-a -j ACCEPT",
    "-A INPUT -i br-b ! -o br-b -j ACCEPT",
    "-A FORWARD -i br-c ! -o br-c -j ACCEPT",
    "-A FORWARD -i br-d ! -o br-d -j ACCEPT",
    "COMMIT",
  ].join("\n"));
  await click("#analyze");
  await ready();
  assert.equal(await page.locator(".finding-group").count(), 2);
  assert.deepEqual(await page.locator(".group-count").allTextContents(), ["2 条", "2 条"]);

  // Negative case 2: different service set and unknown dst-port reason stay outside.
  await page.fill("#rules", [
    "*filter",
    ":FORWARD DROP [0:0]",
    "-A FORWARD -i br-a ! -o br-a -j ACCEPT",
    "-A FORWARD -i br-b ! -o br-b -j ACCEPT",
    "-A FORWARD -i br-ssh -p tcp --dport 22 -j ACCEPT",
    "-A FORWARD -p tcp -m multiport --ports 8000 -j ACCEPT",
    "COMMIT",
  ].join("\n"));
  await click("#analyze");
  await ready();
  assert.equal(await page.locator(".finding-group").count(), 1);
  assert.equal(await page.locator(".group-count").textContent(), "2 条");
  assert.equal(await page.locator("#findings > .finding").count(), 2);
  assert.equal(await text("#totals"), "4提示");

  // Negative case 3: incomplete table and other Info diagnostics (FW006) are never grouped.
  await page.fill("#rules", [
    "*filter",
    ":FORWARD DROP [0:0]",
    ":ORPHAN - [0:0]",
    "-A FORWARD -i br-a ! -o br-a -j ACCEPT",
    "-A FORWARD -i br-b ! -o br-b -j ACCEPT",
  ].join("\n"));
  await click("#analyze");
  await ready();
  assert.equal(await page.locator(".finding-group").count(), 0);
  assert(await page.locator('#findings > .finding[data-severity="info"]').filter({hasText:"FW006"}).count() >= 1);
  assert(await page.locator('#findings > .finding[data-severity="info"]').filter({hasText:"is incomplete"}).count() >= 1);

  // Negative case 4: duplicate table names are never grouped across ambiguous table instances.
  await page.fill("#rules", [
    "*filter",
    ":FORWARD DROP [0:0]",
    "-A FORWARD -i br-a ! -o br-a -j ACCEPT",
    "-A FORWARD -i br-b ! -o br-b -j ACCEPT",
    "COMMIT",
    "*filter",
    ":FORWARD DROP [0:0]",
    "-A FORWARD -i br-c ! -o br-c -j ACCEPT",
    "-A FORWARD -i br-d ! -o br-d -j ACCEPT",
    "COMMIT",
  ].join("\n"));
  await click("#analyze");
  await ready();
  assert.equal(await page.locator(".finding-group").count(), 0);
  assert.equal(await page.locator('#findings > .finding[data-severity="info"]').count(), 6);
  assert.equal(await text("#totals"), "1错误6提示");

  // Also test duplicate table names without any incomplete-table notice, isolating tableCounts.
  await page.evaluate(() => {
    const gated = (line, cond) => ({
      code:"FW008", severity:"info", table:"filter", chain:"FORWARD",
      line, span:{line, column:1, length:2}, relatedLine:null,
      message:"worldwide ACCEPT (0.0.0.0/0) touching sensitive port(s) [22/SSH, 3306/MySQL] is gated by unmodeled condition(s) [" + cond + "]; manual review required to rule out bypass",
    });
    renderFindings({ parseDiagnostics:[], diagnostics:[gated(3, "-i br-a"), gated(4, "-i br-b")] },
      [{name:"filter", chains:[]}, {name:"filter", chains:[]}]);
  });
  assert.equal(await page.locator(".finding-group").count(), 0);
  assert.equal(await page.locator('#findings > .finding[data-severity="info"]').count(), 2);

  // Negative case 5: budget notice, FW005 Info (same title), and bad service syntax stay separate;
  // grouped children keep relatedLine.
  await page.evaluate(() => {
    const gated = (line, cond, relatedLine = null) => ({
      code:"FW008", severity:"info", table:"filter", chain:"FORWARD",
      line, span:{line, column:1, length:2}, relatedLine,
      message:"worldwide ACCEPT (0.0.0.0/0) touching sensitive port(s) [22/SSH, 3306/MySQL] is gated by unmodeled condition(s) [" + cond + "]; manual review required to rule out bypass",
    });
    renderFindings({
      parseDiagnostics:[],
      diagnostics:[
        gated(10, "-i br-x", 5),
        gated(12, "-i br-y"),
        { code:"FW008", severity:"info", table:"filter", chain:"FORWARD", line:1, span:{line:1, column:1, length:2}, relatedLine:null,
          message:"flow evaluation step budget (10/10 steps, cache_hits=0, candidate_visits=0, occlusion_cmp=0, overlap_cmp=0) exceeded in table 'filter'; remaining control-flow paths were truncated and require manual review" },
        { code:"FW005", severity:"info", table:"filter", chain:"FORWARD", line:14, span:{line:14, column:1, length:2}, relatedLine:null,
          message:"worldwide ACCEPT (0.0.0.0/0) touching sensitive port(s) [22/SSH, 3306/MySQL] is gated by unmodeled condition(s) [-i br-f1]; manual review required to rule out bypass" },
        { code:"FW005", severity:"info", table:"filter", chain:"FORWARD", line:15, span:{line:15, column:1, length:2}, relatedLine:null,
          message:"worldwide ACCEPT (0.0.0.0/0) touching sensitive port(s) [22/SSH, 3306/MySQL] is gated by unmodeled condition(s) [-i br-f2]; manual review required to rule out bypass" },
        { code:"FW008", severity:"info", table:"filter", chain:"FORWARD", line:16, span:{line:16, column:1, length:2}, relatedLine:null,
          message:"worldwide ACCEPT (0.0.0.0/0) touching sensitive port(s) [not-a-service] is gated by unmodeled condition(s) [-i br-z1]; manual review required to rule out bypass" },
        { code:"FW008", severity:"info", table:"filter", chain:"FORWARD", line:17, span:{line:17, column:1, length:2}, relatedLine:null,
          message:"worldwide ACCEPT (0.0.0.0/0) touching sensitive port(s) [not-a-service] is gated by unmodeled condition(s) [-i br-z2]; manual review required to rule out bypass" },
      ],
    }, [{name:"filter", chains:[]}]);
  });
  assert.equal(await page.locator(".finding-group").count(), 1);
  assert.equal(await page.locator(".group-count").textContent(), "2 条");
  assert.equal(await page.locator("#findings > .finding").count(), 5);
  assert.match(await page.locator(".finding.child").first().textContent(), /关联 L5/);
  assert.equal(await text("#totals"), "7提示");

    // Clean reset when switching back to examples without FW008 groups.
    await example("SSH", "ACCEPT");
    assert.equal(await page.locator(".finding-group").count(), 0);
    assert.equal(await page.locator(".finding").count(), 3);

    // M11: duplicate *filter .goto switches #table occurrence to the second table.
    await page.fill("#rules", [
      "*filter",
      ":FORWARD DROP [0:0]",
      "-A FORWARD -i br-a ! -o br-a -j ACCEPT",
      "COMMIT",
      "*filter",
      ":FORWARD DROP [0:0]",
      "-A FORWARD -i br-b ! -o br-b -j ACCEPT",
      "COMMIT",
    ].join("\n"));
    await click("#analyze");
    await ready();
    assert.equal(await page.locator("#table").evaluate(el => el.selectedIndex), 0);
    await page.locator("#findings > .finding .goto").filter({hasText:"L7"}).click();
    assert.equal(await page.locator("#table").evaluate(el => el.selectedIndex), 1);

    // selectTable("missing") leaves current table intact; trace failure shows failed state.
    await page.evaluate(() => selectTable("does-not-exist"));
    assert.equal(await page.locator("#table").evaluate(el => el.selectedIndex), 1);
    await click("#advanced");
    await page.fill("#inIface", "e\u200b0");
    await click("#trace");
    await page.waitForSelector("#state.failed");
    assert.equal(await text("#state"), "追踪失败");
    // A successful export of the static report does not fix a failed trace.
    assert.equal(JSON.parse(await copy("sarif")).version, "2.1.0");
    assert.equal(await text("#state.failed"), "追踪失败");
    await page.fill("#inIface", "e 0");
    await click("#trace");
    await page.waitForSelector("#state.failed");
    await page.fill("#inIface", "");
    await click("#advanced");

    // Round 2: empty duplicate middle table .goto uses table.line; same-index .goto keeps trace.
    await page.fill("#rules", [
      "*filter",
      ":INPUT DROP [0:0]",
      ":FORWARD DROP [0:0]",
      "-A INPUT -p tcp --dport 22 -j DROP",
      "COMMIT",
      "*filter",
      "# empty incomplete duplicate table 2",
      "*filter",
      ":INPUT DROP [0:0]",
      ":FORWARD DROP [0:0]",
      "-A FORWARD -i br-x ! -o br-x -j ACCEPT",
      "COMMIT",
    ].join("\n"));
    await click("#analyze");
    await ready();
    await page.locator("#findings > .finding .goto").filter({hasText:"L6"}).last().click();
    assert.equal(await page.locator("#table").evaluate(el => el.selectedIndex), 1);
    await click("#trace");
    await ready();
    const middle = JSON.parse(await copy("json")).traces[0];
    assert.equal(middle.stopSpan.line, 6);
    assert.equal(middle.outcome.reason, "missingCommit");
    assert.match(await text("#reason"), /L6.*COMMIT/);
    await page.locator("#findings > .finding .goto").filter({hasText:"L1"}).first().click();
    assert.equal(await page.locator("#table").evaluate(el => el.selectedIndex), 0);
    await page.locator("#findings > .finding .goto").filter({hasText:"L11"}).click();
    assert.equal(await page.locator("#table").evaluate(el => el.selectedIndex), 2);
    await click("#trace");
    await ready();
    assert.equal(await text("#verdict"), "未裁决");
    const traced = await copy("json");
    const {traces} = JSON.parse(traced);
    assert.equal(traces.length, 1);
    assert.equal(traces[0].stopSpan.line, 8);
    assert.equal(traces[0].outcome.reason, "parseErrors");
    assert.match(await text("#reason"), /L8.*解析错误/);
    const traceResult = JSON.parse(await copy("sarif")).runs[0].results.find(r => r.ruleId === "TRACE001");
    assert.equal(traceResult.locations[0].physicalLocation.region.startLine, 8);
    assert.deepEqual(traceResult.properties.outcome, traces[0].outcome);
    await page.locator("#findings > .finding .goto").filter({hasText:"L11"}).click();
    assert.equal(await text("#gutter .current"), "11");
    assert.equal(await text("#verdict"), "未裁决");
    assert.equal(await copy("json"), traced);
    await page.evaluate(() => selectTable("filter", 11));
    assert.equal(await page.locator("#table").evaluate(el => el.selectedIndex), 2);

    // Round 2: invisible/filler Unicode & ANSI controls in flags/ifaces rejected by bridge.
    for (const bad of [
      "*filter\n:INPUT DROP [0:0]\n:ALL\u3164OW - [0:0]\nCOMMIT\n",
      "*filter\n:FORWARD DROP [0:0]\n-A FORWARD --foo\u001bbar -j ACCEPT\nCOMMIT\n",
      "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -m \"limit]; manual review required to rule out bypass\" -j ACCEPT\nCOMMIT\n",
    ]) {
      await page.fill("#rules", bad);
      await click("#analyze");
      await page.waitForSelector("#state.failed");
    }

    // Exercise app.js through the actual Analyze button. Only the first
    // request uses the test double, so retry must complete on the real worker.
    for (const [fault, message] of [
      ["constructor", "无法运行离线引擎，请用支持 Web Worker 的浏览器打开。"],
      ["null-reply", "请求或报告格式无效，请检查规则格式。"],
    ]) {
      await page.fill("#rules", `*filter\n:INPUT DROP [0:0]\n# ${fault}\nCOMMIT`);
      await page.evaluate(mode => {
        const RealWorker = window.Worker;
        window.Worker = class {
          constructor() {
            window.Worker = RealWorker;
            if (mode === "constructor") throw new Error("SECRET_INTERNAL_STACK");
          }
          postMessage() {
            setTimeout(() => this.onmessage({data:null}), 0);
          }
          terminate() {}
        };
      }, fault);
      await click("#analyze");
      await page.waitForSelector("#state.failed");
      assert.equal(await text("#state"), "分析失败");
      assert.equal(await text("#findings"), message);
      assert.equal(await text("#toast"), message);
      assert(await page.isEnabled("#analyze"));
      assert(await page.isEnabled("#trace"));
      assert(await page.isDisabled("#formats"));
      assert(await page.isDisabled("#copy"));
      await click("#analyze");
      await ready();
      assert.equal(await text("#state"), "分析完成");
      assert(await page.isHidden("#toast"));
      assert(await page.isEnabled("#formats"));
      assert(await page.isEnabled("#copy"));
    }

    // worker.js envelope guard and UTF-8 byte cap for three-byte CJK characters.
    const workerChecks = await page.evaluate(() => {
      const results = [];
      const post = msg => results.push(msg);
      const handler = workerSource.slice(workerSource.lastIndexOf("self.onmessage"));
      const run = (bridge, input) => {
        const self = { postMessage: post };
        const runBridge = bridge;
        eval(handler);
        self.onmessage({ data: input });
      };
      run(() => "null", {});
      run(() => JSON.stringify({ report: null, tables: [] }), {});
      run(() => JSON.stringify("汉".repeat(5 * 1024 * 1024)), {});
      run(() => { throw new Error("SECRET_INTERNAL_STACK"); }, {});
      return results;
    });
    assert.deepEqual(workerChecks.map(r => r.error), [
      "请求或报告格式无效，请检查规则格式。",
      "请求或报告格式无效，请检查规则格式。",
      "报告过大，请缩小输入或改用命令行。",
      "请求或报告格式无效，请检查规则格式。",
    ]);
    // 320px #graphNote does not overlap SVG nodes on a 35-chain graph.
    const big = ["*filter", ":INPUT DROP [0:0]"];
    for (let i = 0; i < 35; i++) big.push(`:CH_${i} - [0:0]`);
    for (let i = 0; i < 35; i++) big.push(`-A INPUT -j CH_${i}`);
    big.push("COMMIT");
    await page.setViewportSize({width:320, height:568});
    await page.fill("#rules", big.join("\n"));
    await click("#analyze");
    await ready();
    const noteOverlap = await page.evaluate(() => {
      const note = document.querySelector("#graphNote").getBoundingClientRect();
      const graph = document.querySelector("#graph").getBoundingClientRect();
      return note.top >= graph.bottom - 1;
    });
    assert.equal(noteOverlap, true);
    await page.setViewportSize({width:1280, height:820});
    console.log("PASS FW008 grouping: docker dual-bridge fold/expand/goto/export/mobile, chain/service/reason/incomplete/duplicate/budget/FW005 negative cases, duplicate-table goto, ZWSP/space/Unicode/ANSI rejection, trace-fail & worker hardening, #graphNote flow, clean reset");
  } finally {
    page.off("dialog", accept);
  }
}

// Use the same offline SSH example for each retry. Fail exactly one callback
// after it has changed the UI, so simply re-enabling buttons is insufficient.
async function checkReportRecovery(page) {
  const click = selector => page.locator(selector).click();
  const text = selector => page.locator(selector).textContent();
  const ready = () => page.waitForSelector("#state.ready");
  const view = () => page.evaluate(() =>
    ["totals", "findings", "graph", "steps", "counter", "verdict"].map(id =>
      document.getElementById(id).textContent));
  const copy = format => copyReport(page, format);
  const checkFailure = async (operation, previous) => {
    await page.waitForFunction(() => !job);
    assert.equal(await text("#state"), operation + "失败");
    assert(await page.isVisible("#state.failed"));
    assert(await page.isVisible("#toast"));
    assert.doesNotMatch(await text("#toast"), /SECRET_INTERNAL_STACK|TypeError/);
    assert(await page.isEnabled("#analyze"));
    assert(await page.isEnabled("#trace"));
    assert.equal(await page.isEnabled("#copy"), previous);
    assert.equal(await page.isEnabled("#formats"), previous);
  };
  const failRender = () => page.evaluate(() => {
    const draw = window.renderTrace;
    window.renderTrace = function(...args) {
      window.renderTrace = draw;
      draw(...args);
      throw new Error("SECRET_INTERNAL_STACK");
    };
  });
  const respondOnce = report => page.evaluate(value => {
    const send = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function() {
      Worker.prototype.postMessage = send;
      setTimeout(() => this.onmessage({data:{report:value, tables:[]}}), 0);
    };
  }, report);

  // After an edit, a trace click first needs static analysis. Keep neither
  // partial findings nor a pending trace when that first render fails.
  await page.fill("#rules", await page.inputValue("#rules") + "\n# edited");
  await failRender();
  await click("#trace");
  await checkFailure("分析", false);
  assert.equal(await page.locator(".finding, #graph .node, #steps button").count(), 0);
  assert.equal(await text("#totals"), "");
  assert.equal(await text("#verdict"), "");
  assert(await page.isDisabled("#chain"));
  assert(await page.isDisabled("#expand"));
  // The last render operation also touches the editor outside the panels.
  await page.evaluate(() => {
    const original = window.markLines;
    window.markLines = findings => {
      window.markLines = original;
      original(findings);
      throw new Error("SECRET_INTERNAL_STACK");
    };
  });
  await click("#analyze");
  await checkFailure("分析", false);
  assert.equal(await page.locator("#gutter [data-severity], #paint [data-severity]").count(), 0);
  await click("#trace");
  await page.waitForSelector("#verdict[data-result=ACCEPT]");
  await ready();
  assert(await page.isHidden("#toast"));
  const before = await view();
  const json = await copy("json"), sarif = await copy("sarif");
  assert.equal(JSON.parse(json).traces[0].outcome.verdict, "ACCEPT");

  // Static analysis would clear the trace. Both the report and the visible
  // playback controls must revert if rendering throws after that change.
  await click("#back");
  const paused = await view();
  const line = await text("#gutter .current");
  assert.equal(await text(".node.active text"), "PUBLIC");
  await failRender();
  await click("#analyze");
  await checkFailure("分析", true);
  assert.deepEqual(await view(), paused);
  assert.equal(await text("#gutter .current"), line);
  assert.equal(await text(".node.active text"), "PUBLIC");
  assert.equal(await copy("json"), json);
  assert.equal(await copy("sarif"), sarif);
  await click("#next");
  assert.deepEqual(await view(), before);

  // Even if a cancelled worker reports an error late, a newer trace wins.
  await page.evaluate(() => {
    const send = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function() {
      Worker.prototype.postMessage = send;
      window.finishOldTrace = () => this.onmessage({data:{error:"obsolete request"}});
    };
  });
  await click("#trace");
  await page.fill("#dport", "443");
  await click("#trace");
  await ready();
  await page.evaluate(() => { window.finishOldTrace(); delete window.finishOldTrace; });
  assert(await page.isHidden("#toast"));
  assert.equal(await text("#steps .current small"), "L12");
  assert.equal(JSON.parse(await copy("json")).traces[0].packet.destinationPort, 443);
  await page.fill("#dport", "22");
  await click("#trace");
  await ready();

  // A nominally successful worker envelope may still lack required fields.
  const incomplete = JSON.parse(json);
  delete incomplete.traces[0].outcome.verdict;
  for (const bad of [{}, incomplete, {...incomplete, traces:[]}]) {
    await respondOnce(bad);
    await click("#trace");
    await checkFailure("追踪", true);
    assert.deepEqual(await view(), before);
    assert.equal(await copy("json"), json);
  }
  await click("#trace");
  await ready();
  assert.deepEqual(await view(), before);

  // A valid JSON analysis is not a SARIF result. Never copy it as one.
  await respondOnce(JSON.parse(json));
  await startCopy(page, "sarif");
  await page.waitForSelector("#toast:not([hidden])");
  assert.match(await text("#toast"), /^导出失败/);
  assert.equal(await page.evaluate(() => window.copiedReport), undefined);
  assert.equal(await text("#state.ready"), "分析完成");
  assert.deepEqual(await view(), before);

  // JSON goes straight to the downloader. SARIF uses another worker first.
  for (const format of ["json", "sarif"]) {
    await page.evaluate(() => {
      const save = window.download;
      window.download = () => {
        window.download = save;
        return Promise.reject(new Error("SECRET_INTERNAL_STACK"));
      };
    });
    await click("#formats");
    await click("[data-format=" + format + "][data-save]");
    await page.waitForSelector("#toast:not([hidden])");
    assert.match(await text("#toast"), /^导出失败/);
    assert.doesNotMatch(await text("#toast"), /SECRET_INTERNAL_STACK/);
    assert.equal(await text("#state.ready"), "分析完成");
    assert.deepEqual(await view(), before);
    assert.equal(await copy(format), format === "json" ? json : sarif);
  }
  // A delayed download failure must not overwrite feedback from a newer copy.
  await page.evaluate(() => {
    const save = window.download;
    window.download = () => {
      window.download = save;
      return new Promise((_, reject) => { window.rejectDownload = reject; });
    };
  });
  await click("#formats");
  await click("[data-format=json][data-save]");
  assert.equal(await copy("json"), json);
  await page.evaluate(() => {
    window.rejectDownload(new Error("SECRET_INTERNAL_STACK"));
    delete window.rejectDownload;
  });
  assert.match(await text("#toast"), /已复制 JSON/);
  console.log("PASS report recovery: partial render, chained trace, malformed reply, async export and retries");
}

async function checkDemo(page) {
  const click = selector => page.locator(selector).click();
  const selected = ".compare-packets button[aria-pressed=true]";
  async function checkSSH() {
    await page.waitForSelector("#compareState.ready");
    assert.equal(await page.textContent(selected + " b"), "4 · TCP/22");
    assert.equal(await page.textContent(selected + " small"), "192.0.2.10");
    assert.deepEqual(await page.locator(".path-title strong").allTextContents(), ["ACCEPT", "ACCEPT"]);
    assert(await page.isVisible(".demo-hint"));
    assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth));
    await click('[data-side="right"] .compare-difference');
    assert.equal(await page.textContent("#rightRules + .gutter .current"), "6");
    await click('[data-side="right"] .compare-stop');
    assert.equal(await page.textContent("#rightRules + .gutter .current"), "8");
    assert.equal(await page.textContent("#leftRules + .gutter .current"), "6");
  }
  await checkSSH();
  assert.equal((await page.innerText("#tryDemo")).replace(/\s+/g, " ").trim(), "3 分钟演示");
  await click(".compare-packets button:first-child");
  assert(await page.isHidden(".demo-hint"));
  page.once("dialog", dialog => dialog.accept());
  await click("#comparison section:first-of-type header button");
  const initial = await page.inputValue("#leftRules");
  assert.match(initial, /-j ADMIN/);
  page.once("dialog", dialog => dialog.accept());
  await click("#compareDemo");
  await page.waitForSelector("#compareState.ready");
  // Interrupt both built-in jobs in the same task, before either can finish.
  await page.evaluate(() => {
    document.querySelector("#tryDemo").click();
    document.querySelector("#mode").click();
    document.querySelector("#mode").click();
  });
  await checkSSH();
  await click("#mode");
  await page.waitForSelector("#verdict[data-result=ACCEPT]");
  assert.equal(await page.inputValue("#rules"), initial);
  assert.equal(await page.locator(".finding").count(), 3);
  await page.fill("#rules", "# private draft");
  await click("#tryDemo");
  await checkSSH();
  await page.fill("#rightRules", "# keep this");
  const prompt = page.waitForEvent("dialog");
  const start = click("#tryDemo");
  await (await prompt).dismiss();
  await start;
  assert.equal(await page.inputValue("#rightRules"), "# keep this");
  await click("#mode");
  assert.equal(await page.inputValue("#rules"), "# private draft");
  const demo = page.locator(".mast").getByRole("button", {name:"3 分钟演示", exact:true});
  for (const width of [980, 681, 390, 320]) {
    await page.setViewportSize({width,height:568});
    assert(await demo.isVisible(), `missing demo at ${width}px`);
    assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth &&
      [...document.querySelectorAll(".mast button")].every(button => {
        const r = button.getBoundingClientRect();
        return r.width > 0 && r.left >= 0 && r.right <= innerWidth;
      })), `toolbar overflow or hidden control at ${width}px`);
  }
  page.once("dialog", dialog => dialog.accept());
  await demo.click();
  await checkSSH();
  await page.fill("#rightRules", "# edited again");
  await click("#mode");
  assert.equal(await page.inputValue("#rules"), "# private draft");
  await click("#help");
  const links = page.locator("#guide nav a:visible");
  assert.deepEqual(await links.evaluateAll(items => items.map(link => link.href)), [
    "https://github.com/Dieci-Faust/Moon-Fwcheck",
    "https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0",
    "https://github.com/Dieci-Faust/Moon-Fwcheck/blob/main/docs/ecosystem.md",
  ]);
  assert(await links.evaluateAll(items => items.every(link =>
    link.target === "_blank" && link.relList.contains("noopener") && link.relList.contains("noreferrer"))));
  page.once("dialog", dialog => dialog.accept());
  await click("#guideDemo");
  await checkSSH();
  await click("#compareDemo");
  await page.waitForSelector("#compareState.ready");
  assert.equal(await page.textContent(selected + " b"), "1 · TCP/6379");
  assert(await page.isHidden(".demo-hint"));
  console.log("PASS guided SSH demo: direct entry, source lines, drafts, narrow toolbar, help links and normal reset");
}

async function checkRange(page) {
  const click = selector => page.locator(selector).click();
  const state = () => page.textContent("#rangeState");
  const actions = () => page.locator(".range-path strong").allTextContents();
  const budget = async n => {
    await click('#rangeBudget button[value="' + n + '"]');
    await page.waitForSelector(".range-ports");
  };
  await page.waitForSelector(".range-ssh");
  assert.equal(await page.evaluate(() => document.activeElement.id), "rangeSSH");
  assert.match(await state(), /255 .*DIFFERENT/);
  assert.match(await page.textContent(".review-summary"),/新版有 255 个来源不符合.*示例要求.*全部放行.*旧版全部符合/);
  assert.deepEqual(await page.locator(".range-samples span").allTextContents(), Array(4).fill("相同"));
  assert.deepEqual(await page.locator(".range-ssh span").allTextContents(), ["收回放行 10","动作未变 1","收回放行 245"]);
  assert.deepEqual(await actions(), ["ACCEPT","DROP"]);
  await click(".range-samples button:last-child");
  assert.deepEqual(await actions(), ["ACCEPT","ACCEPT"]);
  await click(".range-ssh button:last-child");
  assert.match(await page.textContent(".range-path b"), /192\.0\.2\.11:42000/);
  assert.deepEqual(await page.locator(".range-path h3 span").allTextContents(), ["规则命中 · L8","默认策略 · L3"]);
  // Neither a damaged sample nor a damaged unselected range may expose a
  // clickable path. Let both workers return real data before changing it.
  for (const target of ["sample-stop", "range-stop", "range-end", "range-skip", "range-chain"]) {
    await page.evaluate(target => {
      const Native = window.Worker;
      window.Worker = function(url) {
        const worker = new Native(url);
        worker.addEventListener("message", ({data}) => {
          const sample = target === "sample-stop";
          if (Boolean(data.report.packets) !== sample) return;
          window.Worker = Native;
          const t = sample ? data.report.packets[2].right : data.report.cells.at(-1).right;
          if (target.endsWith("-stop")) t.stopSpan.line = 8;
          if (target === "range-end") t.steps.at(-1).event.action = {kind:12};
          if (target === "range-skip") t.steps[0].event.kind = "matched";
          if (target === "range-chain") t.steps[0].chain = "OTHER";
        });
        return worker;
      };
    }, target);
    await click("#rangeSSH");
    await page.waitForFunction(() => document.getElementById("rangeState").textContent.includes("重试"));
    assert.equal(await page.textContent("#rangeOutput"), "", target);
    await click("#rangeSSH");
    await page.waitForSelector(".range-ssh");
    assert.match(await state(), /255 .*DIFFERENT/);
  }
  await click("#rangePorts");
  await page.waitForSelector(".range-ports");
  assert.match(await state(), /26 .*UNKNOWN/);
  assert.match(await page.textContent(".range-path"), /新版未完成.*旧版消耗 2 步/);
  assert.deepEqual(await actions(), []);
  await budget(13);
  assert.match(await state(), /24 .*DIFFERENT/);
  assert.match(await page.textContent(".range-ports [aria-pressed=true]"), /首差.*24.*新增放行 2/);
  assert.deepEqual(await actions(), ["DROP","ACCEPT"]);
  await click(".range-ports button:nth-child(6)");
  assert.deepEqual(await actions(), []);
  await budget(41);
  assert.match(await state(), /32 .*全部判定.*DIFFERENT/);
  await click(".range-ports button:nth-child(6)");
  assert.deepEqual(await actions(), ["ACCEPT","DROP"]);
  assert.match(await page.textContent(".range-path b"), /192\.0\.2\.2:42000.*:22/);
  // Mutate a non-selected region from a real worker. The previous verdict
  // must disappear and retry must use the original engine.
  await page.evaluate(() => {
    const Native = window.Worker;
    window.Worker = function(url) {
      window.Worker = Native;
      const worker = new Native(url);
      worker.addEventListener("message", ({data}) => { data.regions.at(-1).size++; });
      return worker;
    };
  });
  await click('#rangeBudget button[value="13"]');
  await page.waitForFunction(() => document.getElementById("rangeState").textContent.includes("重试"));
  assert.equal(await page.textContent("#rangeOutput"), "");
  await budget(13);
  assert.match(await state(), /24 .*DIFFERENT/);
  for (const width of [680,390,320]) {
    await page.setViewportSize({width,height:620});
    assert(await page.evaluate(() => {
      const d = document.querySelector("#rangeDemo");
      return d.scrollWidth <= d.clientWidth && document.body.scrollWidth <= innerWidth;
    }), "range panel overflow at " + width);
    await page.locator(".range-ports button[data-change=unknown]").first().click();
    assert.match(await page.textContent(".range-path b"), /共享步数用尽/);
    assert(await page.evaluate(() => {
      const reason = document.querySelector(".range-path").getBoundingClientRect();
      return reason.top >= document.querySelector("#rangeDemo header").getBoundingClientRect().bottom &&
        reason.bottom <= document.querySelector("#rangeDemo").getBoundingClientRect().bottom;
    }), "unknown reason outside dialog at " + width);
  }
  // Switch jobs before the first worker replies, then close and retry.
  await page.evaluate(() => {
    document.querySelector("#rangeSSH").click();
    document.querySelector("#rangePorts").click();
  });
  await page.waitForSelector(".range-ports");
  assert.match(await state(), /26 .*UNKNOWN/);
  await page.keyboard.press("Escape");
  await page.waitForSelector("#state.ready");
  assert.equal(await page.evaluate(() => document.activeElement.id), "tryRange");
  await page.fill("#rules","# untouched range draft");
  await click("#tryRange");
  await page.waitForSelector(".range-ssh");
  await click("#rangeDemo [data-close]");
  assert.equal(await page.inputValue("#rules"), "# untouched range draft");
  console.log("PASS range demo: four samples, 255 changes, 12/13/41 steps, path evidence, mobile and drafts");
}

async function checkCustomRange(page) {
  const click = selector => page.locator(selector).click();
  const state = () => page.textContent("#rangeState");
  const clear = async () => {
    assert.equal(await page.textContent("#rangeOutput"), "");
    assert.doesNotMatch(await state(), /DIFFERENT|EQUIVALENT|UNKNOWN/);
  };
  const run = async (verdict, gained, lost, same, unknown) => {
    await click("#rangeRun");
    await page.waitForSelector("#rangeOutput .range-counts");
    const status = await state();
    assert(status.includes(verdict), status);
    assert.deepEqual(await page.locator(".range-counts span").allTextContents(),
      ["新增放行 " + gained, "收回放行 " + lost, "动作未变 " + same, "未知 " + unknown]);
  };
  const broad = "*filter\n:INPUT DROP\n-A INPUT -i lan7 -s 198.51.100.40/30 -d 203.0.113.19 " +
    "-p tcp --sport 54321 --dport 8080:8082 -j ACCEPT\nCOMMIT";
  const narrow = broad.replace("40/30", "42/31");
  const packets = JSON.stringify([{src:"198.51.100.42", dst:"203.0.113.19",
    sport:54321, dport:8081, proto:"tcp", inIface:"lan7"}]);
  const draft = await page.inputValue("#rules");
  await page.setViewportSize({width:320,height:640});
  await click("#tryRange");
  await click("#rangeCustom");
  // Moving to the other editor before the queued dialog close event runs
  // must not redirect the next paste back into the first editor.
  assert.equal(await page.evaluate(async () => {
    const dialog = document.querySelector("#rangeDemo");
    const closed = new Promise(resolve => dialog.addEventListener("close", resolve, {once:true}));
    document.querySelector("#rangeEdit").click();
    document.querySelector("#rightRules").focus();
    await closed;
    return document.activeElement.id;
  }), "rightRules");
  await page.fill("#leftRules", broad);
  await page.fill("#rightRules", narrow);
  assert.equal(await page.inputValue("#leftRules"), broad);
  assert.equal(await page.inputValue("#rightRules"), narrow);
  await click("#queries summary");
  await page.fill("#comparePackets", packets);
  await click("#compareRun");
  await page.waitForSelector("#compareState.ready");
  assert.deepEqual(await page.locator(".compare-totals b").allTextContents(), ["0","0","1","0"]);
  assert.match(await page.textContent("#compareRun"), /抽样对比/);
  assert.match(await page.textContent(".compare-scope"), /不能据此判断整个网段/);
  await click(".compare-scope button");
  await page.keyboard.press("Escape");
  await page.waitForSelector(".compare-scope button:focus");
  const original = await page.textContent("#compareResults");
  // A delayed permission failure must not open an old report over a new form.
  await page.evaluate(() => {
    const copy = navigator.clipboard.writeText;
    navigator.clipboard.writeText = () => new Promise((_, reject) => {
      navigator.clipboard.writeText = copy;
      window.denyOldCopy = reject;
    });
  });
  await click("#compareCopy");
  await click("#compareRange");
  await page.evaluate(() => { window.denyOldCopy(new Error("blocked")); delete window.denyOldCopy; });
  assert(await page.isHidden("#detail"));
  for (const [id, value] of Object.entries({Src:"198.51.100.40/30", Dst:"203.0.113.19",
    Sport:"54321", Dport:"8080-8082", Iface:"lan7", Steps:"2"}))
    await page.fill("#range" + id, value);

  // Four sources by three ports. The first six losses need one step
  // on the left and two on the right. The sample is outside those losses.
  await run("UNKNOWN", 0,0,0,12);
  assert.equal(await page.locator(".range-path strong").count(), 0);
  await page.fill("#rangeSteps", "3");
  await clear();
  await run("DIFFERENT", 0,6,0,6);
  assert.match(await state(), /收回放行 6 .*未知 6/);
  assert.match(await page.textContent("#rangeOutput"), /1 \/ 1 个包/);
  assert.match(await page.textContent(".range-path b"), /198\.51\.100\.40:54321.*203\.0\.113\.19:8080.*lan7/);
  assert.deepEqual(await page.locator(".range-path strong").allTextContents(), ["ACCEPT","DROP"]);
  assert(await page.evaluate(() => {
    const d = document.querySelector("#rangeDemo");
    return d.scrollWidth <= d.clientWidth && document.body.scrollWidth <= innerWidth;
  }), "custom range panel overflow at 320px");
  await click('#rangeOutput button[data-change="unknown"]');
  assert.equal(await page.locator(".range-path strong").count(), 0);
  await page.fill("#rangeSteps", "50");
  await run("DIFFERENT", 0,6,6,0);

  // Both sides agree on this forged packet. It belongs to the other cell.
  await page.evaluate(() => {
    const Native = window.Worker;
    window.Worker = function(url) {
      window.Worker = Native;
      const worker = new Native(url);
      worker.addEventListener("message", ({data}) => {
        const cell = data.report.cells.at(-1);
        cell.left.packet.sourceIp = cell.right.packet.sourceIp = "198.51.100.40";
      });
      return worker;
    };
  });
  await click("#rangeRun");
  await page.waitForFunction(() => document.querySelector("#rangeState").textContent.includes("重试"));
  await clear();

  // A late reply must not cover the freshly edited query with old evidence.
  await page.evaluate(() => {
    const send = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function() {
      Worker.prototype.postMessage = send;
      window.finishOldRange = () => this.onmessage({data:{error:"obsolete range"}});
    };
  });
  await click("#rangeRun");
  await page.fill("#rangeDport", "8080-8096");
  await page.evaluate(() => { window.finishOldRange(); delete window.finishOldRange; });
  assert.doesNotMatch(await state(), /obsolete range/);
  await click("#rangeRun");
  assert.match(await state(), /16/);
  await clear();
  await page.fill("#rangeDport", "8081");
  await run("DIFFERENT", 0,2,2,0);
  const prompt = page.waitForEvent("dialog");
  const replace = click("#rangeLoad");
  await (await prompt).dismiss();
  await replace;
  assert.equal(await page.inputValue("#rangeDport"), "8081");
  assert(await page.isVisible("#rangeOutput .range-counts"));
  await page.keyboard.press("Escape");
  assert.equal(await page.textContent("#compareResults"), original);
  assert.equal(await page.inputValue("#comparePackets"), packets);

  // Each new run must take fresh editor contents, keeping the edited port.
  await page.fill("#leftRules", narrow);
  assert.equal(await page.locator(".compare-scope").count(), 0);
  await click("#compareRange");
  await clear();
  await run("EQUIVALENT", 0,0,4,0);
  assert.doesNotMatch(await page.textContent("#rangeOutput"), /1 \/ 1 个包/);
  await page.keyboard.press("Escape");
  await page.fill("#rightRules", broad);
  await click("#compareRange");
  await run("DIFFERENT", 2,0,2,0);
  await page.keyboard.press("Escape");
  await page.fill("#rightRules", broad.replace("-j ACCEPT", "-j REJECT"));
  await click("#compareRange");
  await run("UNKNOWN", 0,0,0,4);
  assert.match(await page.textContent(".range-path"), /右版.*L3.*action/);
  assert.equal(await page.locator(".range-path strong").count(), 0);
  await click(".range-path button");
  assert.equal(await page.textContent("#rightRules + .gutter .current"),"3");
  await page.fill("#rightRules",broad.replace("8080:8082","BAD"));
  await click("#compareRange");
  await click("#rangeRun");
  await click("#rangeOutput > button");
  assert.equal(await page.textContent("#rightRules + .gutter .current"),"3");

  // The final goto falls through a chain whose name occupies two UTF-16
  // units. The terminal default policy belongs to INPUT, not to that chain.
  const old = '*filter\n:INPUT DROP\n:INPUT2 -\n-A INPUT --jump "ACCEPT" -m comment --comment "-j DROP"\n' +
    '-A INPUT -j DROP\n-A INPUT2 -j DROP\nCOMMIT';
  const next = "*filter\n:INPUT DROP\n:💡 -\n-A INPUT -g 💡\nCOMMIT";
  await page.fill("#leftRules", old);
  await page.fill("#rightRules", next);
  await click("#compareRange");
  await run("DIFFERENT", 0,4,0,0);
  assert.deepEqual(await page.locator(".range-path h3 span").allTextContents(), ["规则命中 · L4","默认策略 · L2"]);
  for (const line of [5,6]) {
    await page.evaluate(line => {
      const Native = window.Worker;
      window.Worker = function(url) {
        window.Worker = Native;
        const worker = new Native(url);
        worker.addEventListener("message", ({data}) => {
          const t = data.report.cells[0].left;
          t.stopSpan.line = t.steps[0].span.line = line;
        });
        return worker;
      };
    },line);
    await click("#rangeRun");
    await page.waitForFunction(() => document.querySelector("#rangeState").textContent.includes("重试"));
    await clear();
  }
  await page.keyboard.press("Escape");
  assert.equal(await page.inputValue("#rules"), draft);
  await click("#tryRange");
  await page.waitForSelector("#editRangeSSH");
  page.once("dialog", prompt => prompt.dismiss());
  await click("#editRangeSSH");
  assert.equal(await page.inputValue("#rightRules"), next);
  page.once("dialog", prompt => prompt.accept());
  await click("#editRangeSSH");
  await page.waitForSelector("#compareState.ready");
  assert.match(await page.inputValue("#rightRules"), /192\.0\.2\.10\/32/);
  assert.equal(await page.evaluate(() => document.querySelector("#compareRange").offsetTop ===
    document.querySelector("#compareRun").offsetTop), true);
  await click(".compare-scope button");
  await run("DIFFERENT", 0,255,1,0);
  assert.match(await page.textContent("#rangeOutput"),/全部样本中有 1 个落在本次范围内/);
  await page.keyboard.press("Escape");
  await page.fill("#rightRules", await page.inputValue("#leftRules"));
  await click("#compareRange");
  await run("EQUIVALENT", 0,0,256,0);
  await page.keyboard.press("Escape");
  await page.fill("#rightRules", await page.inputValue("#leftRules") + "\n*raw\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n");
  await click("#compareRange");
  await run("UNKNOWN", 0,0,0,256);
  assert.match(await page.textContent(".range-path"), /raw、nat/);
  await page.keyboard.press("Escape");
  console.log("PASS custom range: edited policies, port weights, budgets, rejected evidence, mobile and drafts");
}

async function checkChangeReview(page, download) {
  const click = selector => page.locator(selector).click();
  const before = "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 198.51.100.40/29 -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n";
  const after = before.replace(".40/29",".44/30");
  const result = async (status, text) => {
    await page.waitForSelector('.review-summary[data-status="' + status + '"]');
    assert.match(await page.textContent(".review-summary"), text);
  };
  const run = async (steps, status, text) => {
    await page.fill("#rangeSteps",String(steps));
    assert.equal(await page.textContent("#rangeOutput"), "");
    await click("#rangeRun");
    await result(status,text);
  };
  await click("#startExample");
  await click("#editRangeSSH");
  await page.waitForSelector("#compareState.ready");
  assert.equal(await page.textContent("#rightRules + .gutter .current"),"8");
  assert(await page.isVisible("#reviewAgain"));
  await click("#mode");
  await click("#startReview");
  for (const field of ["#leftRules","#rightRules","#comparePackets","#rangeSrc","#rangeDst","#rangeSport","#rangeDport","#rangeExpect"])
    assert.equal(await page.inputValue(field),"");
  await page.fill("#leftRules",before);
  await page.fill("#rightRules",after);
  await click("#compareRange");
  for (const [key,value] of Object.entries({Src:"198.51.100.40/29",Dst:"192.0.2.8",Sport:"42000",Dport:"8443"}))
    await page.fill("#range"+key,value);
  await page.selectOption("#rangeExpect","ACCEPT");
  await run(1,"UNKNOWN",/新版暂无法确认.*已判 0 \/ 8.*未知 8/);
  assert.match(await page.textContent(".review-unknown"), /不能当作放行或丢弃.*增加步数/);
  await run(3,"VIOLATED",/至少有 4 个来源不符合.*未知 4.*旧版暂无法确认/);
  await click(".range-counts button");
  assert.equal(await page.evaluate(() => document.activeElement.id), "rangeSteps");
  assert.match(await page.textContent(".review-witness"),/\.40–198\.51\.100\.43.*ACCEPT.*L3.*DROP.*L2/);
  await page.selectOption("#rangeExpect","DROP");
  assert.equal(await page.textContent("#rangeOutput"),"");
  await run(5,"VIOLATED",/新版有 4 个来源不符合.*旧版有 8 个来源不符合/);
  // First difference is a loss. First DROP violation is in the other cell.
  assert.match(await page.textContent(".range-custom [aria-pressed=true]"),/\.44–198\.51\.100\.47.*动作未变/);
  await page.selectOption("#rangeExpect","PRESERVE");
  await run(5,"VIOLATED",/新版有 4 个来源不符合.*保持不变/);
  await page.selectOption("#rangeExpect","ACCEPT");
  for (const field of ["status","violations","first","unknown","expect"]) {
    await page.evaluate(field => {
      const Native = window.Worker;
      window.Worker = function(url) {
        window.Worker = Native;
        const worker = new Native(url);
        worker.addEventListener("message", ({data:{review}}) => {
          if (field === "expect") review.expect = "DROP";
          else if (field === "unknown") review.unknown++;
          else if (field === "status") review.right.status = "MET";
          else if (field === "first") review.right.first = 1;
          else review.left.violations++;
        });
        return worker;
      };
    },field);
    await click("#rangeRun");
    await page.waitForFunction(() => document.querySelector("#rangeState").textContent.includes("重试"));
    assert.equal(await page.textContent("#rangeOutput"),"",field);
  }
  await run(5,"VIOLATED",/旧版全部符合/);
  await click(".review-files summary");
  await page.evaluate(() => {
    const save = window.download;
    window.download = () => {
      window.download = save;
      return Promise.reject(new Error("SECRET_INTERNAL_STACK"));
    };
  });
  await click(".review-files button:first-child");
  assert.match(await page.textContent(".review-files [role=status]"),/^before\.v4 下载失败/);
  const file = n => download(".review-files button:nth-child("+n+")");
  assert.equal(await file(1),before);
  assert.equal(await file(2),after);
  assert.deepEqual(JSON.parse(await file(3)),{src:"198.51.100.40/29",dst:"192.0.2.8",proto:"tcp",
    sport:42000,dport:[8443,8443],maxTotalSteps:5});
  const report = JSON.parse(await file(4));
  assert.equal(report.verdict,"DIFFERENT");
  assert.equal(report.budget.stepsUsed,5);
  assert(!Object.hasOwn(report,"review"));
  await click('.range-path button[aria-label^="新版第 3 行"]');
  assert.equal(await page.textContent("#rightRules + .gutter .current"),"3");
  await page.fill("#rightRules",before);
  assert.equal(await page.textContent("#rangeOutput"),"");
  await click("#reviewAgain button");
  await result("MET",/新版全部符合.*已判 8 \/ 8/);
  await page.keyboard.press("Escape");
  await page.fill("#leftRules",after);
  await page.fill("#rightRules",after);
  await click("#reviewAgain button");
  // 6 steps are needed to finish both equal versions.
  await result("VIOLATED",/未知 4/);
  await run(6,"VIOLATED",/新版有 4 个来源不符合.*旧版有 4 个来源不符合/);
  assert.match(await page.textContent("#rangeState"),/EQUIVALENT/);
  await page.keyboard.press("Escape");
  page.once("dialog", prompt => prompt.dismiss());
  await click("#compareBlank");
  assert.equal(await page.inputValue("#rightRules"),after);
  page.once("dialog", prompt => prompt.accept());
  await click("#compareBlank");
  assert.equal(await page.inputValue("#rightRules"),"");
  assert.equal(await page.inputValue("#rangeExpect"),"");
  assert(await page.isHidden("#reviewAgain"));
  await click("#compareDemo");
  await page.waitForSelector("#compareState.ready");
  await click("#queries summary");
  await page.fill("#comparePackets","[]");
  assert.equal(await page.textContent("#compareSourceName"),"内置示例");
  await page.fill("#leftRules",before);
  assert.equal(await page.textContent("#compareSourceName"),"新版仍为示例");
  await page.fill("#rightRules",after);
  await click("#mode");
  await click("#startReview");
  assert.equal(await page.inputValue("#rightRules"),after);
  assert.equal(await page.inputValue("#comparePackets"),"[]");
  assert(!(await download("#saveApp")).includes("198.51.100.44/30"));
  // Even an escaped Unicode line separator must not turn a quoted comment
  // into a real rule action during display validation.
  for (const separator of ["\u2028","\u2029"]) {
    const policy = '*filter\n:INPUT DROP [0:0]\n-A INPUT -m comment --comment "before\\' +
      separator + ' -j DROP" -j ACCEPT\nCOMMIT\n';
    for (const side of ["left","right"]) await page.fill("#"+side+"Rules",policy);
    await click("#compareRange");
    for (const [key,value] of Object.entries({Src:"192.0.2.1",Dst:"192.0.2.8",Sport:"42000",Dport:"443"}))
      await page.fill("#range"+key,value);
    await page.selectOption("#rangeExpect","ACCEPT");
    await run(5,"MET",/已判 1 \/ 1/);
    await page.keyboard.press("Escape");
  }
  console.log("PASS change review: 1/3/5 steps, three goals, rejected summaries, offline files, locate, repair and reset");
}

async function checkComparison(page, download) {
  const click = selector => page.locator(selector).click();
  const text = selector => page.locator(selector).textContent();
  const ready = () => page.waitForSelector("#compareState.ready");
  const run = async () => { await click("#compareRun"); await ready(); };
  const copy = async format => {
    await page.evaluate(() => { delete window.copiedReport; });
    if (format === "json") await click("#compareCopy");
    else {
      await click("#compareFormats");
      await click('#compareExports button[value="sarif"]:not([data-save])');
    }
    await page.waitForFunction(() => typeof window.copiedReport === "string");
    return page.evaluate(() => JSON.parse(window.copiedReport));
  };
  const respondOnce = data => page.evaluate(reply => {
    const send = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function() {
      Worker.prototype.postMessage = send;
      setTimeout(() => this.onmessage({data:reply}), 0);
    };
  }, data);
  const single = await copyReport(page, "json");
  await click("#mode");
  for (const field of ["#leftRules","#rightRules","#comparePackets"]) assert.equal(await page.inputValue(field),"");
  assert.equal(await text("#compareResults"),"");
  await click("#compareDemo");
  await ready();
  const demo = await copy("json");
  assert.deepEqual(demo.summary, {verdictChanged:2,pathChanged:1,same:1,undecided:0});
  assert.match(await text(".compare-diagnostics button"), /左版静态诊断 3/);
  assert.deepEqual(await page.locator(".compare-totals b").allTextContents(), ["2","1","1","0"]);
  assert.equal(await page.locator(".compare-packets button").count(), 4);
  await click(".compare-packets button:nth-child(4)");
  assert.match(await text('[data-side="left"] .compare-difference'), /命中 ACCEPT.*L6/);
  assert.match(await text('[data-side="right"] .compare-difference'), /跳过 ACCEPT.*L6/);
  assert.match(await text('[data-side="right"] .compare-stop'), /L8/);
  await click('[data-side="right"] .compare-stop');
  assert.equal(await text("#rightRules + .gutter .current"), "8");
  assert.equal(await text("#leftRules + .gutter .current"), "6");
  await click('[data-side="right"] .compare-difference');
  assert.equal(await text("#rightRules + .gutter .current"), "6");
  await click(".compare-controls button:last-child");
  assert.equal(await text("#rightRules + .gutter .current"), "7");
  const previous = await text("#compareResults");
  const sarif = await copy("sarif");
  await click("#compareFormats");
  assert.deepEqual(JSON.parse(await download('#compareExports [value="json"]')), demo);

  // Corrupted evidence, including for packets not currently selected, must
  // leave the last successful pair and its selected step intact.
  const tables = ["left","right"].map(side => ({side, name:"filter", index:0, line:2}));
  for (const corrupt of [
    r => { delete r.packets[3].right.outcome.verdict; },
    r => { r.packets[1].right.steps = []; },
    r => { r.packets[1].left.packet.destinationPort = r.packets[1].right.packet.destinationPort = 321; },
    r => {
      r.packets[1].classification = "verdictChanged";
      r.summary.same--;
      r.summary.verdictChanged++;
    },
    r => { r.packets[0].firstDifference = null; },
    "render", "table"
  ]) {
    if (typeof corrupt === "function") {
      const malformed = structuredClone(demo);
      corrupt(malformed);
      await respondOnce({report:malformed, tables});
    } else if (corrupt === "render") await page.evaluate(() => {
      const draw = window.comparePath;
      window.comparePath = (pair, side, seek) => {
        const panel = draw(pair, side, seek);
        if (side === "right") {
          window.comparePath = draw;
          throw new Error("SECRET_INTERNAL_STACK");
        }
        return panel;
      };
    });
    else await page.evaluate(() => {
      const table = document.querySelector("#rightTable"), replace = table.replaceChildren;
      table.replaceChildren = () => {
        table.replaceChildren = replace;
        throw new Error("SECRET_INTERNAL_STACK");
      };
    });
    await click("#compareRun");
    await page.waitForSelector("#compareState.failed");
    assert(await page.isEnabled("#compareRun"));
    assert.doesNotMatch(await text("#toast"), /SECRET_INTERNAL_STACK/);
    assert.equal(await text("#compareResults"), previous);
    assert.equal(await text("#leftRules + .gutter .current"), "6");
    assert.equal(await text("#rightRules + .gutter .current"), "7");
    assert.deepEqual(await copy("json"), demo);
  }
  await run();
  for (const corrupt of [
    r => { r.properties.packetIndex = 1; },
    r => { delete r.codeFlows; },
    r => { r.codeFlows[0].threadFlows[0].locations.pop(); },
    r => { r.codeFlows[0].threadFlows[0].locations[0].location.physicalLocation.artifactLocation.uri = "left.v4"; },
    r => { r.codeFlows[0].threadFlows[0].locations[0].properties.event.kind = "matched"; },
    (_r, data) => { data.runs[0].results = data.runs[0].results.filter(f => f.ruleId === "TRACE001"); }
  ]) {
    const badSarif = structuredClone(sarif);
    corrupt(badSarif.runs[1].results.find(r => r.ruleId === "TRACE001"), badSarif);
    await respondOnce({report:badSarif,tables});
    await page.evaluate(() => { delete window.copiedReport; });
    await click("#compareFormats");
    await click('#compareExports [value="sarif"]:not([data-save])');
    await page.waitForSelector("#toast:not([hidden])");
    assert.match(await text("#toast"), /^导出失败/);
    assert.equal(await page.evaluate(() => window.copiedReport), undefined);
  }
  await page.evaluate(() => {
    const save = window.download;
    window.download = () => {
      window.download = save;
      return Promise.reject(new Error("SECRET_INTERNAL_STACK"));
    };
  });
  await click("#compareFormats");
  await click('#compareExports [value="sarif"][data-save]');
  await page.waitForSelector("#toast:not([hidden])");
  assert.match(await text("#toast"), /^导出失败：无法保存/);
  assert.deepEqual(await copy("sarif"), sarif);
  assert.equal(await page.evaluate(() => window.copiedReport.includes("\n")), false);
  await click("#compareFormats");
  assert.equal((await download('#compareExports [value="json"]')).includes("\n"), false);

  // Editing the right policy invalidates *both* paths. A late worker cannot
  // republish the earlier report after the new input has succeeded.
  await page.evaluate(data => {
    const send = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function() {
      Worker.prototype.postMessage = send;
      window.oldBatch = () => this.onmessage({data});
    };
  }, {report:demo,tables});
  await click("#compareRun");
  await page.fill("#rightRules", "# comment\n" + await page.inputValue("#leftRules"));
  assert(await page.isDisabled("#compareCopy"));
  assert.equal(await text("#compareResults"), "");
  await run();
  await page.evaluate(() => { window.oldBatch(); delete window.oldBatch; });
  assert.equal((await copy("json")).summary.same, 4);
  assert.deepEqual(await page.locator(".compare-totals b").allTextContents(), ["0","0","4","0"]);
  const lines = () => page.locator("#comparison .gutter .current").allTextContents();
  const bothRules = async (a,b) => {
    await page.fill("#leftRules",a);
    await page.fill("#rightRules",b);
    await run();
  };
  const countThenDrop = ":INPUT DROP\n-A INPUT -j LOG\n-A INPUT -j DROP";
  await bothRules(countThenDrop, "# moved\n" + countThenDrop);
  assert.deepEqual(await lines(), ["2","3"]);
  await click(".compare-packets button:nth-child(2)");
  assert.equal(await text(".compare-controls span"), "1 / 2");
  assert.deepEqual(await lines(), ["2","3"]);
  await click(".compare-controls button:last-child");
  assert.deepEqual(await lines(), ["3","4"]);

  // Only the default differs. The stop is anchored to the declaration,
  // not to the last common RETURN step.
  const policy = "*filter\n:INPUT DROP\n-A INPUT -j LOG\n-A INPUT -j RETURN\nCOMMIT";
  await bothRules(policy,policy.replace("DROP","ACCEPT"));
  assert.deepEqual(await lines(), ["2","2"]);
  for (const side of ["right","left"]) {
    await click(".compare-controls button:first-of-type");
    assert.deepEqual(await lines(), ["4","4"]);
    await click('[data-side="' + side + '"] .compare-difference');
    assert.deepEqual(await lines(), ["2","2"]);
    assert.equal(await page.locator(".compare-steps [aria-current]").count(), 0);
  }

  const missing = "*filter\n:INPUT DROP\n-A INPUT -j A\nCOMMIT";
  const reached = missing.replace("COMMIT",":A -\n-A A -j ACCEPT\nCOMMIT");
  await bothRules(missing,reached);
  assert.deepEqual(await lines(), ["3","5"]);
  assert.equal(await page.locator('[data-side="left"] [aria-current]').count(), 0);
  await click('[data-side="left"] .compare-difference');
  assert.deepEqual(await lines(), ["3","5"]);
  await click("#queries summary");
  const packets = await page.inputValue("#comparePackets");
  await page.fill("#comparePackets", packets.replace('"dport":6379','"dport":22,"dport":6379'));
  assert(await page.isDisabled("#compareCopy"));
  await click("#compareRun");
  await page.waitForSelector("#compareState.failed");
  assert(await page.isEnabled("#compareRun"));
  await page.selectOption("#compareFamily","ipv6");
  const addresses = {src:"::ffff:192.0.2.10", dst:"2001:0DB8:0:0::1"};
  const probes = ["IPv6-ICMP","GRE","47","58","6","17"].map(proto => ({
    ...addresses, proto, ...(["6","17"].includes(proto) ? {sport:0,dport:65535} : {})
  }));
  await page.fill("#comparePackets", "\ufeff" + JSON.stringify(probes));
  await bothRules(":INPUT DROP",":INPUT ACCEPT");
  assert.equal((await copy("json")).summary.verdictChanged, probes.length);
  assert.equal((await copy("sarif")).runs[1].properties.sourceUri, "right.v6");
  await page.selectOption("#compareFamily","ipv4");
  await page.fill("#comparePackets", JSON.stringify([JSON.parse(packets)[0]]));
  await click("#queries summary");
  const accept = "*filter\n:INPUT ACCEPT\nCOMMIT\n";
  // Errors in an unselected table still matter when every tested path is identical.
  const badRaw = "*raw\n:PREROUTING ACCEPT\n-A PREROUTING -p tcp --dport BAD -j DROP\nCOMMIT\n";
  await bothRules(badRaw + accept, accept);
  assert.equal((await copy("json")).summary.same, 1);
  assert.match(await text("#compareState"), /解析错误/);
  assert.equal(await page.locator(".compare-scope button").count(), 0);
  const notice = page.locator(".compare-diagnostics button").filter({hasText:"解析错误"});
  assert.deepEqual(await notice.allTextContents(), ["左版解析错误 1 · PARSE006 · L3"]);
  await notice.click();
  assert.deepEqual(await lines(), ["3","2"]);
  const diagnostic = (await copy("sarif")).runs[0].results.find(r => r.ruleId === "PARSE006");
  assert.equal(diagnostic.locations[0].physicalLocation.region.startLine, 3);
  await bothRules(accept, badRaw + accept);
  assert.deepEqual(await notice.allTextContents(), ["右版解析错误 1 · PARSE006 · L3"]);
  await page.setViewportSize({width:320,height:640});
  assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth));
  await notice.click();
  assert.deepEqual(await lines(), ["2","3"]);
  await page.setViewportSize({width:1280,height:820});
  await bothRules(accept, accept);
  assert.equal(await text("#compareState"), "对比完成");
  assert.equal(await notice.count(), 0);
  assert.deepEqual(await page.locator(".compare-diagnostics button").allTextContents(),
    ["左版静态诊断 1 · FW007 · L2","右版静态诊断 1 · FW007 · L2"]);
  await bothRules(":INPUT DROP", ":INPUT DROP");
  assert.equal(await page.locator(".compare-diagnostics").count(), 0);
  await page.fill("#leftRules", accept + "# left\n" + accept);
  await page.fill("#rightRules", "*nat\n:OUTPUT ACCEPT\nCOMMIT\n" + accept + "# right\n" + accept);
  await run();
  await page.selectOption("#leftTable", "1");
  assert(await page.isDisabled("#compareCopy"));
  await page.selectOption("#rightTable", "2");
  await run();
  const duplicate = await copy("json"), exported = await copy("sarif");
  assert.equal(duplicate.summary.undecided, 1);
  for (const [i, side, line] of [[0,"left",5],[1,"right",8]]) {
    assert.equal(duplicate[side].sourceUri, side + ".v4");
    assert.equal(duplicate[side].tableIndex, i+1);
    assert.equal(duplicate.packets[0][side].stopSpan.line, line);
    assert.equal(duplicate.packets[0][side].steps.length, 0);
    const r = exported.runs[i].results.find(r => r.ruleId === "TRACE001");
    assert.equal(r.properties.side, side);
    assert.equal(r.properties.tableIndex, i+1);
    assert.equal(r.locations[0].physicalLocation.region.startLine, line);
    await click('[data-side="' + side + '"] .compare-stop');
    assert.equal(await text("#" + side + "Rules + .gutter .current"), String(line));
  }
  // A missing table has no line to select. A timeout must still let the
  // user retry an unchanged comparison, without losing either stop reason.
  await page.fill("#leftRules", "*nat\n:OUTPUT ACCEPT\nCOMMIT");
  await run();
  const absent = await copy("json");
  assert.equal(absent.packets[0].left.outcome.kind, "missingTable");
  assert.equal(absent.packets[0].left.stopSpan, null);
  assert.equal(await page.locator('[data-side="left"] button.compare-stop').count(), 0);
  assert.equal((await copy("sarif")).runs[0].properties.tableIndex, null);
  await page.evaluate(() => {
    const timer = window.setTimeout, send = Worker.prototype.postMessage;
    window.setTimeout = (f, ms, ...args) => {
      if (ms !== 10000) return timer(f, ms, ...args);
      window.setTimeout = timer;
      return timer(f, 0, ...args);
    };
    Worker.prototype.postMessage = function() { Worker.prototype.postMessage = send; };
  });
  await click("#compareRun");
  await page.waitForSelector("#compareState.failed");
  assert.match(await text("#toast"), /计算超时/);
  assert.deepEqual(await copy("json"), absent);
  await run();
  const prefix = "*filter\n:INPUT DROP\n" + "-A INPUT -j LOG\n".repeat(55);
  await page.fill("#leftRules", prefix + "-A INPUT -j DROP\nCOMMIT");
  await page.fill("#rightRules", prefix + "-A INPUT -j REJECT\nCOMMIT");
  await run();
  assert.equal(await text(".compare-controls span"), "56 / 56");
  assert.equal(await page.locator(".compare-steps button").count() <= 50, true);
  await page.setViewportSize({width:320,height:640});
  assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth));
  await page.waitForFunction(() => [...document.querySelectorAll(".compare-steps")].every(list => {
    const rect = list.getBoundingClientRect(), step = list.querySelector("[aria-current]").getBoundingClientRect();
    return step.left >= rect.left - 1 && step.right <= rect.right + 1;
  }));
  await page.setViewportSize({width:1280,height:820});
  await click("#mode");
  assert.equal(await copyReport(page,"json"), single);
  console.log("PASS M8a comparison: paired paths, first difference, selected tables, exports, retries, cancellation and mobile");
}

async function test() {
  const browser = await chromium.launch({executablePath:process.env.CHROME_PATH, headless:true});
  const folder = path.resolve(__dirname, "../_build");
  const workbench = process.argv[2] ? path.resolve(process.argv[2]) : path.join(folder,"web","index.html");
  try {
    const context = await browser.newContext({
      offline:true, viewport:{width:1280,height:820}
    });
    const page = await context.newPage();
    // Exercise the real copy buttons without changing the host clipboard.
    await page.addInitScript(() => Object.defineProperty(navigator,"clipboard",{
      value:{writeText:async value => { window.copiedReport = value; }}
    }));
    const errors = [], requests = [];
    page.setDefaultTimeout(6000);
    page.on("pageerror", e => errors.push(e.message.slice(0,250)));
    page.on("console", m => { if (m.type() === "error") errors.push(m.text().slice(0,250)); });
    context.on("request", req => {
      if (!/^(file:|blob:|data:)/.test(req.url())) requests.push(req.url());
    });
    const open = async file => {
      await page.goto(pathToFileURL(file).href);
      await page.waitForSelector("#verdict[data-result=ACCEPT]:not(:empty)");
      assert.equal(await page.locator(".finding").count(),3);
      assert.equal(await page.locator("#graph .node").count(),5);
      assert.equal(await page.locator("#steps button").count(),5);
    };
    const ready = () => page.waitForSelector("#state.ready");
    const text = sel => page.locator(sel).textContent();
    const click = sel => page.locator(sel).click();
    const example = async (title, verdict) => {
      await click("#examples");
      await page.locator("#samples button").filter({hasText:title}).click();
      await ready();
      assert.equal(await text("#verdict"),verdict,title);
    };
    const download = async selector => {
      const future = page.waitForEvent("download");
      await click(selector);
      const file = await future;
      return fs.readFile(await file.path(),"utf8");
    };
    await open(workbench);
    await click(".finding:first-child .goto");
    assert.equal(await text("#gutter .current"), "16");
    assert.match(await text("#paint .current"),/DROP/);
    await click("#expand");
    await click("#zoom .node[data-chain=ADMIN]");
    assert.equal(await text("#gutter .current"),"6");
    await click("#back");
    assert.equal(await text(".node.active text"),"PUBLIC");
    await click("#next");
    assert.equal(await text(".node.active text"),"ADMIN");
    await click("#play");
    await page.waitForSelector("#play[aria-label=暂停]");
    await click("#play");
    for (const [port, result, line] of [["443","ACCEPT","12"],["80","DROP","2"],["22","ACCEPT","15"]]) {
      await page.fill("#dport",port);
      await click("#trace");
      await ready();
      assert.equal(await text("#verdict"),result);
      assert.equal(await text("#steps .current small"),"L" + line);
      assert.equal(await page.locator(".finding").count(),3);
    }
    await click("#copy");
    const json = JSON.parse(await page.evaluate(() => window.copiedReport));
    assert.equal(json.traces[0].outcome.verdict,"ACCEPT");
    assert.equal(json.diagnostics.length,3);
    await click("#formats");
    await click("[data-format=sarif]:not([data-save])");
    await ready();
    const copied = JSON.parse(await page.evaluate(() => window.copiedReport));
    await click("#formats");
    const sarif = JSON.parse(await download("[data-format=sarif][data-save]"));
    assert.deepEqual(copied,sarif);
    assert.equal(sarif.version,"2.1.0");
    assert(sarif.runs[0].results.some(r=>r.ruleId==="TRACE001"));
    await example("前导零","未裁决");
    assert.match(await text("#findings"),/PARSE005/);
    await example("循环","未裁决");
    assert.equal(await page.locator(".node.cycle").count(),2);
    assert.equal(await page.locator(".node.orphan").count(),1);
    await example("MySQL","ACCEPT");
    assert.match(await text("#findings"),/3306/);
    await example("IPv6","ACCEPT");
    assert.equal(await page.locator("#ipv6").getAttribute("aria-pressed"),"true");
    await example("IPv4 管理","DROP");
    await example("UFW","DROP");
    await page.fill("#dport","443");
    assert.equal(await text("#verdict"),"");
    await click("#trace");
    await ready();
    assert.equal(await text("#verdict"),"ACCEPT");
    await example("跨桥","DROP");
    await example("状态未知","未裁决");
    assert.match(await text("#reason"),/未建模/);
    assert.match(await text("#ifaceSummary"),/br-app/);
    await example("Redis","ACCEPT");
    const redis = await page.inputValue("#rules");
    await page.fill("#rules",redis.replace("-m multiport --dports 22,443,6379","--dport 443"));
    await click("#trace");
    await page.waitForSelector("#verdict[data-result=DROP]");
    assert.equal(await text("#steps .current small"),"L7");
    assert.equal(await page.locator(".finding").count(),0);

    await page.fill("#rules",":INPUT DROP\n-A INPUT -p 47 -j ACCEPT");
    await page.selectOption("#proto","GRE");
    assert(await page.isDisabled("#sport"));
    assert(await page.isDisabled("#dport"));
    await click("#trace");
    await page.waitForSelector("#verdict[data-result=ACCEPT]");
    assert.equal(await text("#steps .current small"),"L2");
    await page.selectOption("#proto","TCP");
    assert(await page.isEnabled("#sport"));
    assert(await page.isEnabled("#dport"));

    // New rules invalidate both report buttons and the old trace immediately.
    const input = "*filter\n:INPUT DROP [0:0]\n# local-only-月 <b>text</b>\n-A INPUT -p tcp --dport 80 -j ACCEPT\nCOMMIT";
    await page.fill("#rules",input);
    assert(await page.isDisabled("#copy"));
    assert(await page.isDisabled("#chain"));
    assert.equal(await page.locator("#paint b").count(),0);
    await page.press("#rules","Control+Enter");
    await ready();
    for (const invalid of ["65536","123456","0123","-1"]) {
      await page.fill("#dport",invalid);
      await click("#trace");
      assert.match(await text("#toast"),/65535/);
      assert.equal(await text("#verdict"),"");
    }
    await page.fill("#dport","80");
    await click("#trace");
    await ready();
    assert.equal(await text("#verdict"),"ACCEPT");
    assert.equal(await download("#saveRules"),input);
    const saved = await download("#saveApp");
    assert(!saved.includes("local-only-月"));
    const portable = path.join(folder,"saved-workbench.html");
    await fs.writeFile(portable,saved);
    await open(portable);

    const rules = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n*nat\n:OUTPUT ACCEPT [0:0]\nCOMMIT";
    await page.setInputFiles("#file",{name:"tables.v4", mimeType:"text/plain", buffer:Buffer.from(rules)});
    await page.locator("#table option[value=nat]").waitFor({state:"attached"});
    await page.selectOption("#table","nat");
    assert.equal(await page.inputValue("#chain"),"OUTPUT");
    await click("#trace");
    await ready();
    assert.equal(await text("#verdict"),"ACCEPT");
    await page.setViewportSize({width:375,height:810});
    await example("SSH","ACCEPT");
    assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth));
    await checkInteractions(page);
    await checkFw008Grouping(page, download);
    await open(workbench);
    await checkReportRecovery(page);
    await checkComparison(page, download);
    await page.goto(pathToFileURL(portable).href + "#demo");
    await checkDemo(page);
    await page.goto(pathToFileURL(workbench).href + "#range");
    await checkRange(page);
    await checkCustomRange(page);
    await page.setViewportSize({width:1280,height:820});
    await open(workbench);
    await checkChangeReview(page, download);
    assert.deepEqual(errors,[]);
    assert.deepEqual(requests,[]);
    console.log("PASS offline Chromium: 10 scenarios, navigation, trace playback, exports, portable copy, mobile, no network requests");

    // Serve only the built page, under a project subpath like GitHub Pages.
    const html = await fs.readFile(workbench);
    const site = createServer((req,res) => {
      if (req.method !== "GET" || req.url !== "/Moon-Fwcheck/") return res.writeHead(404).end();
      res.writeHead(200,{"Content-Type":"text/html; charset=utf-8"}).end(html);
    });
    site.listen(0,"127.0.0.1");
    await once(site,"listening");
    try {
      const url = "http://127.0.0.1:" + site.address().port + "/Moon-Fwcheck/";
      await context.route(/^https?:/, route => route.request().url() === url ? route.continue() : route.abort());
      await context.setOffline(false);
      await page.goto(url + "#demo");
      await context.setOffline(true);
      await page.waitForSelector(".demo-hint");
      await click("#mode");
      await ready();
      await example("UFW","DROP");
      await example("跨桥","DROP");
      assert.deepEqual(requests,[url]);
      assert.deepEqual(errors,[]);
      console.log("PASS static project subpath: one HTML GET, subsequent analysis offline");
    } finally {
      site.close();
    }
  } finally {
    await browser.close();
  }
}
test().catch(error => { console.error(error); process.exitCode=1; });
