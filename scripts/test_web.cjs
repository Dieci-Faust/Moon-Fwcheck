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

  // A delayed read must not replace a newer import, example or manual edit.
  const file = (name, rules) => page.setInputFiles("#file", {
    name, mimeType:"text/plain", buffer:Buffer.from(rules)
  });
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
      await page.goto(url);
      await ready();
      await context.setOffline(true);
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
