// Optional browser acceptance test. The distributed HTML has no npm dependencies.
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs/promises");
const { pathToFileURL } = require("node:url");
const { createServer } = require("node:http");
const { once } = require("node:events");
const { chromium } = require("playwright");

async function test() {
  const browser = await chromium.launch({executablePath:process.env.CHROME_PATH, headless:true});
  const folder = path.resolve(__dirname, "../_build");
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
    await open(path.join(folder,"web","index.html"));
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
    assert.deepEqual(errors,[]);
    assert.deepEqual(requests,[]);
    console.log("PASS offline Chromium: 10 scenarios, navigation, trace playback, exports, portable copy, mobile, no network requests");

    // Serve only the built page, under a project subpath like GitHub Pages.
    const html = await fs.readFile(path.join(folder,"web","index.html"));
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
