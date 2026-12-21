import { prepare, measure, countNodes, measureWithBudget, measureReport } from "./probe.mjs";
import assert from "node:assert/strict";
import fs from "node:fs";
import { performance } from "node:perf_hooks";

const isCurrent = process.argv.includes("--current");
const label = isCurrent ? "current" : "baseline";

function genMixedDportSport(n) {
  const rules = ["*filter", ":INPUT DROP [0:0]"];
  for (let i = 0; i < n; i++) {
    if (i % 2 === 0) {
      rules.push(`-A INPUT -p tcp --dport ${10000 + i} -j ACCEPT`);
    } else {
      const s = 1000 + 2 * i;
      rules.push(`-A INPUT -p tcp --sport ${s}:${s + 1} --dport 443 -j ACCEPT`);
    }
  }
  return rules.join("\n") + "\nCOMMIT\n";
}

function genWideSportSameDst(n) {
  const rules = ["*filter", ":INPUT DROP [0:0]"];
  for (let i = 0; i < n; i++) {
    const sport = i % 2 === 0 ? "1:32766" : "32769:65534";
    rules.push(`-A INPUT -s 192.0.2.0/24 -d 198.51.100.20/32 -p tcp --sport ${sport} --dport 443 -j ACCEPT`);
  }
  return rules.join("\n") + "\nCOMMIT\n";
}

function genAlternatingPrefixDst(n) {
  const rules = ["*filter", ":INPUT DROP [0:0]"];
  for (let i = 0; i < n; i++) {
    const src = i % 2 === 0 ? "192.0.2.0/24" : "198.18.0.0/24";
    const dst = `10.1.${Math.floor(i / 256)}.${i % 256}/32`;
    rules.push(`-A INPUT -s ${src} -d ${dst} -p tcp --dport 443 -j ACCEPT`);
  }
  return rules.join("\n") + "\nCOMMIT\n";
}

function genWideOverlapCap(n) {
  const rules = ["*filter", ":INPUT DROP [0:0]"];
  for (let i = 0; i < n; i++) {
    const start = 1000 + i;
    const end = start + 2000;
    const verdict = i % 2 === 0 ? "ACCEPT" : "DROP";
    rules.push(`-A INPUT -s 192.0.2.0/24 -p tcp --sport ${start}:${end} --dport 443 -j ${verdict}`);
  }
  return rules.join("\n") + "\nCOMMIT\n";
}

function genBudgetReplay(n) {
  // Exact switched-replay trigger modeled after check_flow.py: OUTPUT switches
  // to the sport axis while INPUT exhausts a small flow budget without emitting
  // an entry-level budget notice, forcing adaptive=false replay over OUTPUT.
  const rules = [
    "*filter",
    ":INPUT DROP [0:0]",
    ":OUTPUT DROP [0:0]",
    ":A - [0:0]",
    "-A INPUT -s 0.0.0.0/1 -j ACCEPT",
    "-A INPUT -s 192.0.2.0/24 -j A",
    "-A INPUT -p tcp --dport 443 -j DROP",
  ];
  for (let i = 0; i < 12; i++) rules.push("-A A -j LOG");
  for (let i = 0; i < n; i++) {
    const s = 1000 + 2 * i;
    const verdict = i % 2 ? "DROP" : "ACCEPT";
    rules.push(`-A OUTPUT -p tcp --sport ${s}:${s + 1} --dport 443 -j ${verdict}`);
  }
  return rules.join("\n") + "\nCOMMIT\n";
}

const cases = [
  { kind: "mixed-dport-sport", sizes: [1000, 5000], gen: genMixedDportSport, budget: null },
  { kind: "wide-sport-same-dst", sizes: [1000, 5000], gen: genWideSportSameDst, budget: null },
  { kind: "alternating-prefix-dst", sizes: [1000, 5000], gen: genAlternatingPrefixDst, budget: null },
  { kind: "wide-overlap-cap", sizes: [200, 500], gen: genWideOverlapCap, budget: null },
  { kind: "budget-replay", sizes: [1000, 5000], gen: genBudgetReplay, budget: "minus-one" },
];

fs.writeFileSync("degradation.jsonl", "");
for (const c of cases) {
  for (const n of c.sizes) {
    const rules = c.gen(n);
    const prepared = prepare(rules, false);
    assert.ok(prepared > 0, `${c.kind}/${n} failed to prepare: ${prepared}`);
    const nodes = countNodes();
    const limit = c.budget === "minus-one"
      ? Number(measureWithBudget(1000000).split(",")[4]) - 1
      : c.budget;
    const runOnce = () => limit === null ? measure() : measureWithBudget(limit);
    // Warm up once
    const ref = runOnce();
    const times = [];
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now();
      const got = runOnce();
      times.push(+(performance.now() - t0).toFixed(3));
      assert.equal(got, ref);
    }
    const median = [...times].sort((a, b) => a - b)[1];
    const [findings, visits, cover, overlap, steps] = ref.split(",").map(Number);
    const [portNodes, trieNodes] = /^[1-9]\d*,[1-9]\d*$/.test(nodes)
      ? nodes.split(",").map(Number)
      : [null, null];
    const report = measureReport(limit === null ? -1 : limit);
    if (c.kind === "budget-replay") {
      assert.match(report, /candidate_visits=/, "budget-replay must trigger counter notice");
    }
    const row = {
      version: label,
      kind: c.kind,
      n,
      budget: limit,
      median,
      times,
      portNodes,
      trieNodes,
      findings,
      visits,
      cover,
      overlap,
      steps,
      reportDigest: report,
    };
    console.log(c.kind, n, median, "ms", `nodes=${portNodes}/${trieNodes}`, `visits=${visits}`, `cover=${cover}`, `overlap=${overlap}`, `findings=${findings}`, `steps=${steps}`);
    fs.appendFileSync("degradation.jsonl", JSON.stringify(row) + "\n");
  }
}
