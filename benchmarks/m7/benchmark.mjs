import { prepare, measure, countNodes } from "./probe.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { performance } from "node:perf_hooks";

const baseline = !process.argv.includes("--current");
const kinds = ["dport", "any-src", "src-v6", "sport", "fixed-src", "sport-mix", "wide-src"];

function generate(kind, n) {
  const rules = ["*filter", ":INPUT DROP [0:0]"];
  for (let i = 0; i < n; i++) {
    const addr = `10.1.${Math.floor(i / 256)}.${i % 256}/32`;
    let ip = "";
    let sport = "";
    if (kind === "wide-src") {
      // The original IP trie already separates every pair. Indexing these
      // ranges on the source port would copy each prefix into 28 buckets.
      ip = ` -s ${addr}`;
      sport = i % 2 ? " --sport 1:32766" : " --sport 32769:65534";
    } else if (kind === "fixed-src") {
      ip = ` -s 192.0.2.0/24 -d ${addr}`;
    } else if (kind === "any-src") {
      ip = ` -d ${addr}`;
    } else if (kind === "src-v6") {
      ip = ` -s 2001:db8::${(i + 1).toString(16)}/128`;
    } else if (kind.startsWith("sport")) {
      sport = ` --sport ${1000 + 2 * i}:${1001 + 2 * i}`;
    }
    const dport = kind === "dport" ? 10000 + i : 443;
    const verdict = kind === "sport-mix" && i % 2 ? "DROP" : "ACCEPT";
    rules.push(`-A INPUT${ip} -p tcp${sport} --dport ${dport} -j ${verdict}`);
  }
  return rules.join("\n") + "\nCOMMIT\n";
}

function validate(kind, n, result) {
  const [findings, visits, cover, overlap, steps] = result.split(",").map(Number);
  const crowded = kind.startsWith("sport") || kind === "fixed-src";
  assert.equal(findings, 0);
  assert.equal(steps, 16 * n);
  assert.equal(visits, baseline && crowded ? n * (n - 1) / 2 : 0);
  assert.equal(cover, baseline && kind === "fixed-src" ? n * (n - 1) / 2 : 0);
  assert.equal(overlap, baseline && kind === "sport-mix" ? n * n / 4 : 0);
  return { visits, cover, overlap, steps, findings };
}

function run(kind, n, reps, emit) {
  assert.equal(prepare(generate(kind, n), kind === "src-v6"), n);
  const nodes = countNodes();
  assert.match(nodes, /^[1-9]\d*,[1-9]\d*$/);
  const [portNodes, trieNodes] = nodes.split(",").map(Number);
  if (kind === "wide-src") assert.deepEqual([portNodes, trieNodes], [17, 2 * n - 1]);
  const times = [];
  const ref = measure();
  for (let j = 0; j < reps; j++) {
    const t = performance.now();
    const current = measure();
    times.push(+(performance.now() - t).toFixed(3));
    assert.equal(current, ref);
  }
  const counters = validate(kind, n, ref);
  if (emit) {
    const median = [...times].sort((a, b) => a - b)[Math.floor(reps / 2)];
    const data = { kind, n, median, times, portNodes, trieNodes, ...counters };
    console.log(kind, n, median, portNodes, trieNodes, counters.visits, counters.cover, counters.overlap);
    fs.appendFileSync("results.jsonl", JSON.stringify(data) + "\n");
  }
}

// Run one parse and analysis per fresh process. Do not rebuild the probe index,
// warm up V8 or share the high-water mark between data sets.
if (process.argv[2] === "--sample-rss") {
  const kind = process.argv[3];
  assert.ok(kinds.includes(kind));
  assert.equal(prepare(generate(kind, 10000), kind === "src-v6"), 10000);
  const result = measure();
  const peak = process.resourceUsage().maxRSS;
  validate(kind, 10000, result);
  console.log(peak);
} else if (process.argv.includes("--memory")) {
  fs.writeFileSync("memory.jsonl", "");
  for (const kind of kinds) {
    const args = [process.argv[1], "--sample-rss", kind];
    if (!baseline) args.push("--current");
    const peaksKiB = Array.from({ length: 3 }, () => {
      const peak = Number(execFileSync(process.execPath, args, { encoding: "utf8" }));
      assert.ok(Number.isInteger(peak) && peak > 0);
      return peak;
    });
    const medianKiB = [...peaksKiB].sort((a, b) => a - b)[1];
    console.log(kind, medianKiB, "KiB");
    fs.appendFileSync("memory.jsonl", JSON.stringify({ kind, n: 10000, peaksKiB, medianKiB }) + "\n");
  }
} else {
  fs.writeFileSync("results.jsonl", "");
  for (let i = 0; i < 3; i++) for (const k of kinds) run(k, 400, 2, false);
  for (const k of kinds) for (const n of [1000, 5000, 10000]) run(k, n, 3, true);
}
