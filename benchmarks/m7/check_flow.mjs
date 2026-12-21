import { probe as old } from "./old/probe.mjs";
import { probe as current } from "./current/probe.mjs";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const cases = JSON.parse(readFileSync("./cases.json", "utf8"));
const counts = {policies: cases.length, public: 0, limits: 0, exhausted: 0, completed: 0,
                cached: 0, replay: 0, switchedExhausted: 0, depth: 0};
const codes = new Set();
const compare = (a, b) => {
  if (a === b) return;
  let i = 0;
  while (a[i] === b[i]) i++;
  const view = s => JSON.stringify(s.slice(Math.max(0, i - 70), i + 150));
  throw Error("Difference at offset " + i + "\nrelease " + view(a) + "\ncurrent " + view(b));
};
for (const [name, v6, source] of cases) {
  const run = limit => {
    try {
      const a = old(source, v6, limit);
      const b = current(source, v6, limit);
      compare(a, b);
      const split = a.indexOf("\n");
      assert.ok(split > 0, "Invalid generated input " + a);
      const data = JSON.parse(a.slice(split + 1));
      assert.equal(data.parseDiagnostics.length, 0);
      for (const d of data.diagnostics) codes.add(d.code);
      if (limit < 0) {
        counts.public++;
        return;
      }
      const {steps, hits, exhausted, adaptive, switched, depth} = JSON.parse(a.slice(0, split));
      assert.ok(steps <= limit && steps >= 0);
      if (exhausted) assert.equal(steps, limit);
      counts.limits++;
      if (hits > 0) counts.cached++;
      if (exhausted) counts.exhausted++; else counts.completed++;
      if (!adaptive) counts.replay++;
      if (switched && exhausted) counts.switchedExhausted++;
      if (depth) counts.depth++;
      return steps;
    } catch (err) {
      console.error("case", name, "budget", limit, "\n" + source);
      throw err;
    }
  };
  run(-1);
  const used = run(1000000);
  // Probe both sides of each actual completion point as well as fixed low budgets.
  for (const limit of new Set([0, 1, 7, 16, 24, 32, 63, 129, 4096, Math.max(0, used - 1), used])) run(limit);
}
console.log(JSON.stringify(counts), [...codes].sort().join(","));
for (const [key, value] of Object.entries(counts)) assert.ok(value > 0, "Missing " + key);
for (let i = 1; i <= 8; i++) assert.ok(codes.has("FW00" + i), "Missing FW00" + i);
