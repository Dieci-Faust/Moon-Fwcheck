import { prepare, traceSteps } from "./probe.mjs";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import fs from "node:fs";

const cases = {
  "source-miss": "-s 203.0.113.0/24 -p tcp --dport 443 -j ACCEPT",
  "port-miss": "-s 192.0.2.0/24 -p tcp --dport 80 -j ACCEPT",
  "log": "-p tcp --dport 443 -j LOG",
};
fs.writeFileSync("trace.jsonl", "");
for (const [kind, rule] of Object.entries(cases)) {
  for (const n of [1000, 5000, 10000]) {
    const text = "*filter\n:INPUT DROP [0:0]\n" + ("-A INPUT " + rule + "\n").repeat(n) + "COMMIT\n";
    assert.equal(prepare(text, false), n);
    const times = [];
    // Use batches so sub-millisecond traces still get a stable clock interval.
    const batch = 50000 / n;
    for (let round = 0; round < 11; round++) {
      const start = performance.now();
      let total = 0;
      for (let i = 0; i < batch; i++) total += traceSteps();
      const ms = (performance.now() - start) / batch;
      assert.equal(total, batch * (n + 1));
      if (round >= 4) times.push(+ms.toFixed(4));
    }
    const median = [...times].sort((a,b) => a-b)[3];
    console.log(kind, n, median);
    fs.appendFileSync("trace.jsonl", JSON.stringify({kind, n, median, times, batch}) + "\n");
  }
}
