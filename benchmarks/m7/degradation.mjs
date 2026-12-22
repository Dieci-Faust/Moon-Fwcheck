import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import { performance } from "node:perf_hooks";

const { versions, workloads, moon, warmups, rounds } = JSON.parse(fs.readFileSync("config.json", "utf8"));
const probes = await Promise.all(versions.map(v => import("./" + v.version + "/probe.mjs")));
const environment = {
  moon, node: process.version, cpu: os.cpus()[0].model, arch: os.arch(),
  platform: os.platform(), release: os.release(),
};
const sha256 = data => createHash("sha256").update(data).digest("hex");
const order = versions.map(v => v.version);

function checkIndexes(kind, n, indexes, replay, adaptive) {
  const byName = Object.fromEntries(indexes.map(i => [i.chain, i]));
  const { INPUT, OUTPUT, B } = byName;
  if (kind.startsWith("dual-axis-")) {
    const live = kind === "dual-axis-duplicate" ? 2 : n;
    assert.equal(INPUT.indexedRules, live);
    assert.equal(INPUT.sourcePorts, adaptive);
    assert.equal(INPUT.destinationIp, adaptive);
    assert.equal(INPUT.copies, live * (adaptive ? 28 : 1));
  }
  if (kind === "wide-sport-same-dst") assert.equal(INPUT.indexedRules, 2);
  if (kind.endsWith("-replay")) {
    assert.equal(OUTPUT.sourcePorts, adaptive);
    if (B) {
      assert.equal(B.sourcePorts || B.destinationIp, false);
      assert.equal(B.indexedRules, n / 2);
    }
    assert.equal(OUTPUT.indexedRules, kind === "mixed-replay" ? n / 2 : n);
    if (adaptive) {
      assert.equal(replay.length, indexes.length);
      for (const i of replay) {
        assert.equal(i.sourcePorts || i.destinationIp, false);
        assert.equal(i.indexedRules, byName[i.chain].indexedRules);
      }
    }
  }
}

fs.writeFileSync("degradation.jsonl", "");
for (const { kind, n, file } of workloads) {
  const rules = fs.readFileSync(file, "utf8");
  const lines = rules.split("\n").filter(line => line.startsWith("-A "));
  const inputRules = lines.length;
  const duplicateLines = inputRules - new Set(lines).size;
  const budget = kind.endsWith("-replay") ? 151 : null;
  assert.equal(inputRules, n + (budget === null ? 0 : 15));
  const states = probes.map(probe => {
    assert.equal(probe.prepare(rules, false), budget === null ? n : 3);
    const run = budget === null ? probe.measure : () => probe.measureWithBudget(budget);
    return { run, times: [], ref: null };
  });
  // Rotate the first version every round. No parsing, report generation,
  // index reconstruction, hashing or I/O is performed within the timer.
  for (let round = 0; round < warmups + rounds; round++) {
    for (let offset = 0; offset < states.length; offset++) {
      const state = states[(round + offset) % states.length];
      const start = performance.now();
      const got = state.run();
      const elapsed = performance.now() - start;
      if (round >= warmups) state.times.push(+elapsed.toFixed(3));
      state.ref ??= got;
      assert.equal(got, state.ref);
    }
  }
  let reference;
  for (const [i, probe] of probes.entries()) {
    const { ref, times } = states[i];
    const median = [...times].sort((a, b) => a - b)[Math.floor(rounds / 2)];
    const [findings, visits, cover, overlap, steps] = ref.split(",").map(Number);
    const result = probe.measureReport(budget ?? -1);
    const split = result.indexOf("\n");
    assert.ok(split > 0);
    const replayed = JSON.parse(result.slice(0, split));
    const report = result.slice(split + 1);
    reference ??= { report, findings, steps };
    assert.ok(reference.report === report, "Report mismatch on " + kind + "/" + n);
    assert.equal(findings, reference.findings);
    assert.equal(steps, reference.steps);
    const adaptive = versions[i].adaptive;
    assert.equal(replayed, budget !== null && adaptive);
    if (budget !== null) {
      assert.equal(steps, 151);
      const diagnostics = JSON.parse(report).diagnostics;
      assert.ok(diagnostics.some(d => d.code === "FW008" && d.message.includes("candidate_visits=")));
    }
    const indexes = JSON.parse(probe.occlusionIndexes(false));
    const replay = replayed ? JSON.parse(probe.occlusionIndexes(true)) : [];
    assert.equal(indexes.reduce((sum, x) => sum + x.inputRules, 0), inputRules);
    checkIndexes(kind, n, indexes, replay, adaptive);
    const row = {
      ...versions[i], environment, warmups, order, kind, n, inputRules, duplicateLines,
      inputSha256: sha256(rules), budget, median, times, findings, visits, cover, overlap,
      steps, replayed, occlusionIndexes: indexes, replayOcclusionIndexes: replay,
      reportSha256: sha256(report),
    };
    console.log(row.version, kind, n, median, "ms", "visits", visits, "steps", steps);
    fs.appendFileSync("degradation.jsonl", JSON.stringify(row) + "\n");
  }
}
