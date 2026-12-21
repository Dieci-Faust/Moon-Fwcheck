import { probe as old } from "./old/probe.mjs";
import { probe as current } from "./current/probe.mjs";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const cases = JSON.parse(readFileSync("./cases.json", "utf8"));
const strict = process.argv.includes("--strict");
const counts = {policies: cases.length, public: 0, limits: 0, exhausted: 0, completed: 0,
                cached: 0, replay: 0, switchedExhausted: 0, depth: 0};
const fixes = {staleDefaultDropped: 0, earlierRelatedLine: 0, addedReasons: 0, extraExpansion: 0};
const codes = new Set();
const compare = (a, b) => {
  if (a === b) return;
  let i = 0;
  while (a[i] === b[i]) i++;
  const view = s => JSON.stringify(s.slice(Math.max(0, i - 70), i + 150));
  throw Error("Difference at offset " + i + "\nrelease " + view(a) + "\ncurrent " + view(b));
};
const extractList = (msg, prefix) => {
  const idx = msg.indexOf(prefix);
  if (idx < 0) return null;
  const start = idx + prefix.length;
  const end = msg.indexOf("]", start);
  if (end < 0) return null;
  return new Set(msg.slice(start, end).split(", ").filter(Boolean));
};
const expandChannels = ports => {
  const out = new Set();
  for (const p of ports) {
    if (p === "3389/RDP") { out.add("3389/RDP (tcp)"); out.add("3389/RDP (udp)"); }
    else out.add(p);
  }
  return out;
};
const isValidMessageDelta = (oldMsg, curMsg, promotedPorts) => {
  let prevMsg = oldMsg;
  let nextMsg = curMsg;
  let shrunkPromoted = false;
  let addedReason = false;
  if (prevMsg.startsWith("default chain policy ACCEPT") && nextMsg.startsWith("default chain policy ACCEPT")) {
    const p1 = extractList(prevMsg, "sensitive port(s) [");
    const p2 = extractList(nextMsg, "sensitive port(s) [");
    if (p1 && p2 && (p1.size !== p2.size || [...p1].some(x => !p2.has(x)))) {
      const c1 = expandChannels(p1), c2 = expandChannels(p2), cp = expandChannels(promotedPorts);
      if (c2.size >= c1.size || ![...c2].every(x => c1.has(x))) return null;
      for (const ch of c1) {
        if (!c2.has(ch) && !cp.has(ch)) return null;
      }
      prevMsg = prevMsg.replace("sensitive port(s) [" + [...p1].join(", ") + "]", "sensitive port(s) []");
      nextMsg = nextMsg.replace("sensitive port(s) [" + [...p2].join(", ") + "]", "sensitive port(s) []");
      shrunkPromoted = true;
    }
  }
  for (const prefix of ["under condition(s) [", "unverified control flow [", "unmodeled condition(s) ["]) {
    const prev = extractList(prevMsg, prefix);
    const next = extractList(nextMsg, prefix);
    if (!prev || !next) continue;
    const oldNorm = prevMsg.replace(prefix + [...prev].join(", ") + "]", prefix + "]");
    const curNorm = nextMsg.replace(prefix + [...next].join(", ") + "]", prefix + "]");
    if (oldNorm === curNorm && next.size > prev.size && [...prev].every(x => next.has(x))) {
      addedReason = true;
      return { shrunkPromoted, addedReason };
    }
  }
  return prevMsg === nextMsg && shrunkPromoted ? { shrunkPromoted, addedReason } : null;
};
const verifyDelta = (name, limit, a, b) => {
  if (a === b) return;
  if (strict) return compare(a, b);
  const sa = a.indexOf("\n"), sb = b.indexOf("\n");
  assert.ok(sa > 0 && sb > 0, "Invalid probe output");
  if (limit < 0) {
    assert.equal(a.slice(0, sa), b.slice(0, sb));
  } else {
    const ma = JSON.parse(a.slice(0, sa)), mb = JSON.parse(b.slice(0, sb));
    if (JSON.stringify(ma) !== JSON.stringify(mb)) {
      assert.ok(
        name === "ipv4/random/38" && limit === 24 && ma.expansions === 19 && mb.expansions === 20,
        "Unexpected budget meta diff on " + name + " limit " + limit + ": " + a.slice(0, sa) + " vs " + b.slice(0, sb),
      );
      assert.equal(JSON.stringify({ ...ma, expansions: 0 }), JSON.stringify({ ...mb, expansions: 0 }));
      fixes.extraExpansion++;
    }
  }
  const pa = JSON.parse(a.slice(sa + 1)), pb = JSON.parse(b.slice(sb + 1));
  assert.deepEqual(pa.parseDiagnostics, pb.parseDiagnostics);
  for (const d of pb.diagnostics) {
    assert.ok(
      !(d.code === "FW008" && d.message.includes("unverified control flow []")),
      "Empty control flow reason in " + name + " limit " + limit,
    );
  }
  const da = [...pa.diagnostics], db = [...pb.diagnostics];
  if (da.length !== db.length) {
    assert.equal(da.length - db.length, 1, "Unexpected diagnostic count delta on " + name + " limit " + limit);
    let idx = 0;
    while (idx < db.length && JSON.stringify(da[idx]) === JSON.stringify(db[idx])) idx++;
    const dropped = da[idx];
    assert.ok(
      dropped.code === "FW008" &&
      dropped.message.startsWith("default chain policy ACCEPT") &&
      db.some(d => d.code === "FW007" && d.chain === dropped.chain && d.message.startsWith("combined ACCEPT")),
      "Unexpected removed diagnostic on " + name + " limit " + limit + ": " + JSON.stringify(dropped),
    );
    da.splice(idx, 1);
    fixes.staleDefaultDropped++;
  }
  for (let i = 0; i < da.length; i++) {
    const x = da[i], y = db[i];
    if (JSON.stringify(x) === JSON.stringify(y)) continue;
    assert.equal(x.code, y.code);
    assert.equal(x.severity, y.severity);
    assert.equal(x.table, y.table);
    assert.equal(x.chain, y.chain);
    assert.equal(x.line, y.line);
    if (x.relatedLine !== y.relatedLine) {
      assert.ok(y.relatedLine !== null && x.relatedLine !== null && y.relatedLine < x.relatedLine,
        "Expected earlier relatedLine on " + name + " limit " + limit);
      fixes.earlierRelatedLine++;
    }
    if (x.message !== y.message) {
      const promoted = new Set();
      for (const d of db) {
        if (d.code === "FW007" && d.chain === y.chain && d.message.startsWith("combined ACCEPT")) {
          for (const p of extractList(d.message, "sensitive port(s) [") || []) promoted.add(p);
        }
      }
      const delta = isValidMessageDelta(x.message, y.message, promoted);
      assert.ok(delta,
        "Unexpected message diff on " + name + " limit " + limit + ": " + x.message + " VS " + y.message);
      if (delta.shrunkPromoted) fixes.staleDefaultDropped++;
      if (delta.addedReason) fixes.addedReasons++;
    }
  }
};
for (const [name, v6, source] of cases) {
  const run = limit => {
    try {
      const a = old(source, v6, limit);
      const b = current(source, v6, limit);
      verifyDelta(name, limit, a, b);
      const split = b.indexOf("\n");
      assert.ok(split > 0, "Invalid generated input " + b);
      const data = JSON.parse(b.slice(split + 1));
      assert.equal(data.parseDiagnostics.length, 0);
      for (const d of data.diagnostics) codes.add(d.code);
      if (limit < 0) {
        counts.public++;
        return;
      }
      const {steps, hits, exhausted, adaptive, switched, depth} = JSON.parse(b.slice(0, split));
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
if (!strict) console.log("verified bugfix deltas:", JSON.stringify(fixes));
for (const [key, value] of Object.entries(counts)) assert.ok(value > 0, "Missing " + key);
for (let i = 1; i <= 8; i++) assert.ok(codes.has("FW00" + i), "Missing FW00" + i);
