import { probe as old } from "./old/probe.mjs";
import { probe as current } from "./current/probe.mjs";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const cases = JSON.parse(readFileSync("./cases.json", "utf8"));
const strict = process.argv.includes("--strict");
const reviewed = strict ? old : (await import("./reviewed/probe.mjs")).probe;
const counts = {policies: cases.length, public: 0, limits: 0, exhausted: 0, completed: 0,
                cached: 0, replay: 0, switchedExhausted: 0, depth: 0};
const fixes = {staleDefaultDropped: 0, staleReasonDropped: 0, earlierRelatedLine: 0, addedReasons: 0, extraExpansion: 0};
const m3DroppedReasons = new Map([
  ["ipv4/random/4:372", ["FORWARD:line 14 (goto:B)"]],
  ["ipv4/random/9:259", ["A:line 15 (ACCEPT)"]],
  ["ipv4/random/15:299", ["FORWARD:line 10 (A)"]],
  ["ipv4/random/21:359", ["C:line 22 (REJECT)", "FORWARD:line 13 (goto:A)"]],
  ["ipv4/random/33:404", ["A:line 16 (goto:C)", "B:line 20 (goto:C)", "FORWARD:line 12 (B)", "FORWARD:line 15 (B)"]],
  ["ipv4/random/36:372", ["INPUT:line 9 (B)"]],
  ["ipv6/random/32:244", ["C:line 24 (ACCEPT)"]],
  ["ipv6/random/35:-1", ["B:line 18 (goto:C)"]],
  ["ipv6/random/35:1053", ["B:line 18 (goto:C)"]],
  ["ipv6/random/35:1054", ["B:line 18 (goto:C)"]],
  ["ipv6/random/35:4096", ["B:line 18 (goto:C)"]],
  ["ipv6/random/35:1000000", ["B:line 18 (goto:C)"]],
  ["ipv6/random/36:-1", ["B:line 18 (C)"]],
  ["ipv6/random/36:427:INPUT", ["B:line 18 (C)"]],
  ["ipv6/random/36:427:FORWARD", ["flow evaluation step budget exceeded"]],
  ["ipv6/random/36:428", ["B:line 18 (C)"]],
  ["ipv6/random/36:4096", ["B:line 18 (C)"]],
  ["ipv6/random/36:1000000", ["B:line 18 (C)"]],
]);
const m3LaterRelatedLine = new Map([
  ["ipv4/random/15:299", 13],
  ["ipv4/random/33:404", 15],
  ["ipv6/random/36:427", 16],
]);
const codes = new Set();
const compare = (a, b, reference) => {
  if (a === b) return;
  let i = 0;
  while (a[i] === b[i]) i++;
  const view = s => JSON.stringify(s.slice(Math.max(0, i - 70), i + 150));
  throw Error("Difference at offset " + i + "\n" + reference + " " + view(a) + "\ncurrent " + view(b));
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
const isValidMessageDelta = (name, limit, chain, oldMsg, curMsg, promotedPorts) => {
  let prevMsg = oldMsg;
  let nextMsg = curMsg;
  let shrunkPromoted = false;
  let staleReasonDropped = false;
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
    const dropped = m3DroppedReasons.get(name + ":" + limit + ":" + chain) || m3DroppedReasons.get(name + ":" + limit);
    if (dropped && promotedPorts.size > 0) {
      const r1 = extractList(prevMsg, "unverified control flow [");
      const r2 = extractList(nextMsg, "unverified control flow [");
      if (r1 && r2 && dropped.every(d => r1.has(d) && !r2.has(d))) {
        const dropSet = new Set(dropped);
        const filtered = [...r1].filter(x => !dropSet.has(x));
        prevMsg = prevMsg.replace("unverified control flow [" + [...r1].join(", ") + "]", "unverified control flow [" + filtered.join(", ") + "]");
        staleReasonDropped = true;
      }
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
      return { shrunkPromoted, staleReasonDropped, addedReason };
    }
  }
  return prevMsg === nextMsg && (shrunkPromoted || staleReasonDropped) ? { shrunkPromoted, staleReasonDropped, addedReason } : null;
};
const m3SurfacedBudgetNotice = new Set(["ipv6/random/36:427", "ipv6/random/39:494"]);
const verifyDelta = (name, limit, a, b, expected) => {
  // Compare the full report for this exact input and budget, even if the
  // checkout has reverted to the old behavior. The rules below only explain
  // historical differences and cannot authorize a new one.
  compare(expected, b, strict ? "release" : "reviewed");
  if (a === b) return;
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
  if (m3SurfacedBudgetNotice.has(name + ":" + limit)) {
    const idx = db.findIndex(d =>
      d.code === "FW008" &&
      d.chain === "INPUT" &&
      d.message.startsWith("flow evaluation step budget (")
    );
    if (idx >= 0) {
      db.splice(idx, 1);
    }
  }
  if (da.length !== db.length) {
    assert.equal(da.length - db.length, 1, "Unexpected diagnostic count delta on " + name + " limit " + limit);
    let idx = 0;
    while (idx < db.length && JSON.stringify(da[idx]) === JSON.stringify(db[idx])) idx++;
    const dropped = da[idx];
    assert.ok(
      dropped.code === "FW008" &&
      dropped.message.startsWith("default chain policy ACCEPT") &&
      db.some(d => d.code === "FW007" && (d.chain === dropped.chain || d.message.startsWith("worldwide exposure"))),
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
      const m3Rel = m3LaterRelatedLine.get(name + ":" + limit);
      if (m3Rel === y.relatedLine && x.relatedLine !== null && y.relatedLine > x.relatedLine) {
        fixes.staleReasonDropped++;
      } else {
        assert.ok(y.relatedLine !== null && x.relatedLine !== null && y.relatedLine < x.relatedLine,
          "Expected earlier relatedLine on " + name + " limit " + limit);
        fixes.earlierRelatedLine++;
      }
    }
    if (x.message !== y.message) {
      const promoted = new Set();
      for (const d of db) {
        if (d.code === "FW007" && (d.chain === y.chain || d.message.startsWith("worldwide exposure"))) {
          for (const p of extractList(d.message, "sensitive port(s) [") || []) promoted.add(p);
        }
      }
      const delta = isValidMessageDelta(name, limit, y.chain, x.message, y.message, promoted);
      assert.ok(delta,
        "Unexpected message diff on " + name + " limit " + limit + ": " + x.message + " VS " + y.message);
      if (delta.shrunkPromoted) fixes.staleDefaultDropped++;
      if (delta.staleReasonDropped) fixes.staleReasonDropped++;
      if (delta.addedReason) fixes.addedReasons++;
    }
  }
};
// Guard against loosening the comparator when explaining new fixes.
if (!strict) {
  const first = {code:"FW008", severity:"info", table:"filter", chain:"FORWARD", line:5,
    span:{line:5, column:1, length:7}, relatedLine:10, relatedSpan:{line:10, column:1, length:2},
    message:"default chain policy ACCEPT sensitive port(s) [22/SSH] under condition(s) [reason A]"};
  const other = {...first, chain:"INPUT", code:"FW007", severity:"warning",
    message:"worldwide exposure sensitive port(s) [3306/MySQL]"};
  const render = diagnostics => "public\n" + JSON.stringify({parseDiagnostics:[], diagnostics});
  const expected = render([first, other]);
  for (const change of [
    {...first, span:{...first.span, column:2}},
    {...first, relatedSpan:null},
    {...first, relatedLine:2},
    {...first, message:first.message.replace("reason A", "reason A, unrelated")},
    null,
  ]) {
    const changed = render(change ? [change, other] : [other]);
    assert.throws(() => verifyDelta("control", -1, expected, changed, expected), /Difference at offset/);
    assert.throws(() => verifyDelta("control", -1, changed, changed, expected), /Difference at offset/);
  }
}
for (const [name, v6, source] of cases) {
  const run = limit => {
    try {
      const a = old(source, v6, limit);
      const b = current(source, v6, limit);
      verifyDelta(name, limit, a, b, strict ? a : reviewed(source, v6, limit));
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
