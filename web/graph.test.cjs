const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const layoutGraph = vm.runInNewContext(fs.readFileSync(require.resolve("./graph.js"), "utf8") + "\nlayoutGraph");

function graph(names, jumps) {
  const chains = names.map((name, i) => ({
    name, line: i + 1, count: 0, builtin: ["INPUT", "FORWARD", "OUTPUT"].includes(name),
  }));
  const edges = jumps.map(([from, to, kind = "jump"], i) => ({
    from, to, kind, line: names.length + i + 1,
  }));
  return layoutGraph({ name: "filter", chains, edges });
}

test("entry points share a column and long jumps clear the intermediate chain", () => {
  const { width, height, nodes, edges, omitted } = graph(
    ["INPUT", "FORWARD", "OUTPUT", "PUBLIC", "ADMIN"],
    [["INPUT", "PUBLIC"], ["FORWARD", "PUBLIC"], ["INPUT", "ADMIN"], ["PUBLIC", "ADMIN"]],
  );
  assert.equal(omitted, false);
  assert.ok(width <= 610 && height <= 200);
  assert.ok(nodes.every(n => !n.orphan && !n.cycle && !n.missing));
  const [input, forward, output, exposed, admin] = nodes;
  assert.ok(input.x === forward.x && input.x === output.x);
  assert.ok(input.x < exposed.x && exposed.x < admin.x);
  assert.ok(input.y + 38 < forward.y && forward.y + 38 < output.y);
  const route = edges[2].d;
  assert.ok(route.startsWith("M" + (input.x + 58) + " "));
  assert.ok(route.includes(" " + (admin.x - 58) + " "));
  const lane = Number(route.split(" H")[0].split(" ").at(-1));
  assert.ok(Math.abs(lane - exposed.y) > 19);
});

test("only edges inside an SCC are cyclic, including orphan self-loops", () => {
  const { nodes, edges } = graph(
    ["INPUT", "A", "B", "C", "OUT", "ISLAND"],
    [["INPUT", "A"], ["A", "B", "goto"], ["B", "C"], ["C", "A"], ["C", "OUT"], ["ISLAND", "ISLAND"]],
  );
  assert.deepEqual(Array.from(nodes, n => n.cycle), [false, true, true, true, false, true]);
  assert.deepEqual(Array.from(edges, e => e.cycle), [false, true, true, true, false, true]);
  assert.deepEqual(Array.from(nodes, n => n.orphan), [false, false, false, false, false, true]);
  assert.equal(edges[1].kind, "goto");
  assert.match(edges[5].d, /^M.+ C/);
});

test("a return arc and the first call into a cycle have separate arrowheads", () => {
  const { nodes, edges, height } = graph(
    ["INPUT", "FORWARD", "OUTPUT", "GATE", "AUDIT", "LEGACY"],
    [["INPUT", "GATE"], ["GATE", "AUDIT"], ["AUDIT", "GATE"]],
  );
  assert.ok(height <= 200);
  assert.ok(nodes[5].orphan && !nodes[5].cycle && nodes[5].x !== nodes[0].x);
  assert.notEqual(edges[0].d.split(" ").at(-1), edges[2].d.split(" ").at(-1));
});

test("unsafe object keys are ordinary names, bad targets do not create cycles", () => {
  const { nodes, edges } = graph(
    ["INPUT", "__proto__", "constructor", "toString"],
    [["INPUT", "__proto__"], ["__proto__", "INPUT"], ["__proto__", "absent"], ["constructor", "toString"]],
  );
  assert.ok(nodes.every(n => !n.cycle));
  assert.deepEqual(Array.from(nodes, n => n.orphan), [false, false, true, true, false]);
  assert.deepEqual(Array.from(edges, e => e.invalid), [false, true, true, false]);
  assert.equal(nodes[4].missing, true);
  assert.equal(nodes[4].line, edges[2].line);
});

test("parallel rules stay separately addressable by their source lines", () => {
  const { edges } = graph(["A", "INPUT"], [["INPUT", "A"], ["INPUT", "A", "goto"]]);
  assert.equal(edges[0].line, 3);
  assert.equal(edges[1].line, 4);
  assert.notEqual(edges[0].d, edges[1].d);
});

test("full graph determines reachability and cycles even beyond the drawing limits", () => {
  const names = Array.from({ length: 10000 }, (_, i) => String(i));
  const jumps = names.map((name, i) => [name, names[(i + 1) % names.length]]);
  const { nodes, edges, omitted } = graph([...names, "INPUT"], [...jumps, ["INPUT", "9999"]]);
  assert.equal(omitted, true);
  assert.equal(nodes.length, 32);
  assert.ok(nodes.every(n => !n.orphan && n.cycle === !n.builtin));
  assert.ok(edges.every(e => e.cycle && !e.d.includes("NaN")));
  const wide = graph(["INPUT", "A"], Array.from({ length: 65 }, () => ["INPUT", "A"]));
  assert.equal(wide.edges.length, 64);
  assert.equal(wide.omitted, true);
});

test("empty input can render an empty viewBox", () => {
  const empty = graph([], []);
  assert.ok(empty.width > 0 && empty.height > 0);
  assert.equal(empty.nodes.length, 0);
  assert.equal(empty.omitted, false);
});
