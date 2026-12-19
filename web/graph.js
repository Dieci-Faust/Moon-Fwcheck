// Classic script for the offline page. Coordinates are the centres of 116×38 nodes.
function layoutGraph(table) {
  const maxNodes = 32, maxEdges = 64;
  const halfWidth = 58, column = 204, row = 62;
  const chains = new Map(table.chains.map(chain => [chain.name, chain]));
  for (const { to, line } of table.edges) {
    if (!chains.has(to)) {
      chains.set(to, { name: to, line, builtin: false, policy: "", count: 0, missing: true });
    }
  }

  // Keep invalid jumps visible, but never traverse them as calls to built-in chains.
  const next = new Map(), prev = new Map();
  for (const name of chains.keys()) {
    next.set(name, []);
    prev.set(name, []);
  }
  for (const { from, to } of table.edges) {
    if (!next.has(from) || chains.get(to).builtin) continue;
    next.get(from).push(to);
    prev.get(to).push(from);
  }

  // Iterative Kosaraju on the full table, before truncating the drawing. Components
  // arrive in topological order, so both depth and reachability propagate once.
  const seen = new Set(), finished = [];
  for (const root of chains.keys()) {
    if (seen.has(root)) continue;
    const stack = [{ name: root, index: 0 }];
    seen.add(root);
    while (stack.length) {
      const frame = stack[stack.length - 1];
      const children = next.get(frame.name);
      if (frame.index === children.length) {
        finished.push(stack.pop().name);
        continue;
      }
      const child = children[frame.index++];
      if (!seen.has(child)) {
        seen.add(child);
        stack.push({ name: child, index: 0 });
      }
    }
  }
  const groups = new Map();
  for (const root of finished.reverse()) {
    if (groups.has(root)) continue;
    const group = { depth: 0, reachable: false, cycle: next.get(root).includes(root) };
    const members = [root];
    groups.set(root, group);
    for (const name of members) {
      if (chains.get(name).builtin) group.reachable = true;
      for (const source of prev.get(name)) {
        const parent = groups.get(source);
        if (!parent) {
          groups.set(source, group);
          members.push(source);
        } else if (parent !== group) {
          group.depth = Math.max(group.depth, parent.depth + 1);
          group.reachable ||= parent.reachable;
        }
      }
    }
    group.cycle ||= members.length > 1;
  }

  // Preserve declaration order within a column, prioritising entry points.
  const nodes = [...chains.values()]
    .sort((a, b) => Number(b.builtin) - Number(a.builtin))
    .slice(0, maxNodes)
    .map(chain => {
      const { cycle, reachable } = groups.get(chain.name);
      return { ...chain, cycle, orphan: !reachable && !chain.missing, missing: !!chain.missing };
    });
  const byName = new Map(nodes.map(node => [node.name, node]));
  const columns = new Map();
  for (const node of nodes) {
    // Standalone orphan chains sit apart from the built-in entry points.
    const isolated = node.orphan && !prev.get(node.name).length && !next.get(node.name).length;
    const depth = isolated ? Infinity : groups.get(node.name).depth;
    if (!columns.has(depth)) columns.set(depth, []);
    columns.get(depth).push(node);
  }
  const layers = [...columns.keys()].sort((a, b) => a - b).map(key => columns.get(key));
  const width = Math.max(600, 192 + (layers.length - 1) * column);
  const height = Math.max(160, ...layers.map(layer => 68 + (layer.length - 1) * row));
  layers.forEach((layer, i) => layer.forEach((node, j) => {
    node.x = (width + (2 * i - layers.length + 1) * column) / 2;
    node.y = (height + (2 * j - layer.length + 1) * row) / 2;
  }));

  // Spread the ends of the edges over each face in angular order. This keeps
  // parallel rules and incoming calls to a chain in a loop distinguishable.
  const faces = new Map(nodes.map(node => [node, { left: [], right: [] }]));
  function attach(node, other, sign, loopAngle) {
    const angle = node === other ? loopAngle : (other.y - node.y) / (Math.abs(other.x - node.x) || 1);
    const port = { angle, y: node.y };
    faces.get(node)[sign > 0 ? "right" : "left"].push(port);
    return port;
  }
  const edges = table.edges
    .filter(edge => byName.has(edge.from) && byName.has(edge.to))
    .slice(0, maxEdges)
    .map(edge => {
      const source = byName.get(edge.from), target = byName.get(edge.to);
      const invalid = target.builtin || target.missing;
      const cycle = !invalid && groups.get(edge.from) === groups.get(edge.to);
      const sign = Math.sign(target.x - source.x) || Math.sign(target.y - source.y) || 1;
      const start = attach(source, target, sign, -Infinity);
      const end = attach(target, source, source.x === target.x ? sign : -sign, Infinity);
      return { data: { ...edge, cycle, invalid }, source, target, sign, start, end };
    });
  for (const { left, right } of faces.values()) {
    for (const ports of [left, right]) {
      if (ports.length < 2) continue;
      ports.sort((a, b) => a.angle - b.angle).forEach((port, i) => {
        port.y += Math.round(16 * i / (ports.length - 1) - 8);
      });
    }
  }

  function route(edge) {
    const { source: a, target: b, sign } = edge;
    const y1 = edge.start.y, y2 = edge.end.y;
    if (a.x === b.x) {
      // Within a cycle, opposing directions use opposite sides of the column.
      const x = a.x + sign * halfWidth, bend = x + sign * 42;
      if (a === b) {
        return `M${x} ${y1} C${bend} ${a.y - 24} ${bend} ${a.y + 24} ${x} ${y2}`;
      }
      return `M${x} ${y1} C${bend} ${y1} ${bend} ${y2} ${x} ${y2}`;
    }
    const x1 = a.x + sign * halfWidth, x2 = b.x - sign * halfWidth;
    const gap = sign * (column - 2 * halfWidth);
    const start = `M${x1} ${y1} C${x1 + gap / 2} ${y1}`;
    const end = `${x2 - gap / 2} ${y2} ${x2} ${y2}`;
    if (Math.abs(b.x - a.x) === column) return `${start} ${end}`;

    // Long jumps travel horizontally through a clear lane in intermediate columns.
    const between = nodes.filter(n => n.x > Math.min(a.x, b.x) && n.x < Math.max(a.x, b.x));
    const mid = (y1 + y2) / 2;
    const lanes = [mid, 6, height - 6, ...between.flatMap(n => [n.y - 26, n.y + 26])];
    const lane = lanes.sort((u, v) => Math.abs(u - mid) - Math.abs(v - mid))
      .find(y => between.every(n => Math.abs(n.y - y) >= 26));
    return `${start} ${x1 + gap / 2} ${lane} ${x1 + gap} ${lane} H${x2 - gap} C${x2 - gap / 2} ${lane} ${end}`;
  }

  const omitted = chains.size > nodes.length || edges.length < table.edges.length;
  return {
    width, height, nodes, omitted,
    edges: edges.map(edge => ({ ...edge.data, d: route(edge) })),
  };
}
