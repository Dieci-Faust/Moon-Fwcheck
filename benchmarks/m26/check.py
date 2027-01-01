"""Verify offline M26.1 JSONL using only the Python standard library."""

import json
import sys
from itertools import groupby, product
from pathlib import Path

# Axes in coordinate order. The maximum shared trace budget includes one
# extra step beyond full coverage for the more expensive of the two orders.
CASES = {
    "ports": ((range(8), range(21, 25)), 38),
    "negated": ((range(8), range(8), range(1000, 1008), range(2000, 2008)), 91),
    "bands": ((range(8), range(80, 84)), 60),
}


def truth(name, point):
    """Closed-form point answers. Each stop is (cost, line, accept)."""
    first = (1, 3, True)
    second_drop = (2, 4, False)
    default = (3, 2, False)
    if name == "ports":
        s, port = point
        old = port == 22
        new = s not in (2, 3) and port not in (21, 23)
        miss = (2, 2, False)
        return old + 2 * new, first if old else miss, first if new else miss
    if name == "negated":
        s, d, sport, dport = point
        if s < 4 and (d, sport, dport) == (1, 1001, 2001):
            return 5, first, first
        if point == (6, 6, 1006, 2006):
            return 10, (2, 4, True), second_drop
        return 0, default, default
    s, port = point
    if s not in (2, 3):
        return 0, default, default
    # The shadowed old rule at 80 contributes a bit, never a visit.
    bits = 1 + 2 * (port == 80) + 4 * (port % 2 == 0) + 8 * (port <= 82)
    new = {80: first, 81: second_drop, 82: first, 83: default}
    return bits, first, new[port]


def slices(axes, table, index):
    """Compare complete suffix truth tables, without projected rule masks."""
    def signature(value):
        domain = list(axes)
        domain[index] = (value,)
        return tuple(table[p] for p in product(*domain))

    groups = groupby(axes[index], key=signature)
    for _, values in groups:
        block = list(values)
        yield block[0], block[-1]


def tree(axes, table, order):
    if not order:
        return table[tuple(axis[0] for axis in axes)][0]
    index, *rest = order
    children = []
    for lo, hi in slices(axes, table, index):
        domain = list(axes)
        domain[index] = (lo,)
        children.append((lo, hi, tree(domain, table, rest)))
    return index, tuple(children)


def measure(root, segments, cap):
    """Simulate storage by structural equality of the enumerated suffixes."""
    seen = set()
    cost = dict(nodes=0, scans=0, leaves=0, probes=0, hits=0)

    def visit(node):
        if isinstance(node, int):
            cost["leaves"] += 1
            return True
        if cap is not None:
            cost["probes"] += 1
            if node in seen:
                cost["hits"] += 1
                return True
            if len(seen) == cap:
                return False
            seen.add(node)
        axis, branches = node
        cost["nodes"] += 1
        cost["scans"] += segments[axis]
        return all(visit(child) for _, _, child in branches)

    return visit(root), cost


def boxes(root, bounds):
    if isinstance(root, int):
        yield dict(bounds=bounds, mask=root)
        return
    axis, branches = root
    for lo, hi, child in branches:
        current = bounds.copy()
        current[axis] = [lo, hi]
        yield from boxes(child, current)


def membership(cells, table):
    """Require exactly one owner and one complete trace pair per cell."""
    remaining = table.copy()
    rows = []
    for cell in cells:
        domain = [range(lo, hi + 1) for lo, hi in cell["bounds"]]
        points = list(product(*domain))
        expected = table[points[0]]
        for p in points:
            if remaining.pop(p, None) != expected or expected[0] != cell["mask"]:
                raise ValueError(f"repeated, out of bounds or nonuniform at {p}")
        rows.append((len(points), *expected[1:]))
    if remaining:
        raise ValueError(f"uncovered point {next(iter(remaining))}")
    return rows


def prefix(answer, available):
    cost, line, accept = answer
    if available < cost:
        return dict(steps=max(0, available))
    return dict(steps=cost, result=[line, accept])


def replay(rows, budget):
    # Cut the independent full sequence at an absolute step. Even if the
    # left stop is known, count the entire rectangle as unknown until both.
    expected = dict(budget=budget, started=0, complete=0, same=0, added=0,
                    lost=0, unknown=0, visits=[])
    end = 0
    for i, (size, old, new) in enumerate(rows):
        if budget > end:
            expected["started"] += 1
            expected["visits"].append([prefix(old, budget - end),
                                       prefix(new, budget - end - old[0])])
        end += old[0] + new[0]
        if end > budget:
            expected["unknown"] += size
            continue
        expected["complete"] += 1
        if old[2] == new[2]:
            expected["same"] += size
        else:
            direction = "added" if new[2] else "lost"
            expected[direction] += size
            expected.setdefault("first_" + direction, [i, end])
    expected["spent"] = min(end, budget)
    return expected


def equal(got, expected, where):
    # Distinguish boolean, integer and null even on Python.
    if json.dumps(got, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError(f"{where}: expected {expected!r}, got {got!r}")


def unique_keys(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON key")
    return fields


def verify(lines):
    plans = runs = points = 0
    for name, (axes, last) in CASES.items():
        table = {p: truth(name, p) for p in product(*axes)}
        natural = list(range(len(axes)))
        segments = [len(list(slices(axes, table, i))) for i in natural]
        roots = {"S": tree(axes, table, natural), "P": tree(axes, table, natural[::-1])}
        for requested, root in roots.items():
            limit = measure(root, segments, sys.maxsize)[1]["nodes"]
            for cap in (None, limit, limit - 1, 0):
                label = f"{name}/{requested}/{cap}"
                line = next(lines, None)
                if line is None:
                    raise ValueError(f"missing trial {label}")
                record = json.loads(line, object_pairs_hook=unique_keys)
                actual_runs = record.pop("runs")
                actual_cells = record.pop("cells")
                success, cost = measure(root, segments, cap)
                actual = requested if success else "S"
                meta = dict(sample=name, axis_segments=segments, requested=requested,
                            actual=actual, build=cost)
                if cap is not None:
                    meta["capacity"] = cap
                if not success:
                    meta["discarded"] = cost
                    meta["build"] = measure(roots["S"], segments, None)[1]
                equal(record, meta, label)
                equal(actual_cells, list(boxes(roots[actual], [None] * len(axes))), label)
                rows = membership(actual_cells, table)
                equal(len(actual_runs), last + 1, label)
                for budget, run in enumerate(actual_runs):
                    equal(run, replay(rows, budget), f"{label} budget {budget}")
                plans += 1
                runs += len(actual_runs)
                points += len(table)
    if next(lines, None) is not None:
        raise ValueError("unexpected extra trial")
    return f"PASS {plans} plans, {points} point memberships, {runs} budget replays"


if __name__ == "__main__":
    with Path(sys.argv[1]).open(encoding="utf-8") as stream:
        print(verify(stream))
