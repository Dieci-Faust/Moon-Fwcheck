"""Fixed M21.2 inputs and independent packet-level checks for compare-range."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from m21.workloads import Case, policy
from check_m12 import check_evidence, check_trace, expect_path, step
from check_m8b_ranges import expect


def _side(kind, size, right):
    first, second = ("ACCEPT", "DROP") if right else ("DROP", "ACCEPT")
    if kind == "shared":
        entry = ["-A INPUT -s 192.0.2.0/30 -j X", "-A INPUT -s 192.0.2.4/30 -j X",
                 f"-A INPUT -s 192.0.2.0/30 -p tcp --dport 83 -j {second}"]
        child = [f"-A X -p tcp --dport 80:81 -j {first}", "-A X -p tcp --dport 82:83 -j RETURN"]
        return policy(entry + [child[i % 2] for i in range(size - 3)], (":X -",))

    prefix = []
    if kind == "dense":
        # Each of the 64 points has a distinct rule. Repeat the whole grid.
        cycle = [f"-A INPUT -s 192.0.2.{s} -p tcp --dport {80 + p} -j {first if p % 2 == 0 else second}"
                 for s in range(8) for p in range(8)]
    elif kind == "wildcard":
        cycle = [f"-A INPUT -p tcp --dport {80 + p}:{84 + p} -j {action}"
                 for p, action in enumerate((first, second, "DROP", "DROP"))]
    elif kind == "negated":
        prefix = [f"-A INPUT -p tcp --dport {10000 + i} -j ACCEPT" for i in range(size // 10)]
        cycle = [f"-A INPUT ! -s 192.0.2.{excluded}/30 -p tcp --dport {port} -j {action}"
                 for excluded, port, action in ((4, 80, first), (4, "81:87", "DROP"),
                                                (0, 87, second), (0, "80:86", "DROP"))]
    else:
        raise ValueError(f"unknown workload {kind}")
    return policy(prefix + [cycle[i % len(cycle)] for i in range(size - len(prefix))])


def cases():
    domain = dict(src="192.0.2.0/29", dst="198.51.100.1", proto="tcp", sport=42000, dport=[80, 87],
                  maxSteps=10002, maxTotalSteps=50000, maxRegions=256)
    for size in (1000, 5000, 10000):
        for kind in ("dense", "wildcard", "negated", "shared"):
            left, right = (_side(kind, size, side) for side in (False, True))
            yield Case(f"{kind}-{size}", size, left, right, domain.copy(), kind)
            if size == 10000 and kind in ("negated", "shared"):
                # Local grid's full cost, or stop just before X falls through on the right.
                fuel = 8 * (size // 10) + 20 if kind == "negated" else 2 * size + 26
                yield Case(f"{kind}-limited-{size}", size, left, right, domain | dict(maxTotalSteps=fuel),
                           kind + "-limited")


def _boxes(case, partition):
    """Pin both grids in traversal order, including their unexecuted suffix."""
    if partition not in ("global", "local"):
        raise ValueError(f"unknown partition {partition}")
    local = partition == "local"
    if case.kind == "dense":
        return [(s, s, p, p) for s in range(8) for p in range(80, 88)]
    if case.kind == "wildcard":
        return [(0, 7, p, q) for p, q in ((80, 80), (81, 81), (82, 82), (83, 84),
                                           (85, 85), (86, 86), (87, 87))]
    if case.kind in ("negated", "negated-limited"):
        if local:
            return [(0, 3, 80, 80), (0, 3, 81, 87), (4, 7, 80, 86), (4, 7, 87, 87)]
        return [(a, a + 3, p, q) for a in (0, 4) for p, q in ((80, 80), (81, 86), (87, 87))]
    if case.kind in ("shared", "shared-limited"):
        bands = [(80, 81), (82, 82), (83, 83), (84, 87)]
        # Two callers per side give 4N-6 cuts. At N=10000 the second
        # source band falls back to global axes (65536 scan allowance).
        last = [(80, 81), (82, 83), (84, 87)] if local and case.size < 10000 else bands
        return [(0, 3, p, q) for p, q in bands] + [(4, 7, p, q) for p, q in last]
    raise ValueError(f"unknown workload {case.kind}")


def _route(case, source, port):
    """A path key determines every instruction and both actions for one packet."""
    if case.kind == "dense":
        return 8 * source + port - 80
    if case.kind == "wildcard":
        return max(0, port - 84)
    if case.kind in ("negated", "negated-limited"):
        if source < 4:
            return 0 if port == 80 else 1
        return 2 if port == 87 else 3
    if case.kind in ("shared", "shared-limited"):
        via_first = source < 4
        if port <= 81:
            return via_first, "terminate"
        if port >= 84:
            return via_first, "fallthrough"
        return via_first, "resume-hit" if via_first and port == 83 else "resume-miss"
    raise ValueError(f"unknown workload {case.kind}")


def _path(case, side, route):
    first, second = ("drop", "accept") if side == "left" else ("accept", "drop")
    if case.kind in ("shared", "shared-limited"):
        via_first, finish = route
        steps = [step("INPUT", 4, "jump", hit=via_first, target="X")]
        if not via_first:
            steps.append(step("INPUT", 5, "jump", target="X"))
        if finish == "terminate":
            return steps + [step("X", 7, first)]
        if finish == "fallthrough":
            steps.extend(step("X", i + 7, first if i % 2 == 0 else "return", hit=False)
                         for i in range(case.size - 3))
            steps.append(step("X", 3))
        else:
            steps.extend([step("X", 7, first, hit=False), step("X", 8, "return")])
        if via_first:
            steps.append(step("INPUT", 5, "jump", hit=False, target="X"))
        steps.append(step("INPUT", 6, second, hit=finish == "resume-hit"))
        if finish != "resume-hit":
            steps.append(step("INPUT", 2))
        return steps

    if case.kind == "dense":
        actions = [first if i % 2 == 0 else second for i in range(route + 1)]
    elif case.kind == "wildcard":
        actions = [first, second, "drop", "drop"][:route + 1]
    else:
        actions = ["accept"] * (case.size // 10) + [first, "drop", second, "drop"][:route + 1]
    return [step("INPUT", i + 3, action, hit=i == len(actions) - 1) for i, action in enumerate(actions)]


def _check_budget(cell, paths, remaining, limit):
    """Only charge executed instructions. Even a completed left path is hidden on a right stop."""
    counts = {"left": 0, "right": 0}
    reason = None
    for side in ("left", "right"):
        n = counts[side] = min(remaining, limit, len(paths[side]))
        if n < len(paths[side]):
            reason = dict(kind="stepBudget" if remaining < limit else "stepLimit", side=side,
                          span=paths[side][n]["span"] if n else None)
            expect((cell["left"], cell["right"]), (None, None))
            break
        remaining -= n
    expect((cell["leftSteps"], cell["rightSteps"], cell["reason"]), (counts["left"], counts["right"], reason))
    return counts["left"] + counts["right"]


def check(case, partition, report, code):
    """Exhaust each tiny domain independently of CLI traces, verdicts and cuts."""
    expect((code, report["firstDifference"]), (4, 0))
    boxes = _boxes(case, partition)
    expect(len(report["cells"]), len(boxes))
    expected = []
    spent = 0
    for cell, (a, b, p, q) in zip(report["cells"], boxes, strict=True):
        expect(cell["region"]["src"], [f"192.0.2.{a}", f"192.0.2.{b}"])
        expect(cell["region"]["dport"], [p, q])
        route = _route(case, a, p)
        # Check every point against the complete path, materialized once per
        # band to avoid copying 10002-instruction lists for each destination.
        for source in range(a, b + 1):
            for port in range(p, q + 1):
                expect(_route(case, source, port), route)
        paths = {side: _path(case, side, route) for side in ("left", "right")}
        expected.append(paths)
        spent += _check_budget(cell, paths, case.query["maxTotalSteps"] - spent, case.query["maxSteps"])

    def trace_check(cell, index, side, packet):
        if case.kind not in ("shared", "shared-limited"):
            check_trace(cell, index, side, packet)
        steps = expected[index][side]
        end = steps[-1]
        if end["event"]["kind"] == "endOfChain":
            outcome = dict(kind="defaultPolicy", message="default policy DROP", verdict="DROP")
        else:
            action = end["event"]["action"]["kind"].upper()
            outcome = dict(kind="ruleVerdict", message=action, verdict=action)
        return expect_path(cell, index, side, packet, steps, end["chain"], end["span"]["line"], outcome)

    check_evidence(report, case.query, code, uris=("before.v4", "after.v4"), trace_check=trace_check)
