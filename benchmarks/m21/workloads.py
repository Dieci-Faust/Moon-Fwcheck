"""Deterministic M21.1 rules and hand-derived checks for the measured CLI runs."""

import json
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from check_m8b_ranges import expect


@dataclass(frozen=True)
class Case:
    name: str
    size: int
    left: bytes
    right: bytes
    query: dict
    kind: str

    def files(self):
        data = json.dumps(self.query, sort_keys=True, separators=(",", ":")) + "\n"
        return {"before.v4": self.left, "after.v4": self.right, "range.json": data.encode()}


def policy(rules, declarations=()):
    return "\n".join(["*filter", ":INPUT DROP", *declarations, *rules, "COMMIT", ""]).encode()


def sparse(size, kind):
    # The m-th and (m+1)-th rules select opposite corners. Rule m+2 stops
    # everything else in the query. Every other rule has a distinct port.
    m = size // 10
    sport = " ! --sport 1001" if kind == "fallback" else ""

    def side(first, last):
        rules = [f"-A INPUT -p tcp --dport {10000 + i} -j ACCEPT" for i in range(size)]
        rules[m - 1] = f"-A INPUT -s 192.0.2.0 -p tcp{sport} --dport 80 -j {first}"
        rules[m] = f"-A INPUT -s 192.0.2.3 -p tcp --dport 83 -j {last}"
        rules[m + 1] = "-A INPUT -p tcp --dport 80:83 -j DROP"
        return policy(rules)

    return side("DROP", "ACCEPT"), side("ACCEPT", "DROP")


def overflow(size):
    # Two TCP cells, two sides, 9,997 skipped UDP jumps per path. Each
    # escaped name costs 255 bytes. Names alone exceed the 16 MiB limit.
    chain, target = ("C" + "\\" * 127, "B" + "\\" * 127)
    rules = [f"-A INPUT -j {chain}"]
    rules.extend([f"-A {chain} -p udp -j {target}"] * (size - 3))
    rules.extend([f"-A {chain} -p tcp --dport {port} -j ACCEPT" for port in (80, 81)])
    return policy(rules, (f":{chain} -", f":{target} -"))


def cases():
    base = dict(src="192.0.2.0", dst="198.51.100.1", sport=42000, dport=80, proto="tcp",
                maxSteps=10000, maxTotalSteps=50000, maxRegions=256)
    domain = base | dict(src="192.0.2.0/30", dport=[80, 83])
    for size in (1000, 5000, 10000):
        left, right = sparse(size, "sparse")
        yield Case(f"sparse-{size}", size, left, right, domain, "sparse")
        if size == 10000:
            yield Case("sparse-limited-10000", size, left, right, domain | dict(maxTotalSteps=10014),
                       "sparse-limited")
        miss = policy(["-A INPUT -p tcp --dport 81 -j ACCEPT"] * size)
        yield Case(f"miss-{size}", size, miss, miss, base, "miss")
        if size == 10000:
            yield Case("miss-complete-10000", size, miss, miss, base | dict(maxSteps=10001), "miss-complete")
    # The negated source port is outside the query, but forces the original
    # grid in comparison_local.mbt. Compare with sparse-1000 on the same domain.
    yield Case("fallback-1000", 1000, *sparse(1000, "fallback"), domain, "fallback")
    large = overflow(10000)
    yield Case("overflow-10000", 10000, large, large, base | dict(dport=[80, 81]), "overflow")


def _span(line):
    return dict(line=line, column=1, length=6 if line == 2 else 2)


def _completed(cell, side, steps, verdict, actions=None):
    # check_evidence already checks the packet, terminal event and path shape.
    # Pin the original rule sequence too, including every skipped action.
    trace = cell[side]
    default = actions is None
    kind = "defaultPolicy" if default else "ruleVerdict"
    expect((cell[side + "Steps"], len(trace["steps"])), (steps, steps))
    expect((trace["outcome"]["kind"], trace["outcome"]["verdict"]), (kind, verdict))
    expect(trace["stopSpan"], _span(2 if default else steps + 2))
    for i, step in enumerate(trace["steps"][:-1], 1):
        action = "accept" if default else actions.get(i, "accept")
        expect(step["span"], _span(i + 2))
        expect(step["event"], dict(kind="skipped", action=dict(kind=action)))


def _miss(case, report, code):
    cell, = report["cells"]
    limited = case.kind == "miss" and case.size == 10000
    expect(case.query["maxTotalSteps"], 50000)
    expect(case.query["maxSteps"], 10001 if case.kind == "miss-complete" else 10000)
    expect(report["firstDifference"], None)
    if limited:
        expect((code, report["verdict"], report["budget"]["stepsUsed"]), (3, "UNKNOWN", 10000))
        expect((cell["leftSteps"], cell["rightSteps"], cell["left"], cell["right"]), (10000, 0, None, None))
        expect(cell["reason"], dict(kind="stepLimit", side="left", span=_span(2)))
    else:
        steps = case.size + 1  # Includes the INPUT policy on line 2.
        expect((code, report["verdict"], report["budget"]["stepsUsed"]), (0, "EQUIVALENT", steps * 2))
        expect(cell["reason"], None)
        for side in ("left", "right"):
            _completed(cell, side, steps, "DROP")


def _sparse(case, partition, report, code):
    m = case.size // 10
    local = partition == "local" and case.kind != "fallback"
    limited = case.kind == "sparse-limited" and not local
    # Explicit source bands and port bands pin the caller-visible order.
    axes = [(0, 0), (1, 2), (3, 3)]
    boxes = [(a, b, p, q) for a, b in axes for p, q in ((80, 80), (81, 82), (83, 83))]
    if local:
        boxes = [(0, 0, 80, 80), (0, 0, 81, 83), (1, 2, 80, 83), (3, 3, 80, 82), (3, 3, 83, 83)]
    total = 10 * m + 14 if local or limited else 18 * m + 30
    expect((code, report["verdict"], report["firstDifference"]), (4, "DIFFERENT", 0))
    expect((report["budget"]["regionsUsed"], report["budget"]["stepsUsed"]), (len(boxes), total))
    for i, (cell, (a, b, p, q)) in enumerate(zip(report["cells"], boxes, strict=True)):
        region = cell["region"]
        expect(region["src"], [f"192.0.2.{a}", f"192.0.2.{b}"])
        expect(region["dport"], [p, q])
        if limited and i >= 4:
            # 8,012 steps spent in cells 0..3. Cell 4 has 2,002 left.
            counts = (1002, 1000) if i == 4 else (0, 0)
            expect((cell["leftSteps"], cell["rightSteps"]), counts)
            expect((cell["left"], cell["right"]), (None, None))
            expect(cell["reason"], dict(kind="stepBudget", side="right" if i == 4 else "left",
                                        span=_span(1003) if i == 4 else None))
            continue
        expect(cell["reason"], None)
        steps = m if i == 0 else m + 1 if i == len(boxes) - 1 else m + 2
        for side, actions in (("left", {m: "drop"}), ("right", {m + 1: "drop"})):
            actions[m + 2] = "drop"
            _completed(cell, side, steps, actions.get(steps, "accept").upper(), actions)


def check(case, partition, report, code):
    """Run after generic CLI stream and evidence checks. No verdict exists on overflow."""
    if case.kind == "overflow":
        expect((code, report), (2, None))
    elif case.kind in ("miss", "miss-complete"):
        _miss(case, report, code)
    elif case.kind in ("sparse", "sparse-limited", "fallback"):
        _sparse(case, partition, report, code)
    else:
        raise ValueError(f"unexpected M21 workload: {case.kind}")
