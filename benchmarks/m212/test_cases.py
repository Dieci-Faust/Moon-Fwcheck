"""Offline guards for fixed inputs, point meanings and shared-chain evidence."""

import json
import unittest
from collections import Counter
from copy import deepcopy

if __package__:
    from .cases import Case, _boxes, _path, _route, _side, cases, check
else:
    from cases import Case, _boxes, _path, _route, _side, cases, check
from check_m12 import span, step


def shared_fixture(limited):
    """A six-rule local fixture. Negative line numbers denote skipped rules."""
    paths = [
        (0, 80, 81, [4, 7]),
        (0, 82, 82, [4, -7, 8, -5, -6, 2]),
        (0, 83, 83, [4, -7, 8, -5, 6]),
        (0, 84, 87, [4, -7, -8, -9, 3, -5, -6, 2]),
        (4, 80, 81, [-4, 5, 7]),
        (4, 82, 83, [-4, 5, -7, 8, -6, 2]),
        (4, 84, 87, [-4, 5, -7, -8, -9, 3, -6, 2]),
    ]
    limits = dict(maxSteps=10002, maxRegions=256, maxTotalSteps=38 if limited else 50000)
    query = limits | dict(src="192.0.2.0/29", dst="198.51.100.1", proto="tcp", sport=42000, dport=[80, 87])
    case = Case("fixture", 6, _side("shared", 6, False), _side("shared", 6, True), query,
                "shared-limited" if limited else "shared")
    region = dict(src=["192.0.2.0", "192.0.2.7"], dst=[query["dst"]] * 2, sport=[42000] * 2, dport=[80, 87])
    cells = []
    for i, (source, lo, hi, lines) in enumerate(paths):
        src = [f"192.0.2.{source}", f"192.0.2.{source + 3}"]
        cell = dict(region=region | dict(src=src, dport=[lo, hi]), reason=None)
        cells.append(cell)
        if limited and i >= 3:
            cell.update(left=None, right=None, leftSteps=8 if i == 3 else 0, rightSteps=4 if i == 3 else 0,
                        reason=dict(kind="stepBudget", side="right" if i == 3 else "left",
                                    span=span(3) if i == 3 else None))
            continue
        packet = dict(sourceIp=src[0], sourcePort=42000, destinationIp=query["dst"], destinationPort=lo,
                      protocol="tcp", inIface=None, outIface=None)
        for side, first, second in (("left", "drop", "accept"), ("right", "accept", "drop")):
            actions = {4: "jump", 5: "jump", 6: second, 7: first, 8: "return", 9: first}
            steps = []
            for n in lines:
                line = abs(n)
                chain = "X" if line in (3, 7, 8, 9) else "INPUT"
                steps.append(step(chain, line, actions.get(line), hit=n > 0, target="X" if line in (4, 5) else None))
            if line == 2:
                outcome = dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP")
            else:
                verdict = actions[line].upper()
                outcome = dict(kind="ruleVerdict", verdict=verdict, message=verdict)
            cell[side] = dict(table="filter", entryChain="INPUT", packet=packet, steps=steps, stopChain=chain,
                              stopSpan=span(line), outcome=outcome)
            cell[side + "Steps"] = len(steps)
    return case, dict(model=dict(family="ipv4", proto="tcp", table="filter", chain="INPUT"),
                      leftUri="before.v4", rightUri="after.v4", region=region, diagnostics=[],
                      budget=limits | dict(stepsUsed=38 if limited else 76, regionsUsed=7),
                      cells=cells, verdict="DIFFERENT", firstDifference=0)


class CaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = {c.name: c for c in cases()}

    def test_fixed_inputs(self):
        self.assertEqual(len(self.items), 14)
        for size in (1000, 5000, 10000):
            for kind in ("dense", "wildcard", "negated", "shared"):
                case = self.items[f"{kind}-{size}"]
                self.assertEqual((case.size, case.kind), (size, kind))
                self.assertEqual(case.query["maxTotalSteps"], 50000)
                self.assertEqual(json.loads(case.files()["range.json"]), case.query)
                for rules in (case.left, case.right):
                    self.assertEqual(rules.count(b"\n-A "), size)
                    self.assertNotIn(b"\r", rules)
                    self.assertTrue(rules.endswith(b"\nCOMMIT\n"))
        for kind, fuel in (("negated", 8020), ("shared", 20026)):
            full, limited = self.items[f"{kind}-10000"], self.items[f"{kind}-limited-10000"]
            self.assertEqual((full.left, full.right), (limited.left, limited.right))
            self.assertEqual(full.query | dict(maxTotalSteps=fuel), limited.query)

    def test_point_counts_and_costs(self):
        for kind, opened, closed, costs in (
            ("dense", 32, 32, (4160, 4160)),
            ("wildcard", 40, 8, (26, 26)),
            ("negated", 4, 4, (1232, 820)),
            ("shared", 16, 4, (4064, 4052)),
        ):
            case = self.items[f"{kind}-1000"]
            for partition, cost in zip(("global", "local"), costs, strict=True):
                counts, spent = Counter(), 0
                for a, b, p, q in _boxes(case, partition):
                    key = _route(case, a, p)
                    pair = [_path(case, side, key) for side in ("left", "right")]
                    spent += sum(map(len, pair))
                    actions = tuple(path[-1]["event"].get("action", {"kind": "drop"})["kind"] for path in pair)
                    counts[actions] += (b - a + 1) * (q - p + 1)
                self.assertEqual(spent, cost)
                self.assertEqual(counts, Counter({("drop", "accept"): opened, ("accept", "drop"): closed,
                                                  ("drop", "drop"): 64 - opened - closed}))
        for size, cells in ((5000, 7), (10000, 8)):
            self.assertEqual(len(_boxes(self.items[f"shared-{size}"], "local")), cells)

    def test_reject_wrong_chain_evidence(self):
        case, report = shared_fixture(False)
        check(case, "local", report, 4)
        for index, offset, change in (
            (0, 0, dict(event=dict(kind="matched", action=dict(kind="jump", target="Y")))),
            (1, 2, dict(event=dict(kind="skipped", action=dict(kind="return")))),
            (2, 3, dict(chain="X")),
            (3, 4, dict(span=span(2))),
            (4, 0, dict(event=dict(kind="matched", action=dict(kind="jump", target="X")))),
            (6, -1, dict(chain="X")),
        ):
            bad = deepcopy(report)
            bad["cells"][index]["right"]["steps"][offset].update(change)
            with self.subTest(index=index), self.assertRaises(ValueError):
                check(case, "local", bad, 4)
        with self.assertRaises(ValueError):
            check(case, "global", report, 4)

    def test_reject_wrong_budget_evidence(self):
        case, report = shared_fixture(True)
        check(case, "local", report, 4)
        for change in (
            dict(reason=dict(kind="stepBudget", side="right", span=span(2))),
            dict(leftSteps=7, rightSteps=5),
            dict(left=report["cells"][2]["left"]),
        ):
            bad = deepcopy(report)
            bad["cells"][3].update(change)
            with self.assertRaises(ValueError):
                check(case, "local", bad, 4)
        report["cells"][4]["reason"]["span"] = span(4)
        with self.assertRaises(ValueError):
            check(case, "local", report, 4)


if __name__ == "__main__":
    unittest.main()
