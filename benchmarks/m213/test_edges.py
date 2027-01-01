"""Offline controls for the small M21.3 policies. No CLI invocation required."""

import unittest
from copy import deepcopy

if __package__:
    from . import edges
else:
    import edges
from check_m12 import LIMITS, span, step


def ufw_report():
    region = dict(src=["192.0.2.10"] * 2, dst=["198.51.100.20"] * 2, sport=[42000] * 2, dport=[80, 81])
    packet = dict(sourceIp=region["src"][0], destinationIp=region["dst"][0], protocol="tcp", sourcePort=42000,
                  destinationPort=80, inIface=None, outIface=None, ctstate="RELATED")
    child = "ufw-before-input"
    jump = step("INPUT", 4, "jump", target=child)
    end = step(child, 3)
    end["span"]["length"] = 17
    trace = dict(table="filter", entryChain="INPUT", packet=packet)
    left = trace | dict(stopChain=child, stopSpan=span(5), steps=[jump, step(child, 5, "accept")],
                        outcome=dict(kind="ruleVerdict", verdict="ACCEPT", message="ACCEPT"))
    right = trace | dict(stopChain="INPUT", stopSpan=span(2),
                         steps=[jump, step(child, 5, "accept", hit=False), end, step("INPUT", 2)],
                         outcome=dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP"))
    cell = dict(region=region, left=left, right=right, leftSteps=2, rightSteps=4, reason=None)
    return dict(verdict="DIFFERENT", firstDifference=0, leftUri="before.v4", rightUri="after.v4", diagnostics=[],
                model=dict(family="ipv4", proto="tcp", table="filter", chain="INPUT", ctstate="RELATED"),
                region=region, budget=LIMITS | dict(maxTotalSteps=6, stepsUsed=6, regionsUsed=1), cells=[cell])


class EdgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = {case.name: case for case in edges.cases()}

    def test_fixtures(self):
        self.assertEqual(len(self.items), 12)
        self.assertEqual(set(self.items), set(edges.RESULTS) | set(edges.DIAGNOSTICS))
        self.assertEqual(sum(len(d) for k, d in edges.DIAGNOSTICS.items() if k.startswith("edge-invalid-")), 13)
        for name, case in self.items.items():
            self.assertEqual(tuple(case.files()), (*edges.URIS, "range.json"))
            self.assertEqual(":" in case.query["src"], name == "edge-ipv6")
            if name.startswith("edge-invalid-"):
                self.assertEqual({d["side"] for d in edges.DIAGNOSTICS[name]}, {"left", "right"})
        quoted = self.items["edge-quoted"].left
        self.assertTrue(quoted.startswith(b"\xef\xbb\xbf*filter\r\n"))
        self.assertIn(rb'\"!-s\"', quoted)
        self.assertIn(b" ! -s ", quoted)

    def test_reject_wrong_diagnostic(self):
        name = "edge-invalid-lexer"
        case = self.items[name]
        items = edges.DIAGNOSTICS[name]
        edges.check(case, "global", dict(diagnostics=deepcopy(items)), 2)
        for index, changes in ((0, dict(span=dict(line=3, column=8, length=10))), (1, dict(tableIndex=None)),
                               (2, dict(tableIndex=0)), (3, dict(message="unterminated")),
                               (4, dict(sourceUri="before.v4"))):
            altered = deepcopy(items)
            altered[index].update(changes)
            with self.subTest(index=index), self.assertRaises(ValueError):
                edges.check(case, "global", dict(diagnostics=altered), 2)
        for bad in (items[:-1], items[:3] + items[3:][::-1]):
            with self.assertRaises(ValueError):
                edges.check(case, "local", dict(diagnostics=bad), 2)

    def test_reject_wrong_ufw_path(self):
        case = self.items["edge-ufw-related"]
        edges.check(case, "local", ufw_report(), 4)
        for i, changes in ((0, dict(event=dict(kind="matched", action=dict(kind="jump", target="X")))),
                           (1, dict(event=dict(kind="matched", action=dict(kind="accept")))),
                           (2, dict(span=span(3))), (3, dict(chain="ufw-before-input"))):
            report = ufw_report()
            report["cells"][0]["right"]["steps"][i].update(changes)
            with self.subTest(step=i), self.assertRaises(ValueError):
                edges.check(case, "local", report, 4)

    def test_reject_wrong_interruption(self):
        case = self.items["edge-ufw-limited"]
        report = ufw_report()
        report.update(verdict="UNKNOWN", firstDifference=None)
        report["budget"].update(maxTotalSteps=5, stepsUsed=5)
        reason = dict(kind="stepBudget", side="right", span=span(2))
        report["cells"][0].update(left=None, right=None, rightSteps=3, reason=reason)
        edges.check(case, "global", report, 3)
        for change in (dict(kind="stepLimit"), dict(side="left"), dict(span=span(3))):
            report["cells"][0]["reason"] = reason | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                edges.check(case, "global", report, 3)
