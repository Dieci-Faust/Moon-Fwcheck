"""Negative controls for the packet checker, independent of a built CLI."""

import unittest
from ipaddress import ip_address
from itertools import product

if __package__:
    from . import differential as diff
else:
    import differential as diff


class Differential(unittest.TestCase):
    def test_wrong_grid_at_budget_boundary(self):
        # A genuine global report is semantically valid but cannot establish
        # the candidate's 17-cell completion or its 95/96-step boundary.
        for label, slots, fuel, old, new in [
            ("same-95", 256, 95, (256, 95, 32), (17, 95, 2560)),
            ("same-96", 256, 96, (256, 96, 33), (17, 96, 4096)),
            ("slots-16", 16, 50000, (16, 96, 33), (16, 90, 2560)),
            ("slots-17", 17, 50000, (17, 102, 34), (17, 96, 4096)),
        ]:
            for role, (used, steps, points) in (("global", old), ("local", new)):
                with self.subTest(label=label, role=role):
                    budget = diff.FULL | dict(maxRegions=slots, maxTotalSteps=fuel,
                                              regionsUsed=used, stepsUsed=steps)
                    report = dict(budget=budget, firstDifference=None)
                    diff.control(role, label, report, range(points))
                    with self.assertRaises(ValueError):
                        diff.control("local" if role == "global" else "global", label, report, range(points))

    def test_interior_path_is_checked_even_with_same_verdict(self):
        # A single, internally consistent rectangle with both sides skipping
        # the rule. Moving a match from outside to the centre invalidates it.
        query = dict(src="192.0.2.1", dst="198.51.100.1", proto="tcp", sport=[999, 1001], dport=[22, 24])
        base = (int(ip_address(query["src"])), int(ip_address(query["dst"])), 999, 22)
        region = {k: [query[k]] * 2 for k in ("src", "dst")} | dict(sport=query["sport"], dport=query["dport"])
        packet = dict(sourceIp=query["src"], destinationIp=query["dst"], sourcePort=999, destinationPort=22,
                      protocol="tcp", inIface=None, outIface=None)

        def model(sport):
            rule = ("tcp", None, [(2, (sport,), False), (3, (1,), False)], "DROP", False)
            return {p: (diff.oracle(("DROP", {"INPUT": [rule]}), p, "tcp", None),) * 2
                    for p in product([0], [0], range(3), range(3))}

        outside = model(3)
        steps, stop, _, outcome = outside[0, 0, 0, 0][0]
        trace = dict(table="filter", entryChain="INPUT", packet=packet, steps=steps, outcome=outcome,
                     stopChain=stop, stopSpan=steps[-1]["span"])
        cell = dict(region=region, left=trace, right=trace, leftSteps=2, rightSteps=2, reason=None)
        report = dict(model=dict(table="filter", chain="INPUT", family="ipv4", proto="tcp"),
                      leftUri="left", rightUri="right", region=region, cells=[cell], diagnostics=[],
                      verdict="EQUIVALENT", firstDifference=None, budget=diff.FULL | dict(stepsUsed=4, regionsUsed=1))
        self.assertEqual(len(diff.check(report, 0, query, base, outside)), 9)
        with self.assertRaisesRegex(ValueError, "paths disagree"):
            diff.check(report, 0, query, base, model(1))

    def test_interrupt_only_binds_observed_prefix(self):
        def paths(value, second=1):
            rules = [("tcp", None, [(3, (n,), False)], "ACCEPT", False) for n in (value, second)]
            return (diff.oracle(("DROP", {"INPUT": rules}), (0, 0, 0, 0), "tcp", None),) * 2

        skipped, matched = paths(1), paths(0)
        costs, reason, observed = diff.prefix(skipped, 1, 1)
        self.assertEqual((costs, reason["kind"], reason["side"], reason["span"]["line"]),
                         ({"left": 1, "right": 0}, "stepLimit", "left", 4))
        self.assertNotEqual(observed, diff.prefix(matched, 1, 1)[2])
        self.assertEqual(diff.prefix(skipped, 0, 1), diff.prefix(matched, 0, 1))
        self.assertEqual(diff.prefix(skipped, 3, 5)[1], dict(kind="stepBudget", side="right", span=None))
        changed = (skipped[0], paths(1, 0)[1])
        self.assertEqual(diff.prefix(skipped, 4, 5), diff.prefix(changed, 4, 5))
        self.assertNotEqual(diff.prefix(skipped, 5, 5), diff.prefix(changed, 5, 5))

    def test_net_gain_does_not_hide_losses_or_conflicts(self):
        same, different = ("DROP", "DROP"), ("ACCEPT", "DROP")
        truth = {i: tuple((dict(verdict=v),) for v in pair)
                 for i, pair in enumerate([same, different, different, same, different])}
        stats = diff.compare({0: same, 1: different}, {0: different, 2: different, 3: same}, truth)
        self.assertEqual(stats, dict(packets=5, different=3, common=1, conflicts=1, gained=2,
                                     gainedDifferent=1, lost=1, lostDifferent=1, bothUnknown=1, missedDifferent=1))


if __name__ == "__main__":
    unittest.main()
