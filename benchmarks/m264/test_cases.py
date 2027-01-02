"""Pin the packet paths behind the fixed counterexamples without a CLI."""

import json
import sys
import unittest
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m264 import cases


class CasesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = list(cases.examples())
        cls.by_name = {name: (q, files, base, paths) for name, q, files, base, paths in cls.rows}

    def test_domains(self):
        self.assertEqual(len(self.by_name), len(self.rows))
        self.assertLessEqual(len(self.rows), 16)
        families = set()
        for name, q, files, base, paths in self.rows:
            with self.subTest(name=name):
                families.add((":" in q["src"], q["proto"]))
                self.assertEqual(set(files), {"left", "right", "range.json"})
                self.assertEqual(json.loads(files["range.json"]), q)
                self.assertEqual(base[2:], (0, 65532))
                self.assertEqual(set(paths), set(product(range(4), repeat=4)))
        self.assertEqual(families, set(product((False, True), ("tcp", "udp"))))

    def test_both_orders(self):
        for name in ("overlap", "both-sides"):
            q, files, base, paths = self.by_name[name]
            rev, swapped, origin, back = self.by_name[name + "-reverse"]
            self.assertEqual((q, base), (rev, origin))
            self.assertEqual((files["left"], files["right"]), (swapped["right"], swapped["left"]))
            self.assertEqual(back, {p: pair[::-1] for p, pair in paths.items()})

    def test_port_transitions(self):
        # Compare actual integer paths on adjacent ports, including skips.
        for name, cuts in [
            ("overlap", [(1, 2)] * 4),
            ("both-sides", [(1, 2)] * 4),
            ("one-cut", [(1, 2), (1,), (1, 2), (1, 2)]),
            ("shifted", [(1, 2), (1, 2), (2, 3), (1, 2)]),
            ("multiport", [(1, 2, 3), (1, 2, 3), (1, 3), (1, 2, 3)]),
            ("shadow", [(1, 2), (), (1, 2), (1, 2)]),
            ("calls", [(1, 2, 3), (), (1, 2, 3), (1, 2, 3)]),
        ]:
            paths = self.by_name[name][-1]
            for src, expected in enumerate(cuts):
                row = [paths[src, 0, 0, port] for port in range(4)]
                actual = tuple(i for i in range(1, 4) if row[i - 1] != row[i])
                self.assertEqual(actual, expected, (name, src))

    def test_inner_selectors(self):
        dst = self.by_name["destination"][-1]
        sport = self.by_name["source-port"][-1]
        for s, d, p in product(range(4), repeat=3):
            self.assertEqual(dst[s, d, p, 0] != dst[s, d, p, 1], s == 1 or d == 1)
            self.assertEqual(sport[s, d, p, 2] != sport[s, d, p, 3], s == 2 or p in (0, 2))

    def test_first_difference_budget(self):
        paths = self.by_name["one-cut"][-1]
        changes = {p for p, (a, b) in paths.items() if a[-1]["verdict"] != b[-1]["verdict"]}
        self.assertEqual(changes, set(product((2, 3), range(4), range(4), (0,))))
        prefix = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (2, 0)]
        costs = [sum(len(side[0]) for side in paths[s, 0, 0, p]) for s, p in prefix]
        self.assertEqual(costs, [5, 2, 6, 5, 6, 4])
        bounds = [("slots", "maxRegions", len(prefix)), ("steps", "maxTotalSteps", sum(costs))]
        for label, key, limit in bounds:
            for value in (limit - 1, limit):
                q, _, _, same = self.by_name[f"one-cut-{label}-{value}"]
                self.assertEqual(q[key], value)
                self.assertEqual(same, paths)

    def test_equivalence(self):
        for name in ("shadow", "calls", "clipped-self"):
            for a, b in self.by_name[name][-1].values():
                self.assertEqual(a[-1]["verdict"], b[-1]["verdict"], name)


if __name__ == "__main__":
    unittest.main()
