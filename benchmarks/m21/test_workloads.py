"""Guard the fixed inputs and the final default-policy step independently of CLI timing."""

import json
import unittest
from copy import deepcopy

if __package__:
    from .workloads import cases, check
else:
    from workloads import cases, check


class WorkloadsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = {case.name: case for case in cases()}

    def test_files(self):
        self.assertEqual(len(self.items), 10)
        for name, case in self.items.items():
            with self.subTest(name=name):
                files = case.files()
                self.assertEqual(set(files), {"before.v4", "after.v4", "range.json"})
                self.assertEqual(json.loads(files["range.json"]), case.query)
                for data in files.values():
                    self.assertTrue(data.endswith(b"\n"))
                    self.assertNotIn(b"\r", data)
                    self.assertLess(len(data), 4 << 20)
                for rules in (case.left, case.right):
                    self.assertTrue(rules.startswith(b"*filter\n:INPUT DROP\n"))
                    self.assertTrue(rules.endswith(b"\nCOMMIT\n"))
                    self.assertEqual(rules.count(b"\n-A "), case.size)

    def test_control_pairs(self):
        for name, variant, field, value in (
            ("miss-10000", "miss-complete-10000", "maxSteps", 10001),
            ("sparse-10000", "sparse-limited-10000", "maxTotalSteps", 10014),
        ):
            old, new = self.items[name], self.items[variant]
            self.assertEqual((old.left, old.right), (new.left, new.right))
            self.assertEqual(old.query | {field: value}, new.query)
        main, fallback = self.items["sparse-1000"], self.items["fallback-1000"]
        self.assertEqual(main.query, fallback.query)
        for a, b in ((main.left, fallback.left), (main.right, fallback.right)):
            self.assertEqual(b.count(b" ! --sport 1001"), 1)
            self.assertEqual(b.replace(b" ! --sport 1001", b""), a)

    def test_sparse_endpoints(self):
        for size in (1000, 5000, 10000):
            c = self.items[f"sparse-{size}"]
            self.assertEqual((c.query["src"], c.query["dport"]), ("192.0.2.0/30", [80, 83]))
            for rules, first, last in ((c.left, "DROP", "ACCEPT"), (c.right, "ACCEPT", "DROP")):
                rows = rules.decode().splitlines()[2:-1]
                self.assertEqual(len(set(rows)), size)
                m = size // 10
                for row in rows[:m - 1] + rows[m + 2:]:
                    port = int(row.split("--dport ")[1].split()[0])
                    self.assertTrue(83 < port <= 65535)
                self.assertEqual(rows[m - 1:m + 2], [
                    f"-A INPUT -s 192.0.2.0 -p tcp --dport 80 -j {first}",
                    f"-A INPUT -s 192.0.2.3 -p tcp --dport 83 -j {last}",
                    "-A INPUT -p tcp --dport 80:83 -j DROP",
                ])

    def test_terminal_budget(self):
        c = self.items["miss-10000"]
        self.assertEqual(c.left, c.right)
        self.assertEqual(c.left.count(b"-A INPUT -p tcp --dport 81 -j ACCEPT\n"), 10000)
        self.assertEqual((c.query["dport"], c.query["maxSteps"], c.query["maxTotalSteps"]), (80, 10000, 50000))
        cell = dict(leftSteps=10000, rightSteps=0, left=None, right=None,
                    reason=dict(kind="stepLimit", side="left", span=dict(line=2, column=1, length=6)))
        report = dict(verdict="UNKNOWN", firstDifference=None, budget=dict(stepsUsed=10000), cells=[cell])
        for partition in ("global", "local"):
            check(c, partition, report, 3)
            for change in [dict(kind="stepBudget"), dict(side="right"), dict(span=None)]:
                bad = deepcopy(report)
                bad["cells"][0]["reason"].update(change)
                with self.assertRaises(ValueError):
                    check(c, partition, bad, 3)
            with self.assertRaises(ValueError):
                check(self.items["miss-complete-10000"], partition, report, 3)

    def test_overflow_lower_bound(self):
        c = self.items["overflow-10000"]
        self.assertEqual(c.left, c.right)
        self.assertEqual(c.query["dport"], [80, 81])
        rows = c.left.decode().splitlines()[4:-1]
        _, chain, _, proto, _, target = rows[1].split()
        self.assertEqual(proto, "udp")
        self.assertEqual(rows.count(rows[1]), 9997)
        self.assertEqual(rows[0], f"-A INPUT -j {chain}")
        self.assertEqual(rows[-2:], [f"-A {chain} -p tcp --dport {p} -j ACCEPT" for p in (80, 81)])
        names = sum(len(json.dumps(s)) - 2 for s in (chain, target))
        self.assertGreater(2 * 2 * 9997 * names, 16 << 20)
        check(c, "global", None, 2)
        with self.assertRaises(ValueError):
            check(c, "global", {}, 2)


if __name__ == "__main__":
    unittest.main()
