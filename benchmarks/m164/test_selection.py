"""Check the M16.4.4 archives and distinguish coverage gains from losses."""

import json
import unittest
from pathlib import Path
from statistics import median

if __package__:
    from . import selection
else:
    import selection


class Selection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archives = {}
        for target in ("native", "wasm"):
            path = Path(__file__).with_name(f"selection-{target}.json")
            cls.archives[target] = json.loads(path.read_bytes(), object_pairs_hook=selection.run.unique_object)

    def test_same_work_and_paths(self):
        cases = {case.name: case for case in selection.cases()}
        for target, data in self.archives.items():
            meta = data["meta"]
            self.assertEqual((meta["target"], meta["rounds"], meta["warmups"]), (target, 7, 2))
            self.assertEqual(meta["partitionFlags"], {"global": "global", "old": None, "local": "local"})
            self.assertEqual(meta["executables"]["global"], meta["executables"]["local"])
            self.assertNotEqual(meta["executables"]["old"], meta["executables"]["local"])
            self.assertEqual(cases.keys(), data["cases"].keys())
            for name, case in cases.items():
                with self.subTest(target=target, name=name):
                    record = data["cases"][name]
                    for key, value in selection.run.describe(case).items():
                        self.assertEqual(record[key], value)
                    rows = record["variants"]
                    self.assertEqual(rows.keys(), meta["executables"].keys())
                    for role, row in rows.items():
                        self.assertEqual(len(row["samples"]), 7)
                        ns, peaks = zip(*row["samples"], strict=True)
                        self.assertGreater(min(*ns, *peaks), 0)
                        self.assertEqual((row["medianNs"], row["medianPeakBytes"]), (median(ns), median(peaks)))
                        self.assertEqual(row["decided"] + row["unknownPackets"], row["totalPackets"])
                        self.assertEqual(row["decided"], row["packets"]["both"])
                        other = self.archives["wasm"]["cases"][name]["variants"][role]
                        for key in row.keys() - {"samples", "medianNs", "medianPeakBytes"}:
                            self.assertEqual(row[key], other[key], key)
                    for a, b in (("global", "old"), ("global", "local"), ("old", "local")):
                        delta = record["comparisons"][f"{a}->{b}"]
                        self.assertEqual((delta["lost"], delta["conflicts"]), (0, 0))
                        self.assertEqual(delta["common"], rows[a]["decided"])
                        self.assertEqual(delta["common"] + delta["gained"], rows[b]["decided"])

    def test_dense_prefix(self):
        # Row i costs 2*i steps (one-based). The next 126 addresses miss
        # together. Subsequent rows each have two misses and a singleton.
        cases = self.archives["wasm"]["cases"]
        used = 130 * 131 + 514 + sum(2 * 514 + 2 * i for i in range(131, 155)) + 514 + 310
        self.assertEqual(50000 - used, 120)
        for name in ("scanf", "skew-source", "skew-port"):
            rows = cases[name]["variants"]
            self.assertEqual((rows["global"]["decided"], rows["global"]["steps"]), (1024, 768))
            local = rows["local"]
            self.assertEqual(local["blocks"], dict(both=205, stepBudget=51, regionLimit=2))
            self.assertEqual((local["decided"], local["steps"]), (280 * 512 + 175, 50000))
        self.assertEqual(cases["scanf-tight"]["variants"]["local"]["decided"], 27 * 512)
        self.assertEqual(cases["scanf-reversed"]["variants"]["local"]["decided"], 130 * 512)
        holes = cases["port-holes"]["variants"]
        self.assertEqual(holes["local"]["decided"], 65536 + 213)
        self.assertEqual(holes["local"]["outputSHA256"], holes["old"]["outputSHA256"])
        for name in ("single-axis", "alternating-257", "overlap"):
            self.assertEqual(len({v["outputSHA256"] for v in cases[name]["variants"].values()}), 1)

    def test_net_zero_can_hide_regressions(self):
        before = [(((0, 3),), b"a"), (((4, 5),), None)]
        after = [(((0, 1),), None), (((2, 5),), b"b")]
        self.assertEqual(selection.compare(before, after), dict(common=2, gained=2, lost=2, conflicts=2))


if __name__ == "__main__":
    unittest.main()
