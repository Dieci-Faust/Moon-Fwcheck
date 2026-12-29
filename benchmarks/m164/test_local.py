"""Check the archived M16.4.2 measurements against the same inputs and hand counts."""

import json
import unittest

if __package__:
    from . import run
else:
    import run


class LocalPartition(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def read(path):
            return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=run.unique_object)

        cls.baseline = read(run.REFERENCE)["cases"]
        data = read(run.REFERENCE.with_name("local.json"))
        cls.meta, cls.rows = data["meta"], data["cases"]

    def test_same_inputs_and_controls(self):
        self.assertEqual(set(self.rows), {c.name for c in run.cases()})
        self.assertEqual((self.meta["warmups"], self.meta["rounds"]), (2, 7))
        self.assertEqual(self.meta["sampleColumns"], ["elapsedNs", "peakResidentBytes"])
        self.assertEqual(set(self.meta["executables"]), {"native", "wasm"})
        for digest in (self.meta["sourceSHA256"], *self.meta["executables"].values()):
            self.assertRegex(digest, "^[0-9a-f]{64}$")
        for name, row in self.rows.items():
            with self.subTest(name=name):
                old = self.baseline[name]
                for key in ("inputSHA256", "family", "query", "rules", "referenceSegments",
                            "referenceProduct", "totalPackets"):
                    self.assertEqual(row[key], old[key])
                self.assertEqual(row["samples"].keys(), self.meta["executables"].keys())
                for samples in row["samples"].values():
                    self.assertEqual(len(samples), 7)
                    for ns, peak in samples:
                        self.assertTrue(all(type(v) is int and v > 0 for v in (ns, peak)))
                self.assertRegex(row["outputSHA256"], "^[0-9a-f]{64}$")
                self.assertTrue(0 < row["outputBytes"] <= run.REPORT_LIMIT)
                self.assertEqual(row["blocks"].keys(), row["packets"].keys())
                self.assertEqual(sum(row["packets"].values()), row["totalPackets"])
                self.assertEqual(row["unknownPackets"], row["totalPackets"] - row["packets"].get("both", 0))
                self.assertLessEqual(row["unknownPackets"], old["unknownPackets"])
                self.assertEqual(row["assigned"], sum(row["blocks"].values()) - row["blocks"].get("regionLimit", 0))
                first = 4 if name.startswith("early") else {"late": 12, "v6-goto": 4}.get(name)
                self.assertEqual(row["firstDifference"], first)
                self.assertEqual(row["verdict"], "DIFFERENT" if first is not None else
                                 "UNKNOWN" if row["unknownPackets"] else "EQUIVALENT")
                if name in ("axis-1", "slots-0", "v6-miss") or name.startswith(("alternating-", "many-")):
                    for key in old.keys() - {"samples"}:
                        self.assertEqual(row[key], old[key], key)

    def test_correlated_axes_and_budgets(self):
        # Two interior hits split each active axis twice each. Both sides save
        # two steps at the first hit and one at the second. Goto adds one per side.
        for name, row in self.rows.items():
            if name.startswith(("axis-", "early")) or name in ("late", "v6-goto", "slots-255"):
                axes = int(name[-1]) if name.startswith("axis-") else 4
                cells = 4 * axes + 1
                self.assertEqual(row["blocks"], {"both": cells}, name)
                self.assertEqual(row["steps"], cells * (8 if name == "v6-goto" else 6) - 6, name)
        zero, single = self.rows["fuel-0"], self.rows["per-side-1"]
        self.assertEqual((zero["steps"], zero["blocks"]), (0, {"stepBudget": 17}))
        self.assertEqual((single["steps"], single["blocks"]), (18, {"stepLimit": 16, "both": 1}))
        self.assertEqual(single["packets"], {"stepLimit": 4095, "both": 1})

    def test_scaled_ipv6_prefix(self):
        # One gap and seven cells per singleton source, then a final gap.
        # The j-th hit (one-based) costs 2*j instead of 2*(n+1).
        for n in (8, 32, 128):
            row = self.rows[f"v6-scale-{n}"]
            assigned = min(8 * n + 1, 256)
            costs = [2 * (i // 8 + 1 if i % 8 == 4 else n + 1) for i in range(assigned)]
            self.assertEqual(row["steps"], min(sum(costs), 50000))
            self.assertEqual(row["assigned"], assigned)
            if n == 8:
                self.assertEqual(row["blocks"], {"both": assigned})
                continue
            # The 32nd hit has source 94. The assigned prefix covers 0..94.
            slab = (4 * n)**3
            packets = {"regionLimit": (4 * n - 95) * slab, "both": 95 * slab}
            if n == 128:
                # 27 groups plus the gap before source 82 fit in 50,000 steps.
                self.assertTrue(sum(costs[:217]) <= 50000 < sum(costs[:218]))
                packets.update(both=82 * slab, stepBudget=13 * slab)
                self.assertEqual(row["blocks"], {"both": 217, "stepBudget": 39, "regionLimit": 2})
            else:
                self.assertEqual(row["blocks"], {"both": 256, "regionLimit": 1})
            self.assertEqual(row["packets"], packets)


if __name__ == "__main__":
    unittest.main()
