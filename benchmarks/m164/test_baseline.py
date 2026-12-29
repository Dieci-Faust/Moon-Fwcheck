"""Verify archived M16.3 measurements from the fixed workload definitions, without timing in CI."""

import json
import unittest
from copy import deepcopy
from ipaddress import ip_network
from math import prod

if __package__:
    from . import run
else:
    import run


class Baseline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(run.REFERENCE.read_text(encoding="utf-8"), object_pairs_hook=run.unique_object)
        cls.rows = cls.data["cases"]

    def test_measurements_and_volume(self):
        cases = list(run.cases())
        self.assertEqual(len(cases), 24)
        self.assertEqual(len(self.rows), len(cases))
        meta = self.data["meta"]
        self.assertEqual((meta["warmups"], meta["rounds"]), (2, 7))
        self.assertEqual(meta["sampleColumns"], ["elapsedNs", "peakResidentBytes"])
        self.assertEqual(set(meta["executables"]), {"native", "wasm"})
        for digest in (meta["sourceSHA256"], *meta["executables"].values()):
            self.assertRegex(digest, "^[0-9a-f]{64}$")
        for case in cases:
            row = self.rows[case.name]
            with self.subTest(name=case.name):
                for key, value in run.describe(case).items():
                    self.assertEqual(row[key], value)
                self.assertRegex(row["outputSHA256"], "^[0-9a-f]{64}$")
                self.assertTrue(0 < row["outputBytes"] <= run.REPORT_LIMIT)
                self.assertEqual(row["samples"].keys(), meta["executables"].keys())
                for samples in row["samples"].values():
                    self.assertEqual(len(samples), 7)
                    for ns, peak in samples:
                        self.assertTrue(all(type(v) is int and v > 0 for v in (ns, peak)))
                q = case.query
                addresses = prod(ip_network(q[k]).num_addresses for k in ("src", "dst"))
                ports = prod(p[1] - p[0] + 1 if isinstance(p, list) else 1 for p in (q["sport"], q["dport"]))
                blocks, packets = row["blocks"], row["packets"]
                self.assertEqual(blocks.keys(), packets.keys())
                self.assertEqual(addresses * ports, row["totalPackets"])
                self.assertEqual(sum(packets.values()), addresses * ports)
                self.assertEqual(row["unknownPackets"], addresses * ports - packets.get("both", 0))
                assigned = min(prod(case.segments), q.get("maxRegions", 256))
                self.assertEqual(row["assigned"], assigned)
                self.assertEqual(sum(blocks.values()) - blocks.get("regionLimit", 0), assigned)
                self.assertLessEqual(blocks.get("regionLimit", 0), 4 if assigned else 1)
                self.assertLessEqual(row["steps"], q.get("maxTotalSteps", 50000))
                changed = case.name in ("early", "early-slots-157", "early-fuel-938", "v6-goto")
                self.assertEqual(row["firstDifference"], 156 if changed else None)
                self.assertEqual(row["verdict"], "DIFFERENT" if changed else
                                 "UNKNOWN" if row["unknownPackets"] else "EQUIVALENT")

    def test_four_axes_and_witness(self):
        # The first 256 cells cover two full source addresses, then 2 * (8 + 1) more packets.
        for i in (1, 2, 3):
            row = self.rows[f"axis-{i}"]
            self.assertEqual((row["steps"], row["packets"]), (6 * (5**i - 1), {"both": 4096}))
        for name in ("axis-4", "early", "late", "v6-goto"):
            row = self.rows[name]
            self.assertEqual(row["steps"], 1532 + (512 if name == "v6-goto" else 0))
            self.assertEqual(row["blocks"], {"both": 256, "regionLimit": 4})
            self.assertEqual(row["packets"], {"both": 1042, "regionLimit": 3054})
        self.assertEqual(self.rows["v6-miss"]["packets"], {"both": 4096})
        self.assertEqual(self.rows["v6-miss"]["steps"], 4)
        self.assertEqual(self.rows["slots-255"]["unknownPackets"], 3056)
        # Before (1,1,1,1) the prefix has volume 8^3 + 8^2 + 8 + 1 = 585.
        for name, steps in (("early-slots-156", 936), ("early-slots-157", 938),
                            ("early-fuel-937", 937), ("early-fuel-938", 938)):
            self.assertEqual(self.rows[name]["steps"], steps)
            self.assertEqual(self.rows[name]["packets"]["both"], 585 + int(steps == 938))

    def test_limits_and_true_boundaries(self):
        for prefix, total, assigned in (("", 4096, 1042), ("many-", 65536, 256)):
            self.assertEqual(self.rows[prefix + "slots-0"]["packets"], {"regionLimit": total})
            self.assertEqual(self.rows[prefix + "fuel-0"]["packets"],
                             {"stepBudget": assigned, "regionLimit": total - assigned})
        self.assertEqual(self.rows["per-side-1"]["packets"], {"stepLimit": 1041, "both": 1, "regionLimit": 3054})
        for n in (255, 256, 257):
            row = self.rows[f"alternating-{n}"]
            self.assertEqual(row["unknownPackets"], max(0, n - 256))
            # Nine multiport rules cover groups of 15 odd ports. Even ports reach the default.
            self.assertEqual(row["steps"], 2 * sum(1 + p // 30 if p % 2 else 10 for p in range(min(n, 256))))
        for n in (8, 32, 128):
            row = self.rows[f"v6-scale-{n}"]
            self.assertEqual(row["referenceProduct"], (2 * n + 1)**4)
            self.assertEqual(row["steps"], min(50000, 256 * 2 * (n + 1)))
            self.assertEqual(row["blocks"]["both"], min(256, 50000 // (2 * (n + 1))))
        # The first 256 of 257 dport bands cover 383 ports. The first 193
        # cover 1 + 96 * (1 + 2) = 289, before the shared budget runs out.
        self.assertEqual(self.rows["v6-scale-128"]["packets"],
                         {"both": 289, "stepBudget": 383 - 289, "regionLimit": 512**4 - 383})

    def test_byte_replay_ignores_timing_only(self):
        other = deepcopy(self.data)
        row = other["cases"]["axis-4"]
        row["samples"]["native"][0][0] += 1
        run.check_reference(other)
        row["outputSHA256"] = "0" * 64
        with self.assertRaises(ValueError):
            run.check_reference(other)
        with self.assertRaises(ValueError):
            run.check_reference({"cases": {}})


if __name__ == "__main__":
    unittest.main()
