"""Direction, accounting and integrity checks using the fixed demo reports."""

import json
import unittest
from copy import deepcopy
from ipaddress import IPv4Address

if __package__:
    from . import run, samples
else:
    import run
    import samples


class ResultsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {c.name: c for c in samples.cases()}

    def demo(self, name, code=4):
        raw = (samples.DEMO / "reports" / (name + ".json")).read_bytes()
        return run.check_output(self.cases[name], "global", code, raw, b"")

    def test_direction_and_cumulative_steps(self):
        for budget, counts, gained, lost in [
            (12, [0, 0, 6, 26], None, None),
            (13, [2, 0, 6, 24], {"cell": 3, "steps": 13}, None),
            (41, [6, 2, 24, 0], {"cell": 3, "steps": 13}, {"cell": 5, "steps": 20}),
        ]:
            stats = run.coverage(self.demo(f"ports-{budget}", 3 if budget == 12 else 4))
            self.assertEqual(stats["steps"], budget)
            self.assertEqual([stats[k] for k in ("gained", "lost", "same", "unknown")], counts)
            self.assertEqual(stats["first"], dict(gained=gained, lost=lost))

    def test_missing_paths_cannot_confirm_a_change(self):
        report = self.demo("ports-12", 3)
        # Cell 3 has already paid for the left trace. The independent answer
        # must have no influence on either its status or its observed evidence.
        cell = report["cells"][3]
        self.assertEqual((cell["leftSteps"], cell["rightSteps"]), (2, 0))
        expected = {(int(IPv4Address(f"192.0.2.{i}")), int(IPv4Address("198.51.100.20")), 42000, 24):
                    {"left": "DROP", "right": "ACCEPT"} for i in (0, 1)}
        subset = {"cells": [cell]}
        self.assertEqual(samples.observe(self.cases["ports-12"], subset, expected),
                         [{"cell": 0, "reason": "stepBudget"}] * 2)
        with self.assertRaisesRegex(ValueError, "missing"):
            samples.observe(self.cases["ports-12"], {"cells": []}, expected)
        with self.assertRaisesRegex(ValueError, "repeated"):
            samples.observe(self.cases["ports-12"], {"cells": [cell, cell]}, expected)

    def test_noncontiguous_ssh_membership_and_wrong_path(self):
        report = self.demo("ssh")
        expected = {}
        for i in range(256):
            packet = int(IPv4Address(f"192.0.2.{i}")), int(IPv4Address("198.51.100.20")), 42000, 22
            hit = dict(matches=[False, False, True], line=8, verdict="ACCEPT", steps=3)
            miss = dict(matches=[False, False, False], line=3, verdict="DROP", steps=4)
            expected[packet] = {"left": hit, "right": hit if i == 10 else miss}
        observed = samples.observe(self.cases["ssh"], report, expected)
        self.assertEqual([x["cell"] for x in observed], [0] * 10 + [1] + [2] * 245)
        for key, change in [("span", {"line": 7}), ("event", {"action": {"kind": "drop"}})]:
            damaged = deepcopy(report)
            damaged["cells"][0]["left"]["steps"][0][key].update(change)
            with self.assertRaises(ValueError):
                samples.observe(self.cases["ssh"], damaged, expected)

    def test_overflow_is_not_an_unknown_or_an_input_error(self):
        case = next(c for c in run.workloads.cases() if c.kind == "overflow")
        for err in (b"", b"moon-fwcheck: invalid input\n"):
            with self.assertRaises(ValueError):
                run.check_output(case, "local", 2, b"", err)

    def test_sample_statistics_recomputed_without_warmup(self):
        row = dict(warmupSamples=[dict(ns=99, peakBytes=100)], samples=[dict(ns=8, peakBytes=16)],
                   medianNs=8, medianPeakBytes=16, maxPeakBytes=16)
        meta = dict(warmups=1, rounds=1)
        self.assertEqual(run.statistics(row, meta)["maxPeakBytes"], 16)
        for change in (dict(maxPeakBytes=100), dict(medianNs=8.0), dict(samples=[])):
            with self.assertRaises(ValueError):
                run.statistics(row | change, meta)

    def test_review_requires_build_and_environment(self):
        meta = json.loads(run.REFERENCE.read_bytes())["meta"]
        run.check_metadata(meta)
        for key in ("sourceSHA256", "executables", "utc", "toolchain", "system", "timeoutSeconds"):
            with self.subTest(missing=key), self.assertRaises(ValueError):
                run.check_metadata({k: v for k, v in meta.items() if k != key})
        for change in (
            dict(warmups=False), dict(rounds=0), dict(timeoutSeconds=True), dict(sourceSHA256="z" * 64),
            dict(executables={"native": "0" * 64}), dict(executables=meta["executables"] | {"wasm": "abc"}),
            dict(utc="2027-01-01T00:00:00+01:00"), dict(toolchain=[]), dict(system={}),
            dict(system=meta["system"] | {"logicalCPUs": True}),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                run.check_metadata(meta | change)
        run.check_metadata(meta | dict(system=meta["system"] | dict(cpu="", logicalCPUs=None)))

    def test_oracle_order_defines_observation_indices(self):
        def line(sample, port):
            answers = dict(matches=[False] * (1 if sample == "ports" else 3))
            return json.dumps(dict(sample=sample, src="192.0.2.0", dst="198.51.100.20", sport=42000,
                                   dport=port, left=answers, right=answers)).encode() + b"\n"

        for first in (line("ports", 24), line("ssh", 22), line("ports", 21)):
            with self.assertRaisesRegex(ValueError, "out-of-order M23"):
                samples.load_truth(first + line("ports", 21))


if __name__ == "__main__":
    unittest.main()
