"""Offline negative controls for the probe reader and the two stored builds."""

import csv
import json
import math
import tempfile
import unittest
from pathlib import Path

if __package__:
    from . import profile_cli as p
else:
    import profile_cli as p


class ProbeTest(unittest.TestCase):
    def setUp(self):
        self.case = next(p.cases.cases())
        self.spans = [1, 8, 5, 2, 1, 1, 1, 1, 7, 5, 4, 1, 6]
        self.calls = [1, 1, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 512]

    def raw(self, flags=(0, 0, 0)):
        return json.dumps([self.spans, self.calls, flags, 20]).encode() + b"\r\n"

    def test_nested(self):
        # 21 us top-level + 20 us calibration. Nested spans overlap.
        fields = p.probe(self.raw(), self.case, "local", 41000)
        self.assertEqual((fields["admission"], fields["encode"], fields["probePair"]), (3, 2, 20 / 512))
        with self.assertRaisesRegex(ValueError, "process duration"):
            p.probe(self.raw(), self.case, "local", 38000)
        for i, bad in ((2, 7), (9, 8), (10, 6), (12, 22), (5, -1), (1, True), (2, 1e309)):
            with self.subTest(i=i, bad=bad), self.assertRaises(ValueError):
                original = self.spans[i]
                self.spans[i] = bad
                p.probe(self.raw(), self.case, "local", 100000)
            self.spans[i] = original

    def test_calls_and_fallback(self):
        shared = next(c for c in p.cases.cases() if c.name == "shared-10000")
        p.probe(self.raw([0, 0, 1]), shared, "local", 50000)
        with self.assertRaises(ValueError):
            p.probe(self.raw(), shared, "local", 50000)
        with self.assertRaises(ValueError):
            p.probe(self.raw([0, 0, 1]), shared, "global", 50000)
        self.calls[2] = 1
        with self.assertRaises(ValueError):
            p.probe(self.raw(), self.case, "local", 50000)

    def test_table_separates_grid_and_duration(self):
        reference = p.decode((p.HERE / "reference.json").read_bytes())
        case = self.case.name
        summary = dict(cases=reference, timings={case: {"local": {"wasm": dict(partition=123.45)}}})
        row, = csv.DictReader(p.table(summary).decode().splitlines())
        self.assertEqual((row["grid"], row["partition"]), ("local", "123.45"))

    def test_archived_medians_match_documented_digest(self):
        # Check the published table, never the timings of a new run.
        data = (p.HERE / "medians.csv").read_bytes().replace(b"\r\n", b"\n")
        lines = (p.HERE / "README.md").read_text(encoding="utf-8").splitlines()
        records = [line for line in lines if line.startswith("| medians.csv |")]
        self.assertEqual(records, [f"| medians.csv | `{p.digest(data)}` |"])

    def test_portable_results_cover_the_fixed_inputs(self):
        reference = p.decode((p.HERE / "reference.json").read_bytes())
        workloads = list(p.cases.cases())
        self.assertEqual(set(reference), {c.name for c in workloads})
        expected = set()
        for case in workloads:
            fixed = reference[case.name]
            self.assertEqual(fixed["inputs"], {k: p.digest(v) for k, v in case.files().items()})
            self.assertEqual(fixed["query"], case.query)
            self.assertEqual(fixed["rulesPerSide"], case.size)
            expected.update((case.name, part, target) for target, part in p.measure.ORDER)
        with (p.HERE / "medians.csv").open(encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream):
                expected.remove((row["case"], row["grid"], row["target"]))
                result = reference[row["case"]][row["grid"]]
                self.assertEqual(int(row["reportBytes"]), result["stdoutBytes"])
                for key in ("cells", "steps", "decided", "unknown", "gained", "lost"):
                    self.assertEqual(int(row[key]), result["evidence"][key])
                for key in (*p.stage.PHASES, "probePair", "admission", "encode", "medianNs",
                            "medianPeakBytes", "maxPeakBytes", "timedNs", "timedPeakBytes"):
                    value = float(row[key])
                    self.assertTrue(math.isfinite(value) and value >= 0)
        self.assertFalse(expected)

    def test_staged_sources(self):
        plain = p.stage.sources(p.stage.ROOT)
        timed = p.stage.instrument(plain)
        self.assertNotEqual(plain, timed)
        self.assertNotIn("internal/verify/probes.mbt", plain)
        for anchor in (b"", b"report.check_snapshot()\nreport.check_snapshot()"):
            key = "internal/verify/comparison_report.mbt"
            with self.assertRaises(ValueError):
                p.stage.instrument(plain | {key: plain[key].replace(b"report.check_snapshot()", anchor)})

    def test_raw_pair(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            path = folder / "raw" / self.case.name / "global-native"
            path.parent.mkdir(parents=True)
            data = b"{}\n"
            for suffix, blob in ((".json", data), (".timed.json", data), (".stderr", b""), (".0.stderr", self.raw())):
                path.with_suffix(suffix).write_bytes(blob)
            timed = dict(ns=50000, peakBytes=1, exit=4, stdoutSHA256=p.digest(data), stderrSHA256=p.digest(self.raw()))
            row = dict(partition="global", target="native", exit=4, stdoutBytes=3, stderrBytes=0,
                       stdoutSHA256=p.digest(data), stderrSHA256=p.digest(b""), warmupSamples=[],
                       samples=[dict(ns=1234, peakBytes=1, timed=timed)], medianNs=1234,
                       medianPeakBytes=1, maxPeakBytes=1)
            args = folder, self.case, row, dict(warmups=0, rounds=1)
            self.assertEqual(p.read_row(*args)[0], data)
            for key, bad in (("exit", 0), ("stdoutSHA256", "0" * 64), ("stderrSHA256", "f" * 64),
                             ("peakBytes", False), ("ns", 0)):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    original = timed[key]
                    timed[key] = bad
                    p.read_row(*args)
                timed[key] = original
            path.with_suffix(".timed.json").write_bytes(b"[]\n")
            with self.assertRaises(ValueError):
                p.read_row(*args)
