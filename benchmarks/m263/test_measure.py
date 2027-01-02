"""Deterministic tests of the paired sampler, independent of host load."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

if __package__:
    from . import measure
else:
    import measure


class ArchiveTest(unittest.TestCase):
    def test_archived_pairs(self):
        archive = json.loads(Path(__file__).with_name("windows.json").read_bytes())
        self.assertEqual(list(archive["cases"]), ["axes", "overlap", "stress", "positive"])
        for name, case in archive["cases"].items():
            self.assertEqual(case["inputs"], [hashlib.sha256(b).hexdigest() for b in measure.inputs(name)])
            for role, (exit_code, size, digest) in zip(("baseline", "candidate"), case["outputs"], strict=True):
                key = "axes-candidate" if name == "axes" and role == "candidate" else name
                expected, _, unknown = measure.EXPECTED[key]
                self.assertEqual((exit_code, digest), (3 if unknown else 4, expected))
                self.assertGreater(size, 0)
            for target in ("native", "wasm"):
                self.assertEqual(len(case[target]), 11)
                for row in case[target]:
                    self.assertEqual(len(row), 4)
                    self.assertTrue(all(type(v) is int and v > 0 for v in row))


class PairedTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name) / "trial"
        self.raw = b'{"budget":{"regionsUsed":1,"stepsUsed":2},"verdict":"DIFFERENT","firstDifference":0}'
        digest = hashlib.sha256(self.raw).hexdigest()
        expected = patch.dict(measure.EXPECTED, {k: (digest, 1, 0) for k in measure.EXPECTED})
        expected.start()
        self.addCleanup(expected.stop)

    def test_order_and_medians(self):
        def run(cmd, cwd):
            self.assertEqual(cmd[1:], ["compare-range", "before.v4", "after.v4", "query.json", "--partition", "local"])
            n = calls[cmd[0]]
            calls[cmd[0]] += 1
            scale = 2 if cmd[0] == "B" else 1
            t = (500, 1, 3)[n % 3] * scale
            return CompletedProcess(cmd, 4, self.raw, b""), 1000000 * t, 100 * t

        calls = dict(A=0, B=0)
        with patch.object(measure, "measure_process", run):
            summary = measure.benchmark(self.out, ["A"], ["B"], 2)
        self.assertEqual(json.loads((self.out / "summary.json").read_bytes()), summary)
        rows = [json.loads(line) for line in (self.out / "samples.jsonl").read_bytes().splitlines()]
        self.assertEqual(len(rows), 24)
        for i, name in enumerate(("axes", "overlap", "stress", "positive")):
            case = summary["cases"][name]
            versions = [r["version"] for r in rows if r["case"] == name]
            a, b = ("candidate", "baseline") if i % 2 else ("baseline", "candidate")
            self.assertEqual(versions, [a, b, b, a, a, b])
            self.assertEqual(case["baseline"]["medianMs"], 2)
            self.assertEqual(case["candidate"]["medianPeakBytes"], 400)
            self.assertEqual(case["ratio"], dict(medianMs=2, medianPeakBytes=2))
        self.assertEqual((self.out / "stress/before.v4").read_bytes().count(b"-A INPUT "), 8192)

    def test_failed_sample_keeps_originals_without_summary(self):
        good = CompletedProcess([], 4, self.raw, b"")
        failures = [(0, self.raw, b""), (4, self.raw, b"warning"), (4, self.raw + b" ", b"")]
        for i, (code, out, err) in enumerate(failures):
            folder = self.out / str(i)
            samples = [(good, 1, 1), (good, 1, 1), (CompletedProcess([], code, out, err), 1, 1)]
            with patch.object(measure, "measure_process", side_effect=samples), self.assertRaises(ValueError):
                measure.benchmark(folder, ["A"], ["B"], 1)
            self.assertEqual((folder / "axes/001-candidate.stdout").read_bytes(), out)
            self.assertEqual((folder / "axes/001-candidate.stderr").read_bytes(), err)
            self.assertFalse((folder / "summary.json").exists())


if __name__ == "__main__":
    unittest.main()
