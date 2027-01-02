"""Deterministic M26.4 tests with simulated CLI results and counters."""

import hashlib
import json
import sys
import tempfile
import unittest
from collections import Counter
from itertools import permutations
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m264 import sampling
sys.path.pop(0)


COMMANDS = {v: [v, "--"] for v in ("adaptive", "baseline", "fragment")}


def sparse(baseline):
    """Build full synthetic traces for the two manually counted grids."""
    domain = dict(src=["192.0.2.0", "192.0.2.7"], dst=["198.51.100.20"] * 2,
                  sport=[42000] * 2, dport=[80, 87])
    cells = []
    for n in range(8):
        src = f"192.0.2.{n}"
        changed = n in (2, 3)
        bands = [[80, 80], [81, 81]]
        bands += [[82, 87]] if not baseline and n < 3 else [[82, 82], [83, 83], [84, 87]]
        for ports in bands:
            packet = dict(sourceIp=src, destinationIp=domain["dst"][0], sourcePort=42000,
                          destinationPort=ports[0], protocol="tcp", inIface="eth1", outIface=None)
            cell = dict(region=dict(domain, src=[src, src], dport=ports), reason=None)
            for side in ("left", "right"):
                action = "DROP" if changed and side == "right" else "ACCEPT"
                steps = [sampling.m12.step("INPUT", 3, "accept", hit=not changed)]
                if changed:
                    steps.append(sampling.m12.step("INPUT", 4, action.lower()))
                cell[side + "Steps"] = len(steps)
                cell[side] = dict(table="filter", entryChain="INPUT", packet=packet, steps=steps,
                                  stopChain="INPUT", stopSpan=steps[-1]["span"],
                                  outcome=dict(kind="ruleVerdict", message=action, verdict=action))
            cells.append(cell)
    return dict(model=dict(family="ipv4", proto="tcp", table="filter", chain="INPUT", inIface="eth1"),
                region=domain, diagnostics=[], cells=cells, leftUri="before.v4", rightUri="after.v4",
                budget=dict(sampling.m12.LIMITS, regionsUsed=len(cells), stepsUsed=100 if baseline else 84),
                verdict="DIFFERENT", firstDifference=10 if baseline else 6)


class SamplingTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name) / "trial"
        self.raw = {k: json.dumps(dict(verdict=k, firstDifference=None,
                                       budget=dict(regionsUsed=1, stepsUsed=2))).encode()
                    for k in sampling.measure.EXPECTED}
        expected = {k: (hashlib.sha256(data).hexdigest(), 1, int(k == "axes")) for k, data in self.raw.items()}
        mock = patch.dict(sampling.measure.EXPECTED, expected)
        mock.start()
        self.addCleanup(mock.stop)

    def test_rotation_and_evidence(self):
        calls = Counter()
        reports = {b: json.dumps(sparse(b)).encode() + b"\n" for b in (True, False)}

        def run(cmd, cwd):
            v, name = cmd[0], cwd.name
            self.assertEqual(cmd, COMMANDS[v] + sampling.measure.ARGS)
            n = calls[name, v]
            calls[name, v] += 1
            key = "axes-candidate" if name == "axes" and v != "baseline" else name
            raw = reports[v == "baseline"] if name in sampling.SPARSE else self.raw[key]
            t = (n or 999) * (1 + list(COMMANDS).index(v))
            return CompletedProcess(cmd, 3 if key == "axes" else 4, raw, b""), t * 10**6, t * 100

        with patch.object(sampling, "measure_process", run):
            result = sampling.benchmark(self.out, COMMANDS, 12)
        self.assertEqual(result, json.loads((self.out / "summary.json").read_bytes()))
        rows = [json.loads(line) for line in (self.out / "samples.jsonl").read_bytes().splitlines()]
        self.assertEqual(len(rows), 312)
        for name in sampling.CASES:
            group = [r for r in rows if r["case"] == name]
            self.assertEqual([r["warmup"] for r in group], [True] * 3 + [False] * 36)
            for start in (1, 7):
                orders = [tuple(r["version"] for r in group if r["round"] == n) for n in range(start, start + 6)]
                self.assertCountEqual(orders, permutations(COMMANDS))
            for scale, v in enumerate(COMMANDS, 1):
                entry = result["cases"][name][v]
                self.assertEqual((entry["medianMs"], entry["medianPeakBytes"]), (6.5 * scale, 650 * scale))
            for r in group:
                raw = (self.out / (r["stem"] + ".stdout")).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), r["outputSHA256"])
                self.assertEqual((self.out / (r["stem"] + ".stderr")).read_bytes(), b"")
        for file in sampling.measure.ARGS[1:4]:
            old = (self.out / "stress" / file).read_bytes()
            new = (self.out / "stress-sparse" / file).read_bytes()
            if file != "query.json":
                self.assertEqual(new.count(b"-A INPUT "), 8193)
                old = old.removesuffix(b"COMMIT\n") + b"-A INPUT -s 192.0.2.6 -p tcp --dport 83 -j DROP\nCOMMIT\n"
            self.assertEqual(old, new)

    def test_group_lookup_budget_and_single_byte_boundary(self):
        a, b, c = (sampling.inputs(f"groups-{n}") for n in (16, 17, 33))
        self.assertEqual(a[2], b[2])
        self.assertEqual(a[2], c[2])
        for left, right in zip(a[:2], b[:2], strict=True):
            self.assertEqual(sum(x != y for x, y in zip(left, right, strict=True)), 1)
        for expected, comparisons, pair in ((16, 90214, a), (17, 90217, b), (33, 286689, c)):
            sides = [[s.split(b" -j ")[0] for s in data.splitlines() if s.startswith(b"-A ")]
                     for data in pair[:2]]
            self.assertEqual(sides[0], sides[1])
            self.assertEqual((len(sides[0]), len(set(sides[0]))), (8193, expected))
            positions = {}
            cost = 0
            for key in sides[0] + sides[1]:
                cost += positions.get(key, len(positions))
                positions.setdefault(key, len(positions) + 1)
            self.assertEqual(cost, comparisons)
            self.assertEqual(cost + 8 * expected <= 16 * 2 * 8193, expected != 33)

    def test_incomplete_rotation_is_rejected_before_sampling(self):
        for rounds in (-6, 1, 5, 7):
            with self.assertRaises(ValueError):
                sampling.benchmark(self.out, COMMANDS, rounds)
        self.assertFalse(self.out.exists())

    def test_sparse_rejects_global_fallback_and_wrong_trace(self):
        bad = sparse(False)
        bad["cells"][0]["left"]["steps"][0]["span"]["line"] = 5
        for report in (sparse(True), bad):
            proc = CompletedProcess([], 4, json.dumps(report).encode() + b"\n", b"")
            with self.assertRaises(ValueError):
                sampling._check("stress-sparse", "fragment", proc, hashlib.sha256(proc.stdout).hexdigest())

    def test_rejects_wrong_reference_hash_and_late_drift(self):
        a, f = self.raw["axes"], self.raw["axes-candidate"]
        good = [(3, a), (4, f), (4, f)]
        for i, trial in enumerate(([(3, a + b" ")], [(3, a), (4, a)], good + [(3, a + b" ")])):
            results = [(CompletedProcess([], code, data, b""), 1, 2) for code, data in trial]
            with patch.object(sampling, "measure_process", side_effect=results), self.assertRaises(ValueError):
                sampling.benchmark(self.out / str(i), COMMANDS, 6)

    def test_rejects_drift_and_retains_failed_invocation(self):
        a, f = self.raw["axes"], self.raw["axes-candidate"]
        for i, (code, raw, err) in enumerate([(4, a, b""), (4, f + b" ", b""), (4, f, b"warn"), (0, f, b"")]):
            folder = self.out / str(i)
            results = [(CompletedProcess([], c, data, e), 1, 2)
                       for c, data, e in [(3, a, b""), (4, f, b""), (code, raw, err)]]
            with patch.object(sampling, "measure_process", side_effect=results), self.assertRaises(ValueError):
                sampling.benchmark(folder, COMMANDS, 6)
            self.assertEqual((folder / "axes/000-adaptive.stdout").read_bytes(), raw)
            self.assertEqual((folder / "axes/000-adaptive.stderr").read_bytes(), err)
            self.assertFalse((folder / "summary.json").exists())


if __name__ == "__main__":
    unittest.main()
