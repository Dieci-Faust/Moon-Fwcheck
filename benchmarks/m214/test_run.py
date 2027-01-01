"""Offline control cases for the real-build measurement harness."""

import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m214 import run


def environment():
    return dict(utc="2027-01-01T00:00:00+00:00", toolchain=["moon v", "moonc v", "moonrun v"],
                system=dict(os="Linux", cpu="", machine="x86_64", python="3.12", logicalCPUs=2))


class MatrixTests(unittest.TestCase):
    def test_all_inputs_and_rotations(self):
        tasks = run.workloads(False)
        self.assertEqual(len(tasks), 26)
        reference = {}
        for path in ("m212/reference.json", "m213/edges.json"):
            reference.update(run.decode((run.HERE.parent / path).read_bytes()))
        self.assertEqual(tasks.keys(), reference.keys())
        for case in tasks.values():
            hashes = {key: run.digest(data) for key, data in case.files().items()}
            self.assertEqual(hashes, reference[case.name]["inputs"])
        meta = dict(**environment(), warmups=1, rounds=6, root="/trial")
        builds = {side: dict(files={t: side + "/" + t for t in run.TARGETS}) for side in run.SIDES}
        info = dict(builds=builds, runner=dict(path="moonrun"))
        rows = list(run.schedule(meta, info, tasks))
        self.assertEqual(len(rows), 26 * 4 * 2 * 7)
        leads = Counter()
        for left, right in zip(rows[::2], rows[1::2], strict=True):
            keys = ("index", "name", "target", "grid", "warmup")
            self.assertEqual([left[k] for k in keys], [right[k] for k in keys])
            self.assertEqual({left["side"], right["side"]}, set(run.SIDES))
            self.assertEqual(left["warmup"], left["index"] == 0)
            if not left["warmup"]:
                leads[left["name"], left["target"], left["grid"], left["side"]] += 1
        self.assertEqual(len(leads), 26 * 4 * 2)
        self.assertEqual(set(leads.values()), {3})

    def test_balance_each_cell_at_every_slot(self):
        tasks = run.workloads(False)
        meta = dict(**environment(), warmups=1, rounds=8, root="/trial", balanceSlots=True)
        builds = {side: dict(files={t: side + "/" + t for t in run.TARGETS}) for side in run.SIDES}
        info = dict(builds=builds, runner=dict(path="moonrun"))
        rows = list(run.schedule(meta, info, tasks))
        self.assertEqual(len(rows), 26 * 4 * 2 * 9)
        leads = Counter()
        for j, (left, right) in enumerate(zip(rows[::2], rows[1::2], strict=True)):
            keys = ("index", "name", "target", "grid", "warmup")
            self.assertEqual([left[k] for k in keys], [right[k] for k in keys])
            self.assertEqual({left["side"], right["side"]}, set(run.SIDES))
            if not left["warmup"]:
                leads[left["name"], left["target"], left["grid"], j % 4, left["side"]] += 1
        self.assertEqual(len(leads), 26 * 4 * 4 * 2)
        self.assertEqual(set(leads.values()), {1})
        for bad in (dict(warmups=0), dict(rounds=6), dict(balanceSlots=1)):
            with self.assertRaises(ValueError):
                list(run.schedule({**meta, **bad}, info, tasks))

    def test_ratios_are_paired_not_ratios_of_medians(self):
        a = [dict(ns=i, peakBytes=100) for i in (1, 10, 100)]
        b = [dict(ns=i, peakBytes=150) for i in (2, 90, 100)]
        row, = run.results({("test", "native", "global"): dict(baseline=a, candidate=b)})
        self.assertEqual(row["nsPairedRatio"], 2)
        self.assertEqual(row["peakBytesPairedRatio"], 1.5)
        self.assertEqual(row["nsHigherPairs"], 2)
        self.assertEqual(row["peakBytesHigherPairs"], 3)

    def test_formal_settings(self):
        a = dict(sourceSHA256=run.R6, executables=dict(native="n", wasm="w"))
        b = dict(sourceSHA256="different", executables=dict(native="N", wasm="W"))
        info = dict(builds=dict(baseline=a, candidate=b))
        run.settings(info, False, 1, 6)
        for warmups, rounds in ((0, 2), (1, 1), (1, 3), (True, 2)):
            with self.assertRaises(ValueError):
                run.settings(info, False, warmups, rounds)
        a["sourceSHA256"] = "wrong"
        with self.assertRaisesRegex(ValueError, "round 6"):
            run.settings(info, False, 1, 6)
        a["sourceSHA256"] = b["sourceSHA256"] = run.R6
        with self.assertRaisesRegex(ValueError, "identical"):
            run.settings(info, False, 1, 6)


class ArchiveTests(unittest.TestCase):
    """Use only synthetic binaries and one independently specified malformed policy."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.root = base / "trial folder"
        self.folder = self.root / "trial"
        binaries = [base / n for n in ("main.exe", "main.wasm")]
        for path in binaries:
            path.write_bytes(path.name.encode())
        args = SimpleNamespace(baseline=None, candidate=None, baseline_bin=binaries, candidate_bin=binaries)
        patches = [
            patch.object(run, "SMOKE", ("edge-invalid-lexer",)),
            patch.object(run.measure, "environment", side_effect=environment),
            patch.object(run, "tool", return_value=dict(path="moonrun", sha256="a" * 64)),
            patch.object(run.measure, "measure", side_effect=self.mock_sample),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        run.prepare(self.root, args)
        self.calls = 0
        self.fail = None

    def mock_sample(self, command, cwd, timeout):
        self.calls += 1
        report = dict(diagnostics=run.edges.DIAGNOSTICS["edge-invalid-lexer"])
        data = (json.dumps(report, separators=(",", ":")) + "\n").encode()
        result = subprocess.CompletedProcess(command, 2, data, b"")
        if self.calls == 2 and self.fail:
            setattr(result, *self.fail)
        return result, 2, 3

    def test_review_reads_only_and_detects_changed_evidence(self):
        run.capture(self.root, True, 0, 2)
        run.finish(self.root, False)
        with patch.object(run.measure, "measure", side_effect=AssertionError("review ran the CLI")):
            run.finish(self.root, True)
        files = [
            self.folder / "inputs/edge-invalid-lexer/before.v4", self.folder / "summary.json",
            self.folder / "medians.csv", self.root / "candidate/native.exe", *(p for p in (self.folder / "raw").iterdir() if p.is_file()),
        ]
        for path in files:
            with self.subTest(path=path):
                raw = path.read_bytes()
                path.write_bytes(raw + b"x")
                with self.assertRaises(ValueError):
                    run.finish(self.root, True)
                path.write_bytes(raw)
        with self.assertRaises(FileExistsError):
            run.capture(self.root, True, 0, 2)

    def test_truncated_swapped_or_modified_rows(self):
        run.capture(self.root, True, 0, 2)
        log = self.folder / "samples.jsonl"
        lines = log.read_bytes().splitlines(keepends=True)
        invalid = [lines[:-1], [lines[1], lines[0], *lines[2:]]]
        for field, value in (("ns", True), ("peakBytes", -1), ("exit", 3),
                             ("command", ["fake"]), ("stdoutSHA256", "0")):
            record = run.decode(lines[0]) | {field: value}
            invalid.append([(json.dumps(record) + "\n").encode(), *lines[1:]])
        for i, rows in enumerate(invalid):
            with self.subTest(case=i), self.assertRaises(ValueError):
                log.write_bytes(b"".join(rows))
                run.summarize(self.root)

    def test_bad_result_is_logged_before_abort(self):
        self.fail = ("stdout", b'{"diagnostics":[]}\n')
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            run.capture(self.root, True, 0, 2)
        rows = (self.folder / "samples.jsonl").read_bytes().splitlines()
        self.assertEqual(len(rows), 2)
        failed = run.decode(rows[1])
        self.assertEqual((self.folder / "raw" / failed["stdoutSHA256"]).read_bytes(), self.fail[1])
        self.assertFalse((self.folder / "summary.json").exists())

    def test_agreeing_on_bad_diagnostics_fails_hand_check(self):
        def wrong_for_both(command, cwd, timeout):
            result, ns, peak = self.mock_sample(command, cwd, timeout)
            result.stdout = result.stdout.replace(b'"line":3', b'"line":8')
            return result, ns, peak

        with patch.object(run.measure, "measure", side_effect=wrong_for_both):
            run.capture(self.root, True, 0, 2)
        with self.assertRaisesRegex(ValueError, "line"):
            run.finish(self.root, False)
        self.assertFalse((self.folder / "summary.json").exists())

    def test_exit_code_and_stderr_changes(self):
        row = dict(name="case", grid="global", target="wasm", side="candidate", index=1, exit=4)
        for code, err in ((0, b""), (4, b"\n")):
            seen = {}
            run.check_pair(row, b"{}\n", b"", seen)
            with self.assertRaisesRegex(ValueError, "bytes differ"):
                run.check_pair(row | dict(exit=code), b"{}\n", err, seen)


if __name__ == "__main__":
    unittest.main()
