"""Offline checks for the local M21.5 baseline and the fixed M21.6 workload."""

import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m215 import rss
from m215.run import R7, paired
from m216.focus import R8


def builds():
    a = dict(experiment="M21.6", source="/baseline", sourceSHA256=R8.sha256,
             executables={"native": "a" * 64, "wasm": "b" * 64})
    b = dict(source="/candidate", sourceSHA256="c" * 64,
             executables={"native": "d" * 64, "wasm": "e" * 64})
    return dict(builds=dict(baseline=a, candidate=b), runner=dict(path="moonrun"))


class FocusTests(unittest.TestCase):
    def test_pin_matches_the_final_trials_only(self):
        trials = paired.decode((paired.HERE.parent / "m215/results.json").read_bytes())["trials"]
        for key in ("windows", "linux"):
            self.assertEqual(trials[key]["builds"]["candidate"]["sourceSHA256"], R8.sha256)
            self.assertNotEqual(trials[key + "1"]["builds"]["candidate"]["sourceSHA256"], R8.sha256)

    def test_reject_wrong_count_and_wrong_tree_before_build(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / "internal").mkdir()
            args = SimpleNamespace(baseline=base, candidate=base)
            for n in (63, 64, 65):
                files = {f"sample{i}.mbt": b"" for i in range(n)}
                with self.subTest(n=n), patch.object(paired, "tool"), patch.object(paired.measure, "environment"), \
                        patch.object(paired.stage, "sources", return_value=files), \
                        patch.object(paired.stage, "build", side_effect=AssertionError("compiled wrong baseline")), \
                        self.assertRaisesRegex(ValueError, "baseline sources" if n == 64 else "baseline file count"):
                    paired.prepare(base / str(n), args, pinned=R8)

    def test_local_tree_and_git_archives_are_distinct(self):
        info = builds()
        paired.settings(info, False, 1, 8, pinned=R8, balanced=True)
        for pin in (None, R7):
            with self.assertRaises(ValueError):
                paired.settings(info, True, 0, 2, pinned=pin)
        for bad in (dict(source=None), dict(commit=None), dict(commit=R7.commit),
                    dict(experiment="M21.5"), dict(sourceSHA256=R7.sha256)):
            data = builds()
            data["builds"]["baseline"].update(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                paired.settings(data, True, 0, 2, pinned=R8)
        info["builds"]["candidate"]["sourceSHA256"] = R8.sha256
        paired.settings(info, True, 0, 2, pinned=R8)
        with self.assertRaisesRegex(ValueError, "identical"):
            paired.settings(info, False, 1, 8, pinned=R8, balanced=True)

    def test_exact_matrix_and_lead_slots(self):
        tasks = paired.workloads(False, pinned=R8)
        self.assertEqual(len(tasks), 10)
        self.assertEqual(sum(k.startswith("edge-") for k in tasks), 4)
        info = builds()
        for side, item in info["builds"].items():
            item["files"] = {t: f"{side}/{t}" for t in paired.TARGETS}
        meta = dict(system=dict(os="Linux"), root="/trial", warmups=R8.warmups, rounds=R8.rounds,
                    balanceSlots=True)
        rows = list(paired.schedule(meta, info, tasks))
        self.assertEqual(len(rows), 720)
        self.assertEqual(sum(r["warmup"] for r in rows), 80)
        self.assertEqual(sum(r["target"] == "native" for r in rows), 360)
        positions = Counter()
        for i, (a, b) in enumerate(zip(rows[::2], rows[1::2], strict=True)):
            for key in ("name", "target", "grid", "index", "warmup"):
                self.assertEqual(a[key], b[key])
            self.assertNotEqual(a["side"], b["side"])
            if not a["warmup"]:
                positions[a["name"], a["target"], a["grid"], i % 4, a["side"]] += 1
        self.assertEqual(len(positions), 40 * 4 * 2)
        self.assertEqual(set(positions.values()), {1})

    def test_only_requested_cases_may_match_references(self):
        reference = {}
        for path in ("m212/reference.json", "m213/edges.json"):
            reference.update(paired.decode((paired.HERE.parent / path).read_bytes()))
        chosen = {n: {k: v for k, v in reference[n].items() if k != "rulesPerSide"} for n in R8.names}
        for name, case in paired.workloads(False, pinned=R8).items():
            self.assertEqual(chosen[name]["inputs"], {k: paired.digest(v) for k, v in case.files().items()})
        check = paired.experiment.check_references
        check(dict(cases=chosen), selected=R8.names)
        with self.assertRaises(ValueError):
            check(dict(cases=chosen))
        with self.assertRaises(ValueError):
            check(dict(cases=chosen | {"edge-ufw-new": reference["edge-ufw-new"]}), selected=R8.names)
        chosen["dense-1000"]["local"]["exit"] = 9
        with self.assertRaises(ValueError):
            check(dict(cases=chosen), selected=R8.names)
        del chosen["dense-1000"]
        with self.assertRaises(ValueError):
            check(dict(cases=chosen), selected=R8.names)

    def test_no_unbound_rss_records(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            (output / "samples.jsonl").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "missing RSS binding"):
                rss.review(output, [], "a" * 64, pinned=R8)


if __name__ == "__main__":
    unittest.main()
