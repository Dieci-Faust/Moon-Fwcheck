"""Offline checks for the round 7 pin, slot balance and unrounded group statistics."""

import json
import sys
import tempfile
import unittest
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m215.run import R7, aggregate, paired
from m215.rss import check_binding


def builds():
    a = dict(experiment="M21.5", commit="7502020a718ad2aa67239d0321726203fa510e0e",
             sourceSHA256="494611ed980c059e8d1c192c8851b5a9b65e3241864c21e1ec42636120ebfdc6",
             executables=dict(native="a" * 64, wasm="b" * 64))
    b = dict(source="/candidate", sourceSHA256="c" * 64, executables=dict(native="d" * 64, wasm="e" * 64))
    return dict(builds=dict(baseline=a, candidate=b))


class BindingTests(unittest.TestCase):
    def test_rss_records_bind_both_streams(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            a, b = "a" * 64, "b" * 64
            with self.assertRaisesRegex(ValueError, "RSS binding"):
                check_binding(folder, a, b)
            (folder / "binding.json").write_text(json.dumps(dict(trialSHA256=a, rssSHA256=b)))
            check_binding(folder, a, b)
            for pair in ((b, b), (a, a)):
                with self.assertRaisesRegex(ValueError, "RSS binding"):
                    check_binding(folder, *pair)

    def test_original_rss_archives_cannot_be_swapped(self):
        trials = json.loads(Path(__file__).with_name("results.json").read_bytes())["trials"]
        with tempfile.TemporaryDirectory() as temp:
            for key, other in (("linux", "linux1"), ("linux1", "linux")):
                rss = trials[key]["nativeGnuTime"]["samplesSHA256"]
                check_binding(Path(temp), trials[key]["samplesSHA256"], rss)
                with self.assertRaisesRegex(ValueError, "RSS binding"):
                    check_binding(Path(temp), trials[other]["samplesSHA256"], rss)

    def test_legacy_and_current_records_are_not_interchangeable(self):
        info = builds()
        paired.settings(info, False, 1, 8, pinned=R7, balanced=True)
        for smoke, warmups, rounds in ((True, 0, 2), (False, 1, 8)):
            with self.assertRaisesRegex(ValueError, "M21.4"):
                paired.settings(info, smoke, warmups, rounds)
        info["builds"]["baseline"] = dict(source="/old", sourceSHA256=paired.R6, executables={})
        paired.settings(info, False, 1, 6)
        for smoke, warmups, rounds in ((True, 0, 2), (False, 1, 8)):
            with self.assertRaisesRegex(ValueError, "experiment"):
                paired.settings(info, smoke, warmups, rounds, pinned=R7, balanced=not smoke)

    def test_wrong_sources_rejected_even_for_smoke(self):
        for side, change in (("baseline", dict(experiment="M21.4")), ("baseline", dict(commit="0" * 40)),
                             ("baseline", dict(sourceSHA256=paired.R6)), ("baseline", dict(sourceSHA256=None)),
                             ("candidate", dict(sourceSHA256=None)), ("candidate", dict(source=""))):
            with self.subTest(side=side, change=change):
                info = builds()
                info["builds"][side].update(change)
                with self.assertRaises(ValueError):
                    paired.settings(info, True, 0, 2, pinned=R7)

    def test_same_sources_or_binaries_only_for_smoke(self):
        for field in ("sourceSHA256", "executables"):
            info = builds()
            info["builds"]["candidate"][field] = info["builds"]["baseline"][field]
            paired.settings(info, True, 0, 2, pinned=R7)
            with self.assertRaisesRegex(ValueError, "identical"):
                paired.settings(info, False, 1, 8, pinned=R7, balanced=True)

    def test_cannot_substitute_other_schedules(self):
        for w, r, balanced in ((1, 8, False), (1, 8, 1), (1, 6, True), (2, 8, True), (0, 2, False)):
            with self.subTest(w=w, r=r, balanced=balanced), self.assertRaises(ValueError):
                paired.settings(builds(), False, w, r, pinned=R7, balanced=balanced)


class DistributionTests(unittest.TestCase):
    def test_entire_matrix_and_each_leading_position(self):
        tasks = paired.workloads(False)
        info = builds()
        info["runner"] = dict(path="moonrun")
        for side, item in info["builds"].items():
            item["files"] = {target: f"{side}/{target}" for target in paired.TARGETS}
        meta = dict(system=dict(os="Linux"), root="/trial", warmups=R7.warmups, rounds=R7.rounds,
                    balanceSlots=True)
        rows = list(paired.schedule(meta, info, tasks))
        self.assertEqual(len(rows), 1872)
        leads = Counter()
        groups = defaultdict(lambda: defaultdict(list))
        for i, (first, second) in enumerate(zip(rows[::2], rows[1::2], strict=True)):
            for key in ("name", "grid", "target", "index", "warmup"):
                self.assertEqual(first[key], second[key])
            self.assertEqual({first["side"], second["side"]}, set(paired.SIDES))
            self.assertEqual(first["warmup"], i < 104)
            if first["warmup"]:
                continue
            cell = (first["name"], first["target"], first["grid"])
            leads[cell, i % 4, first["side"]] += 1
            for row in (first, second):
                groups[cell][row["side"]].append(dict(ns=1, peakBytes=1))
        self.assertEqual(len(leads), 104 * 4 * 2)
        self.assertEqual(set(leads.values()), {1})
        self.assertEqual(len(paired.results(groups)), 104)
        stats = aggregate(groups)
        self.assertEqual({k: v["time"]["total"] for k, v in stats.items()},
                         {"native-short": 24, "wasm-short": 24, "native-large": 28, "wasm-large": 28})

    def test_equal_weight_medians_precede_rounding(self):
        def series(values):
            return [dict(ns=n, peakBytes=n) for n in values]

        groups = {
            ("a", "native", "global"): dict(baseline=series([1, 10, 100]), candidate=series([2, 90, 100])),
            ("a", "native", "local"): dict(baseline=series([10_000_000] * 3), candidate=series([10_000_001] * 3)),
        }
        summary = aggregate(groups)["native-large"]
        for name in ("time", "peak"):
            self.assertEqual(summary[name], dict(ratio=(2 + 1.0000001) / 2, higher=2, total=2, higherPairs=5))
        self.assertEqual(paired.results(groups)[1]["nsPairedRatio"], 1)


if __name__ == "__main__":
    unittest.main()
