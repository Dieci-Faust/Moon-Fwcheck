"""Deterministic M21.6 checks. No CLI execution, builds or timing."""

import json
import sys
import unittest
from unittest.mock import patch
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m216 import short


class ShortTests(unittest.TestCase):
    def test_verifier_only_changes_do_not_make_a_distinct_parser(self):
        original = {"lexer.mbt": b"a", "internal/terminal/output.mbt": b"b"}
        unrelated = {**original, "internal/verify/partition.mbt": b"c", "cmd/main/main.mbt": b"d"}
        with patch.object(short.stage, "sources", side_effect=[original, unrelated]):
            with self.assertRaisesRegex(ValueError, "identical parser sources"):
                short.distinct_sources(Path("trial"))
        for name in original:
            with patch.object(short.stage, "sources", side_effect=[original, {**unrelated, name: b"x"}]):
                short.distinct_sources(Path("trial"))

    def test_inputs_are_real_policy_pairs(self):
        cases = short.fixtures()
        self.assertEqual(len(cases), 12)
        self.assertEqual(len({tuple(row[1:]) for row in cases}), 8)
        self.assertTrue(cases[0][1].startswith("*filter\r\n"))
        self.assertEqual([c[0] for c in cases if c[3]], ["edge-ipv6"])
        self.assertIn("🌙", dict((row[0], row[1]) for row in cases)["edge-invalid-symbol"])

    def test_each_backend_and_start_has_both_leaders(self):
        rows = list(short.schedule(False))
        self.assertEqual(len(rows), 32)
        leads = Counter()
        for a, b in zip(rows[::2], rows[1::2], strict=True):
            for key in ("target", "offset", "index"):
                self.assertEqual(a[key], b[key])
            self.assertEqual({a["side"], b["side"]}, {"baseline", "candidate"})
            leads[a["target"], a["offset"], a["side"]] += 1
        self.assertEqual(len(leads), 16)
        self.assertEqual(set(leads.values()), {1})
        self.assertEqual(len(list(short.schedule(True))), 8)

    def test_sequences_and_consumption(self):
        cases = [["edge-quoted", "a", "b", False], ["edge-invalid-lexer", "c", "d", False]]
        complete = [["edge-invalid-lexer", 8478, 33912, 42], ["edge-quoted", 132, 528, 23]]
        snapshots = [[row, "diagnostics: []"] for row in cases]

        def check(rows):
            data = json.dumps([1, 4, rows, snapshots]).encode()
            return short.check_output(data, cases, 1, 1, 4)

        self.assertEqual(check(complete)[1], {"edge-invalid-lexer": 42, "edge-quoted": 23})
        for rows in (complete[:1], complete[::-1]):
            with self.assertRaises(ValueError):
                check(rows)
        for pos, bad in ((1, 8479), (2, 33911), (3, 0), (3, True), (3, float("inf"))):
            broken = [r.copy() for r in complete]
            broken[0][pos] = bad
            with self.assertRaises(ValueError):
                check(broken)
        with self.assertRaises(ValueError):
            snapshots[0][1] = ""
            check(complete)

    def test_ratios_are_paired_and_repeated_ufw_inputs_grouped(self):
        cases = short.fixtures()
        samples = {}
        for target in ("native", "wasm"):
            for i, (name, *_) in enumerate(cases):
                # Five UFW pairs repeat. Three other pairs favour the candidate.
                factor = 0.5 if name.startswith("edge-ufw-") or i in (0, 1, 7) else 2
                samples[target, "baseline", name] = [1, 10, 100, 100] * 2
                samples[target, "candidate", name] = [x * factor for x in (1, 90, 100, 100)] * 2
        for summary in short.aggregate(cases, samples, 2).values():
            self.assertEqual(summary["allCases"], 0.5)
            self.assertEqual(summary["uniquePairs"], 1.25)
            self.assertEqual(summary["rows"]["edge-quoted"]["higherPairs"], 2)


if __name__ == "__main__":
    unittest.main()
