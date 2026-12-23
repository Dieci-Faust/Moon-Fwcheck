"""Exercise M7 measurement checks without building or timing any binaries."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import native
from check_measurements import ARCHIVE, load, verify


def simulate(samples, mode="library"):
    binaries = {label: {mode: label} for label in samples}
    streams = {label: iter(rows) for label, rows in samples.items()}

    def measure(label, *_):
        return 1.0, b"same output", next(streams[label])

    with (
        tempfile.TemporaryDirectory() as tmp,
        mock.patch.object(native, "measure", measure),
        mock.patch.multiple(native, WARMUPS=0, ROUNDS=2),
        mock.patch("builtins.print"),
    ):
        return list(native.benchmark(Path(tmp), binaries, mode, "fixed-src", 64))


class BenchmarkTest(unittest.TestCase):
    def test_stable_but_different_steps(self):
        with self.assertRaisesRegex(ValueError, "Flow steps differ.*old=10, new=11"):
            simulate({"old": [{"steps": 10}] * 2, "new": [{"steps": 11}] * 2})

    def test_candidate_counts_may_change_across_versions_only(self):
        old = {"steps": 10, "visits": 12, "cover": 6, "overlap": 4}
        new = {"steps": 10, "visits": 4, "cover": 0, "overlap": 0}
        rows = simulate({"old": [old, old], "new": [new, new]})
        self.assertEqual([r["visits"] for r in rows], [12, 4])
        with self.assertRaisesRegex(ValueError, "Unstable output or counters"):
            simulate({"old": [old, old], "new": [new, old]})

    def test_cli_does_not_supply_steps(self):
        rows = simulate({"old": [{}, {}], "new": [{}, {}]}, mode="cli")
        self.assertTrue(all("steps" not in row for row in rows))


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        self.native, self.js = load(ARCHIVE)

    def test_aligned_by_input_and_version_without_comparing_time(self):
        self.js.reverse()
        self.js[0]["median"] = 123456
        self.assertEqual(verify(self.native, self.js), (10, 18))

    def test_native_only_group(self):
        row = next(r for r in self.native["results"]
                   if r["mode"] == "library" and r["kind"] == "fixed-src")
        row["steps"] += 1
        with self.assertRaisesRegex(ValueError, "Native steps differ"):
            verify(self.native, self.js)

    def test_no_missing_or_duplicate_pairs(self):
        for rows, error in [(self.js[:-1], "Missing JS"), (self.js + self.js[:1], "Duplicate JS")]:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                verify(self.native, rows)
        row = next(r for r in self.native["results"] if r["mode"] == "library")
        row["mode"] = "cli"
        with self.assertRaisesRegex(ValueError, "Missing Native"):
            verify(self.native, self.js)

    def test_rejects_mismatched_identity_or_counters(self):
        changes = {"sha": "0" * 40, "inputSha256": "0" * 64, "budget": 7, "mode": "cli"}
        changes.update({k: self.js[0][k] + 1 for k in native.COUNTERS})
        for field, value in changes.items():
            rows = [{**self.js[0], field: value}, *self.js[1:]]
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify(self.native, rows)


if __name__ == "__main__":
    unittest.main()
