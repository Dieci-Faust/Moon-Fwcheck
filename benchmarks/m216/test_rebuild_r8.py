"""Offline tests for the two accepted inputs to the M21.5 reconstruction."""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m216 import rebuild_r8 as rebuild


class RebuildTests(unittest.TestCase):
    def setUp(self):
        # Keep the suite independent of future production changes and Git history.
        self.r9 = {"moon.mod": b'version = "0.3.9"\n',
                   "moon_fwcheck.mbt": b'  "moon-fwcheck 0.3.9"\n',
                   "parser.mbt": b"new\n"}
        self.release = {k: v.replace(b"0.3.9", b"0.4.0") for k, v in self.r9.items()}
        self.r8 = self.r9 | {"parser.mbt": b"old\n"}
        self.edits = {"parser.mbt": [(0, 1, "old\n")]}
        digest = rebuild.stage.fingerprint
        pins = patch.multiple(rebuild, R9_SHA256=digest(self.r9), V040_SHA256=digest(self.release),
                              R8=SimpleNamespace(file_count=len(self.r8), sha256=digest(self.r8)))
        pins.start()
        self.addCleanup(pins.stop)

    def test_both_inputs_reconstruct_without_mutation(self):
        for files in (self.r9, self.release):
            original = files.copy()
            self.assertEqual(rebuild.reconstruct(files, self.edits), self.r8)
            self.assertEqual(files, original)

    def test_partial_bump_and_unrelated_changes_are_rejected(self):
        for name in self.release:
            wrong = self.r9[name] if name != "parser.mbt" else b"changed\n"
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "M21.6"):
                rebuild.reconstruct(self.release | {name: wrong}, self.edits)

    def test_both_historical_pins_are_checked(self):
        with patch.object(rebuild, "R9_SHA256", "0" * 64), self.assertRaisesRegex(ValueError, "M21.6"):
            rebuild.reconstruct(self.release, self.edits)
        with self.assertRaisesRegex(ValueError, "round 8 baseline"):
            rebuild.reconstruct(self.release, {})


if __name__ == "__main__":
    unittest.main()
