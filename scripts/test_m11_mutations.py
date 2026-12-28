"""Check the M11 runner without a MoonBit installation."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_m11_mutations import CASES, CELLS, CONSISTENCY, IPV4, ROOT, VERIFY, inject, run_test, witness


BY_NAME = {case.label: case for case in CASES}
RIGHT = BY_NAME["right-cuts"]
ACTION = BY_NAME["adapter-action"]
PASS = "Total tests: 1, passed: 1, failed: 0.\n"
FAIL = "Total tests: 1, passed: 0, failed: 1.\n"
REPORT = ('rule at line 9\n[Dieci-Faust/moon_fwcheck] test internal/verify/m11_ipv4_wbtest.mbt:2 '
          '("M11 four insertions, overlapping CIDRs, sparse ports and every step boundary") '
          'failed: internal/verify/m11_consistency_wbtest.mbt:3:3-3:56@Dieci-Faust/moon_fwcheck '
          'FAILED: `Deny != Permit`\ndiff:\n-Deny +Permit\n') + FAIL


class MutationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tree = Path(temp.name)
        self.src = self.tree / VERIFY
        self.src.mkdir(parents=True)
        (self.src / IPV4).write_text(f'///|\ntest "{ACTION.title}" {{\n}}\n', encoding="utf-8")
        (self.src / CONSISTENCY).write_text(f"///|\nfn check() {{\n  {ACTION.assertion}\n}}\n", encoding="utf-8")

    def result(self, code, out, err="", case=ACTION):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], code, out, err)) as run:
            run_test(self.tree, IPV4, case)
        return run.call_args.args[0]

    def test_manifest_and_assertion_locations(self):
        self.assertEqual(len(CASES), 11)
        self.assertEqual(len(BY_NAME), 11)
        for case in CASES:
            with self.subTest(label=case.label):
                self.assertIn(case.title, witness(ROOT, case))

    def test_controls_require_complete_success(self):
        control = "Total tests: 2, passed: 2, failed: 0.\n"
        self.assertNotIn("--filter", self.result(0, control, case=None))
        for code, out, err in [(0, PASS, ""), (0, control * 2, ""), (0, control, "warning"), (2, REPORT, "")]:
            with self.subTest(out=out), self.assertRaises(RuntimeError):
                self.result(code, out, err, case=None)

    def test_exact_shared_assertion(self):
        cmd = self.result(2, REPORT)
        self.assertIn(f"{VERIFY}/{IPV4}", cmd)
        self.assertEqual(cmd[-2:], ["--filter", ACTION.title])

    def test_reject_wrong_test_location_context_or_diff(self):
        for old, new in (
            ("rule at line 9\n", ""), ("line 9", "line 8"), ("Dieci-Faust", "other"),
            (IPV4, CELLS), (CONSISTENCY, IPV4), (ACTION.title, "other case"),
            (":2 (", ":3 ("), ("3:3-3:56", "4:3-4:56"), ("FAILED:", "panic:"),
            ("Deny != Permit", "Permit != Deny"), ("-Deny +Permit", "-Deny +Deny"),
            ("diff:\n-Deny +Permit\n", ""), (FAIL, PASS), (FAIL, ""),
        ):
            with self.subTest(change=old), self.assertRaises(RuntimeError):
                self.result(2, REPORT.replace(old, new, 1))

    def test_reject_survivor_compile_error_and_extra_output(self):
        for code, out, err in (
            (0, PASS, ""), (2, "", "compile error"), (2, REPORT, "warning"),
            (-9, REPORT, ""), (1, REPORT, ""), (0, REPORT, ""), (2, FAIL, ""),
            (2, REPORT * 2, ""), (2, REPORT + "panic\n", ""), (2, "error\n" + REPORT, ""),
        ):
            with self.subTest(code=code, out=out), self.assertRaises(RuntimeError):
                self.result(code, out, err)

    def test_missing_or_duplicate_change_and_noop(self):
        target = self.src / RIGHT.source
        for case, content in [(RIGHT, ""), (RIGHT, RIGHT.old * 2), (RIGHT._replace(new=RIGHT.old), RIGHT.old)]:
            target.write_text(content, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "one unique change"):
                inject(self.tree, case)
            self.assertEqual(target.read_text(encoding="utf-8"), content)

    def test_timeout_restores_exact_source(self):
        case = BY_NAME["disjoint"]
        target = self.src / case.source
        original = b"a\r\n" + case.old.replace("\n", "\r\n").encode() + b"\r\nb"
        target.write_bytes(original)

        def timeout(*args, **kwargs):
            self.assertEqual(target.read_bytes(), b"a\r\n\r\nb")
            self.assertGreater(kwargs["timeout"], 0)
            raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

        with patch("check_m11_mutations.witness", return_value=""), patch("subprocess.run", side_effect=timeout):
            with self.assertRaises(subprocess.TimeoutExpired):
                inject(self.tree, case)
        self.assertEqual(target.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
