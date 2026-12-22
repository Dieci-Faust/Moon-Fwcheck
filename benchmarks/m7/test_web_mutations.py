"""Check the workbench mutation runner's verdicts without starting a browser."""

import subprocess
import unittest
from pathlib import Path
from unittest import mock

import check_web_mutations as runner


PASS = (
    "PASS keyboard navigation\n"
    "PASS FW008 grouping: fold\n"
    "PASS offline Chromium: 10 scenarios\n"
    "PASS static project subpath: one HTML GET\n"
)


def failure(line, path="/repo/scripts/test_web.cjs"):
    return (
        "PASS keyboard navigation\n"
        "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:\n\n1 !== 0\n\n"
        f"    at checkFw008Grouping ({path}:{line}:10)\n"
        f"    at async test ({path}:688:5) {{\n  code: 'ERR_ASSERTION'\n}}\n"
    )


class WebMutationVerdictTest(unittest.TestCase):
    def test_clean_run(self):
        self.assertEqual(runner.classify(0, PASS), ("pass", ""))
        # A mutant that passes the whole test survived.
        self.assertEqual(runner.classify(0, PASS, 348)[0], "pass")

    def test_expected_assertion(self):
        for path in ["/repo/scripts/test_web.cjs", r"D:\repo\scripts\test_web.cjs"]:
            with self.subTest(path=path):
                self.assertEqual(
                    runner.classify(1, failure(348, path), 348), ("killed", "test_web.cjs:348")
                )

    def test_rejects_unreliable_verdicts(self):
        timeout = (
            "page.waitForSelector: Timeout 6000ms exceeded.\n"
            "    at checkFw008Grouping (/repo/scripts/test_web.cjs:348:16)\n"
        )
        for name, code, output in [
            ("missing dependency", 1, "Error: Cannot find module 'playwright'\n"),
            ("browser launch", 1, "browserType.launch: Failed to launch: spawn ENOENT\n"),
            ("selector timeout on the same line", 1, timeout),
            ("unrelated assertion", 1, failure(215)),
            ("caller on the expected line", 1, failure(215).replace(":688:5", ":348:5")),
            ("assertion outside the test", 1, failure(348, "/repo/scripts/other.cjs")),
            ("two assertions", 1, failure(348) + failure(348)),
            ("no stack", 1, "AssertionError [ERR_ASSERTION]: failed\n"),
            ("signal", -9, failure(348)),
            ("crash", 134, failure(348)),
            ("failure with exit 0", 0, PASS + failure(348)),
            ("incomplete run", 0, "PASS keyboard navigation\n"),
            ("empty", 0, ""),
        ]:
            with self.subTest(name):
                self.assertEqual(runner.classify(code, output, 348)[0], "error")
        # The control has no expected assertion, so any failure is an error.
        self.assertEqual(runner.classify(1, failure(348))[0], "error")

    def test_process_errors(self):
        for error in [subprocess.TimeoutExpired("node", 90), FileNotFoundError("node")]:
            with self.subTest(error=error), mock.patch.object(
                runner.subprocess, "run", side_effect=error
            ):
                self.assertEqual(runner.test(Path("index.html"), {}, 348)[0], "error")

    def test_witnesses(self):
        source = runner.BROWSER_TEST.read_text(encoding="utf-8")
        lines = [runner.witness_line(source, *case[3:]) for case in runner.MUTATIONS]
        self.assertEqual(len(set(lines)), len(lines))
        text = "// Negative case 1: a\n  same();\n// Negative case 2: b\n  same();\n  other();\n"
        self.assertEqual(runner.witness_line(text, "// Negative case 2", "same();"), 4)
        for section, statement in [
            ("// Negative case", "same();"),
            ("// Negative case 3", "same();"),
            ("// Negative case 1", "other();"),
        ]:
            with self.subTest(section=section), self.assertRaises(SystemExit):
                runner.witness_line(text, section, statement)


if __name__ == "__main__":
    unittest.main()
