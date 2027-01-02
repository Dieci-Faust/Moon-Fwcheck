"""Check bundled rule samples and mutation verdicts without starting a browser."""

import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

import check_web_mutations as runner


PASS = (
    "PASS keyboard navigation\n"
    "PASS FW008 grouping: fold\n"
    "PASS range demo: SSH\n"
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


class WebSampleTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "sample.v4"
        cases = mock.patch.object(runner.build_web, "CASES", [(str(self.path), "demo", 22)])
        cases.start()
        self.addCleanup(cases.stop)

    def test_line_endings_and_whitespace(self):
        first = "\ufeff#" + "月" * 3411 + " "
        self.assertEqual(len(first.encode()), 10238)
        last = "# end \t\u00a0"
        for ending in ("", "\n", "\r\n", "\r\n\n"):
            with self.subTest(ending=ending):
                self.path.write_bytes((first + "\r\n# next\n" + last + ending).encode())
                samples, examples = runner.build_web.load_samples()
                self.assertEqual(samples, {"sample.v4": first + "\n# next\n" + last})
                self.assertEqual(examples, [["sample.v4", "demo", 22]])

    def test_size_and_line_limits(self):
        for raw, expected in [
            (b"#\n" * 2000, "\n".join(["#"] * 2000)),
            ((b"#" * 1022 + b"\r\n") * 256, "\n".join(["#" * 1022] * 256)),
        ]:
            with self.subTest(size=len(raw)):
                self.path.write_bytes(raw)
                self.assertEqual(runner.build_web.read_sample(self.path), expected)

    def test_invalid_samples(self):
        for raw, error in [
            (b"# hidden\r-A INPUT -j ACCEPT\n", "bare CR"),
            (b"#\r", "bare CR"),
            (b"#\r\r\n", "bare CR"),
            (b"#\n#\0", "NUL"),
            (b"#\xff", "invalid UTF-8"),
            (b"#\n" + b"#" * 10238 + b" ", "10238 UTF-8 bytes"),
            (("\ufeff#" + "月" * 3411 + "  \r\n").encode(), "10238 UTF-8 bytes"),
            (b"#\n" * 2000 + b"\n", "2000 lines"),
            ((b"#" * 1022 + b"\r\n") * 256 + b"\n", "256 KiB"),
        ]:
            with self.subTest(size=len(raw), error=error):
                self.path.write_bytes(raw)
                with self.assertRaisesRegex(SystemExit, "sample.v4.*" + error):
                    runner.build_web.load_samples()

    def test_both_builds_reject_bare_cr_before_compilation(self):
        self.path.write_bytes(b"# hidden\r-A INPUT -j ACCEPT\n")
        with mock.patch.object(runner.build_web, "build_bridge") as compile_js:
            for build in (runner.build_web.main, runner.main):
                with self.subTest(module=build.__module__), self.assertRaisesRegex(SystemExit, "bare CR"):
                    build()
            compile_js.assert_not_called()


class WebMutationVerdictTest(unittest.TestCase):
    def test_control_and_mutant_share_the_workbench(self):
        web = runner.build_web
        case = runner.MUTATIONS[0]
        clean = web.read("results.js")
        results = [clean, clean.replace(case[1], case[2])]
        worker = "// stub worker"

        def check_page(path, env, expected_line=None):
            html = path.read_text(encoding="utf-8")
            self.assertIn("const rangeExamples = ", html)
            self.assertIn(web.read("range.js"), html)
            self.assertEqual(html, web.render_html(worker, *web.load_samples(), results.pop(0)))
            return ("pass" if expected_line is None else "killed"), ""

        with mock.patch.object(web, "build_worker", return_value=worker), \
                mock.patch.object(runner, "MUTATIONS", [case]), \
                mock.patch.object(runner, "test", side_effect=check_page), redirect_stdout(StringIO()):
            runner.main()
        self.assertFalse(results)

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
            ("range demo skipped", 0, PASS.replace("PASS range demo: SSH\n", "")),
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
