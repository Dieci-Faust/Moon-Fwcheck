"""Offline rejection checks for the M21.5 differential."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m215 import verify


class ProofTests(unittest.TestCase):
    def test_real_entry_and_unique_anchors(self):
        wrapper = b"pub fn lex_iptables(input : String) -> LexResult {\n"
        constructor = b"\nfn IptablesLexer::new(input : String) -> IptablesLexer {\n"
        adapter = verify.builds.ADAPTER
        source = {"lexer.mbt": wrapper + constructor,
                  adapter: b"  let a = self.adapt_input(Left,\n  let b = self.adapt_input(Right,"}
        marked = verify.probes(source)
        self.assertEqual(source["lexer.mbt"], wrapper + constructor)
        self.assertEqual(marked["lexer.mbt"], wrapper + constructor + b'  eprintln("scan")\n')
        self.assertEqual(marked[adapter].count(b"eprintln"), 2)
        for path in source:
            for content in (b"", source[path] * 2):
                with self.assertRaises(ValueError):
                    verify.probes(source | {path: content})

    def test_full_and_smoke(self):
        for smoke, size in ((True, 17), (False, 31)):
            fixtures = verify.fixtures(smoke)
            self.assertEqual(len({case.name for case, _, _ in fixtures}), size)
            self.assertEqual(sum(case.size >= 1000 for case, _, _ in fixtures), 0 if smoke else 14)
            self.assertEqual({case.name: scans for case, scans, codes in fixtures if codes is not None},
                             {"same-zero": (1, 1), "bad-left": (0, 1), "bad-right": (1, 0),
                              "bad-both": (0, 0), "bad-size": (0, 1)})

    def test_per_side_including_byte_rejections(self):
        check = verify.check_stderr
        check("original-probe", (1, 0), b"left\nscan\nscan\nright\n", "old")
        check("current-probe", (0, 1), b"left\r\nright\r\nscan\r\n", "new")
        check("current-probe", (0, 0), b"left\nright\n", "new")
        for raw in (b"left\nscan\nscan\nright\n", b"left\nright\nscan\nscan\n",
                    b"left\nscan\nright\n", b"left\nscan\nright\nscan\nextra\n"):
            with self.assertRaises(ValueError):
                check("current-probe", (1, 1), raw, "new")
        with self.assertRaises(ValueError):
            check("original-probe", (1, 1), b"left\nscan\nright\nscan\n", "old")
        with self.assertRaises(ValueError):
            check("current", (1, 1), b"\n", "plain")

    def test_wrong_side_even_if_codes_agree(self):
        raw = b'{"diagnostics":[{"side":"right","code":"input"},{"side":"left","code":"input"}]}'
        with self.assertRaises(ValueError):
            verify.check_control(["input", "input"], 2, raw, "both")

    def test_raw_bytes_and_exit(self):
        case = next(verify.edges.cases())
        commands = {("original", "native"): ["orig"], ("current", "wasm"): ["new"]}
        baseline = subprocess.CompletedProcess([], 0, b"{}\n", b"")
        for code, data in ((4, b"{}\n"), (0, b"{}\r\n")):
            other = subprocess.CompletedProcess([], code, data, b"")
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                (output / "raw" / case.name).mkdir(parents=True)
                with patch.object(subprocess, "run", side_effect=[baseline, other]):
                    with self.assertRaisesRegex(ValueError, "exit or raw stdout"):
                        verify.compare(output, commands, case, "global", (1, 1), [])
                self.assertEqual((output / "raw" / case.name / "global-current-wasm.stdout").read_bytes(), data)

    def test_existing_output_rejected_before_build(self):
        with self.assertRaises(FileExistsError):
            verify.check(verify.HERE, True)


if __name__ == "__main__":
    unittest.main()
