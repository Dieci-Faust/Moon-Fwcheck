"""Exercise the report comparator with a real, deliberately changed Wasm CLI."""

import tempfile
import unittest
from pathlib import Path

from check_equivalence import BASELINES, ROOT, build, compare, export_baseline


class EquivalenceTest(unittest.TestCase):
    def test_head_cli_export(self):
        # Building in the checkout would hide a missing internal package
        # in the source archive used for the Native comparison.
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            export_baseline(source, "HEAD")
            build(source, "HEAD")

    def test_changed_sarif_driver(self):
        commit = BASELINES["v0.1.0"]
        output = ROOT / "_build"
        output.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output) as tmp:
            original, changed = Path(tmp) / "original", Path(tmp) / "changed"
            for folder in (original, changed):
                export_baseline(folder, commit)
            renderer = changed / "report.mbt"
            source = renderer.read_bytes()
            self.assertEqual(source.count(b'"moon-fwcheck"'), 1)
            renderer.write_bytes(source.replace(b'"moon-fwcheck"', b'"moon-fwchecX"'))
            commands = {commit[:7]: build(original, commit), "checkout": build(changed, "changed")}
            rules = "-A INPUT -j ACCEPT\n"
            with self.assertRaises(SystemExit) as caught:
                compare(commands, "changed-driver", rules, ["analyze", "-"], 0, "sarif")
            message = str(caught.exception)
            self.assertIn(f"{commit[:7]} vs checkout: changed-driver sarif mismatch at byte ", message)
            self.assertIn("expected exit 0, got 0 / 0", message)
            self.assertIn(f"stdin: {ascii(rules)}", message)
            self.assertIn("moon-fwcheck", message)
            self.assertIn("moon-fwchecX", message)
            print(message)


if __name__ == "__main__":
    unittest.main()
