"""M21.1 measurement contracts, with fake child results and no compiler or timers."""

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

if __package__:
    from . import measure, run
else:
    import measure
    import run


def fixture(name):
    return SimpleNamespace(name=name, files=lambda: {"before.v4": b"old", "after.v4": b"new", "range.json": b"{}"})


def result(code=0, out=b"{}\n", err=b"", ns=10, peak=100):
    return subprocess.CompletedProcess([], code, out, err), ns, peak


class MeasurementTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.native = self.root / "test cli"
        self.native.write_bytes(b"native")
        wasm = self.root / "test.wasm"
        wasm.write_bytes(b"wasm")
        self.commands = dict(native=[self.native], wasm=["moonrun", wasm, "--"])
        self.cases = [fixture("one")]
        self.calls = []
        for name, value in (("environment", {}), ("source_id", "source"), ("measure", result())):
            stub = patch.object(measure, name, return_value=value)
            self.addCleanup(stub.stop)
            setattr(self, name, stub.start())

    def collect(self, warmups=0, rounds=1):
        return measure.collect(self.root, self.cases, self.commands, warmups, rounds)

    def test_serial_passes_rotate_and_exclude_warmups(self):
        self.cases.append(fixture("two"))

        def sample(cmd, cwd, timeout):
            self.assertEqual(cmd[-6:-1], ["compare-range", "before.v4", "after.v4", "range.json", "--partition"])
            self.assertEqual((cwd / "before.v4").read_bytes(), b"old")
            self.assertEqual(timeout, 120)
            i = len(self.calls) // 8
            self.calls.append((cwd.name, cmd[0], cmd[-1]))
            return result(ns=[999, 7, 23, 5][i], peak=[9999, 200, 400, 300][i])

        self.measure.side_effect = sample
        data = self.collect(1, 3)
        self.assertEqual(len(self.calls), 32)
        self.assertEqual([c[0] for c in self.calls[::8]], ["one", "two", "one", "two"])
        self.assertEqual(len({c[1:] for c in self.calls if c[0] == "one"}), 4)
        self.assertEqual(data["meta"]["executables"]["native"], hashlib.sha256(b"native").hexdigest())
        self.assertEqual(data["meta"]["inputs"]["two"]["after.v4"], hashlib.sha256(b"new").hexdigest())
        self.assertEqual(len(data["runs"]), 8)
        for row in data["runs"]:
            samples = row["warmupSamples"] + row["samples"]
            self.assertEqual(sorted(s["order"] % 4 for s in samples), [0, 1, 2, 3])
            self.assertEqual([s["ns"] for s in row["samples"]], [7, 23, 5])
            self.assertEqual((row["medianNs"], row["medianPeakBytes"], row["maxPeakBytes"]), (7, 300, 400))
        self.assertEqual((self.root / "raw/two/local-native.json").read_bytes(), b"{}\n")
        with self.assertRaises(FileExistsError):
            self.collect()

    def test_preserve_overflow(self):
        error = b"comparison report too large\n"
        self.measure.return_value = result(2, b"", error)
        for row in self.collect()["runs"]:
            self.assertEqual((row["exit"], row["stdoutBytes"], row["stderrBytes"]), (2, 0, len(error)))
            self.assertEqual(row["stderrSHA256"], hashlib.sha256(error).hexdigest())
        self.assertEqual((self.root / "raw/one/global-wasm.json").read_bytes(), b"")
        self.assertEqual((self.root / "raw/one/global-wasm.stderr").read_bytes(), error)

    def test_reject_order_swaps_even_when_every_slot_is_present(self):
        self.cases.append(fixture("two"))
        data = self.collect(1, 3)
        rows = {(r["name"], r["target"], r["partition"]): r for r in data["runs"]}
        run.check_schedule(rows, self.cases)
        for field, i, other in (("warmupSamples", 0, 1), ("samples", 0, 4), ("samples", 2, 3)):
            with self.subTest(field=field, index=i, other=other):
                a, b = (data["runs"][j][field][i] for j in (0, other))
                a["order"], b["order"] = b["order"], a["order"]
                with self.assertRaisesRegex(ValueError, "order"):
                    run.check_schedule(rows, self.cases)
                a["order"], b["order"] = b["order"], a["order"]

    def test_cross_target_diagnostic_line_endings_only(self):
        lf = result(2, b"", b"failure\n")
        crlf = result(2, b"", b"failure\r\n")
        self.measure.side_effect = [crlf, lf, crlf, lf]
        self.collect()
        self.assertEqual((self.root / "raw/one/global-native.stderr").read_bytes(), b"failure\r\n")
        self.assertEqual((self.root / "raw/one/global-wasm.stderr").read_bytes(), b"failure\n")

    def test_backend_mismatch(self):
        self.measure.side_effect = [result(), result(), result(), result(out=b"changed\n")]
        with self.assertRaisesRegex(ValueError, "output changed"):
            self.collect()

    def test_changed_exit_after_warmup(self):
        self.measure.side_effect = [result()] * 4 + [result(code=4)]
        with self.assertRaisesRegex(ValueError, "exit or output changed"):
            self.collect(1)

    def test_changed_binary(self):
        def overwrite(*args, **kwargs):
            self.native.write_bytes(b"replaced")
            return result()

        self.measure.side_effect = overwrite
        with self.assertRaisesRegex(ValueError, "executable changed"):
            self.collect()

    def test_abort_on_timeout(self):
        self.measure.side_effect = subprocess.TimeoutExpired("test", 120)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.collect()
        self.measure.assert_called_once()


if __name__ == "__main__":
    unittest.main()
