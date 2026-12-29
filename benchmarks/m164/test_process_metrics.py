"""Smoke tests for the real child process and OS memory counters."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

if __package__:
    from .process_metrics import measure
else:
    from process_metrics import measure


class ProcessMetricsTest(unittest.TestCase):
    def test_pipes_and_exit_code(self):
        script = """
import sys
assert sys.stdin.buffer.read() == b''
assert open('input', 'rb').read() == b'fixture'
sys.stdout.buffer.write(bytes(range(256)) * 4096)
sys.stderr.buffer.write(b'error' * 65536)
sys.exit(4)
"""
        command = [sys.executable, "-I", "-S", "-c", script]
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "input").write_bytes(b"fixture")
            result, duration, peak = measure(command, Path(folder))
        self.assertEqual(result.args, command)
        self.assertEqual(result.returncode, 4)
        self.assertEqual(result.stdout, bytes(range(256)) * 4096)
        self.assertEqual(result.stderr, b"error" * 65536)
        self.assertGreater(duration, 0)
        self.assertGreater(peak, 0)

    def test_peak_belongs_to_this_child(self):
        def run(size):
            script = f"data = b'x' * ({size} << 20); del data"
            result, _, peak = measure([sys.executable, "-I", "-S", "-c", script], Path.cwd())
            result.check_returncode()
            return peak

        # A larger parent and an earlier high-water mark must not inflate the last sample.
        parent = b'x' * (48 << 20)
        large, small = run(32), run(0)
        self.assertGreater(large - small, 16 << 20)
        self.assertLess(small, len(parent))

    def test_timeout(self):
        command = [sys.executable, "-c", "import time; time.sleep(10)"]
        with self.assertRaises(subprocess.TimeoutExpired) as raised:
            measure(command, Path.cwd(), timeout=0.1)
        self.assertEqual(raised.exception.cmd, command)


if __name__ == "__main__":
    unittest.main()
