"""Measure MoonBit line coverage on the current tree.

Runs the default Wasm test suite with instrumentation, checks that every test
passed, then checks the full_summary total of the collected coverage data.
Coverage runtime data is cleaned first, and the report command only reads that
fresh data (it does not rerun tests).  On success a short PASS line is printed;
the report is shown when the threshold or parsing fails.  Intended for a fresh
checkout (for example Linux CI); locally measure in a clean copy outside other
build directories.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MIN = 95.0
TESTS_RE = re.compile(r"Total tests: (\d+), passed: (\d+), failed: (\d+)")
TOTAL_RE = re.compile(r"^Total:\s*(\d+)/(\d+)\s*$", re.MULTILINE)


def run(args):
    return subprocess.run(
        args, cwd=ROOT, text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--min", type=float, default=DEFAULT_MIN,
                    help=f"minimum line coverage percentage (default {DEFAULT_MIN})")
    args = ap.parse_args()

    cleaned = run(["moon", "coverage", "clean"])
    if cleaned.returncode != 0:
        sys.stderr.write((cleaned.stdout or "") + (cleaned.stderr or ""))
        raise SystemExit(f"moon coverage clean failed ({cleaned.returncode})")

    tests = run(["moon", "test", "--enable-coverage"])
    summary = (tests.stdout or "") + (tests.stderr or "")
    if tests.returncode != 0:
        sys.stderr.write(summary)
        raise SystemExit(f"moon test --enable-coverage failed ({tests.returncode})")
    matches = TESTS_RE.findall(summary)
    if len(matches) != 1:
        sys.stderr.write(summary)
        raise SystemExit("moon test --enable-coverage did not report one test summary")
    total_tests, passed, failed = (int(x) for x in matches[0])
    if total_tests <= 0 or failed != 0 or passed != total_tests:
        sys.stderr.write(summary)
        raise SystemExit(
            f"unexpected test result: {passed}/{total_tests} passed, {failed} failed"
        )
    print(f"moon test --enable-coverage: {passed}/{total_tests} passed")

    report = run(["moon", "coverage", "report", "--", "-f", "full_summary"])
    if report.returncode != 0:
        sys.stderr.write((report.stdout or "") + (report.stderr or ""))
        raise SystemExit(f"moon coverage report failed ({report.returncode})")
    text = report.stdout or ""
    match = TOTAL_RE.search(text)
    if not match:
        sys.stderr.write(text[-4000:])
        raise SystemExit("coverage report has no 'Total: covered/total' line")
    covered, total = int(match.group(1)), int(match.group(2))
    if total <= 0 or covered > total:
        raise SystemExit(f"invalid coverage total: {covered}/{total}")
    ratio = covered * 100.0 / total
    if ratio + 1e-9 < args.min:
        sys.stderr.write(text)
        raise SystemExit(
            f"MoonBit coverage {covered}/{total} = {ratio:.4f}% is below the minimum "
            f"{args.min:.2f}%"
        )
    print(f"PASS MoonBit coverage: {covered}/{total} = {ratio:.2f}% (minimum {args.min:.2f}%)")


if __name__ == "__main__":
    main()
