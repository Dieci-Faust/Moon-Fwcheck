"""Check the compact range writer's 16 MiB limit, including the final LF."""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

if __package__:
    from .expand import verify
else:
    from expand import verify

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from check_m12 import check_evidence, expect_path, step
from check_m8b import REPORT_LIMIT, invalid_constant, unique_object
from check_m8b_ranges import expect
from cli_runner import build


# Each skipped UDP rule has a different source line, so the single TCP cell
# retains every step. Exercise UTF-8 and escaped backslashes within 4 MiB/side.
CHAIN = "界" + "\\" * 127
SHORT = "B" + "\\" * 126
LONG = SHORT + "x"
MISSES = 13192
# With only SHORT jumps the compact report is 551 bytes below 16 MiB.
# Each LONG jump adds one byte, as does renaming "right" to "rightx".
LONGER = 551
QUERY = dict(src="192.0.2.0", dst="198.51.100.0", sport=0, dport=0, proto="tcp", maxSteps=20000)


def policy(longer, verdict):
    lines = ["*filter", ":INPUT DROP", f":{CHAIN} -", f":{SHORT} -", f":{LONG} -", f"-A INPUT -j {CHAIN}"]
    for target, count in ((LONG, longer), (SHORT, MISSES - longer)):
        lines.extend([f"-A {CHAIN} -p udp -j {target}"] * count)
    return "\n".join([*lines, f"-A {CHAIN} -j {verdict}", "COMMIT", ""]).encode()


def check_trace(cell, index, side, packet):
    verdict = "DROP" if side == "left" else "ACCEPT"
    steps = [step("INPUT", 6, "jump", target=CHAIN)]
    for i in range(MISSES):
        target = LONG if side == "left" and i < LONGER else SHORT
        steps.append(step(CHAIN, 7 + i, "jump", hit=False, target=target))
    steps.append(step(CHAIN, 7 + MISSES, verdict.lower()))
    outcome = dict(kind="ruleVerdict", verdict=verdict, message=verdict)
    return expect_path(cell, index, side, packet, steps, CHAIN, 7 + MISSES, outcome)


def check(folder, target, command):
    def run(name, *options):
        return subprocess.run([*command, "compare-range", "left", name, "-", *options],
                              cwd=folder, input=json.dumps(QUERY).encode(), capture_output=True, timeout=90)

    plain = run("right")
    expect((plain.returncode, plain.stderr, len(plain.stdout)), (4, b"", 16629924))
    report = json.loads(plain.stdout, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    first = check_evidence(report, QUERY, 4, uris=("left", "right"), trace_check=check_trace)
    expect(first, 0)
    del report
    # In this no-reuse case the default format still fits with either name.
    renamed = run("rightx")
    expect((renamed.returncode, renamed.stderr, len(renamed.stdout)), (4, b"", len(plain.stdout) + 1))
    expect(renamed.stdout == plain.stdout.replace(b'"rightUri":"right"', b'"rightUri":"rightx"', 1), True)
    del renamed

    exact = run("right", "--format", "compact-json")
    expect((exact.returncode, exact.stderr, len(exact.stdout)), (4, b"", REPORT_LIMIT))
    expect((exact.stdout.endswith(b"}\n"), exact.stdout.count(b"\n")), (True, 1))
    verify(exact.stdout, plain.stdout)
    over = run("rightx", "--format", "compact-json")
    expect((over.returncode, len(over.stdout)), (2, 0))
    expect(b"comparison report too large" in over.stderr, True)
    print(f"PASS {target} compact bytes={REPORT_LIMIT} exit=4 sha256={hashlib.sha256(exact.stdout).hexdigest()}"
          " +1 exit=2 stdout=0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("native", "wasm", "both"), default="both")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="compact-boundary-") as tmp:
        root = Path(tmp)
        (root / "left").write_bytes(policy(LONGER, "DROP"))
        right = policy(0, "ACCEPT")
        for name in ("right", "rightx"):
            (root / name).write_bytes(right)
        for backend in (["native", "wasm"] if args.target == "both" else [args.target]):
            check(root, backend, build(SimpleNamespace(target=backend, release=True)))
