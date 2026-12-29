"""Exercise the 16 MiB limit with complete compare-range paths, including the final LF."""

import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

if __package__:
    from . import run
else:
    import run

from check_m12 import check_evidence, expect_path, step
from check_m8b_ranges import expect


CHAIN = "X" * 128
SHORT = "Y" * 101
LONG = SHORT + "Y"


def fixture(diagonal):
    # Both modes visit the long chain in six complete cells per side on
    # the local grid. With only SHORT jumps the two documents have 2,622
    # and 19,800 bytes spare. Each LONG on the left costs six more bytes.
    # Renaming "right" to "rightx" then adds just one byte to each report.
    longer = 437 if diagonal else 3300
    lines = ["*filter", ":INPUT DROP", f":{LONG} -", f":{CHAIN} -", f":{SHORT} -"]
    if diagonal:
        query = dict(src="192.0.2.0/29", dst="198.51.100.0/29", sport=[0, 7], dport=[0, 7], proto="tcp")
        lines += [f"-A INPUT -s 192.0.2.{i} -d 198.51.100.{i} -p tcp --sport {i} --dport {i} -j ACCEPT"
                  for i in (1, 4)]
        lines.append(f"-A INPUT -s 192.0.2.4 -j {CHAIN}")
    else:
        query = dict(src="192.0.2.0", dst="198.51.100.0", sport=0, dport=[0, 5], proto="tcp")
        lines.append(f"-A INPUT -j {CHAIN}")
    for target, count in [(LONG, longer), (SHORT, 4000 - longer)]:
        lines += [f"-A {CHAIN} -p udp -j {target}"] * count
    if not diagonal:
        lines += [f"-A {CHAIN} -p tcp --dport {i} -j ACCEPT" for i in (1, 3, 5)]
    left = "\n".join([*lines, f"-A {CHAIN} -j DROP", "COMMIT", ""]).encode()
    right = left.replace(f"-j {LONG}\n".encode(), f"-j {SHORT}\n".encode())
    if diagonal:
        right = right.replace(b"-j ACCEPT", b"-j DROP", 1)
    return query, left, right, longer


def paths(diagonal, longer):
    # The long UDP jumps must be charged, even though the query is TCP.
    start = 9 if diagonal else 7
    misses = {}
    for side, n in (("left", longer), ("right", 0)):
        misses[side] = [step(CHAIN, start + i, "jump", hit=False, target=LONG if i < n else SHORT)
                        for i in range(4000)]

    def check(cell, index, side, packet):
        steps = []

        def finish(action, chain, line):
            outcome = dict(kind="ruleVerdict", verdict=action, message=action)
            return expect_path(cell, index, side, packet, steps, chain, line, outcome)

        port = packet["destinationPort"]
        if diagonal:
            src, dst = (int(packet[k].split(".")[-1]) for k in ("sourceIp", "destinationIp"))
            for i, line in [(1, 6), (4, 7)]:
                action = "DROP" if i == 1 and side == "right" else "ACCEPT"
                hit = src == dst == packet["sourcePort"] == port == i
                steps.append(step("INPUT", line, action.lower(), hit=hit))
                if hit:
                    return finish(action, "INPUT", line)
            steps.append(step("INPUT", 8, "jump", target=CHAIN, hit=src == 4))
            if src != 4:
                steps.append(step("INPUT", 2))
                default = dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP")
                return expect_path(cell, index, side, packet, steps, "INPUT", 2, default)
        else:
            steps.append(step("INPUT", 6, "jump", target=CHAIN))
        steps.extend(misses[side])
        if not diagonal:
            for i, line in [(1, 4007), (3, 4008), (5, 4009)]:
                steps.append(step(CHAIN, line, "accept", hit=port == i))
                if port == i:
                    return finish("ACCEPT", CHAIN, line)
        line = 4009 if diagonal else 4010
        steps.append(step(CHAIN, line, "drop"))
        return finish("DROP", CHAIN, line)

    return check


def suite(folder, commands):
    for diagonal in (False, True):
        query, left, right, longer = fixture(diagonal)
        verify = paths(diagonal, longer)
        (folder / "left").write_bytes(left)
        for extra in (0, 1):
            name = "right" + "x" * extra
            (folder / name).write_bytes(right)
            for role, command in commands.items():
                label = f"{role}/{'diagonal' if diagonal else 'single'}/+{extra}"
                proc = subprocess.run([*command, "left", name, "-"], cwd=folder,
                                      input=json.dumps(query).encode(), capture_output=True, timeout=60)
                data = proc.stdout
                # The global prefix ends before source .4. Its smaller report
                # can still deliver the difference at .1 when local overflows.
                small = diagonal and role == "global"
                if extra and not small:
                    expect((proc.returncode, len(data)), (2, 0), label)
                    expect(b"comparison report too large" in proc.stderr, True, label)
                else:
                    expect((proc.returncode, proc.stderr), (4 if diagonal else 0, b""), label)
                    expect(len(data), 507995 + extra if small else run.REPORT_LIMIT, label)
                    expect((data.endswith(b"}\n"), data.count(b"\n")), (True, 1), label)
                    report = json.loads(data.decode(), object_pairs_hook=run.unique_object,
                                        parse_constant=run.invalid_constant)
                    first = check_evidence(report, query, proc.returncode, uris=("left", name), trace_check=verify)
                    budget = report["budget"]
                    want = (None, 6, 48048)
                    if diagonal:
                        want = (156, 256, 2042) if small else (4, 17, 48126)
                    expect((first, budget["regionsUsed"], budget["stepsUsed"]), want, label)
                    del report
                digest = hashlib.sha256(data).hexdigest() if data else "-"
                print(f"PASS {label} exit={proc.returncode} bytes={len(data)} sha256={digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--explicit", action="store_true", help="pass --partition global and --partition local")
    args = parser.parse_args()
    commands = {}
    for role, binary in (("global", args.baseline), ("local", args.candidate)):
        path = str(binary.resolve(strict=True))
        commands[role] = ["moonrun", path, "--"] if args.target == "wasm" else [path]
        commands[role].append("compare-range")
        if args.explicit:
            commands[role].extend(["--partition", role])
    with tempfile.TemporaryDirectory(prefix="m164-output-") as tmp:
        suite(Path(tmp), commands)
