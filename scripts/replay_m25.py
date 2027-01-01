"""Replay M25.1 archives. With --rebuild, also test fresh Native and Wasm CLI output."""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples/range-demo"
FILES = ("before.v4", "after.v4", "query.json", "report.json")
GAIN = (3, 13, "192.0.2.0", 24, 2, 3)
LOSS = (5, 20, "192.0.2.2", 22, 3, 2)


def summary(steps, regions, counts, gained=None, lost=None):
    """Hand counts and first confirmations, independent of the CLI and archived JSON."""
    def witness(item):
        if item is not None:
            return dict(zip(("cell", "steps", "sourceIp", "destinationPort", "leftLine", "rightLine"),
                            item, strict=True))

    index = min((item[0] for item in (gained, lost) if item), default=None)
    verdict = "DIFFERENT" if index is not None else "UNKNOWN" if counts[-1] else "EQUIVALENT"
    return dict(verdict=verdict, firstDifference=index, stepsUsed=steps, regionsUsed=regions,
                counts=dict(zip(("gained", "lost", "sameVerdict", "unknown"), counts, strict=True)),
                first=dict(gained=witness(gained), lost=witness(lost)))


ARCHIVE = {
    12: summary(12, 12, (0, 0, 6, 26)),
    13: summary(13, 12, (2, 0, 6, 24), GAIN),
    41: summary(41, 12, (6, 2, 24, 0), GAIN, LOSS),
}


def check(folder, label, expected):
    proc = subprocess.run([sys.executable, "-IB", "check_m25.py", *FILES],
                          cwd=folder, capture_output=True, timeout=15)
    if proc.returncode or proc.stderr:
        raise SystemExit(f"{label}: checker exit {proc.returncode}, stderr={proc.stderr!r}")
    result = json.loads(proc.stdout)
    if json.dumps(result, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise SystemExit(f"{label}: expected {expected}, got {result}")
    return result


def build(folder, target):
    cmd = ["moon", "build", "--release", "--target", target, "--target-dir", str(folder),
           "--output-json", "cmd/main"]
    raw = subprocess.check_output(cmd, cwd=ROOT, timeout=240)
    messages = (json.loads(line) for line in raw.splitlines())
    path, = (item["path"] for item in messages if item.get("$message_type") == "artifact"
             and item["package"].endswith("/cmd/main"))
    return ["moonrun", path, "--"] if target == "wasm" else [path]


def rebuild(folder, command, label, expected, mode="global"):
    code = {"UNKNOWN": 3, "DIFFERENT": 4, "EQUIVALENT": 0}[expected["verdict"]]
    proc = subprocess.run([*command, "compare-range", *FILES[:3], "--partition", mode],
                          cwd=folder, capture_output=True, timeout=30)
    if proc.returncode != code or proc.stderr:
        raise SystemExit(f"{label}: CLI exit {proc.returncode}, stderr={proc.stderr!r}")
    (folder / FILES[3]).write_bytes(proc.stdout)
    check(folder, label, expected)
    return proc.stdout


def stage(folder, left, right, query):
    for name, raw in zip(FILES[:3], (left, right, query), strict=True):
        (folder / name).write_bytes(raw)


def examples(folder, commands):
    left = (ROOT / "examples/compare/eth-prefix.v4").read_bytes()
    right = (ROOT / "examples/compare/exclusions.v4").read_bytes()
    decided = unknown = 0
    for limit, expected in ARCHIVE.items():
        name = f"ports-{limit}.json"
        stage(folder, left, right, (DEMO / name).read_bytes())
        raw = (DEMO / "reports" / name).read_bytes()
        (folder / FILES[3]).write_bytes(raw)
        result = check(folder, name, expected)
        counts = result["counts"]
        decided += counts["gained"] + counts["lost"] + counts["sameVerdict"]
        unknown += counts["unknown"]
        print(name, json.dumps(result, separators=(",", ":")))
        for target, command in commands.items():
            for mode in ("global", "local"):
                label = f"{target}/{mode}/{name}"
                # The child has already checked this raw stream against both texts
                # and the query when we additionally compare the archived bytes.
                if rebuild(folder, command, label, expected, mode) != raw:
                    raise SystemExit(f"{label}: CLI bytes changed")
    print(f"PASS archives: {decided + unknown} memberships, {decided} decided, {unknown} unknown")


def boundaries():
    left = (ROOT / "examples/compare/eth-prefix.v4").read_bytes()
    right = (ROOT / "examples/compare/exclusions.v4").read_bytes()
    query = json.loads((DEMO / "ports-41.json").read_bytes())
    # Stop before the first cell, inside a row, at a row boundary and just after.
    for slots, expected in (
        (0, summary(0, 0, (0, 0, 0, 32))),
        (3, summary(10, 3, (0, 0, 6, 26))),
        (4, summary(13, 4, (2, 0, 6, 24), GAIN)),
        (5, summary(17, 5, (2, 0, 8, 22), GAIN)),
    ):
        yield f"regions-{slots}", left, right, dict(query, maxRegions=slots), expected

    def table(default, *rules):
        lines = ["*filter", f":INPUT {default} [0:0]", *("-A INPUT " + r for r in rules), "COMMIT"]
        return ("\n".join(lines) + "\n").encode()

    left = table("DROP", "-p tcp --dport 23 -j ACCEPT")
    right = table("DROP", "-p tcp --dport 23 -j DROP")
    query = dict(src="192.0.2.0", dst="198.51.100.20", sport=0, dport=[22, 23],
                 proto="tcp", inIface="eth1")
    # 22 needs 2+2, 23 needs 1+1. A one-step cap can leave enough for 23.
    for fuel in range(7):
        same, lost = int(fuel >= 4), int(fuel == 6)
        first = (1, 6, query["src"], 23, 3, 3) if lost else None
        expected = summary(fuel, 2, (0, lost, same, 2 - same - lost), lost=first)
        yield f"shared-{fuel}", left, right, dict(query, maxSteps=2, maxTotalSteps=fuel), expected
    for fuel in (1, 3):
        expected = (summary(1, 2, (0, 0, 0, 2)) if fuel == 1 else
                    summary(3, 2, (0, 1, 0, 1), lost=(1, 3, query["src"], 23, 3, 3)))
        yield f"per-side-{fuel}", left, right, dict(query, maxSteps=1, maxTotalSteps=fuel), expected

    # The roadmap's two-port counterexample. A confirmed change can precede an unknown tail.
    left = table("DROP", "-p tcp --dport 81 -j DROP", "-p tcp -j ACCEPT")
    right = table("DROP", "-p tcp -j ACCEPT")
    for start, slots, expected in (
        (80, 1, summary(3, 1, (0, 0, 1, 1))),
        (80, 2, summary(5, 2, (1, 0, 1, 0), (1, 5, query["src"], 81, 3, 3))),
        (81, 1, summary(2, 1, (1, 0, 0, 1), (0, 2, query["src"], 81, 3, 3))),
    ):
        request = dict(query, dport=[start, start + 1], maxRegions=slots)
        yield f"two-ports-{start}-{slots}", left, right, request, expected

    # Interface miss, first hit before a competing action, and default ACCEPT.
    left = table("ACCEPT", "-i eth2 -p tcp -j DROP", "-s 192.0.2.2/31 -p tcp --dport 0 -j DROP",
                 "-p tcp --dport 0 -j ACCEPT")
    right = table("DROP", "-p tcp --dport 0 -j ACCEPT")
    query = dict(query, src="192.0.2.0/30", sport=65535, dport=[0, 1])
    yield "first-hit", left, right, query, summary(
        19, 4, (2, 4, 2, 0), (2, 13, "192.0.2.2", 0, 4, 3), (1, 10, "192.0.2.0", 1, 2, 2))
    left = table("DROP", "-s 192.0.2.0/31 -p tcp -j ACCEPT", "-s 192.0.2.0 -p tcp --dport 1 -j DROP")
    yield "shadow", left, table("ACCEPT"), query, summary(
        6, 2, (4, 0, 4, 0), gained=(1, 6, "192.0.2.2", 0, 2, 2))
    query = dict(query, src="255.255.255.255", dport=[65535, 65535], maxSteps=1)
    yield "pending-rule", table("ACCEPT"), left, query, summary(2, 1, (0, 0, 0, 1))
    yield "equal", table("ACCEPT"), table("ACCEPT"), query, summary(2, 1, (0, 0, 1, 0))
    left = table("ACCEPT", "-i eth1 -p tcp ! --dport 0 -j DROP")
    right = table("DROP", "-p tcp -m multiport --dports 0,65535 -j ACCEPT")
    yield "first-zero", left, right, dict(query, chain="INPUT", maxTotalSteps=2), summary(
        2, 1, (1, 0, 0, 0), gained=(0, 2, query["src"], 65535, 3, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="build and run both CLI targets")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="fw-m25-") as tmp:
        root = Path(tmp)
        folder = root / "portable"
        folder.mkdir()
        shutil.copyfile(ROOT / "scripts/check_m25.py", folder / "check_m25.py")
        commands = {t: build(root / "build", t) for t in ("native", "wasm")} if args.rebuild else {}
        examples(folder, commands)
        for target, command in commands.items():
            count = 0
            for label, left, right, query, expected in boundaries():
                stage(folder, left, right, json.dumps(query).encode())
                rebuild(folder, command, f"{target}/{label}", expected)
                count += 1
            print(f"PASS {target}: 3 CLI reports x 2 partitions, {count} boundary cases")


if __name__ == "__main__":
    main()
