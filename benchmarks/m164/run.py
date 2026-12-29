"""Measure the default or staged compare-range CLI without instrumenting production code."""

import argparse
import hashlib
import json
import platform
import statistics
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from math import prod
from pathlib import Path
from types import SimpleNamespace

if __package__:
    from .process_metrics import measure
    from .workloads import cases
else:
    from process_metrics import measure
    from workloads import cases

ROOT = Path(__file__).resolve().parents[2]
REFERENCE = Path(__file__).with_name("reference.json")
LOCAL = REFERENCE.with_name("local.json")
sys.path.insert(0, str(ROOT / "scripts"))
from check_m12 import bounds, check_evidence, expect_path, step
from check_m8b import REPORT_LIMIT, invalid_constant, unique_object
from check_m8b_ranges import expect
from cli_runner import build


def fingerprint(files):
    """Bind names and individual contents, independent of the checkout path."""
    pairs = sorted((name, hashlib.sha256(data).hexdigest()) for name, data in files.items())
    return hashlib.sha256(json.dumps(pairs).encode()).hexdigest()


def source_id():
    folders = [ROOT, ROOT / "cmd/main", *(ROOT / "internal").iterdir()]
    paths = [ROOT / "moon.mod"]
    for folder in folders:
        if (folder / "moon.pkg").is_file():
            paths.append(folder / "moon.pkg")
            paths.extend(p for p in folder.glob("*.mbt") if not p.name.endswith(("_test.mbt", "_wbtest.mbt")))
    return fingerprint({p.relative_to(ROOT).as_posix(): p.read_bytes().replace(b"\r\n", b"\n") for p in paths})


def child_trace(cell, index, side, packet):
    """Handwritten paths of the two IPv6 interface cases. check_m12 defaults to flat INPUT."""
    active = packet["inIface"] == "eth1"
    steps = [step("INPUT", 4, "goto", target="X", hit=active)]
    if active:
        for i, line in ((1, 5), (4, 6)):
            hit = (packet["sourcePort"] == packet["destinationPort"] == i and
                   all(int(packet[key].split(":")[-1], 16) == i for key in ("sourceIp", "destinationIp")))
            action = "DROP" if side == "right" and i == 1 else "ACCEPT"
            steps.append(step("X", line, action.lower(), hit=hit))
            if hit:
                outcome = dict(kind="ruleVerdict", verdict=action, message=action)
                return expect_path(cell, index, side, packet, steps, "X", line, outcome)
    steps.append(step("X", 3) if active else step("INPUT", 2))
    outcome = dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP")
    return expect_path(cell, index, side, packet, steps, "INPUT", 2, outcome)


def counts(case, result):
    data = result.stdout
    if result.stderr or result.returncode not in (0, 3, 4):
        raise ValueError(f"{case.name}: exit {result.returncode}, stderr={result.stderr[:300]!r}")
    if len(data) > REPORT_LIMIT or not data.endswith(b"\n") or data.count(b"\n") != 1:
        raise ValueError(f"{case.name}: unexpected report size or framing")
    report = json.loads(data.decode(), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    options = {"trace_check": child_trace} if case.child else {}
    first = check_evidence(report, case.query, result.returncode, family=case.family,
                           uris=("left", "right"), **options)

    def volume(region):
        return prod(hi - lo + 1 for lo, hi in bounds(region, case.family))

    # Count four-dimensional packet volumes, not just the number of coalesced rectangles.
    blocks, packets = Counter(), Counter()
    for cell in report["cells"]:
        state = cell["reason"]["kind"] if cell["reason"] else "both"
        blocks[state] += 1
        packets[state] += volume(cell["region"])
    size = volume(report["region"])
    expect(sum(packets.values()), size)
    budget = report["budget"]
    return dict(verdict=report["verdict"], firstDifference=first, steps=budget["stepsUsed"],
                assigned=budget["regionsUsed"], blocks=dict(blocks), packets=dict(packets),
                unknownPackets=size - packets["both"], totalPackets=size, outputBytes=len(data),
                outputSHA256=hashlib.sha256(data).hexdigest())


def describe(case):
    return dict(inputSHA256=fingerprint(case.files()), family=case.family, query=case.query,
                rules=[p.count(b"-A ") for p in (case.left, case.right)],
                referenceSegments=list(case.segments), referenceProduct=prod(case.segments))


def materialize(folder, workloads):
    for case in workloads:
        path = folder / case.name
        path.mkdir()
        for name, data in case.files().items():
            (path / name).write_bytes(data)


def capture(folder, targets, warmups, rounds):
    workloads = list(cases())
    materialize(folder, workloads)
    version = subprocess.check_output(["moon", "version", "--all"], text=True)
    info = dict(utc=datetime.now(timezone.utc).isoformat(), platform=platform.platform(),
                machine=platform.machine(), python=platform.python_version(),
                moon=[s.partition(") ")[0] + ")" for s in version.splitlines()[:3]],
                sampleColumns=["elapsedNs", "peakResidentBytes"],
                sourceSHA256=source_id(), warmups=warmups, rounds=rounds, executables={})
    commands = {}
    for target in targets:
        cmd = build(SimpleNamespace(target=target, release=True))
        binary = Path(cmd[1] if target == "wasm" else cmd[0]).resolve()
        info["executables"][target] = hashlib.sha256(binary.read_bytes()).hexdigest()
        # The CLI runs in the case directory, not the build directory.
        commands[target] = ["moonrun", str(binary), "--"] if target == "wasm" else [str(binary)]

    observations = {}
    for i in range(warmups + rounds):
        # Rotate case order and alternate the first backend across passes.
        offset = i % len(workloads)
        order = targets if i % 2 == 0 else targets[::-1]
        for case in workloads[offset:] + workloads[:offset]:
            for target in order:
                args = commands[target] + ["compare-range", "left", "right", "range.json", "--family", case.family]
                result, ns, rss = measure(args, folder / case.name)
                if case.name not in observations:
                    row = describe(case) | counts(case, result)
                    row["samples"] = {key: [] for key in targets}
                    observations[case.name] = row
                else:
                    row = observations[case.name]
                    # Require byte-identical reports and matching status on every backend and run.
                    expect((result.returncode, result.stderr, hashlib.sha256(result.stdout).hexdigest()),
                           ({"EQUIVALENT": 0, "DIFFERENT": 4, "UNKNOWN": 3}[row["verdict"]], b"",
                            row["outputSHA256"]), f"{target}/{case.name}")
                if i >= warmups:
                    row["samples"][target].append([ns, rss])
        print(f"pass {i+1}/{warmups+rounds} ({len(workloads)} cases x {len(targets)} targets)", flush=True)
    expect(source_id(), info["sourceSHA256"], "sources changed while measuring")
    return dict(meta=info, cases=observations)


def summarize(record):
    print("case                     grid slots steps   verdict       unknown/total       unknown %   target  median ms   peak MiB")
    rows = record["cases"]
    for name, row in rows.items():
        for target, samples in row["samples"].items():
            ns, rss = zip(*samples)
            print(f'{name:<18} {row["referenceProduct"]:>10} {row["assigned"]:>3} {row["steps"]:>5} '
                  f'{row["verdict"]:<10} {row["unknownPackets"]:>11}/{row["totalPackets"]:<11} '
                  f'{100 * row["unknownPackets"] / row["totalPackets"]:>11.7f} {target:6} '
                  f'{statistics.median(ns)/1e6:>9.3f} {statistics.median(rss)/2**20:>9.2f}')
    print(f'{len(rows)} reports per backend, {sum(r["verdict"]=="UNKNOWN" for r in rows.values())} UNKNOWN, '
          f'{sum(r["unknownPackets"]>0 for r in rows.values())} with unresolved packets')


def check_reference(record, path=REFERENCE):
    """Replay the selected archive byte for byte. Never compare timings across machines."""
    reference = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    expect(set(record["cases"]), set(reference["cases"]))
    for name, row in record["cases"].items():
        saved = reference["cases"][name]
        expect({k: v for k, v in row.items() if k != "samples"},
               {k: v for k, v in saved.items() if k != "samples"}, name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native", "both"), default="both")
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--output", type=Path, default=ROOT / "_build/m164.json")
    parser.add_argument("--export", type=Path, help="only write inputs into a new directory")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--check", action="store_true", help="require M16.3 counters and output hashes")
    checks.add_argument("--check-local", action="store_true", help="require M16.4.2 counters and output hashes")
    args = parser.parse_args()
    if args.export:
        args.export.mkdir(parents=True)
        materialize(args.export, cases())
        return
    if args.warmups < 0 or args.rounds < 1:
        parser.error("expected nonnegative warmups and at least one recorded round")
    if args.output.resolve() in (REFERENCE.resolve(), LOCAL.resolve()):
        parser.error("choose a different output path to preserve the archives")
    targets = ["native", "wasm"] if args.target == "both" else [args.target]
    with tempfile.TemporaryDirectory(prefix="fwcheck-m164-") as folder:
        record = capture(Path(folder), targets, args.warmups, args.rounds)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    summarize(record)
    if args.check or args.check_local:
        path = LOCAL if args.check_local else REFERENCE
        check_reference(record, path)
        print(f"PASS {path.name} inputs, counters and output digests")


if __name__ == "__main__":
    main()
