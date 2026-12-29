"""Replay issue #24 on release Native and Wasm. Timings include CLI startup and output."""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from ipaddress import IPv4Address
from itertools import product
from math import prod
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from check_m12 import bounds, check_evidence
from check_m8b import invalid_constant, replay, unique_object
from check_m8b_ranges import expect
from cli_runner import build


QUERY = dict(src="192.0.2.0/29", dst="198.51.100.0/29", proto="tcp", sport=[1000, 1007], dport=[2000, 2007])
BEFORE = b"""*filter
:INPUT DROP [0:0]
-A INPUT -s 192.0.2.0/30 -d 198.51.100.1 -p tcp --sport 1001 --dport 2001 -j ACCEPT
-A INPUT -s 192.0.2.6 -d 198.51.100.6 -p tcp --sport 1006 --dport 2006 -j ACCEPT
COMMIT
"""
FILES = ("before.v4", "after.v4")
ARGS = ("compare-range", *FILES, "range.json")
# 386e411, including the final LF. Its positive local grid is also the
# expected grid for the equivalent negated selector after M16.5.
GLOBAL_SHA = "bbcc00aa103cd4d29bcc89cead256f6ad4736b7c79ab9a15ae3a8f49e65c7408"
LOCAL_SHA = "00a2c6800e7614599c615c98610f9e91818b3749cf55a748b19b834e8131a49c"


def check(folder, commands, data, complete):
    report = json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    first = check_evidence(report, QUERY, 4 if complete else 3, uris=FILES)
    # A missed witness must be in the unknown suffix, never a reported agreement.
    point = (int(IPv4Address("192.0.2.6")), int(IPv4Address("198.51.100.6")), 1006, 2006)
    unknown = 0
    for i, cell in enumerate(report["cells"]):
        box = bounds(cell["region"], "ipv4")
        if cell["reason"] is not None:
            expect(cell["reason"]["kind"], "regionLimit")
            unknown += prod(hi - lo + 1 for lo, hi in box)
        if all(lo <= v <= hi for (lo, hi), v in zip(box, point, strict=True)):
            expect(cell["reason"] is None, complete)
            if complete:
                expect(i, first)
                expect(box, [(v, v) for v in point])
    budget = report["budget"]
    metrics = budget["regionsUsed"], budget["stepsUsed"], unknown
    expect(metrics, (16, 90, 0) if complete else (256, 1532, 1015))
    if complete:
        request = dict(src="192.0.2.6", dst="198.51.100.6", sport=1006, dport=2006,
                       table="filter", chain="INPUT", proto="tcp", maxSteps=budget["maxSteps"])
        for side, file, action in zip(("left", "right"), FILES, ("ACCEPT", "DROP"), strict=True):
            trace = report["cells"][first][side]
            expect((trace["outcome"]["verdict"], trace["stopSpan"]["line"]), (action, 4))
            for cmd in commands.values():
                replay(cmd, (folder / file).read_bytes(), "ipv4", request, trace, 0)
    digest = hashlib.sha256(data).hexdigest()
    expect(digest, LOCAL_SHA if complete else GLOBAL_SHA, "report SHA-256")
    return dict(verdict=report["verdict"], firstDifference=first, assigned=metrics[0], steps=metrics[1],
                decided=4096 - unknown, unknown=unknown, outputBytes=len(data), outputSHA256=digest)


def compare(root, args):
    commands = {t: build(SimpleNamespace(target=t, release=True)) for t in ("native", "wasm")}
    codes = {("positive", "global"): 3, ("negated", "global"): 3,
             ("positive", "local"): 4, ("negated", "local"): 3 if args.baseline else 4}
    for label, src in [("positive", b"-s 192.0.2.0/30"), ("negated", b"! -s 192.0.2.4/30")]:
        folder = root / label
        folder.mkdir()
        before = BEFORE.replace(b"-s 192.0.2.0/30", src)
        (folder / FILES[0]).write_bytes(before)
        (folder / FILES[1]).write_bytes(before.replace(b"2006 -j ACCEPT", b"2006 -j DROP"))
        (folder / "range.json").write_bytes(json.dumps(QUERY, separators=(",", ":")).encode())

    outputs, samples = {}, {}
    jobs = list(product(("positive", "negated"), ("global", "local"), commands))
    for n in range(args.warmups + args.rounds):
        # Rotate the first job. Validate each process outside the timed interval.
        offset = n % len(jobs)
        for label, mode, target in jobs[offset:] + jobs[:offset]:
            key = label, mode
            cmd = [*commands[target], *ARGS, "--partition", mode]
            start = perf_counter_ns()
            proc = subprocess.run(cmd, cwd=root / label, capture_output=True, timeout=30)
            elapsed = perf_counter_ns() - start
            expect((proc.returncode, proc.stderr), (codes[key], b""), str(key))
            if outputs.setdefault(key, proc.stdout) != proc.stdout:
                raise ValueError(f"{key}: reports differ between backends or rounds")
            if n >= args.warmups:
                samples.setdefault(key, {}).setdefault(target, []).append(elapsed)
    for (label, mode), data in outputs.items():
        folder = root / label
        if mode == "global":
            for cmd in commands.values():
                run = subprocess.run([*cmd, *ARGS], cwd=folder, capture_output=True, timeout=30)
                if (run.returncode, run.stderr, run.stdout) != (3, b"", data):
                    raise ValueError(f"{label}: default differs from explicit global")
        row = check(folder, commands, data, codes[label, mode] == 4)
        times = samples[label, mode]
        print(json.dumps(dict(source=label, partition=mode, **row, samplesNs=times,
                              medianMs={t: round(median(ns) / 1e6, 3) for t, ns in times.items()})))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", action="store_true", help="expect pre-M16.5 fallback when run in a 386e411 tree")
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--warmups", type=int, default=2)
    args = parser.parse_args()
    if args.rounds < 1 or args.warmups < 0:
        parser.error("need positive rounds and nonnegative warmups")
    with tempfile.TemporaryDirectory(prefix="fwcheck-m165-") as directory:
        compare(Path(directory), args)
