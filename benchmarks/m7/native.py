"""Measure three committed versions of the Native library and CLI on one machine."""

import argparse
import hashlib
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from check_equivalence import BASELINES, CLI_HELPERS, export_baseline
from degradation import REVIEW_CASES, generate_cli_workload, resolve_commit
from preflight import HERE, OUTPUT

COMMON = ("fixed-src", "sport-mix", "mixed-dport-sport", "wide-sport-same-dst")
WARMUPS, ROUNDS = 3, 9
COUNTERS = ("steps", "visits", "cover", "overlap")


def cases(mode):
    for kind in COMMON + (REVIEW_CASES if mode == "library" else ()):
        for n in ((1000, 5000) if kind in REVIEW_CASES else (5000,)):
            yield kind, n


def build(source, package):
    messages = subprocess.check_output(
        ["moon", "build", package, "--target", "native", "--release", "--output-json"],
        cwd=source, text=True, timeout=300,
    )
    suffix = "/moon_fwcheck" if package == "." else "/" + package
    executable, = [item["path"] for item in map(json.loads, messages.splitlines())
                   if item.get("$message_type") == "artifact" and item["package"].endswith(suffix)]
    return source / executable


def prepare(source, revision):
    source.mkdir()
    export_baseline(source, revision)
    # Build and save the production CLI before adding access to the private evaluator.
    cli = build(source, "cmd/main")
    saved = source / ("cli" + cli.suffix)
    shutil.copy2(cli, saved)
    # In this temporary export the root becomes an executable. Retire the
    # CLI package so it no longer imports an executable as a library.
    (source / "cmd/main/moon.pkg").unlink()
    for helper in CLI_HELPERS:
        (source / helper / "moon.pkg").unlink(missing_ok=True)
    shutil.copyfile(HERE / "native_probe.mbt", source / "native_probe.mbt")
    with (source / "moon.pkg").open("a", encoding="utf-8") as pkg:
        pkg.write("""
import {
  "moonbitlang/core/async/fs",
  "moonbitlang/core/bench",
  "moonbitlang/core/env",
}
pkgtype(kind: "executable")
""")
    return {"library": build(source, "."), "cli": saved}


def measure(executable, mode, kind, path, data):
    library = mode == "library"
    args = [path, kind] if library else ["analyze", "-", "--format", "json"]
    start = time.perf_counter_ns()
    proc = subprocess.run([executable, *args], input=None if library else data,
                          capture_output=True, check=True, timeout=120)
    ms = (time.perf_counter_ns() - start) / 1_000_000
    if proc.stderr:
        raise ValueError(proc.stderr[:500])
    report = proc.stdout
    metrics = {}
    if library:
        line, report = report.split(b"\n", 1)
        elapsed, *counters = line.split(b",")
        ms = float(elapsed)
        metrics = dict(zip(COUNTERS, map(int, counters), strict=True))
    obj = json.loads(report)
    if obj["parseDiagnostics"] or not math.isfinite(ms) or ms <= 0:
        raise ValueError(f"Invalid measurement: {kind}, {ms} ms, {obj['parseDiagnostics']}")
    if kind == "mixed-replay" and (
        metrics["steps"] != 151 or not any(
            d["code"] == "FW008" and "candidate_visits=" in d["message"] for d in obj["diagnostics"]
        )
    ):
        raise ValueError("mixed-replay did not exercise the budget counter notice")
    return round(ms, 3), report, metrics


def benchmark(work, binaries, mode, kind, n):
    payload = generate_cli_workload(kind, n)
    path = work / "rules.v4"
    path.write_bytes(payload)
    order = list(binaries)
    samples = {label: [] for label in order}
    counters = {}
    reference = None
    for turn in range(WARMUPS + ROUNDS):
        for i in range(len(order)):
            label = order[(turn + i) % len(order)]
            ms, report, metrics = measure(binaries[label][mode], mode, kind, path, payload)
            if reference is None:
                reference = report
            if reference != report or counters.setdefault(label, metrics) != metrics:
                raise ValueError(f"Unstable output or counters: {mode}/{kind}/{n}/{label}")
            # Index optimizations may change candidate counts, but should
            # consume the same flow steps on this input and budget.
            if mode == "library" and metrics["steps"] != counters[order[0]]["steps"]:
                raise ValueError(f"Flow steps differ for {kind}/{n}: "
                                 f"{order[0]}={counters[order[0]]['steps']}, {label}={metrics['steps']}")
            if turn >= WARMUPS:
                samples[label].append(ms)
    for label, times in samples.items():
        median = statistics.median(times)
        print(mode, kind, n, label, median, "ms", flush=True)
        yield dict(mode=mode, kind=kind, n=n, version=label, times=times, median=median,
                   inputRules=payload.count(b"-A "), budget=151 if kind == "mixed-replay" else None,
                   inputSha256=hashlib.sha256(payload).hexdigest(),
                   stdoutReportSha256=hashlib.sha256(reference).hexdigest(), **counters[label])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current-ref", default="HEAD", help="commit to compare (default HEAD)")
    args = parser.parse_args()
    versions = {**BASELINES, "current": resolve_commit(args.current_ref)}
    cpu = platform.processor()
    if Path("/proc/cpuinfo").exists():
        cpu = next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                    if s.startswith("model name")), cpu)
    cc = os.environ.get("CC", "cc")
    environment = dict(cpu=cpu, platform=platform.platform(), python=platform.python_version(),
                       moon=subprocess.check_output(["moon", "version", "--all"], text=True).splitlines()[:2],
                       compiler=subprocess.check_output([cc, "--version"], text=True).splitlines()[0])
    if shutil.which("zig"):
        environment["zig"] = subprocess.check_output(["zig", "version"], text=True).strip()
    rows = []
    with tempfile.TemporaryDirectory(prefix="fwcheck-native-") as tmp:
        work = Path(tmp)
        binaries = {k: prepare(work / k, sha) for k, sha in versions.items()}
        for mode in ("library", "cli"):
            for kind, n in cases(mode):
                rows.extend(benchmark(work, binaries, mode, kind, n))
    target = OUTPUT / "degradation" / "native.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    results = dict(environment=environment, versions=versions, order=list(versions),
                   warmups=WARMUPS, rounds=ROUNDS, unit="ms", results=rows)
    target.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"PASS {len(rows)} Native measurements in {target}")


if __name__ == "__main__":
    main()
