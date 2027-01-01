"""Build release CLIs and compare M21.1/M23 reports. One process runs at a time."""

import argparse
import json
import re
from collections import Counter
from datetime import datetime, timedelta
from itertools import chain
from math import prod
from pathlib import Path
from statistics import median
from types import SimpleNamespace

if __package__:
    from . import measure, samples, workloads
else:
    import measure
    import samples
    import workloads
from check_m12 import LIMITS, bounds, check_evidence
from check_m8b import REPORT_LIMIT
from check_m8b_ranges import expect
from check_range_demo import decode
from cli_runner import ROOT, build


REFERENCE = Path(__file__).with_name("reference.json")
digest = measure.digest
PARTITIONS = ("global", "local")
TARGETS = ("native", "wasm")


def write(path, data):
    with path.open("xb") as f:
        f.write((json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode())


def capture(folder, cases, warmups, rounds):
    folder.mkdir(parents=True)
    truth = samples.generate()
    samples.load_truth(truth)
    (folder / "truth.jsonl").write_bytes(truth)
    commands = {t: build(SimpleNamespace(target=t, release=True)) for t in TARGETS}
    print(f"Serial measurement: {len(cases)} cases x 4 processes x {warmups}+{rounds} passes", flush=True)
    measurements = measure.collect(folder, cases, commands, warmups, rounds)
    write(folder / "measurements.json", measurements)
    print("Measurement complete. Checking evidence outside the timer.", flush=True)


def coverage(report):
    """Account for complete cells only, but charge both sides of every visit in original order."""
    counts = dict(gained=0, lost=0, same=0, unknown=0)
    first = dict(gained=None, lost=None)
    reasons = Counter()
    steps = 0
    for i, cell in enumerate(report["cells"]):
        volume = prod(hi - lo + 1 for lo, hi in bounds(cell["region"], "ipv4"))
        steps += cell["leftSteps"] + cell["rightSteps"]
        if cell["reason"] is not None:
            reasons[cell["reason"]["kind"]] += volume
            counts["unknown"] += volume
            continue
        left, right = [cell[s]["outcome"]["verdict"] for s in ("left", "right")]
        kind = "same" if left == right else "gained" if right == "ACCEPT" else "lost"
        counts[kind] += volume
        if kind in first and first[kind] is None:
            first[kind] = dict(cell=i, steps=steps)
    budget = report["budget"]
    expect(steps, budget["stepsUsed"])
    return dict(verdict=report["verdict"], assigned=budget["regionsUsed"], cells=len(report["cells"]),
                steps=steps, decided=sum(counts.values()) - counts["unknown"], **counts,
                unknownByReason=dict(reasons), first=first)


def check_output(case, part, code, data, err):
    if case.kind == "overflow":
        expect((code, data, err.replace(b"\r\n", b"\n")),
               (2, b"", b"moon-fwcheck: comparison report too large. Reduce the range or input size.\n"))
        return None
    expect(err, b"")
    if code not in (0, 3, 4) or len(data) > REPORT_LIMIT or not data.endswith(b"}\n") or data.count(b"\n") != 1:
        raise ValueError(f"{case.name}/{part}: expected one bounded JSON report, got exit {code}")
    report = decode(data)
    check_evidence(report, case.query, code, uris=measure.FILES[:2])
    if case.kind in samples.GROUPS:
        samples.check_reference(case, part, digest(data))
    else:
        workloads.check(case, part, report, code)
    return report


def check_metadata(meta):
    """Validate the recorded build and host, without requiring the reviewer's machine."""
    for field, minimum in (("warmups", 0), ("rounds", 1), ("timeoutSeconds", 1)):
        if type(meta.get(field)) is not int or meta[field] < minimum:
            raise ValueError(f"invalid {field}")
    hashes = meta.get("executables")
    if not isinstance(hashes, dict) or set(hashes) != set(TARGETS):
        raise ValueError("expected both executable digests")
    for sha in (meta.get("sourceSHA256"), *hashes.values()):
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("invalid source or executable SHA-256")
    utc = meta.get("utc")
    if not isinstance(utc, str) or datetime.fromisoformat(utc).utcoffset() != timedelta(0):
        raise ValueError("expected UTC measurement time")
    tools = meta.get("toolchain")
    if not isinstance(tools, list) or len(tools) != 3 or any(
        not isinstance(line, str) or not line.startswith(name + " ") or not line[len(name):].strip()
        for name, line in zip(("moon", "moonc", "moonrun"), tools)
    ):
        raise ValueError("invalid MoonBit toolchain")
    system = meta.get("system")
    if not isinstance(system, dict) or not all(isinstance(system.get(k), str)
                                              for k in ("os", "machine", "cpu", "python")):
        raise ValueError("missing system description")
    # platform.processor() can be empty and os.cpu_count() can return None.
    if not system["os"] or not system["python"] or "logicalCPUs" not in system:
        raise ValueError("incomplete system description")
    cpus = system["logicalCPUs"]
    if cpus is not None and (type(cpus) is not int or cpus < 1):
        raise ValueError("invalid logicalCPUs")


def check_schedule(rows, cases):
    """Invert both rotations. The first measured pass follows all warmups."""
    width = len(measure.ORDER)
    for case_index, case in enumerate(cases):
        for slot, (target, part) in enumerate(measure.ORDER):
            row = rows[case.name, target, part]
            for i, sample in enumerate(chain(row["warmupSamples"], row["samples"])):
                block = (case_index - i) % len(cases)
                offset = (slot - i - case_index) % width
                expect(sample["order"], block * width + offset, f"{case.name}/{target}/{part} pass {i} order")


def statistics(row, meta):
    for key, count in (("warmupSamples", meta["warmups"]), ("samples", meta["rounds"])):
        expect(len(row[key]), count, key)
        for sample in row[key]:
            for field in ("ns", "peakBytes"):
                value = sample[field]
                if type(value) is not int or value <= 0:
                    raise ValueError(f"invalid {field}")
    ns = [s["ns"] for s in row["samples"]]
    peaks = [s["peakBytes"] for s in row["samples"]]
    stats = dict(medianNs=median(ns), medianPeakBytes=median(peaks), maxPeakBytes=max(peaks))
    expect({key: row[key] for key in stats}, stats, "recomputed sample statistics")
    return stats


def read_pair(folder, case, part, rows, meta):
    """Both targets save raw streams. Validate bytes before sharing results between them."""
    reference = None
    timing = {}
    for target in TARGETS:
        row = rows.pop((case.name, target, part))
        timing[target] = statistics(row, meta)
        path = folder / "raw" / case.name / f"{part}-{target}"
        data, err = path.with_suffix(".json").read_bytes(), path.with_suffix(".stderr").read_bytes()
        for key, raw in (("stdout", data), ("stderr", err)):
            expect((row[key + "Bytes"], row[key + "SHA256"]), (len(raw), digest(raw)), key)
        identity = row["exit"], digest(data), err.replace(b"\r\n", b"\n")
        if reference is not None:
            expect(identity, reference, "backend agreement")
        reference = identity
    report = check_output(case, part, row["exit"], data, err)
    summary = dict(exit=row["exit"], stdoutBytes=len(data), stdoutSHA256=digest(data),
                   evidence=coverage(report) if report is not None else None)
    return summary, timing, report


def summarize(folder, cases, *, review=False):
    raw = (folder / "measurements.json").read_bytes()
    record = decode(raw)
    meta = record["meta"]
    check_metadata(meta)
    rows = {(r["name"], r["target"], r["partition"]): r for r in record["runs"]}
    expect(len(rows), len(record["runs"]), "unique measurements")
    expect(len(rows), len(cases) * len(measure.ORDER))
    expect(set(meta["inputs"]), {c.name for c in cases})
    check_schedule(rows, cases)

    oracle = (folder / "truth.jsonl").read_bytes()
    truth = samples.load_truth(oracle)
    results, timings = {}, {}
    if not review:
        (folder / "observed").mkdir()
    for case in cases:
        files = case.files()
        hashes = {k: digest(v) for k, v in files.items()}
        expect(meta["inputs"][case.name], hashes)
        for name, content in files.items():
            expect(digest((folder / "inputs" / case.name / name).read_bytes()), digest(content), name)
        for policy in (case.left, case.right):
            expect(policy.count(b"\n-A "), case.size, "rules per side")
        limits = {k: case.query.get(k, v) for k, v in LIMITS.items()}
        results[case.name] = dict(rulesPerSide=case.size, limits=limits, inputs=hashes)
        timings[case.name] = {}
        for part in PARTITIONS:
            summary, timing, report = read_pair(folder, case, part, rows, meta)
            if case.kind in truth:
                points = samples.observe(case, report, truth[case.kind])
                path = folder / "observed" / f"{case.name}-{part}.json"
                if review:
                    expect(decode(path.read_bytes()), points, str(path))
                else:
                    write(path, points)
                summary["observedSHA256"] = digest(path.read_bytes())
            results[case.name][part] = summary
            timings[case.name][part] = timing
            print(case.name, part, summary["exit"], summary["stdoutBytes"], summary["evidence"])
    return dict(meta={k: v for k, v in meta.items() if k != "inputs"},
                measurementsSHA256=digest(raw), oracle=dict(sha256=digest(oracle), groups=samples.GROUPS),
                cases=results, timings=timings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new directory for all inputs, streams, samples and summary")
    parser.add_argument("--review", type=Path, help="verify an existing run from disk without invoking the CLI")
    parser.add_argument("--check", action="store_true", help="compare deterministic results with reference.json")
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.warmups < 0 or args.rounds < 1 or (args.review and args.output):
        parser.error("choose one directory, nonnegative warmups and at least one round")
    cases = [*workloads.cases(), *samples.cases()]
    folder = (args.review or args.output or ROOT / "_build/m21").resolve()
    if not args.review:
        capture(folder, cases, args.warmups, args.rounds)
    summary = summarize(folder, cases, review=bool(args.review))
    path = folder / "summary.json"
    if args.review:
        expect(summary, decode(path.read_bytes()), "stored summary")
    else:
        write(path, summary)
    if args.check:
        reference = decode(REFERENCE.read_bytes())
        for key in ("oracle", "cases"):
            expect(summary[key], reference[key], key)
    print(f"PASS {len(cases)} cases, both release CLIs and partitions, 4384 independent packets: {path}")


if __name__ == "__main__":
    main()
