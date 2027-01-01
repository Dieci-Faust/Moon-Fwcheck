"""M21.3 paired serial runs. Alternate two release binaries, then repeat with phase probes."""

import argparse
import csv
import io
import json
import math
import sys
import time
from collections import Counter
from pathlib import Path
from statistics import median

if __package__:
    from . import builds, edges
else:
    import builds
    import edges
from m212 import cases, stage
from m21 import measure, run as baseline
from check_m12 import bounds
from check_m8b import REPORT_LIMIT
from check_m8b_ranges import expect
from check_range_demo import decode

HERE = Path(__file__).resolve().parent
digest = measure.digest
MODES, VARIANTS = builds.MODES, builds.VARIANTS
TOP = ("query", "preflight", "partition", "trace", "admitted", "freeze", "render", "write")


def schedule(names, passes):
    """One adjacent A/B or B/A pair per cell per pass. Rotate cases and platform slots."""
    for i in range(passes):
        for j in range(len(names)):
            index = (j + i) % len(names)
            for slot in range(len(measure.ORDER)):
                position = (i + index + slot) % len(measure.ORDER)
                target, grid = measure.ORDER[position]
                reverse = (i + position + index) % 2
                for variant in VARIANTS[::-1] if reverse else VARIANTS:
                    yield i, names[index], target, grid, variant


def quiet_start():
    """Sample system-wide busy fraction on Windows, never infer it from process timings."""
    if sys.platform != "win32":
        return []
    import ctypes

    def clocks():
        values = [ctypes.c_ulonglong() for _ in range(3)]
        if not ctypes.windll.kernel32.GetSystemTimes(*(ctypes.byref(v) for v in values)):
            raise ctypes.WinError()
        idle, kernel, user = (v.value for v in values)
        return idle, kernel + user

    samples = []
    while True:
        idle, total = clocks()
        time.sleep(1)
        end_idle, end_total = clocks()
        busy = 1 - (end_idle - idle) / (end_total - total)
        samples.append(round(100 * busy, 2))
        if samples[-1] < 30:
            return samples
        print("Waiting for a quieter window", flush=True)
        time.sleep(3)


def command(prefix, case, grid):
    flags = ["--family", "ipv6"] if ":" in case.query["src"] else []
    return [*prefix, "compare-range", *flags, *measure.FILES, "--partition", grid]


def stem(folder, name, target, grid, mode, variant):
    return folder / "raw" / name / f"{target}-{grid}-{mode}-{variant}"


def check_sample(result, sample, expected):
    if result.returncode not in (0, 2, 3, 4) or not result.stdout or len(result.stdout) > REPORT_LIMIT:
        raise ValueError(f"unexpected exit or report: {sample}, {result.stderr[:200]!r}")
    if sample["mode"] == "plain" and result.stderr:
        raise ValueError(f"unexpected stderr: {result.stderr[:200]!r}")
    sample.update(exit=result.returncode, stdoutSHA256=digest(result.stdout), stdoutBytes=len(result.stdout),
                  stderrSHA256=digest(result.stderr))
    pair = result.returncode, result.stdout
    if expected is not None and pair != expected:
        raise ValueError(f"changed exit or stdout: {sample}")
    return pair


def capture(root, workloads, warmups, rounds):
    info, commands = builds.verify(root)
    if info["builds"]["plain-original"]["source"] != measure.source_id():
        raise ValueError("checkout changed, rebuild in a new directory")
    folder = root / "trial"
    folder.mkdir()
    hashes = measure.prepare(folder, workloads)
    meta = dict(**measure.environment(), warmups=warmups, rounds=rounds, inputs=hashes,
                timeoutSeconds=measure.TIMEOUT, buildsSHA256=digest((root / "builds.json").read_bytes()),
                phases=list(stage.PHASES), flags=list(stage.FLAGS))
    by_name = {c.name: c for c in workloads}
    expected, loads, samples = {}, [], []
    for mode in MODES:
        previous = None
        for i, name, target, grid, variant in schedule(list(by_name), warmups + rounds):
            if previous != i:
                load = quiet_start()
                loads.append(dict(mode=mode, index=i, busyPercent=load))
                print(mode, i, "warmup" if i < warmups else "sample", load, flush=True)
                previous = i
            case = by_name[name]
            cmd = command(commands[mode, variant, target], case, grid)
            result, ns, peak = measure.measure(cmd, folder / "inputs" / name, measure.TIMEOUT)
            sample = dict(mode=mode, index=i, name=name, target=target, grid=grid, variant=variant,
                          ns=ns, peakBytes=peak)
            pair = check_sample(result, sample, expected.get((name, grid)))
            expected.setdefault((name, grid), pair)
            path = stem(folder, name, target, grid, mode, variant)
            if i == 0:
                with path.with_suffix(".json").open("xb") as f:
                    f.write(result.stdout)
            with path.with_suffix(f".{i}.stderr").open("xb") as f:
                f.write(result.stderr)
            samples.append(sample)
    baseline.write(folder / "measurements.json", dict(meta=meta, loads=loads, samples=samples))


def phases(raw, case, grid, variant, code, ns):
    times, counts, flags, calibration, scans = decode(raw)
    expect(scans, 2 if variant == "reuse" else 4, "lexer entry count")
    expected = dict.fromkeys(stage.PHASES, 1)
    expected.update(parse=2, relex=2 if variant == "original" else 0)
    if code == 2 or case.name == "edge-ufw-missing":
        expected.update(partition=0, trace=0)
    if code == 2:
        expected.update(admitted=0, freeze=0, snapshot=0, recorded=0)
    expect(counts, [*expected.values(), 512], "probe counts")
    fallback = grid == "local" and case.kind.startswith("shared") and case.size == 10000
    # A fixed state covers both UFW ports without any partial cut. Missing
    # state is rejected before either partitioner is called.
    empty = grid == "local" and case.name in {
        "edge-ufw-new", "edge-ufw-established", "edge-ufw-related", "edge-ufw-limited"}
    expect(flags, [0, int(empty), int(fallback)])
    expect(len(times), len(counts))
    for value, calls in zip([*times, calibration], [*counts, 1], strict=True):
        if (type(value) not in (float, int) or not math.isfinite(value) or value < 0
                or (not calls and value != 0)):
            raise ValueError("invalid timing or nonzero duration without a call")
    t = dict(zip(stage.PHASES, times[:-1], strict=True))
    t["admission"] = t["preflight"] - t["parse"]
    t["otherAdmission"] = t["admission"] - t["relex"]
    t["afterAdmission"] = sum(t[k] for k in TOP if k not in ("query", "preflight"))
    if (t["otherAdmission"] < -1e-6 or not t["render"] >= t["snapshot"] >= t["recorded"]
            or calibration <= 0 or calibration + 1e-6 < times[-1]
            or calibration + sum(t[k] for k in TOP) > ns / 1000 + 1):
        raise ValueError("invalid inclusive spans or elapsed time")
    return dict(scans=scans, **t, probePair=calibration / 512)


def evidence(report):
    """Preserve both directions, in traversal order, including IPv6 and partial evidence."""
    counts = dict(gained=0, lost=0, same=0, unknown=0)
    first = dict(gained=None, lost=None)
    reasons = Counter()
    steps = 0
    for index, cell in enumerate(report["cells"]):
        steps += cell["leftSteps"] + cell["rightSteps"]
        volume = math.prod(b - a + 1 for a, b in bounds(cell["region"], report["model"]["family"]))
        if cell["reason"] is not None:
            counts["unknown"] += volume
            reasons[cell["reason"]["kind"]] += volume
            continue
        left, right = (cell[k]["outcome"]["verdict"] for k in ("left", "right"))
        kind = "same" if left == right else "gained" if right == "ACCEPT" else "lost"
        counts[kind] += volume
        if kind in first and first[kind] is None:
            first[kind] = dict(cell=index, steps=steps)
    expect(steps, report["budget"]["stepsUsed"])
    return dict(verdict=report["verdict"], assigned=report["budget"]["regionsUsed"], cells=len(report["cells"]),
                steps=steps, decided=sum(counts.values()) - counts["unknown"], **counts,
                unknownByReason=dict(reasons), first=first)


def check_report(case, grid, code, data):
    if data.count(b"\n") != 1 or b"\r" in data or not data.endswith(b"}\n") or len(data) > REPORT_LIMIT:
        raise ValueError("invalid report framing")
    report = decode(data)
    checker = edges.check if case.kind == "edge" else cases.check
    checker(case, grid, report, code)
    return dict(exit=code, stdoutBytes=len(data), stdoutSHA256=digest(data),
                evidence=None if code == 2 else evidence(report))


def statistics(groups):
    """Report both distributions and paired reuse/original ratios, retaining every slowdown."""
    rows = []
    for (name, target, grid), variants in groups.items():
        a, b = (variants["plain", v] for v in VARIANTS)
        ratios = [y["ns"] / x["ns"] for x, y in zip(a, b, strict=True)]
        for variant in VARIANTS:
            plain, timed = (variants[m, variant] for m in MODES)
            ns = [s["ns"] for s in plain]
            peaks = [s["peakBytes"] for s in plain]
            row = dict(name=name, target=target, grid=grid, variant=variant, minNs=min(ns), medianNs=median(ns),
                       maxNs=max(ns), medianPeakBytes=median(peaks), maxPeakBytes=max(peaks),
                       pairedRatio=round(median(ratios), 6) if variant == "reuse" else 1,
                       timedNs=median(s["ns"] for s in timed), timedPeakBytes=median(s["peakBytes"] for s in timed))
            row.update({k: round(median(s["fields"][k] for s in timed), 4) for k in timed[0]["fields"]})
            rows.append(row)
    return rows


def validate_loads(meta, loads):
    passes = meta["warmups"] + meta["rounds"]
    for (mode, index), load in zip(((m, i) for m in MODES for i in range(passes)), loads, strict=True):
        expect((load["mode"], load["index"]), (mode, index))
        busy = load["busyPercent"]
        if type(busy) is not list or bool(busy) != meta["system"]["os"].startswith("Windows"):
            raise ValueError("expected load observations on Windows only")
        if any(type(v) not in (float, int) or not 0 <= v <= 100 for v in busy):
            raise ValueError("invalid system load")
        if busy and (busy[-1] >= 30 or any(v < 30 for v in busy[:-1])):
            raise ValueError("inconsistent quiet-start record")


def validate_order(record, names):
    meta = record["meta"]
    validate_loads(meta, record["loads"])
    passes = meta["warmups"] + meta["rounds"]
    sequence = ((m, *s) for m in MODES for s in schedule(names, passes))
    for expected, s in zip(sequence, record["samples"], strict=True):
        expect(tuple(s[k] for k in ("mode", "index", "name", "target", "grid", "variant")), expected, "pair order")
        if any(type(s[k]) is not int or s[k] <= 0 for k in ("ns", "peakBytes")):
            raise ValueError("invalid process time or memory")


def summarize(root, workloads):
    folder = root / "trial"
    info, _ = builds.verify(root)
    raw = (folder / "measurements.json").read_bytes()
    record = decode(raw)
    meta = record["meta"]
    expect(meta["buildsSHA256"], digest((root / "builds.json").read_bytes()))
    expect(meta["phases"], list(stage.PHASES))
    expect(meta["flags"], list(stage.FLAGS))
    origin = info["builds"]["plain-original"]
    for env in (meta, info["environment"]):
        baseline.check_metadata(dict(env, sourceSHA256=origin["source"], executables=origin["hashes"],
                                     warmups=meta["warmups"], rounds=meta["rounds"], timeoutSeconds=meta["timeoutSeconds"]))
    by_name = {c.name: c for c in workloads}
    validate_order(record, list(by_name))
    expect(set(meta["inputs"]), set(by_name))
    summaries, reports, groups = {}, {}, {}
    for case in workloads:
        files = case.files()
        hashes = {k: digest(v) for k, v in files.items()}
        expect(meta["inputs"][case.name], hashes)
        for name, content in files.items():
            expect(digest((folder / "inputs" / case.name / name).read_bytes()), digest(content))
        summaries[case.name] = dict(inputs=hashes, query=case.query)
    for s in record["samples"]:
        mode, i, name, target, grid, variant = (s[k] for k in ("mode", "index", "name", "target", "grid", "variant"))
        path = stem(folder, name, target, grid, mode, variant)
        if not i:
            data = path.with_suffix(".json").read_bytes()
            if (name, grid) not in reports:
                summaries[name][grid] = check_report(by_name[name], grid, s["exit"], data)
                reports[name, grid] = data
            if reports[name, grid] != data:
                raise ValueError(f"report changed: {path}")
        base = summaries[name][grid]
        for key in ("stdoutSHA256", "stdoutBytes", "exit"):
            expect(s[key], base[key], key)
        err = path.with_suffix(f".{i}.stderr").read_bytes()
        expect(digest(err), s["stderrSHA256"], str(path))
        if mode == "timed":
            s["fields"] = phases(err, by_name[name], grid, variant, s["exit"], s["ns"])
        else:
            expect(err, b"")
        if i >= meta["warmups"]:
            groups.setdefault((name, target, grid), {}).setdefault((mode, variant), []).append(s)
    return dict(measurementsSHA256=digest(raw), builds=info, cases=summaries, rows=statistics(groups))


def table(summary):
    buffer = io.StringIO()
    rows = summary["rows"]
    writer = csv.DictWriter(buffer, fieldnames=rows[0].keys(), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode()


def json_bytes(data):
    """Use the same on-disk representation as baseline.write for byte comparisons."""
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()


def write_summaries(folder, summary, *, resume):
    """Check both existing files before creating either missing file."""
    pending = []
    for name, data in (("summary.json", json_bytes(summary)), ("medians.csv", table(summary))):
        path = folder / name
        if resume and path.exists():
            expect(digest(path.read_bytes()), digest(data), name)
        else:
            pending.append((path, data))
    for path, data in pending:
        with path.open("xb") as stream:
            stream.write(data)


def check_references(summary):
    large = decode((HERE.parent / "m212/reference.json").read_bytes())
    small = decode((HERE / "edges.json").read_bytes())
    expect(set(summary["cases"]), set(large) | set(small))
    for name, result in summary["cases"].items():
        if name in large:
            expect(result, {k: v for k, v in large[name].items() if k != "rulesPerSide"}, name)
        else:
            expect(result, small[name], name)


def archive(root):
    """Bind the historical table to the input references, builds and individual measurements."""
    folder = root / "trial"
    raw = (folder / "measurements.json").read_bytes()
    record = decode(raw)
    files = {"large": HERE.parent / "m212/reference.json", "small": HERE / "edges.json",
             "medians": folder / "medians.csv"}
    return dict(sha256={key: digest(path.read_bytes().replace(b"\r\n", b"\n")) for key, path in files.items()},
                measurementsSHA256=digest(raw), summarySHA256=digest((folder / "summary.json").read_bytes()),
                builds=decode((root / "builds.json").read_bytes()), loads=record["loads"],
                invocations=len(record["samples"]), meta={k: v for k, v in record["meta"].items() if k != "inputs"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--run", type=Path, help="fresh directory prepared by builds.py, no trial yet")
    choice.add_argument("--finish", type=Path, help="derive missing summaries after a completed capture")
    choice.add_argument("--review", type=Path, help="recompute evidence and metrics without executing CLI binaries")
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--check", action="store_true", help="compare deterministic results only")
    parser.add_argument("--history", action="store_true", help="also verify the original archived run and CSV")
    args = parser.parse_args()
    if args.warmups < 0 or args.rounds < 1:
        parser.error("need nonnegative warmups and positive rounds")
    if args.history and not args.review:
        parser.error("--history is only for the historical --review directory")
    workloads = [*cases.cases(), *edges.cases()]
    root = (args.review or args.run or args.finish).resolve()
    if args.run:
        capture(root, workloads, args.warmups, args.rounds)
    summary = summarize(root, workloads)
    if args.check or args.history:
        check_references(summary)
    path = root / "trial/summary.json"
    csv_path = root / "trial/medians.csv"
    if args.review:
        expect(summary, decode(path.read_bytes()), "stored summary")
        expect(digest(table(summary)), digest(csv_path.read_bytes()), "stored medians")
        if args.history:
            expect(archive(root), decode((HERE / "archive.json").read_bytes()), "historical run")
            expect(digest(table(summary)), digest((HERE / "medians.csv").read_bytes().replace(b"\r\n", b"\n")),
                   "historical table")
    else:
        write_summaries(path.parent, summary, resume=bool(args.finish))
    print(f"PASS {len(workloads)} cases, both grids and backends, paired original/reuse: {path}")


if __name__ == "__main__":
    main()
