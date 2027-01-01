"""M21.2 serial release benchmarks. Never estimate a phase from two process times."""

import argparse
import csv
import io
import math
from pathlib import Path
from statistics import median

if __package__:
    from . import cases, stage
else:
    import cases
    import stage
from m21 import measure, run as baseline
from check_m8b import REPORT_LIMIT
from check_m8b_ranges import expect
from check_range_demo import decode

HERE = Path(__file__).resolve().parent
digest = measure.digest


def probe(raw, case, part, elapsed_ns):
    """Microseconds. Keep inclusive spans, derive residuals within the same invocation only."""
    durations, calls, flags, calibration = decode(raw)
    expect(calls, [2 if k in ("parse", "relex") else 1 for k in stage.PHASES] + [512], "probe counts")
    fallback = part == "local" and case.kind.startswith("shared") and case.size == 10000
    expect(flags, [0, 0, int(fallback)], "local fallback")
    expect(len(durations), len(calls))
    for value in [*durations, calibration]:
        if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
            raise ValueError("invalid elapsed microseconds")
    fields = dict(zip(stage.PHASES, durations[:-1], strict=True))
    fields["admission"] = fields["preflight"] - fields["parse"]
    fields["encode"] = fields["render"] - fields["snapshot"]
    if (fields["admission"] + 1e-6 < fields["relex"] or fields["snapshot"] < fields["recorded"]
            or fields["encode"] < 0 or calibration <= 0 or calibration + 1e-6 < durations[-1]):
        raise ValueError("invalid nested timings")
    top = ("query", "preflight", "partition", "trace", "admitted", "freeze", "render", "write")
    if calibration + sum(fields[k] for k in top) > elapsed_ns / 1000 + 1:
        raise ValueError("non-overlapping spans exceed process duration")
    fields["probePair"] = calibration / calls[-1]
    return fields


def binaries(commands):
    return {t: Path(cmd[0 if t == "native" else 1]) for t, cmd in commands.items()}


def capture(folder, workloads, warmups, rounds):
    plain = stage.r6_sources()
    print(f"M21.2 historical CLI: {stage.R6_COMMIT} ({stage.R6_SOURCE})", flush=True)
    folder.mkdir(parents=True)
    timed = stage.instrument(plain)
    commands = {kind: stage.build(folder / kind, files) for kind, files in (("plain", plain), ("timed", timed))}
    paths = {k: binaries(v) for k, v in commands.items()}
    print(f"Plain release: {len(workloads)} cases x 4 x {warmups}+{rounds} processes", flush=True)
    record = measure.collect(folder, workloads, commands["plain"], warmups, rounds,
                             source_fingerprint=lambda: stage.fingerprint(stage.sources(folder / "plain")))
    meta = record["meta"]
    expect(meta["sourceSHA256"], stage.fingerprint(plain))
    meta["timedSHA256"] = stage.fingerprint(timed)
    meta["timedExecutables"] = {t: digest(p.read_bytes()) for t, p in paths["timed"].items()}
    meta["paths"] = {k: {t: p.relative_to(folder).as_posix() for t, p in pair.items()} for k, pair in paths.items()}
    meta["phases"] = list(stage.PHASES)
    meta["flags"] = list(stage.FLAGS)
    # Use the plain pass order, including warmups. Validate the bytes of every
    # invocation; retain one copy per build/backend and every stderr event.
    print("Timed release: same serial schedule", flush=True)
    by_name = {c.name: c for c in workloads}
    for i in range(warmups + rounds):
        group, index = ("warmupSamples", i) if i < warmups else ("samples", i - warmups)
        for row in sorted(record["runs"], key=lambda r: r[group][index]["order"]):
            name, target, part = row["name"], row["target"], row["partition"]
            path = folder / "raw" / name / f"{part}-{target}"
            cmd = [*commands["timed"][target], "compare-range", *measure.FILES, "--partition", part]
            result, ns, peak = measure.measure(cmd, folder / "inputs" / name, timeout=measure.TIMEOUT)
            if result.returncode != row["exit"] or result.stdout != path.with_suffix(".json").read_bytes():
                raise ValueError(f"instrumentation changed exit or stdout: {path} pass {i}")
            probe(result.stderr, by_name[name], part, ns)
            if not i:
                with path.with_suffix(".timed.json").open("xb") as f:
                    f.write(result.stdout)
            with path.with_suffix(f".{i}.stderr").open("xb") as f:
                f.write(result.stderr)
            row[group][index]["timed"] = dict(ns=ns, peakBytes=peak, exit=result.returncode,
                                              stdoutSHA256=digest(result.stdout), stderrSHA256=digest(result.stderr))
    baseline.write(folder / "measurements.json", record)


def check_builds(folder, meta):
    baseline.check_metadata(meta)
    expect(meta["phases"], list(stage.PHASES))
    expect(meta["flags"], list(stage.FLAGS))
    expect(set(meta["paths"]), {"plain", "timed"})
    plain = stage.sources(folder / "plain")
    expect(meta["sourceSHA256"], stage.R6_SOURCE, "historical M21.2 CLI")
    expect(meta["sourceSHA256"], stage.fingerprint(plain))
    expect(meta["timedSHA256"], stage.fingerprint(stage.instrument(plain)))
    expect(meta["timedSHA256"], stage.fingerprint(stage.sources(folder / "timed")))
    for kind, key in (("plain", "executables"), ("timed", "timedExecutables")):
        paths = meta["paths"][kind]
        expect(set(paths), set(baseline.TARGETS))
        for target, path in paths.items():
            binary = (folder / path).resolve()
            if not binary.is_relative_to(folder / kind / "_build" / target / "release"):
                raise ValueError("expected a release artifact in the isolated tree")
        expect(meta[key], {t: digest((folder / path).read_bytes()) for t, path in paths.items()})


def read_row(folder, case, row, meta):
    stats = baseline.statistics(row, meta)
    part, target = row["partition"], row["target"]
    path = folder / "raw" / case.name / f"{part}-{target}"
    data = path.with_suffix(".json").read_bytes()
    if (len(data) > REPORT_LIMIT or data.count(b"\n") != 1 or not data.endswith(b"}\n")
            or path.with_suffix(".stderr").read_bytes() or path.with_suffix(".timed.json").read_bytes() != data):
        raise ValueError(f"bad output or inconsistent probes: {path}")
    expect((row["stdoutBytes"], row["stdoutSHA256"]), (len(data), digest(data)))
    expect((row["stderrBytes"], row["stderrSHA256"]), (0, digest(b"")))
    observed = []
    for i, sample in enumerate(row["warmupSamples"] + row["samples"]):
        timed = sample["timed"]
        raw = path.with_suffix(f".{i}.stderr").read_bytes()
        expect((timed["exit"], timed["stdoutSHA256"], timed["stderrSHA256"]),
               (row["exit"], row["stdoutSHA256"], digest(raw)))
        for field in ("ns", "peakBytes"):
            if type(timed[field]) is not int or timed[field] <= 0:
                raise ValueError(f"invalid timed {field}")
        fields = probe(raw, case, part, timed["ns"])
        if i >= meta["warmups"]:
            observed.append(dict(timedNs=timed["ns"], timedPeakBytes=timed["peakBytes"], **fields))
    stats.update({key: median(o[key] for o in observed) for key in observed[0]})
    return data, stats


def summarize(folder, workloads):
    raw = (folder / "measurements.json").read_bytes()
    record = decode(raw)
    meta = record["meta"]
    check_builds(folder, meta)
    rows = {(r["name"], r["target"], r["partition"]): r for r in record["runs"]}
    expect(len(rows), len(record["runs"]))
    expect(len(rows), len(workloads) * len(measure.ORDER))
    baseline.check_schedule(rows, workloads)
    expect(set(meta["inputs"]), {c.name for c in workloads})
    results, timings = {}, {}
    for case in workloads:
        files = case.files()
        for name, data in files.items():
            expect(digest((folder / "inputs" / case.name / name).read_bytes()), digest(data))
        for policy in (case.left, case.right):
            expect(policy.count(b"\n-A "), case.size)
        hashes = {k: digest(v) for k, v in files.items()}
        expect(meta["inputs"][case.name], hashes)
        result = results[case.name] = dict(inputs=hashes, rulesPerSide=case.size, query=case.query)
        timings[case.name] = {}
        for part in baseline.PARTITIONS:
            timing = timings[case.name][part] = {}
            pair = None
            for target in baseline.TARGETS:
                row = rows[case.name, target, part]
                data, timing[target] = read_row(folder, case, row, meta)
                code = row["exit"]
                if pair is not None:
                    expect((code, digest(data)), pair, "backend agreement")
                pair = code, digest(data)
            report = decode(data)
            cases.check(case, part, report, code)
            result[part] = dict(exit=code, stdoutBytes=len(data), stdoutSHA256=digest(data),
                                evidence=baseline.coverage(report))
    return dict(meta={k: v for k, v in meta.items() if k != "inputs"},
                measurementsSHA256=digest(raw), cases=results, timings=timings)


def table(summary):
    stream = io.StringIO()
    writer = None
    for case, parts in summary["timings"].items():
        for part, targets in parts.items():
            for target, stats in targets.items():
                result = summary["cases"][case][part]
                evidence = result["evidence"]
                row = dict(case=case, grid=part, target=target, reportBytes=result["stdoutBytes"],
                           **{k: evidence[k] for k in ("cells", "steps", "decided", "unknown", "gained", "lost")},
                           **{k: round(v, 4) for k, v in stats.items()})
                if writer is None:
                    writer = csv.DictWriter(stream, fieldnames=row.keys(), lineterminator="\n")
                    writer.writeheader()
                writer.writerow(row)
    return stream.getvalue().encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="new isolated build and results directory")
    mode.add_argument("--review", type=Path, help="replay saved artifacts offline without running a binary")
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--check", action="store_true", help="compare deterministic results, never timings")
    args = parser.parse_args()
    if args.warmups < 0 or args.rounds < 1:
        parser.error("need nonnegative warmups and positive rounds")
    workloads = list(cases.cases())
    folder = (args.review or args.output).resolve()
    if args.output:
        capture(folder, workloads, args.warmups, args.rounds)
    summary = summarize(folder, workloads)
    path = folder / "summary.json"
    csv_path = folder / "medians.csv"
    if args.review:
        expect(summary, decode(path.read_bytes()), "stored summary")
        expect(digest(table(summary)), digest(csv_path.read_bytes()), "median table")
    else:
        baseline.write(path, summary)
        with csv_path.open("xb") as f:
            f.write(table(summary))
    if args.check:
        expect(summary["cases"], decode((HERE / "reference.json").read_bytes()), "deterministic cases")
    print(f"PASS {len(workloads)} cases x 64 packets, 2 partitions, plain and timed native/wasm: {path}")


if __name__ == "__main__":
    main()
