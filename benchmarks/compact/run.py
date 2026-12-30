"""Compare default and compact-json output of the same release CLI (issue #25)."""

import argparse
import io
import json
import platform
import runpy
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from types import SimpleNamespace

if __package__:
    from .expand import expand, verify
else:
    from expand import expand, verify

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m164 import check_output, run, selection
from m164.process_metrics import measure
from m164.workloads import Case, grid, policy
from check_m12 import check_evidence, check_trace
from check_m8b import REPORT_LIMIT, replay
from check_m8b_ranges import expect
from cli_runner import ROOT, build


# Default stdout (including LF). --check-baseline independently rebuilds both targets.
BASELINE_COMMIT = "28f81c4b883130370c299ee9fdaa522ceb105361"
DECODER = Path(__file__).resolve().with_name("expand.py")
BASELINE = {
    "short": "d195a19fcbc1d6e0691909e236b17f06399073e372c7003f70984aa8262b6607",
    "shifted": "fc52a704bf978ffe2a5d68e607332af8edda2ab8327f4858b757a41325ff2a29",
    "v6-goto": "5a6007b5d2bd4523aa298bd4f7db3e059b3340adef6c09ff514a1d6dbc4b87df",
    "per-side-1": "fe482cb16bff19c128a79eb6dc0f2a76e54b533247b9d849b9c2e5ade8d30adf",
    "early-fuel-938": "a136f3d286cfc560224075a33b37b7fea765456a39ffe6dfe0630fb5bcd47eb5",
    "scanf": "472354d879cba4275a37b2eefd6f94f411cf6cb909983f1ea6315c1694e33046",
    "long": "dfd0d1d8a50d15e5158d5654f91094da020eec69ea21f4188cc39314ee9252ef",
}


@dataclass(frozen=True)
class Trial:
    case: Case
    partition: str
    code: int
    first: int | None
    reasons: tuple[str, ...] = ()
    paths: Callable = check_trace


def trials():
    query = dict(src="192.0.2.1", dst="198.51.100.1", proto="tcp", sport=1234, dport=22)
    one = (1, 1, 1, 1)
    yield Trial(Case("short", policy([]), policy([]), query, one), "global", 0, None)
    left = policy(["-A INPUT -j ACCEPT"])
    right = policy(["-A INPUT -p udp -j ACCEPT", "-A INPUT -j DROP"])
    yield Trial(Case("shifted", left, right, query, one), "global", 4, 0)
    yield Trial(grid("v6-goto", ipv6=True, child=True, change=0), "local", 4, 4, paths=run.child_trace)
    yield Trial(grid("per-side-1", maxSteps=1), "local", 3, None, ("stepLimit",))
    reasons = ("stepBudget", "regionLimit")
    yield Trial(grid("early-fuel-938", change=0, maxTotalSteps=938), "global", 4, 156, reasons)
    yield Trial(next(c for c in selection.cases() if c.name == "scanf"), "local", 3, None, reasons)
    query, left, right, longer = check_output.fixture(True)
    yield Trial(Case("long", left, right, query, (5, 5, 5, 5)), "local", 4, 4,
                paths=check_output.paths(True, longer))


def check_paths(trial, command, data, right="right"):
    case = trial.case
    report = json.loads(data, object_pairs_hook=run.unique_object, parse_constant=run.invalid_constant)
    first = check_evidence(report, case.query, trial.code, family=case.family,
                           uris=("left", right), trace_check=trial.paths)
    expect(first, trial.first, case.name)
    expect({c["reason"]["kind"] for c in report["cells"] if c["reason"]}, set(trial.reasons), case.name)
    if first is not None:
        cell = report["cells"][first]
        if case.name == "shifted":
            expect([cell[s]["stopSpan"]["line"] for s in ("left", "right")], [3, 4])
        request = {key: cell["region"][key][0] for key in ("src", "dst", "sport", "dport")}
        request.update({k: v for k, v in report["model"].items() if k != "family"})
        request["maxSteps"] = report["budget"]["maxSteps"]
        for side in ("left", "right"):
            replay(command, getattr(case, side), case.family, request, cell[side], 0)


def compare_args(trial, right="right"):
    return ["compare-range", "left", right, "range.json", "--partition", trial.partition,
            "--family", trial.case.family]


def check_baseline(targets, jobs):
    # Use the archived build helper so it builds in the extracted tree, never the candidate.
    archive = subprocess.check_output(["git", "archive", "--format=zip", BASELINE_COMMIT], cwd=ROOT)
    with tempfile.TemporaryDirectory(prefix="fwcheck-baseline-") as tmp:
        root = Path(tmp).resolve()
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            bundle.extractall(root / "source")
        build_old = runpy.run_path(str(root / "source/scripts/cli_runner.py"))["build"]
        run.materialize(root, [job.case for job in jobs])
        for target in targets:
            command = build_old(SimpleNamespace(target=target, release=True))
            for job in jobs:
                name = job.case.name
                proc = subprocess.run([*command, *compare_args(job)], cwd=root / name,
                                      capture_output=True, timeout=60)
                expect((proc.returncode, proc.stderr), (job.code, b""), f"{target}/{name}")
                digest = sha256(proc.stdout).hexdigest()
                expect(digest, BASELINE[name], f"{target}/{name}")
                check_paths(job, command, proc.stdout)
                print(f"PASS {BASELINE_COMMIT[:7]} {target}/{name} sha256={digest}")


def measure_decoder(folder, compact, full):
    # Time the subprocess including input reads, --expect comparison and output creation.
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        (root / "compact.json").write_bytes(compact)
        (root / "full.json").write_bytes(full)
        args = [sys.executable, str(DECODER), "compact.json", "expanded.json", "--expect", "full.json"]
        proc, ns, peak = measure(args, root)
        expect((proc.returncode, proc.stdout, proc.stderr), (0, b"", b""), "expand.py")
        if (root / "expanded.json").read_bytes() != full:
            raise ValueError("expand.py output differs from the default")
        return ns, peak


def decoder_id():
    return sha256(DECODER.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def check_overflow(folder, trial, command, original, compact):
    # Only the URI changes. Reconstruct the expected 16 MiB + 1 bytes independently.
    expect(len(original), REPORT_LIMIT)
    (folder / "rightx").write_bytes(trial.case.right)
    args = [*command, *compare_args(trial, "rightx")]
    proc = subprocess.run(args, cwd=folder, capture_output=True, timeout=60)
    expect((proc.returncode, len(proc.stdout), b"comparison report too large" in proc.stderr), (2, 0, True))
    proc = subprocess.run([*args, "--format", "compact-json"], cwd=folder, capture_output=True, timeout=60)
    expect((proc.returncode, proc.stderr), (4, b""))
    before, after = b'"rightUri":"right"', b'"rightUri":"rightx"'
    expected = original.replace(before, after, 1)
    expect(len(expected), REPORT_LIMIT + 1)
    if proc.stdout != compact.replace(before, after, 1):
        raise ValueError("unexpected change beyond the right URI")
    check_paths(trial, command, verify(proc.stdout, expected), "rightx")
    return len(proc.stdout)


def benchmark(folder, trial, commands, args):
    name = trial.case.name
    row = dict(inputSHA256=run.fingerprint(trial.case.files()), partition=trial.partition,
               exit=trial.code, firstDifference=trial.first, samples={t: [] for t in commands})
    targets = list(commands)
    for i in range(args.warmups + args.rounds):
        # Alternate both the first backend and the first format for a given backend.
        for target in (targets if i % 2 == 0 else targets[::-1]):
            command = commands[target]
            plain = [*command, *compare_args(trial)]
            variants = [plain, [*plain, "--format", "compact-json"]]
            pair = []
            for cmd in (variants if i % 2 == 0 else variants[::-1]):
                if args.check:
                    proc = subprocess.run(cmd, cwd=folder, capture_output=True, timeout=60)
                    ns = rss = None
                else:
                    proc, ns, rss = measure(cmd, folder)
                expect((proc.returncode, proc.stderr), (trial.code, b""), f"{target}/{name}")
                pair.append((proc.stdout, ns, rss))
            if i % 2:
                pair.reverse()
            (full, ns, peak), (compact, compact_ns, compact_peak) = pair
            start = perf_counter_ns()
            restored = expand(compact)
            elapsed = perf_counter_ns() - start
            if restored != full:
                raise ValueError(f"{target}/{name}: expanded report differs from the default")
            for key, data in (("default", full), ("compact", compact)):
                expect(0 < len(data) <= REPORT_LIMIT, True, key)
                info = dict(bytes=len(data), sha256=sha256(data).hexdigest())
                expect(info, row.setdefault(key, info), f"{target}/{name}/{key}")
            expect(row["default"]["sha256"], BASELINE[name], f"28f81c4/{name}")
            if i == 0:
                check_paths(trial, command, restored)
                if name == "short":
                    expect(len(compact) > len(full), True, "short-path overhead")
                if name == "long":
                    size = check_overflow(folder, trial, command, full, compact)
                    expect(size, len(compact) + 1, "compact length after URI change")
                    row["overflowCompactBytes"] = size
            del restored
            if not args.check:
                cli_ns, cli_peak = measure_decoder(folder, compact, full)
                if i >= args.warmups:
                    row["samples"][target].append([ns, peak, compact_ns, compact_peak, elapsed, cli_ns, cli_peak])
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("native", "wasm", "both"), default="both")
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--rounds", type=int, default=5)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="one pass, no timing assertions or file output")
    mode.add_argument("--check-baseline", action="store_true", help="rebuild 28f81c4 and verify default hashes")
    parser.add_argument("--output", type=Path, help="new JSON file for individual samples")
    args = parser.parse_args()
    if args.check:
        args.warmups, args.rounds = 0, 1
    if (args.rounds < 1 or args.warmups < 0
            or (args.output and (args.check or args.check_baseline or args.output.exists()))):
        parser.error("need positive rounds, nonnegative warmups, and a new output path only when measuring")
    targets = ["native", "wasm"] if args.target == "both" else [args.target]
    jobs = list(trials())
    expect([job.case.name for job in jobs], list(BASELINE), "benchmark cases")
    if args.check_baseline:
        return check_baseline(targets, jobs)
    versions = subprocess.check_output(["moon", "version", "--all"], text=True)
    meta = dict(utc=datetime.now(timezone.utc).isoformat(), platform=platform.platform(), machine=platform.machine(),
                moon=[s.split(")", 1)[0] + ")" for s in versions.splitlines()[:3]],
                python=platform.python_version(), sourceSHA256=run.source_id(), executables={},
                warmups=args.warmups, rounds=args.rounds, decoderSHA256=decoder_id(),
                sampleColumns=["defaultNs", "defaultPeakBytes", "compactNs", "compactPeakBytes", "expandNs",
                               "expandCliNs", "expandCliPeakBytes"])
    commands = {t: build(SimpleNamespace(target=t, release=True)) for t in targets}
    binaries = {t: Path(cmd[1 if t == "wasm" else 0]) for t, cmd in commands.items()}
    meta["executables"] = {t: sha256(p.read_bytes()).hexdigest() for t, p in binaries.items()}
    records = {}
    with tempfile.TemporaryDirectory(prefix="fwcheck-compact-") as tmp:
        root = Path(tmp)
        run.materialize(root, [job.case for job in jobs])
        for job in jobs:
            name = job.case.name
            row = benchmark(root / name, job, commands, args)
            records[name] = row
            print(f"PASS {name} {job.partition}: {row['default']['bytes']} -> {row['compact']['bytes']} B", flush=True)
            if not args.check:
                for t, samples in row["samples"].items():
                    ns, peak, cn, cp, elapsed, cli_ns, cli_peak = map(median, zip(*samples, strict=True))
                    print(f"  {t}: {ns/1e6:.2f} ms {peak/2**20:.2f} MiB -> {cn/1e6:.2f} ms "
                          f"{cp/2**20:.2f} MiB, expand {elapsed/1e6:.2f} ms, "
                          f"expand CLI {cli_ns/1e6:.2f} ms {cli_peak/2**20:.2f} MiB")
    expect(run.source_id(), meta["sourceSHA256"], "sources changed during measurement")
    expect(decoder_id(), meta["decoderSHA256"], "decoder changed during measurement")
    expect({t: sha256(p.read_bytes()).hexdigest() for t, p in binaries.items()}, meta["executables"])
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as out:
            json.dump(dict(meta=meta, cases=records), out, indent=2)
            out.write("\n")


if __name__ == "__main__":
    main()
