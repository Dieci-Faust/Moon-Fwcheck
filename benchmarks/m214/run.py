"""Compare two real release CLI pairs using the M21.2 and M21.3 hand checks."""

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from statistics import median

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from m21 import measure, run as baseline
from m212 import cases, stage
from m213 import edges, experiment
from check_m8b_ranges import expect
from check_range_demo import decode

SIDES = ("baseline", "candidate")
TARGETS = ("native", "wasm")
SMOKE = ("edge-quoted", "edge-ufw-limited", "edge-invalid-lexer")
R6 = "905fd4c87ca8b8f0a153cc773dd116d4fb63a1216dc02244cae47bc98f2af1dd"
digest = measure.digest


@dataclass(frozen=True)
class GitBaseline:
    """A source-only comparison with a pinned Git tree and balanced formal trials."""
    experiment: str
    commit: str
    sha256: str
    warmups: int
    rounds: int


@dataclass(frozen=True)
class LocalBaseline:
    """A reviewed source snapshot without a Git commit, and a fixed case selection."""
    experiment: str
    sha256: str
    file_count: int
    names: tuple[str, ...]
    warmups: int
    rounds: int


def sha(path):
    return digest(path.read_bytes())


def tool():
    runner = Path(shutil.which("moonrun") or "moonrun").resolve(strict=True)
    return dict(path=str(runner), sha256=sha(runner))


def prepare(root, args, *, pinned=None):
    """Use isolated uninstrumented builds, or preserve the supplied executables."""
    root.mkdir(parents=True)
    info = dict(environment=measure.environment(), runner=tool(), builds={})
    for side in SIDES:
        folder = root / side
        source = getattr(args, side)
        if isinstance(source, GitBaseline):
            files = stage.git_sources(source.commit, source.sha256)
            item = dict(experiment=source.experiment, commit=source.commit)
        elif source:
            source = source.resolve(strict=True)
            # Match the original stage's definition of CLI sources, including
            # LF normalisation. Do not silently drop a new nested package.
            if any(len(p.relative_to(source).parts) > 3 for p in (source / "internal").rglob("moon.pkg")):
                raise ValueError("nested internal package: supply explicit --*-bin paths")
            files = stage.sources(source)
            item = dict(source=str(source))
            if side == "baseline" and isinstance(pinned, LocalBaseline):
                expect(len(files), pinned.file_count, "baseline file count")
                expect(stage.fingerprint(files), pinned.sha256, "baseline sources")
                item["experiment"] = pinned.experiment
        if source:
            commands = stage.build(folder, files)
            paths = {t: Path(cmd[0 if t == "native" else 1]) for t, cmd in commands.items()}
            item["sourceSHA256"] = stage.fingerprint(files)
            if isinstance(source, GitBaseline):
                expect(item["sourceSHA256"], source.sha256, side)
            else:
                expect(stage.fingerprint(stage.sources(source)), item["sourceSHA256"], side)
        else:
            folder.mkdir()
            supplied = [p.resolve(strict=True) for p in getattr(args, side + "_bin")]
            paths = {}
            for target, path in zip(TARGETS, supplied, strict=True):
                dest = folder / (target + path.suffix)
                shutil.copy2(path, dest)
                expect(sha(dest), sha(path), target)
                paths[target] = dest
            item = dict(supplied=list(map(str, supplied)), sourceSHA256=None)
        item["files"] = {t: p.relative_to(root).as_posix() for t, p in paths.items()}
        item["executables"] = {t: sha(p) for t, p in paths.items()}
        info["builds"][side] = item
    baseline.write(root / "builds.json", info)
    verify_builds(root)
    return info


def verify_builds(root):
    info = decode((root / "builds.json").read_bytes())
    expect(set(info["builds"]), set(SIDES))
    for side, build in info["builds"].items():
        expect(set(build["files"]), set(TARGETS))
        expect(set(build["executables"]), set(TARGETS))
        if build["sourceSHA256"] is not None:
            expect(stage.fingerprint(stage.sources(root / side)), build["sourceSHA256"], side)
        for target in TARGETS:
            path = (root / build["files"][target]).resolve(strict=True)
            if not path.is_relative_to(root / side):
                raise ValueError("binary outside its staged build")
            expect(sha(path), build["executables"][target], str(path))
    return info


def workloads(smoke, *, pinned=None):
    if smoke:
        return {c.name: c for c in edges.cases() if c.name in SMOKE}
    all_cases = {c.name: c for c in [*cases.cases(), *edges.cases()]}
    if isinstance(pinned, LocalBaseline):
        return {name: all_cases[name] for name in pinned.names}
    return all_cases


def settings(info, smoke, warmups, rounds, *, pinned=None, balanced=False):
    if type(smoke) is not bool or type(warmups) is not int or type(rounds) is not int:
        raise ValueError("invalid trial settings")
    a, b = (info["builds"][s] for s in SIDES)
    if pinned is not None:
        expect(a.get("experiment"), pinned.experiment, "experiment")
        if isinstance(pinned, LocalBaseline):
            if not a.get("source") or "commit" in a:
                raise ValueError("expected a local baseline built from source")
        else:
            expect(a.get("commit"), pinned.commit, "baseline commit")
        expect(a["sourceSHA256"], pinned.sha256, "baseline sources")
        if not b.get("source") or not b["sourceSHA256"]:
            raise ValueError("expected a candidate built from source")
        expect(balanced, not smoke, "balanceSlots")
        if not smoke:
            expect((warmups, rounds), (pinned.warmups, pinned.rounds), "formal schedule")
    elif "experiment" in a or "commit" in a:
        raise ValueError("not an M21.4 build")
    if smoke:
        expect((warmups, rounds), (0, 2))
        return
    if warmups < 1 or rounds < 2 or rounds % 2:
        raise ValueError("need at least one warmup and a positive even number of measured rounds")
    if pinned is None and a["sourceSHA256"] is not None:
        expect(a["sourceSHA256"], R6, "round 6 baseline")
    same_source = a["sourceSHA256"] is not None and a["sourceSHA256"] == b["sourceSHA256"]
    if same_source or a["executables"] == b["executables"]:
        raise ValueError("identical builds are only useful for --smoke")


def balance_slots(meta):
    balanced = meta.get("balanceSlots", False)  # Older trials retain their original schedules.
    if type(balanced) is not bool:
        raise ValueError("expected a boolean balanceSlots flag")
    if balanced and (meta["warmups"] < 1 or meta["rounds"] % (2 * len(measure.ORDER))):
        raise ValueError("slot balancing requires warmup and a multiple of eight measured rounds")
    return balanced


def schedule(meta, info, by_name):
    # Same rotations and adjacent A/B pairs as M21.3, with actual executables.
    names = dict(zip(experiment.VARIANTS, SIDES, strict=True))
    swapped = dict(zip(experiment.VARIANTS, reversed(SIDES), strict=True))
    indices = {name: index for index, name in enumerate(by_name)}
    balanced = balance_slots(meta)
    recorded = PureWindowsPath if meta["system"]["os"].startswith("Windows") else PurePosixPath
    for i, name, target, grid, variant in experiment.schedule(list(by_name), meta["warmups"] + meta["rounds"]):
        # A given target/grid returns to the same slot every four rounds.
        # Invert that slot on its second visit and stagger neighbouring inputs.
        block = max(0, i - meta["warmups"]) // len(measure.ORDER)
        flip = balanced and (indices[name] + block) % 2
        side = (swapped if flip else names)[variant]
        program = recorded(meta["root"]) / info["builds"][side]["files"][target]
        prefix = [str(program)] if target == "native" else [info["runner"]["path"], str(program), "--"]
        yield dict(index=i, warmup=i < meta["warmups"], name=name, target=target, grid=grid, side=side,
                   command=experiment.command(prefix, by_name[name], grid))


def stream(folder, data):
    """Identical raw byte streams share one file across measured runs and warmups."""
    key = digest(data)
    path = folder / key
    if not path.exists():
        with path.open("xb") as f:
            f.write(data)
    return key


def check_pair(row, stdout, stderr, seen):
    identity = (row["exit"], stdout, stderr)
    key = (row["name"], row["grid"])
    if seen.setdefault(key, identity) != identity:
        raise ValueError(f"exit or bytes differ at {key}, {row['target']}, {row['side']}, pass {row['index']}")
    if stderr or not stdout or row["exit"] not in (0, 2, 3, 4):
        raise ValueError(f"unexpected CLI output at {key}, exit {row['exit']}, stderr {stderr[:200]!r}")


def capture(root, smoke, warmups, rounds, balanced=False, *, pinned=None):
    balance_slots(dict(warmups=warmups, rounds=rounds, balanceSlots=balanced))
    info = verify_builds(root)
    settings(info, smoke, warmups, rounds, pinned=pinned, balanced=balanced)
    expect(tool(), info["runner"], "moonrun")
    env = measure.environment()
    expect(env["toolchain"], info["environment"]["toolchain"], "toolchain")
    by_name = workloads(smoke, pinned=pinned)
    folder = root / "trial"
    folder.mkdir()
    meta = dict(**env, smoke=smoke, warmups=warmups, rounds=rounds, root=str(root),
                timeoutSeconds=measure.TIMEOUT, buildsSHA256=sha(root / "builds.json"),
                inputs=measure.prepare(folder, by_name.values()))
    if balanced:
        meta["balanceSlots"] = True
    baseline.write(folder / "meta.json", meta)
    seen = {}
    with (folder / "samples.jsonl").open("xb") as log:
        previous = None
        for row in schedule(meta, info, by_name):
            i = row["index"]
            if i != previous:
                busy = [] if smoke else experiment.quiet_start()
                baseline.write(folder / f"load-{i}.json", busy)
                print("warmup" if row["warmup"] else "sample", i, busy, flush=True)
                previous = i
            try:
                result, ns, peak = measure.measure(row["command"], folder / "inputs" / row["name"], measure.TIMEOUT)
            except (OSError, subprocess.SubprocessError, RuntimeError) as err:
                baseline.write(folder / "failure.json", dict(**row, error=str(err)))
                raise
            row.update(ns=ns, peakBytes=peak, exit=result.returncode)
            for key in ("stdout", "stderr"):
                data = getattr(result, key)
                row[key + "SHA256"] = stream(folder / "raw", data)
                row[key + "Bytes"] = len(data)
            log.write((json.dumps(row) + "\n").encode())
            log.flush()
            check_pair(row, result.stdout, result.stderr, seen)
    expect(tool(), info["runner"], "moonrun after measurement")


def results(groups):
    rows = []
    for (name, target, grid), sides in groups.items():
        a, b = (sides[s] for s in SIDES)
        row = dict(name=name, target=target, grid=grid)
        for metric in ("ns", "peakBytes"):
            for side, samples in zip(SIDES, (a, b), strict=True):
                series = [s[metric] for s in samples]
                prefix = side + metric[0].upper() + metric[1:]
                row.update({prefix + "Min": min(series), prefix + "Median": median(series),
                            prefix + "Max": max(series)})
            pairs = [y[metric] / x[metric] for x, y in zip(a, b, strict=True)]
            row[metric + "PairedRatio"] = round(median(pairs), 6)
            row[metric + "HigherPairs"] = sum(p > 1 for p in pairs)
        rows.append(row)
    return rows


def verify_run(folder, row, command, cache):
    expect({key: row[key] for key in command}, command, "schedule")
    for key in ("ns", "peakBytes"):
        if type(row[key]) is not int or row[key] <= 0:
            raise ValueError(f"invalid {key}")
    if type(row["exit"]) is not int:
        raise ValueError("invalid exit code")
    for key in ("stdout", "stderr"):
        checksum = row[key + "SHA256"]
        if not re.fullmatch("[0-9a-f]{64}", checksum):
            raise ValueError(f"invalid {key} digest")
        if checksum not in cache:
            data = (folder / "raw" / checksum).read_bytes()
            expect(digest(data), checksum, "stream digest")
            cache[checksum] = data
        expect(row[key + "Bytes"], len(cache[checksum]), key + " size")
    return cache[row["stdoutSHA256"]], cache[row["stderrSHA256"]]


def summarize(root, *, pinned=None, aggregate=None):
    """Validate archived records and recompute both distributions without launching a process."""
    folder = root / "trial"
    info = verify_builds(root)
    meta = decode((folder / "meta.json").read_bytes())
    expect(meta["buildsSHA256"], sha(root / "builds.json"))
    expect(meta["timeoutSeconds"], measure.TIMEOUT)
    expect(meta["toolchain"], info["environment"]["toolchain"])
    settings(info, meta["smoke"], meta["warmups"], meta["rounds"],
             pinned=pinned, balanced=balance_slots(meta))
    for build in info["builds"].values():
        for env in (info["environment"], meta):
            baseline.check_metadata(dict(env, executables=build["executables"],
                                         sourceSHA256=build["sourceSHA256"] or "0" * 64,
                                         warmups=meta["warmups"], rounds=meta["rounds"],
                                         timeoutSeconds=meta["timeoutSeconds"]))
    by_name = workloads(meta["smoke"], pinned=pinned)
    expect(set(meta["inputs"]), set(by_name))
    summaries = {}
    for name, case in by_name.items():
        files = case.files()
        hashes = {k: digest(data) for k, data in files.items()}
        expect(meta["inputs"][name], hashes, name)
        for key, value in hashes.items():
            expect(sha(folder / "inputs" / name / key), value, f"{name}/{key}")
        summaries[name] = dict(inputs=hashes, query=case.query)
    loads = []
    for i in range(meta["warmups"] + meta["rounds"]):
        busy = decode((folder / f"load-{i}.json").read_bytes())
        if meta["smoke"] or not meta["system"]["os"].startswith("Windows"):
            expect(busy, [])
        elif (type(busy) is not list or not busy or busy[-1] >= 30
              or any(type(b) not in (float, int) or not 0 <= b <= 100 for b in busy)
              or any(b < 30 for b in busy[:-1])):
            raise ValueError("invalid load sample")
        loads.append(busy)
    seen, cache = {}, {}
    groups = defaultdict(lambda: defaultdict(list))
    raw = (folder / "samples.jsonl").read_bytes()
    rows = raw.splitlines()
    for line, expected in zip(rows, schedule(meta, info, by_name), strict=True):
        row = decode(line)
        data, err = verify_run(folder, row, expected, cache)
        name, grid = row["name"], row["grid"]
        check_pair(row, data, err, seen)
        if grid not in summaries[name]:
            summaries[name][grid] = experiment.check_report(by_name[name], grid, row["exit"], data)
        if not row["warmup"]:
            groups[name, row["target"], grid][row["side"]].append(row)

    if meta["smoke"]:
        reference = decode((HERE.parent / "m213/edges.json").read_bytes())
        expect(summaries, {n: reference[n] for n in SMOKE})
    else:
        selected = pinned.names if isinstance(pinned, LocalBaseline) else None
        experiment.check_references(dict(cases=summaries), selected=selected)
    summary = dict(meta=meta, loads=loads, samplesSHA256=digest(raw), invocations=len(rows),
                   cases=summaries, rows=results(groups))
    if aggregate is not None and not meta["smoke"]:
        summary["groupMedians"] = aggregate(groups)
    return summary


def finish(root, review, *, pinned=None, aggregate=None):
    summary = summarize(root, pinned=pinned, aggregate=aggregate)
    folder = root / "trial"
    for name, data in (("summary.json", experiment.json_bytes(summary)),
                       ("medians.csv", experiment.table(summary))):
        path = folder / name
        if review:
            expect(sha(path), digest(data), name)
        else:
            with path.open("xb") as f:
                f.write(data)
    label = "smoke only" if summary["meta"]["smoke"] else "paired trial"
    print(f"PASS {label}: {len(summary['cases'])} cases, {summary['invocations']} CLI calls, {folder}")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True, dest="action")
    prep = actions.add_parser("prepare", help="stage both CLI pairs under a new directory")
    for side in SIDES:
        choice = prep.add_mutually_exclusive_group(required=True)
        choice.add_argument("--" + side, type=Path, help="root of a Moon-Fwcheck source tree")
        choice.add_argument("--" + side + "-bin", nargs=2, type=Path, metavar=("NATIVE", "WASM"))
    run = actions.add_parser("measure", help="record samples exactly once, then check the outputs")
    run.add_argument("--smoke", action="store_true", help="three short cases, two passes, no performance claim")
    run.add_argument("--warmups", type=int)
    run.add_argument("--rounds", type=int)
    run.add_argument("--balance-slots", action="store_true", help="mirror the order at each slot every four rounds")
    review = actions.add_parser("review", help="check the evidence and summaries without running the CLIs")
    for action in (prep, run, review):
        action.add_argument("directory", type=Path)
    args = parser.parse_args()
    root = args.directory.resolve()
    if args.action == "prepare":
        info = prepare(root, args)
        for side, build in info["builds"].items():
            print(side, build["sourceSHA256"], build["executables"])
        return
    if args.action == "measure":
        if args.smoke and (args.warmups is not None or args.rounds is not None):
            parser.error("--smoke fixes warmups and rounds")
        warmups = 1 if args.warmups is None else args.warmups
        rounds = (8 if args.balance_slots else 6) if args.rounds is None else args.rounds
        capture(root, args.smoke, 0 if args.smoke else warmups, 2 if args.smoke else rounds, args.balance_slots)
    finish(root, args.action == "review")


if __name__ == "__main__":
    main()
