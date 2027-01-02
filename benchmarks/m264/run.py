"""Compare three isolated release CLIs built from one production snapshot."""
import argparse
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from m263 import run as previous
from m263.run import diff, digest, experiment, invoke, write


def variants(original):
    fragment = experiment.project(original)
    path = "internal/verify/comparison_adaptive.mbt"
    entry = "cmd/main/main.mbt"
    hook = b"Local => query.compare_fragment_bytes("
    if path not in original or fragment[entry].count(hook) != 1:
        raise ValueError("expected production adaptive sources and fragment dispatch")
    adaptive = dict(fragment)
    adaptive[entry] = fragment[entry].replace(
        hook, b"Local => query.compare_adaptive_bytes("
    )
    return dict(baseline=original, fragment=fragment, adaptive=adaptive)


def build(out, targets):
    out.mkdir(parents=True)
    programs = {}
    meta = dict(platform=platform.platform(), python=platform.python_version(),
                moon=subprocess.check_output(["moon", "version", "--all"], encoding="utf-8").splitlines(),
                sources={}, executables={})
    for role, files in variants(experiment.sources(experiment.ROOT)).items():
        folder = out / role
        experiment.prepare(folder, files)
        programs[role] = {t: experiment.build(folder, t) for t in targets}
        meta["sources"][role] = experiment.fingerprint(files)
        if experiment.fingerprint(experiment.sources(folder)) != meta["sources"][role]:
            raise ValueError(f"{role}: sources changed while building")
        meta["executables"][role] = {t: digest(cmd[1 if t == "wasm" else 0])
                                     for t, cmd in programs[role].items()}
    write(out / "meta.json", meta)
    write(out / "programs.json", programs)
    return programs


def whitebox(folder, targets):
    old = previous.whitebox(folder)
    source = HERE / "adaptive_wbtest.mbt"
    production = Path("internal/verify/m264_production_wbtest.mbt")
    count = source.read_text(encoding="utf-8").count('test "M26.4 ')
    count += (folder / production).read_text(encoding="utf-8").count('test "M26.4 ')
    if count < 14:
        raise ValueError("missing adaptive tests")
    package = Path("internal/verify")
    (folder / package / source.name).write_bytes(source.read_bytes())
    subprocess.run(["moon", "fmt", str(package / "comparison_adaptive.mbt"), str(package / source.name),
                    "--check"], cwd=folder, check=True)
    for target in targets:
        previous.test(folder, target, old)
        output = subprocess.check_output(
            ["moon", "test", "internal/verify", "--target", target, "--release",
             "--deny-warn", "--filter", "M26.4 *"], cwd=folder, encoding="utf-8")
        if not re.search(rf"Total tests: {count}, passed: {count}, failed: 0\.", output):
            raise ValueError(f"unexpected test summary: {output}")
        print(target, output.strip())


def run_case(folder, command, files, args):
    folder.mkdir(parents=True)
    for filename, data in files.items():
        (folder / filename).write_bytes(data)
    return invoke(command, folder, args)


def varied_args(query):
    family = "ipv6" if ":" in query["src"] else "ipv4"
    return [*diff.SIDES, "range.json", "--family", family, "--partition", "local"]


def replay(root, commands):
    # Keep the original independent M26.3 oracles unchanged. In their result
    # dictionaries "candidate" means fragment and "control" means global.
    pair = dict(baseline=commands["baseline"], candidate=commands["fragment"],
                control=commands["adaptive"])
    rows = dict(axes=previous.boundary(root / "axes", pair),
                varied=previous.varied(root / "varied", pair))
    if len(rows["axes"]) != 11 or len(rows["varied"]) != 36:
        raise ValueError("unexpected M26.3 scenario inventory")
    for suite, scenarios in rows.items():
        for name, row in scenarios.items():
            case = root / suite / name
            ref = case / "candidate"
            if suite == "axes":
                names = ("before.v4", "after.v4", "query.json")
                args = [*names, "--partition", "local"]
            else:
                names = (*diff.SIDES, "range.json")
                args = varied_args(json.loads((ref / "range.json").read_bytes()))
            files = {f: (ref / f).read_bytes() for f in names}
            actual = run_case(case / "adaptive", commands["adaptive"], files, args)
            if actual != ((ref / "report.json").read_bytes(), json.loads((ref / "exit.json").read_bytes())):
                raise ValueError(f"{case}: changed fragment evidence")
            row["adaptive"] = row.pop("candidate")
            row["fragment"] = row["adaptive"]
    return rows


def counterexamples(root, commands):
    from m264 import cases
    results = {}
    for name, query, files, base, paths in cases.examples():
        decisions, row, reference = {}, {}, None
        for role in ("baseline", "fragment", "adaptive"):
            folder = root / name / role
            raw, code = run_case(folder, commands[role], files, varied_args(query))
            report = json.loads(raw.decode(), object_pairs_hook=diff.run.unique_object,
                                parse_constant=diff.run.invalid_constant)
            known = diff.check(report, code, query, base, paths)
            decisions[role] = known
            row[role] = dict(decided=len(known), first=report["firstDifference"],
                             steps=report["budget"]["stepsUsed"], verdict=report["verdict"],
                             sha256=digest(folder / "report.json"))
            if role == "fragment":
                reference = raw, code
            if role == "adaptive" and (raw, code) != reference:
                raise ValueError(f"{name}: different partition or charge")
        coverage = diff.compare(decisions["baseline"], decisions["adaptive"], paths)
        if coverage["lost"] or coverage["conflicts"]:
            raise ValueError(f"{name}: lost or contradictory decisions")
        row["coverage"] = coverage
        results[name] = row
    if len(results) != 16:
        raise ValueError("expected 16 distinct counterexamples")
    multi = results["multiport"]
    if (multi["baseline"]["decided"], multi["adaptive"]["decided"]) != (240, 256):
        raise ValueError("unexpected multiport coverage at 11 slots")
    for label, before, after in [("slots", 5, 6), ("steps", 27, 28)]:
        short = results[f"one-cut-{label}-{before}"]
        enough = results[f"one-cut-{label}-{after}"]
        if (short["adaptive"]["verdict"], enough["baseline"]["verdict"],
                enough["adaptive"]["first"], enough["coverage"]["gainedDifferent"]) != (
                "UNKNOWN", "UNKNOWN", 5, 32):
            raise ValueError(f"{label}: wrong single-cut witness")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new evidence directory")
    parser.add_argument("--target", choices=("wasm", "native", "both"), default="wasm")
    parser.add_argument("--rounds", type=int, default=0, help="timed rounds, in multiples of six")
    args = parser.parse_args()
    if args.rounds < 0 or args.rounds % 6:
        parser.error("--rounds must be zero or a positive multiple of six")
    out = args.output.resolve()
    targets = ("native", "wasm") if args.target == "both" else (args.target,)
    programs = build(out, targets)
    whitebox(out / "adaptive", targets)
    reference = None
    for target in targets:
        commands = {role: v[target] for role, v in programs.items()}
        result = replay(out / target, commands)
        result["fixed"] = counterexamples(out / target / "fixed", commands)
        write(out / target / "results.json", result)
        if reference is not None and reference != result:
            raise ValueError("different reports across targets")
        reference = result
        print(f"PASS {target}: 11 boundary, 36 varied and 16 fixed groups")
    from m264 import sampling
    for target in targets:
        commands = {role: v[target] for role, v in programs.items()}
        summary = sampling.benchmark(out / target / "timing", commands, args.rounds)
        print(f"PASS {target}: {len(summary['cases'])} workloads, {args.rounds} timed rounds")


if __name__ == "__main__":
    main()
