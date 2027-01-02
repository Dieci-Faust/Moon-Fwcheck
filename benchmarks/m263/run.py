"""Reproduce the four-axis experiment in fresh source and evidence directories."""
import argparse
import hashlib
import json
import platform
import random
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import experiment
import oracle
from m164 import differential as diff


def write(path, data):
    path.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode())


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def whitebox(candidate):
    """Use actual upstream test helpers, but never redirect their original calls."""
    package = Path("internal/verify")
    dest = candidate / package
    for path in (experiment.ROOT / package).glob("*_wbtest.mbt"):
        (dest / path.name).write_bytes(path.read_bytes())
    name = "fragments_wbtest.mbt"
    (dest / name).write_bytes((HERE / name).read_bytes())
    subprocess.run(["moon", "fmt", str(package / "fragments.mbt"), str(package / name), "--check"],
                   cwd=candidate, check=True)
    n = (HERE / name).read_text(encoding="utf-8").count('test "M26.3 ')
    if n < 9:
        raise ValueError("missing fragment tests")
    return n


def test(candidate, target, count):
    result = subprocess.check_output(
        ["moon", "test", "internal/verify", "--target", target, "--release",
         "--deny-warn", "--filter", "M26.3 *"], cwd=candidate, encoding="utf-8")
    if not re.search(rf"Total tests: {count}, passed: {count}, failed: 0\.", result):
        raise ValueError(f"unexpected test summary: {result}")
    print(target, result.strip())


def invoke(command, folder, args):
    result = subprocess.run([*command, "compare-range", *args], cwd=folder,
                            capture_output=True, timeout=30)
    (folder / "report.json").write_bytes(result.stdout)
    (folder / "stderr.txt").write_bytes(result.stderr)
    write(folder / "exit.json", result.returncode)
    data = result.stdout
    if (result.stderr or result.returncode not in (0, 3, 4) or len(data) > diff.run.REPORT_LIMIT
            or not data.startswith(b"{") or not data.endswith(b"}\n")
            or data.count(b"\n") != 1 or b"\r" in data):
        raise ValueError(f"{folder}: CLI exit {result.returncode}, {result.stderr[:150]!r}")
    return result.stdout, result.returncode


def boundary(output, programs):
    # Grid slot count and combined fuel are independent. Check just before,
    # at and after the first change and the last full pair.
    results = {}
    for slots, fuel in [(0, 50000), (24, 50000), (25, 50000), (34, 50000), (35, 50000),
                        (256, 0), (256, 135), (256, 136), (256, 191), (256, 192), (256, 50000)]:
        label = f"{slots}-{fuel}"
        root = output / label
        files = ("before.v4", "after.v4", "query.json")
        data = oracle.inputs(slots, fuel)
        checks = {}
        for role, cmd in programs.items():
            folder = root / role
            folder.mkdir(parents=True)
            for name, content in zip(files, data, strict=True):
                (folder / name).write_bytes(content)
            partition = "global" if role == "control" else "local"
            raw, code = invoke(cmd, folder, [*files, "--partition", partition])
            info = oracle.verify(raw, slots, fuel, role == "candidate")
            expected = 4 if info["first"] is not None else 3
            if code != expected:
                raise ValueError(f"{folder}: expected exit {expected}, got {code}")
            checks[role] = dict(info, sha256=hashlib.sha256(raw).hexdigest())
        if checks["baseline"] != checks["control"]:
            raise ValueError(f"{label}: expected whole-grid fallback")
        results[label] = checks
    return results


def varied(output, programs):
    """Retain the M16.4 point oracle; force an interior source exclusion on both sides."""
    rng = random.Random(0x263)
    results = {}
    for n in range(16):
        proto = "udp" if n & 2 else "tcp"
        bits = 128 if n & 1 else 32
        pair = [diff.correlated(rng, proto, exclusions=False) for _ in range(2)]
        for _, chains in pair:
            selectors = chains["INPUT"][0][2]
            selectors[0] = (0, (rng.choice([1, 2]),), True)
        limits = dict(maxRegions=rng.choice([4, 12, 32, 64, 256]),
                      maxSteps=rng.choice([3, 8, 10000]), maxTotalSteps=rng.randint(1, 350))
        tests = [("full", {}, pair), ("limited", limits, pair)]
        if n < 4:  # One self-comparison per address family and protocol.
            tests.append(("same", {}, [pair[0], pair[0]]))
        for kind, budget, policies in tests:
            name = f"{n:02}-{kind}"
            q, files, base, paths = diff.prepare(4, bits, proto, "eth1", policies, budget)
            row, decisions = {}, {}
            for role in ("baseline", "candidate"):
                folder = output / name / role
                folder.mkdir(parents=True)
                for filename, data in files.items():
                    (folder / filename).write_bytes(data)
                raw, code = invoke(programs[role], folder, [
                    *diff.SIDES, "range.json", "--family", f"ipv{4 if bits == 32 else 6}",
                    "--partition", "local"])
                report = json.loads(raw.decode("utf-8"), object_pairs_hook=diff.run.unique_object,
                                    parse_constant=diff.run.invalid_constant)
                known = diff.check(report, code, q, base, paths)
                if kind == "same" and code != 0:
                    raise ValueError(f"{name}: expected equivalent policies")
                decisions[role] = known
                row[role] = dict(decided=len(known), steps=report["budget"]["stepsUsed"],
                                 verdict=report["verdict"], sha256=hashlib.sha256(raw).hexdigest())
                if not budget and len(known) != 256:
                    raise ValueError(f"{name}: expected full coverage")
            row["coverage"] = diff.compare(decisions["baseline"], decisions["candidate"], paths)
            if row["coverage"]["conflicts"] or row["coverage"]["lost"]:
                raise ValueError(f"{name}: contradicted or lost a baseline decision")
            results[name] = row
    # A regression guard for this fixed corpus, not a general dominance claim.
    if not any(row["coverage"]["gainedDifferent"] for row in results.values()):
        raise ValueError("no newly resolved differences in the fixed corpus")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory, must not exist")
    parser.add_argument("--target", choices=("native", "wasm", "both"), default="wasm")
    parser.add_argument("--rounds", type=int, default=0, help="optional paired timing rounds per case")
    args = parser.parse_args()
    if args.rounds < 0:
        parser.error("negative round count")
    out = args.output.resolve()
    targets = ("native", "wasm") if args.target == "both" else (args.target,)
    programs = experiment.pair(out, targets)
    count = whitebox(out / "candidate")
    meta = dict(platform=platform.platform(), python=platform.python_version(),
                moon=subprocess.check_output(["moon", "version", "--all"], encoding="utf-8").splitlines(),
                sources={k: experiment.fingerprint(experiment.sources(out / k)) for k in programs},
                executables={k: {t: digest(cmd[1 if t == "wasm" else 0]) for t, cmd in v.items()}
                             for k, v in programs.items()})
    write(out / "meta.json", meta)
    reference = None
    for t in targets:
        test(out / "candidate", t, count)
        cmds = {k: v[t] for k, v in programs.items()}
        cmds["control"] = cmds["candidate"]
        result = dict(axes=boundary(out / t / "axes", cmds), varied=varied(out / t / "varied", cmds))
        write(out / t / "results.json", result)
        if reference is not None and result != reference:
            raise ValueError("different reports across targets")
        reference = result
        print(f"PASS {t}: {len(result['axes'])} boundary pairs plus global controls, "
              f"{len(result['varied'])} dual-stack comparisons including self-comparisons")
    if args.rounds:
        import measure
        for t in targets:
            measure.benchmark(out / t / "timing", programs["baseline"][t], programs["candidate"][t], args.rounds)
            print(f"PASS {t}: {args.rounds} paired rounds")


if __name__ == "__main__":
    main()
