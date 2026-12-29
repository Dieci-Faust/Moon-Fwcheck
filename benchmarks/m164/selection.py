"""Measure several prebuilt compare-range CLIs on identical inputs, in rotating order."""

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import tempfile
from dataclasses import replace
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path
from statistics import median
from types import SimpleNamespace

if __package__:
    from . import run
    from .process_metrics import measure
    from .workloads import Case, policy
else:
    import run
    from process_metrics import measure
    from workloads import Case, policy


def cases():
    for case in run.cases():
        if case.name in ("axis-4", "late", "v6-scale-32", "v6-scale-128", "alternating-257"):
            yield case
        if case.name == "v6-scale-128":
            first = case.left.splitlines()[2] + b"\n"
            for copies in (1, 128):
                yield replace(case, name=f"v6-dup-{copies}", left=case.left.replace(b"COMMIT", first * copies + b"COMMIT"))

    # 130 full rows, a gap, then 126 distinct ports on separate destinations.
    # Both policies together contribute 512 cuts. The global prefix costs 768 steps.
    rows = [f"-A INPUT -s 192.0.2.1 -d 198.51.100.{i} -p tcp -j ACCEPT" for i in range(130)]
    rows += [f"-A INPUT -s 192.0.2.1 -d 198.51.101.{i} -p tcp --sport {150+i} -j ACCEPT" for i in range(126)]
    query = dict(src="192.0.2.1", dst="198.51.100.0/23", proto="tcp", sport=[0, 511], dport=0,
                 maxRegions=256, maxTotalSteps=50000, maxSteps=10000)
    scan = Case("scanf", policy(rows), policy(rows), query, (1, 258, 128, 1))
    yield scan
    yield replace(scan, name="scanf-tight", query=query | dict(maxTotalSteps=768))
    reverse = policy(rows[::-1])
    yield replace(scan, name="scanf-reversed", left=reverse, right=reverse)
    # Move the skew to the outermost axis, keeping the same packet count.
    outer = policy([line.replace("-s 192.0.2.1 -d", "-d 192.0.2.1 -s") for line in rows])
    yield Case("skew-source", outer, outer, query | dict(src=query["dst"], dst=query["src"]), (258, 1, 128, 1))

    common = dict(src="192.0.2.1", dst="198.51.100.1", proto="tcp")
    by_port = policy([f"-A INPUT -p tcp --sport {i} -j ACCEPT" for i in range(130)] +
                     [f"-A INPUT -p tcp --sport {256+i} --dport {150+i} -j ACCEPT" for i in range(126)])
    yield Case("skew-port", by_port, by_port, common | dict(sport=[0, 511], dport=[0, 511]), (1, 1, 258, 128))
    # Only port 1 can match in the query, despite 65,550 source-port
    # intervals across both inputs. The first row must remain intact.
    sparse = policy([f"-A INPUT -p tcp -m multiport --sports 1,5,7,9,11,13,15,17,19,21,23,25,27,29,31 --dport {i} -j ACCEPT"
                     for i in range(2185)])
    yield Case("port-holes", sparse, sparse, common | dict(sport=[0, 3], dport=[0, 65535]), (1, 1, 3, 2186))
    # All selectors remain live for the first source-port band. No cut can be saved there.
    overlap = policy([f"-A INPUT -p tcp --sport 0:{128+i} --dport {i}:{127+i} -j ACCEPT" for i in range(128)])
    yield Case("overlap", overlap, overlap, common | dict(sport=[0, 255], dport=[0, 255]), (1, 1, 128, 256))
    ports = policy([f"-A INPUT -p tcp --dport {i} -j {'ACCEPT' if i % 2 else 'DROP'}" for i in range(192)])
    yield Case("single-axis", ports, ports, common | dict(sport=0, dport=[0, 191]), (1, 1, 1, 192))


def rectangles(case, data):
    # Representatives can move when cells merge. Keep the full paths, excluding coordinates.
    for cell in json.loads(data)["cells"]:
        path = None
        if cell["reason"] is None:
            traces = [cell["left"], cell["right"]]
            for trace in traces:
                del trace["packet"]
            path = hashlib.sha256(json.dumps(traces, sort_keys=True).encode()).digest()
        yield run.bounds(cell["region"], case.family), path


def compare(before, after):
    """Both covers are already checked disjoint and complete by run.counts."""
    common = gained = lost = conflicts = 0
    for left, a in before:
        for right, b in after:
            if a is None and b is None:
                continue
            volume = 1
            for (lo, hi), (x, y) in zip(left, right, strict=True):
                width = min(hi, y) - max(lo, x) + 1
                if width <= 0:
                    break
                volume *= width
            else:
                if a is None:
                    gained += volume
                elif b is None:
                    lost += volume
                else:
                    common += volume
                    if a != b:
                        conflicts += volume
    return dict(common=common, gained=gained, lost=lost, conflicts=conflicts)


def capture(folder, binaries, target, warmups, rounds, explicit=False):
    runner = shutil.which("moonrun") if target == "wasm" else None
    if target == "wasm" and not runner:
        raise FileNotFoundError("moonrun")
    commands = {k: [str(Path(runner).resolve()), str(p), "--"] if runner else [str(p)] for k, p in binaries.items()}
    hashes = {k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in binaries.items()}
    modes = {key: key if explicit and key in ("global", "local") else None for key in binaries}
    if len({(digest, modes[key]) for key, digest in hashes.items()}) != len(hashes):
        raise ValueError("identical executables")
    meta = dict(utc=datetime.now(timezone.utc).isoformat(), platform=platform.platform(), target=target,
                warmups=warmups, rounds=rounds, executables=hashes, partitionFlags=modes,
                sampleColumns=["elapsedNs", "peakResidentBytes"])
    jobs, roles = list(cases()), list(binaries)
    run.materialize(folder, jobs)
    records = {c.name: run.describe(c) | dict(variants={}, comparisons={}) for c in jobs}
    for i in range(warmups + rounds):
        offset = i % len(jobs)
        for j, case in enumerate(jobs[offset:] + jobs[:offset]):
            record = records[case.name]
            rows, boxes = record["variants"], {}
            # Rotate each particular case's first CLI, including when the case order wraps.
            start = (i + (offset + j) % len(jobs)) % len(roles)
            for role in roles[start:] + roles[:start]:
                cmd = commands[role] + ["compare-range", "left", "right", "range.json", "--family", case.family]
                if modes[role]:
                    cmd.extend(["--partition", modes[role]])
                proc, ns, rss = measure(cmd, folder / case.name)
                key = f"{case.name}/{role}"
                if role not in rows:
                    row = run.counts(case, proc)
                    row.update(exit=proc.returncode, complete=row["blocks"].get("both", 0),
                               decided=row["packets"].get("both", 0), samples=[])
                    rows[role] = row
                    boxes[role] = list(rectangles(case, proc.stdout))
                else:
                    row = rows[role]
                    run.expect((proc.returncode, proc.stderr, hashlib.sha256(proc.stdout).hexdigest()),
                               (row["exit"], b"", row["outputSHA256"]), key)
                if i >= warmups:
                    row["samples"].append([ns, rss])
            if i == 0:
                for a, b in combinations(roles, 2):
                    delta = compare(boxes[a], boxes[b])
                    run.expect(delta["common"] + delta["lost"], rows[a]["decided"], case.name)
                    run.expect(delta["common"] + delta["gained"], rows[b]["decided"], case.name)
                    record["comparisons"][f"{a}->{b}"] = delta
        print(f"pass {i+1}/{warmups+rounds}", flush=True)
    run.expect({k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in binaries.items()}, hashes)
    for name, record in records.items():
        for role in roles:
            row = record["variants"][role]
            ns, rss = zip(*row["samples"])
            row.update(medianNs=median(ns), medianPeakBytes=median(rss))
            print(f'{name:16} {role:12} {row["verdict"]:10} {row["complete"]:3} cells {row["steps"]:5} steps '
                  f'{row["decided"]:11} packets {row["outputBytes"]:7} B {median(ns)/1e6:8.2f} ms {median(rss)/2**20:7.2f} MiB')
        for pair, delta in record["comparisons"].items():
            if delta["lost"] or delta["conflicts"]:
                print(name, pair, delta)
    return dict(meta=meta, cases=records)


def replay(target):
    """Check actual CLI flags against the archive without timing assertions."""
    if __package__:
        from . import check_output
    else:
        import check_output
    saved = json.loads(Path(__file__).with_name(f"selection-{target}.json").read_bytes(),
                       object_pairs_hook=run.unique_object)["cases"]
    command = run.build(SimpleNamespace(target=target, release=True))
    commands = {mode: [*command, "compare-range", "--partition", mode] for mode in ("global", "local")}
    jobs = list(cases())
    run.expect({case.name for case in jobs}, set(saved))
    with tempfile.TemporaryDirectory(prefix="fwcheck-replay-") as folder:
        root = Path(folder)
        run.materialize(root, jobs)
        for case in jobs:
            for mode, cmd in commands.items():
                row = saved[case.name]["variants"][mode]
                proc = subprocess.run([*cmd, "left", "right", "range.json", "--family", case.family],
                                      cwd=root / case.name, capture_output=True, timeout=60)
                run.expect((proc.returncode, proc.stderr, hashlib.sha256(proc.stdout).hexdigest()),
                           (row["exit"], b"", row["outputSHA256"]), f"{case.name}/{mode}")
        print(f"PASS {target} explicit global/local replay for {len(jobs)} cases")
        check_output.suite(root, commands)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), required=True)
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--output", type=Path, help="new JSON file")
    parser.add_argument("--check", action="store_true", help="build current CLI and replay both flags and output limits")
    parser.add_argument("--explicit", action="store_true", help="pass --partition for the global and local labels")
    parser.add_argument("builds", nargs="*", metavar="LABEL=PATH", help="in baseline-to-candidate order")
    args = parser.parse_args()
    if args.check:
        if args.builds or args.output or args.explicit:
            parser.error("--check builds the current source and selects both modes")
        return replay(args.target)
    if args.rounds < 1 or args.warmups < 0 or len(args.builds) < 2 or not args.output or args.output.exists():
        parser.error("need two or more builds, positive rounds, nonnegative warmups and a new output path")
    binaries = {}
    for item in args.builds:
        label, _, path = item.partition("=")
        if not label or "->" in label or label in binaries or not Path(path).is_file():
            parser.error(f"expected unique LABEL=PATH pointing to an executable, got {item!r}")
        binaries[label] = Path(path).resolve()
    with tempfile.TemporaryDirectory(prefix="fwcheck-selection-") as folder:
        data = capture(Path(folder), binaries, args.target, args.warmups, args.rounds, args.explicit)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(data, out, indent=2)
        out.write("\n")
    for name, record in data["cases"].items():
        for pair, delta in record["comparisons"].items():
            run.expect(delta["conflicts"], 0, f"{name}/{pair}")
            run.expect(delta["lost"], 0, f"{name}/{pair}")


if __name__ == "__main__":
    main()
