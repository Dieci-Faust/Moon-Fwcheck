"""M21.6. Compare ordinary parser calls inside warm Native/Wasm processes."""

import argparse
import json
import math
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from m215.run import R7, paired
from m21 import measure, run as baseline
from m212 import stage
from m213 import edges
from check_m8b_ranges import expect
from check_range_demo import decode


PACKAGE = b"""import {
  "Dieci-Faust/moon_fwcheck" @lib,
  "moonbitlang/core/bench",
  "moonbitlang/core/debug",
  "moonbitlang/core/env",
  "moonbitlang/core/json",
  "moonbitlang/core/string",
}

pkgtype(kind: "executable")
"""


def fixtures():
    """Use the same post-BOM text as the CLI, before parsing."""
    cases = list(edges.cases())
    reference = decode((HERE.parent / "m213/edges.json").read_bytes())
    expect({c.name: {k: measure.digest(v) for k, v in c.files().items()} for c in cases},
           {n: r["inputs"] for n, r in reference.items()})
    return [[c.name, c.left.decode("utf-8-sig"), c.right.decode("utf-8-sig"), c.name == "edge-ipv6"]
            for c in cases]


def driver(source, cases):
    def literal(value):
        if isinstance(value, bool):
            return json.dumps(value)
        return '"' + "".join(f"\\u{{{ord(c):x}}}" for c in value) + '"'

    rows = ",\n    ".join("(" + ", ".join(map(literal, case)) + ")" for case in cases)
    template = (HERE / "short.mbt.in").read_text(encoding="utf-8")
    files = {k: v for k, v in source.items() if not k.startswith("cmd/main/")}
    files["cmd/main/moon.pkg"] = PACKAGE
    files["cmd/main/main.mbt"] = template.replace("INPUT_ROWS", rows).encode()
    return files


def prepare(root, candidate):
    root.mkdir(parents=True)
    builds = {}
    for side in paired.SIDES:
        source = stage.git_sources(R7.commit, R7.sha256) if side == "baseline" else stage.sources(candidate)
        for name, data in source.items():
            path = root / ("source-" + side) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        files = driver(source, fixtures())
        commands = stage.build(root / side, files)
        paths = {t: Path(cmd[0 if t == "native" else 1]) for t, cmd in commands.items()}
        builds[side] = dict(originalSHA256=stage.fingerprint(source), sourceSHA256=stage.fingerprint(files),
                            files={t: p.relative_to(root).as_posix() for t, p in paths.items()},
                            executables={t: paired.sha(p) for t, p in paths.items()})
        print(side, builds[side]["originalSHA256"], flush=True)
    baseline.write(root / "builds.json", dict(commit=R7.commit, builds=builds,
                   environment=measure.environment(), runner=paired.tool()))
    verify(root)


def verify(root):
    info = paired.verify_builds(root)
    expect(info["commit"], R7.commit)
    for side, build in info["builds"].items():
        source = stage.sources(root / ("source-" + side))
        expect(stage.fingerprint(source), build["originalSHA256"])
        if side == "baseline":
            expect(build["originalSHA256"], R7.sha256)
        expect(stage.fingerprint(driver(source, fixtures())), build["sourceSHA256"])
    return info


def schedule(smoke):
    # Flip which version leads when returning to a given start position.
    for index in range(2 if smoke else 8):
        targets = paired.TARGETS[::(-1 if index % 2 else 1)]
        for target in targets:
            flip = (index % 2) ^ (index // 4) ^ (target == "wasm")
            for side in paired.SIDES[::(-1 if flip else 1)]:
                yield dict(index=index, target=target, side=side, offset=3 * (index % 4))


def parser_files(files):
    # The driver's root package imports only internal/terminal. Changes in
    # unrelated CLI commands or the verification package do not change it.
    return {k: v for k, v in files.items() if "/" not in k or k.startswith("internal/terminal/")}


def distinct_sources(root):
    a, b = (parser_files(stage.sources(root / ("source-" + side))) for side in paired.SIDES)
    if a == b:
        raise ValueError("identical parser sources")


def capture(root, smoke):
    info = verify(root)
    if not smoke:
        distinct_sources(root)
    expect(paired.tool(), info["runner"])
    env = measure.environment()
    expect(env["toolchain"], info["environment"]["toolchain"])
    raw = root / "raw"
    raw.mkdir()
    samples = []
    warm, count = (1, 4) if smoke else (64, 2048)
    for i, row in enumerate(schedule(smoke)):
        target, side = row["target"], row["side"]
        binary = str(root / info["builds"][side]["files"][target])
        command = [binary] if target == "native" else [info["runner"]["path"], binary, "--"]
        result = subprocess.run([*command, str(row["offset"]), str(warm), str(count)],
                                cwd=root, capture_output=True, timeout=measure.TIMEOUT)
        for key in ("stdout", "stderr"):
            data = getattr(result, key)
            (raw / f"{i}.{key}").write_bytes(data)
            row[key] = measure.digest(data)
        if result.returncode or result.stderr:
            raise ValueError(f"failed run {i}, exit {result.returncode}: {result.stderr[:200]!r}")
        samples.append(dict(**row, exit=result.returncode))
    expect(paired.tool(), info["runner"])
    baseline.write(root / "samples.json", dict(environment=env, buildsSHA256=paired.sha(root / "builds.json"),
                   smoke=smoke, warm=warm, count=count, samples=samples))


def check_output(data, cases, offset, warm, count):
    pre, loops, rows, check = decode(data)
    expect([pre, loops], [warm, count])
    expect([inputs for inputs, _ in check], cases)
    snapshots = [text for _, text in check]
    if not all(isinstance(s, str) and "diagnostics:" in s for s in snapshots):
        raise ValueError("missing parse snapshot")
    # Left and right contribute tables + 31 * diagnostics per parse.
    # For invalid-header and invalid-chain the right side has one diagnostic.
    # For invalid-lexer there are three on the left and two on the right.
    totals = {"edge-invalid-header": (1, 32), "edge-invalid-chain": (1, 32),
              "edge-invalid-symbol": (1, 2), "edge-invalid-separator": (33, 2),
              "edge-invalid-lexer": (94, 64)}
    times = {}
    for case, (name, before, total, us) in zip(cases[offset:] + cases[:offset], rows, strict=True):
        expect(name, case[0])
        left, right = totals.get(name, (1, 1))
        expected = left + 131 * right
        expect([before, total], [warm * expected, count * expected], name)
        if type(us) not in (float, int) or not math.isfinite(us) or us <= 0:
            raise ValueError(f"invalid time for {name}")
        times[name] = us
    return snapshots, times


def aggregate(cases, samples, count):
    results = {}
    for target in paired.TARGETS:
        rows = {}
        by_text = defaultdict(list)
        for name, left, right, ipv6 in cases:
            a, b = (samples[target, side, name] for side in paired.SIDES)
            expect([len(a), len(b)], [8, 8])
            ratios = [y / x for x, y in zip(a, b, strict=True)]
            rows[name] = dict(baselineUs=median(a) / count, candidateUs=median(b) / count,
                              ratio=median(ratios), higherPairs=sum(r > 1 for r in ratios))
            by_text[left, right, ipv6].append(median(ratios))
        expect(len(by_text), 8)
        results[target] = dict(rows=rows, allCases=median(r["ratio"] for r in rows.values()),
                               uniquePairs=median(median(values) for values in by_text.values()))
    return results


def summarize(root):
    info = verify(root)
    raw = (root / "samples.json").read_bytes()
    log = decode(raw)
    expect(log["buildsSHA256"], paired.sha(root / "builds.json"))
    smoke = log["smoke"]
    if type(smoke) is not bool:
        raise ValueError("invalid smoke flag")
    warm, count = (1, 4) if smoke else (64, 2048)
    expect([log["warm"], log["count"]], [warm, count])
    expect(log["environment"]["toolchain"], info["environment"]["toolchain"])
    if not smoke:
        distinct_sources(root)
    for build in info["builds"].values():
        baseline.check_metadata(dict(log["environment"], warmups=warm, rounds=count, timeoutSeconds=measure.TIMEOUT,
                                     sourceSHA256=build["sourceSHA256"], executables=build["executables"]))
    cases = fixtures()
    groups = defaultdict(list)
    reference = None
    for i, (row, expected) in enumerate(zip(log["samples"], schedule(smoke), strict=True)):
        data = (root / "raw" / f"{i}.stdout").read_bytes()
        err = (root / "raw" / f"{i}.stderr").read_bytes()
        expect(err, b"")
        expect(row, dict(expected, stdout=measure.digest(data), stderr=measure.digest(err), exit=0))
        check, times = check_output(data, cases, expected["offset"], warm, count)
        if reference is None:
            reference = check
        else:
            expect(check, reference)
        for name, us in times.items():
            groups[row["target"], row["side"], name].append(us)
    sources = {s: b["originalSHA256"] for s, b in info["builds"].items()}
    return dict(samplesSHA256=measure.digest(raw), sources=sources, smoke=smoke, calls=len(log["samples"]),
                warmupPairs=warm, measuredPairs=count, results={} if smoke else aggregate(cases, groups, count))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    prep = actions.add_parser("prepare")
    prep.add_argument("--candidate", required=True, type=Path)
    run = actions.add_parser("measure")
    run.add_argument("--smoke", action="store_true")
    for action in (prep, run, actions.add_parser("review")):
        action.add_argument("directory", type=Path)
    args = parser.parse_args()
    root = args.directory.resolve()
    if args.action == "prepare":
        return prepare(root, args.candidate.resolve())
    if args.action == "measure":
        capture(root, args.smoke)
    summary = summarize(root)
    path = root / "summary.json"
    if args.action == "review":
        expect(decode(path.read_bytes()), summary)
    else:
        baseline.write(path, summary)
    print("PASS", summary["calls"], "processes", "smoke only" if summary["smoke"] else "formal")
    for target, stats in summary["results"].items():
        print(target, "allCases", stats["allCases"], "uniquePairs", stats["uniquePairs"])


if __name__ == "__main__":
    main()
