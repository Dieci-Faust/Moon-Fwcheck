"""Functional differential and per-side scan counts. Never sample time or memory."""

import argparse
import json
import subprocess
from pathlib import Path

if __package__:
    from . import candidate
else:
    import candidate
from m21 import measure
from m21.workloads import Case, policy
from m212 import cases, stage
from m213 import edges, experiment
from check_m8b_ranges import expect


def probes(source):
    files = source.copy()

    def mark(path, anchor, replacement):
        expect(files[path].count(anchor), 1, path)
        files[path] = files[path].replace(anchor, replacement)

    scan = b"pub fn lex_iptables(input : String) -> LexResult {"
    mark("lexer.mbt", scan, scan + b'\n  eprintln("scan")')
    for side, anchor in ((b"left", b"  let a = self.adapt_input(Left,"),
                         (b"right", b"  let b = self.adapt_input(Right,")):
        mark("internal/verify/iptables_adapter.mbt", anchor, b'  eprintln("' + side + b'")\n' + anchor)
    return files


def controls():
    query = dict(src="192.0.2.1", dst="198.51.100.20", proto="tcp", sport=42000, dport=80,
                 maxRegions=0, maxTotalSteps=0)
    same = policy([])
    broken = policy(["-A INPUT !-s 192.0.2.1 -j DROP"])
    for name, left, right, scans, codes in (
        ("same-zero", same, same, (1, 1), []),
        ("bad-left", b"\xff", broken, (0, 1), ["encoding", "missingSeparator"]),
        ("bad-right", broken, b"*filter\r:INPUT DROP", (1, 0), ["missingSeparator", "input"]),
        ("bad-both", b"\n" * 20001, b"\0", (0, 0), ["input", "input"]),
        ("bad-size", b"#" * (4 * 1024 * 1024 + 1), same, (0, 1), ["size"]),
    ):
        yield Case(name, 0, left, right, query, "control"), scans, codes


def build(pair, output):
    result, commands = {}, {}
    for name in ("original", "candidate"):
        files = stage.sources(pair / name)
        for counted in (False, True):
            source = probes(files) if counted else files
            label = name + ("-probe" if counted else "")
            commands[label] = stage.build(output / label, source)
            binaries = {t: measure.digest(Path(cmd[0 if t == "native" else 1]).read_bytes())
                        for t, cmd in commands[label].items()}
            result[label] = dict(source=stage.fingerprint(source), binaries=binaries)
    return result, commands


def check(pair, output):
    output.mkdir(parents=True)
    candidate.check_delta(pair / "original", pair / "candidate")
    for name in ("original", "candidate"):
        if candidate.manifest(pair / name) != json.loads((pair / f"{name}.json").read_bytes()):
            raise ValueError(f"{name} changed, prepare a fresh pair")
    builds, commands = build(pair, output)
    (output / "builds.json").write_text(json.dumps(builds, indent=2), encoding="utf-8")
    fixtures = [(item, (1, 1), None) for item in (*edges.cases(), *cases.cases())] + list(controls())
    hashes = measure.prepare(output, [item for item, _, _ in fixtures])
    summary, rows = {}, []
    for case, (left, right), codes in fixtures:
        print(f"Checking {case.name}", flush=True)
        if codes is None:
            summary[case.name] = dict(inputs=hashes[case.name], query=case.query)
        for grid in ("global", "local"):
            reference = None
            for label, targets in commands.items():
                factor = 2 if label.startswith("original") else 1
                expected = [b"left"] + [b"scan"] * (left * factor) + [b"right"] + [b"scan"] * (right * factor)
                for target, prefix in targets.items():
                    key = f"{case.name}/{grid}-{label}-{target}"
                    p = subprocess.run(experiment.command(prefix, case, grid), capture_output=True,
                                       cwd=output / "inputs" / case.name, timeout=measure.TIMEOUT)
                    for channel, data in (("stdout", p.stdout), ("stderr", p.stderr)):
                        (output / "raw" / f"{key}.{channel}").write_bytes(data)
                    if label.endswith("-probe"):
                        expect(p.stderr.splitlines(), expected, key)
                    else:
                        expect(p.stderr, b"", key)
                    if reference is None:
                        reference = p.returncode, p.stdout
                        if codes is None:
                            summary[case.name][grid] = experiment.check_report(case, grid, *reference)
                        else:
                            report = json.loads(p.stdout)
                            expect(p.returncode, 2 if codes else 3, key)
                            expect([d["code"] for d in report["diagnostics"]], codes, key)
                            if not codes:
                                expect(report["budget"]["stepsUsed"], 0, key)
                                expect(report["verdict"], "UNKNOWN", key)
                    if reference != (p.returncode, p.stdout):
                        raise ValueError(f"exit or raw stdout differs: {key}")
                    rows.append(dict(key=key, exit=p.returncode, stdout=measure.digest(p.stdout),
                                     stderr=measure.digest(p.stderr)))
    experiment.check_references(dict(cases=summary))
    (output / "results.json").write_text(json.dumps(dict(inputs=hashes, cases=summary, runs=rows), indent=2),
                                         encoding="utf-8")
    print(f"PASS {len(fixtures)} inputs, both grids, Native/Wasm, plain/probed, {len(rows)} calls")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", type=Path, help="directory created by candidate.py")
    parser.add_argument("output", type=Path, help="new evidence directory")
    args = parser.parse_args()
    check(args.pair.resolve(), args.output.resolve())
