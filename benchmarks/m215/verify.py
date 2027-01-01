"""Compare the current compare-range CLI with the pinned R7 double scanner."""

import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from m214 import verify as m214
from m213 import builds, edges, experiment
from m212 import cases, stage
from m21 import measure
from m21.run import write
from check_m8b_ranges import expect
from check_range_demo import decode

R7_COMMIT = "7502020a718ad2aa67239d0321726203fa510e0e"
R7_SHA256 = "494611ed980c059e8d1c192c8851b5a9b65e3241864c21e1ec42636120ebfdc6"


def probes(source):
    """Count the common constructor, including scans that bypass the public lexer."""
    files = source.copy()
    anchor = "\nfn IptablesLexer::new(input : String) -> IptablesLexer {\n"
    builds.change(files, "lexer.mbt", anchor, anchor + '  eprintln("scan")\n')
    for side, var in (("Left", "a"), ("Right", "b")):
        call = f"  let {var} = self.adapt_input({side},"
        builds.change(files, builds.ADAPTER, call, f'  eprintln("{side.lower()}")\n' + call)
    return files


def build(output):
    original = stage.git_sources(R7_COMMIT, R7_SHA256)
    current = stage.sources(stage.ROOT)
    sources = {"original": original, "original-probe": m214.probes(original),
               "current": current, "current-probe": probes(current)}
    commands, records = {}, {}
    for label, source in sources.items():
        print(f"Building {label}", flush=True)
        targets = stage.build(output / label, source)
        paths = {"native": Path(targets["native"][0]), "wasm": Path(targets["wasm"][1])}
        records[label] = dict(source=stage.fingerprint(source),
                              binaries={t: measure.digest(path.read_bytes()) for t, path in paths.items()})
        for target in paths:
            commands[label, target] = targets[target]
    write(output / "builds.json", dict(base=R7_COMMIT, builds=records))
    return commands


def fixtures(smoke):
    items = list(edges.cases())
    if not smoke:
        items.extend(cases.cases())
    return [(case, (1, 1), None) for case in items] + list(m214.controls())


def check_stderr(label, counts, data, key):
    if not label.endswith("-probe"):
        expect(data, b"", key)
        return None
    factor = 2 if label == "original-probe" else 1
    left, right = (n * factor for n in counts)
    markers = b"left\n" + b"scan\n" * left + b"right\n" + b"scan\n" * right
    expect(data.replace(b"\r\n", b"\n"), markers, key)
    return dict(left=left, right=right)


def check_control(codes, code, raw, key):
    report = decode(raw)
    expect(code, 2 if codes else 3, key)
    issues = [(d["side"], d["code"]) for d in report["diagnostics"]]
    expect(issues, list(zip(("left", "right"), codes)), key)
    if not codes:
        expect((report["budget"]["stepsUsed"], report["verdict"]), (0, "UNKNOWN"), key)


def compare(output, commands, case, grid, counts, rows):
    reference = None
    for (label, target), prefix in commands.items():
        key = f"{case.name}/{grid}-{label}-{target}"
        result = subprocess.run(experiment.command(prefix, case, grid), cwd=output / "inputs" / case.name,
                                capture_output=True, timeout=measure.TIMEOUT)
        row = dict(key=key, exit=result.returncode)
        for stream in ("stdout", "stderr"):
            data = getattr(result, stream)
            with (output / "raw" / f"{key}.{stream}").open("xb") as file:
                file.write(data)
            row[stream] = measure.digest(data)
        row["scans"] = check_stderr(label, counts, result.stderr, key)
        pair = result.returncode, result.stdout
        if reference is None:
            reference = pair
        elif pair != reference:
            raise ValueError(f"exit or raw stdout differs: {key}")
        rows.append(row)
    return reference


def check(output, smoke):
    output.mkdir(parents=True)
    commands = build(output)
    tests = fixtures(smoke)
    inputs = measure.prepare(output, [case for case, _, _ in tests])
    reports, rows = {}, []
    for case, counts, codes in tests:
        print(f"Checking {case.name}", flush=True)
        if codes is None:
            reports[case.name] = dict(inputs=inputs[case.name], query=case.query)
        for grid in ("global", "local"):
            result = compare(output, commands, case, grid, counts, rows)
            if codes is None:
                reports[case.name][grid] = experiment.check_report(case, grid, *result)
            else:
                check_control(codes, *result, f"{case.name}/{grid}")
    if smoke:
        expect(reports, decode((HERE.parent / "m213/edges.json").read_bytes()))
    else:
        experiment.check_references(dict(cases=reports))
    expect(len(rows), 272 if smoke else 496, "CLI invocations")
    write(output / "results.json", dict(smoke=smoke, inputs=inputs, cases=reports, runs=rows))
    print(f"PASS {len(tests)} inputs, both grids, Native/Wasm, plain/probed, {len(rows)} calls")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new evidence directory")
    parser.add_argument("--smoke", action="store_true", help="omit the 14 large rule sets")
    args = parser.parse_args()
    check(args.output.resolve(), args.smoke)
