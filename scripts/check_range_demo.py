"""Reproduce the two #26 examples and the M18 large-count case, offline."""

import argparse
import json
import shutil
import subprocess
import tempfile
from hashlib import sha256
from math import prod
from pathlib import Path
from types import SimpleNamespace

from check_m12 import bounds, check_evidence, invoke
from check_m8b import invalid_constant, replay, run, unique_object
from check_m8b_ranges import check_regions, expect
from cli_runner import ROOT, build


EXAMPLES = ROOT / "examples"
DEMO = EXAMPLES / "range-demo"
M18_FIXTURES = {"ssh": "10-ssh", "ports-12": "07-ports-12", "ports-13": "08-ports-13",
                "ports-41": "09-ports-41", "ipv6-wide": "11-ipv6-wide"}
COUNTS = ("gained", "lost", "sameVerdict", "unknown")


def decode(data):
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def check_reference(reference):
    # These identify the frozen examples, not the checkout running this test.
    expect(reference["cliCommit"], "b52bb1b7144af975547a2060c005b03c9b79d917", "CLI reference")
    expect(reference["m18Commit"], "386e411c9cdebaacb054f087d2387673b885abc1", "M18 reference")
    expect({k: v["m18Fixture"] for k, v in reference["cases"].items()}, M18_FIXTURES, "M18 fixtures")
    expect(reference["partitions"], ["global", "local"])


def read_inputs(hashes):
    inputs = {}
    for name, digest in hashes.items():
        path = (EXAMPLES / name).resolve()
        if not path.is_relative_to(EXAMPLES):
            raise ValueError(f"unexpected input outside examples: {name}")
        data = path.read_bytes().replace(b"\r\n", b"\n")
        expect(sha256(data).hexdigest(), digest, name)
        inputs[name] = data
    original = inputs["compare/after.v4"].splitlines(keepends=True)
    original[7] = original[7].replace(b"192.0.2.0/24", b"192.0.2.10/32")
    expect(inputs["range-demo/candidate.v4"], b"".join(original), "only narrow SSH on line 8")
    ports = decode((EXAMPLES / "compare/exclusions.json").read_bytes())
    for steps in (12, 13, 41):
        expect(decode(inputs[f"range-demo/ports-{steps}.json"]), ports | {"maxTotalSteps": steps})
    return inputs


def reproduce(commands, folder, args, code, archive, digest):
    raw = (folder / archive).read_bytes()
    expect(sha256(raw).hexdigest(), digest, archive)
    for cmd in commands:
        proc = subprocess.run([*cmd, *args], cwd=folder, capture_output=True, timeout=30)
        expect((proc.returncode, proc.stderr), (code, b""), str(args))
        if proc.stdout != raw:
            raise ValueError(f"{args} changed {archive}: SHA-256 {sha256(proc.stdout).hexdigest()}")
    return decode(raw)


def count_changes(report):
    """After check_evidence, sum intact 4-D cells. Never cross-join address and port projections."""
    totals = dict.fromkeys(COUNTS, 0)
    representatives = {}
    for i, cell in enumerate(report["cells"]):
        box = bounds(cell["region"], report["model"]["family"])
        if cell["reason"] is not None:
            kind = "unknown"
        else:
            left, right = (cell[side]["outcome"]["verdict"] for side in ("left", "right"))
            # The flat example checker admits only ACCEPT and DROP.
            kind = "sameVerdict" if left == right else "gained" if right == "ACCEPT" else "lost"
            if kind != "sameVerdict":
                representatives.setdefault(kind, i)
        totals[kind] += prod(hi - lo + 1 for lo, hi in box)
    return {k: str(v) for k, v in totals.items()}, representatives


def check_range(commands, folder, name, case, mode):
    family = case["family"]
    files = ("before.v6", "after.v6") if family == "ipv6" else ("before.v4", "after.v4")
    args = ["compare-range", *files, "query.json", "--partition", mode, "--family", family]
    report = reproduce(commands, folder, args, case["exitCode"], "report.json", case["stdoutSHA256"])
    query = decode((folder / "query.json").read_bytes())
    check_evidence(report, query, case["exitCode"], family=family, uris=files)
    for key in ("verdict", "firstDifference", "budget"):
        expect(report[key], case[key], f"{name}.{key}")
    counts, representatives = count_changes(report)
    expect(counts, case["counts"], name)
    for kind, index in representatives.items():
        cell = report["cells"][index]
        # The second change direction need not be the report's first difference.
        request = {key: cell["region"][key][0] for key in ("src", "dst", "sport", "dport")}
        request.update({k: v for k, v in report["model"].items() if k != "family"})
        request["maxSteps"] = report["budget"]["maxSteps"]
        lines = (8, 3) if name == "ssh" else (2, 3) if kind == "gained" else (3, 2)
        for side, file, line in zip(("left", "right"), files, lines, strict=True):
            trace = cell[side]
            expect(trace["stopSpan"]["line"], line, f"{name}.{kind}.{side}")
            for cmd in commands:
                replay(cmd, (folder / file).read_bytes(), family, request, trace, 0)
    print(name, mode, report["verdict"], counts, representatives)


def check_ssh(commands, folder, inputs, sampled):
    args = ["compare", "before.v4", "after.v4", "packets.json"]
    report = reproduce(commands, folder, args, 0, "sampled.json", sampled["stdoutSHA256"])
    expect((sampled["exitCode"], sampled["same"]), (0, 4))
    expect(report["summary"], dict(same=4, pathChanged=0, verdictChanged=0, undecided=0))
    for i, (pair, line) in enumerate(zip(report["packets"], (7, 6, 3, 8), strict=True)):
        expect((pair["index"], pair["classification"], pair["firstDifference"]), (i, "same", None))
        expect(pair["left"], pair["right"])
        expect(pair["right"]["stopSpan"]["line"], line)

    # A single-policy requirement and a two-policy difference answer different questions.
    requests = decode(inputs["verify/requirements.json"])
    samples = decode(inputs["compare/packets.json"])
    verdicts = ("DROP", "ACCEPT", "DROP", "ACCEPT")
    expect(requests, [p | {"expect": v} for p, v in zip(samples, verdicts, strict=True)])
    expected = [dict(index=i, expect=req["expect"], actual=req["expect"], maxSteps=10000,
                     status="satisfied", trace=pair["right"])
                for i, (req, pair) in enumerate(zip(requests, report["packets"], strict=True))]
    for cmd in commands:
        args = ["verify", "after.v4", "-", "--fail-on", "error"]
        packets = run(cmd, args, inputs["verify/requirements.json"], 0, cwd=folder)
        expect(packets["summary"], dict(satisfied=4, violated=0, undecided=0))
        expect(packets["checks"], expected, "M9 packet checks")
        ranges = run(cmd, [*args, "--mode", "ranges"], inputs["verify/ranges.json"], 4, cwd=folder)
        for result in (packets, ranges):
            expect((result["sourceUri"], result["family"], result["tableIndex"],
                    result["parseDiagnostics"], result["diagnostics"]), ("after.v4", "ipv4", 0, [], []))
        # None of the 16 M9 combinations includes .10:22. Verify the whole cover
        # and replay each requirement, including the two that still pass.
        probes = check_regions(ranges, decode(inputs["verify/ranges.json"]),
                               lambda *_: ("defaultPolicy", "DROP", 3))
        expect([r["status"] for r in ranges["checks"]], ["VIOLATED", "PROVEN", "PROVEN"])
        expect(ranges["checks"][0]["counterexample"], 0)
        expect(ranges["checks"][0]["regions"][0]["src"], ["192.0.2.0", "192.0.2.3"])
        for probe in probes:
            replay(cmd, inputs["range-demo/candidate.v4"], "ipv4", *probe)


def export_examples(root, inputs, destination):
    (root / "verify").mkdir()
    for name in ("verify/requirements.json", "verify/ranges.json"):
        (root / name).write_bytes(inputs[name])
    for source, target in ((DEMO / "portable.md", "README.md"), (ROOT / "LICENSE", "LICENSE")):
        (root / target).write_bytes(source.read_bytes().replace(b"\r\n", b"\n"))
    # Include every checked input under its portable name, even when several
    # cases share one rule file in the source tree.
    paths = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    hashes = {name: sha256((root / name).read_bytes()).hexdigest() for name in paths}
    missing = {name for name, data in inputs.items() if sha256(data).hexdigest() not in hashes.values()}
    if missing:
        raise ValueError(f"missing demo inputs: {sorted(missing)}")
    sums = "".join(f"{digest}  {path}\n" for path, digest in hashes.items())
    (root / "SHA256SUMS.txt").write_bytes(sums.encode())
    shutil.copytree(root, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, help="copy the checked input and report files to a new directory")
    args = parser.parse_args()
    if args.export and args.export.exists():
        parser.error("--export requires a new directory")
    manifest = (DEMO / "expected.json").read_bytes()
    reference = decode(manifest)
    check_reference(reference)
    inputs = read_inputs(reference["inputSHA256LF"])
    commands = [build(SimpleNamespace(target=t, release=True)) for t in ("native", "wasm")]
    with tempfile.TemporaryDirectory(prefix="fwcheck-demo-") as tmp:
        root = Path(tmp)
        # Validate the staged files themselves. Reopening the original files
        # after validation could export a different version of the report.
        (root / "expected.json").write_bytes(manifest)
        for name in M18_FIXTURES:
            case = reference["cases"][name]
            folder = root / name
            folder.mkdir()
            suffix = ".v6" if case["family"] == "ipv6" else ".v4"
            for key, target in (("left", "before" + suffix), ("right", "after" + suffix), ("query", "query.json")):
                (folder / target).write_bytes(inputs[case[key]])
            if name == "ssh":
                (folder / "packets.json").write_bytes(inputs["compare/packets.json"])
                shutil.copyfile(DEMO / "reports/sampled.json", folder / "sampled.json")
                check_ssh(commands, folder, inputs, reference["sampled"])
            shutil.copyfile(DEMO / "reports" / (name + ".json"), folder / "report.json")
            for mode in reference["partitions"]:
                check_range(commands, folder, name, case, mode)

        # Also test a *decided* change too large for uint64, without enumerating the /63.
        for mode in reference["partitions"]:
            report = invoke(commands, ["examples/dual-stack.v6", "examples/compare/ssh-limited.v6",
                                       "examples/compare/ssh-ipv6.json", "--partition", mode], 4, family="ipv6")
            expect(count_changes(report)[0], dict(gained="0", lost=str(2**64),
                                                  sameVerdict=str(422 * 2**65 - 2**64), unknown="0"))
        if args.export:
            export_examples(root, inputs, args.export)
    print("PASS Native/Wasm: 5 M18 range reports x 2 partitions, 4 SSH samples, M9 requirements, IPv6 counts")


if __name__ == "__main__":
    main()
