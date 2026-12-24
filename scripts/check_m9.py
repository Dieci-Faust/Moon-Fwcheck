"""Run the M9 gate in a disposable receiving repo and compare its evidence with the CLI."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from check_m8b import decode_report, replay, run
from check_m8b_ranges import check_regions, expect
from cli_runner import ROOT, build


GATE = "examples/github-actions/run_gate.py"
POLICY = "examples/compare/after.v4"
INPUTS = {"packets": "examples/verify/requirements.json", "ranges": "examples/verify/ranges.json"}
STATES = ("passed", "static-threshold", "parse-error", "undecided", "violation")
FINDINGS = {"warning": ["FW002"], "undefined": ["FW005"], "parse": ["FW008", "PARSE002"],
            "fw007": ["FW007"], "strict": ["FW007"]}


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-c", "user.name=M9 Test", "-c", "user.email=m9@example.invalid",
         "-c", "commit.gpgSign=false", "-c", "core.autocrlf=false", "-c", "core.hooksPath=.no-hooks",
         *args], cwd=repo, timeout=30,
    ).decode().strip()


def commit(repo, label):
    git(repo, "add", "examples")
    git(repo, "commit", "-qm", label)
    return git(repo, "rev-parse", "HEAD")


def candidates(repo):
    good = (repo / POLICY).read_bytes()
    admin = b"192.0.2.0/24"
    ranges = (repo / INPUTS["ranges"]).read_bytes()
    cases = [
        ("warning", good.replace(b"COMMIT", good.splitlines()[5] + b"\nCOMMIT"), (0, 0)),
        ("fw007", good.replace(b"COMMIT", b"-A INPUT -p tcp --dport 5432 -j ACCEPT\nCOMMIT"), (0, 0)),
        ("undefined", good.replace(b"COMMIT", b"-A INPUT -p udp -j UNDEFINED\nCOMMIT"), (1, 1)),
        ("parse", good.rstrip() + b"\n*nat\n:OUTPUT DROP\n", (2, 2)),
        ("unknown", good.replace(admin, admin + b" -i eth0"), (3, 3)),
        ("original", (ROOT / "examples/ai-order.v4").read_bytes(), (4, 4)),
        ("narrow", good.replace(admin, b"192.0.2.10/32"), (0, 4)),
        ("repaired", good, (0, 0)),
    ]
    git(repo, "switch", "-qc", "candidate")
    commits = []
    for label, rules, codes in cases:
        (repo / POLICY).write_bytes(rules)
        # The narrow candidate would pass if its own weakened requirements were used.
        wanted = ranges.replace(b'"ACCEPT"', b'"DROP"', 1) if label == "narrow" else ranges
        (repo / INPUTS["ranges"]).write_bytes(wanted)
        commits.append((label, commit(repo, label), rules, codes))
    git(repo, "switch", "-q", "main")
    return commits


def check(repo, command, tool, trusted, label, candidate, rules, codes, threshold="error"):
    work = repo.parent
    out = work / label
    proc = subprocess.run([sys.executable, "-I", repo / GATE, candidate, "--tool", ROOT, "--out", out,
                           "--fail-on", threshold, "--expected-wasm", tool["wasmSha256"]],
                          cwd=work, capture_output=True, timeout=300)
    expect(proc.returncode, int(any(codes)), f"{label} {proc.stdout!r} {proc.stderr!r}")
    manifest = json.loads((out / "gate.json").read_bytes())
    expect((manifest["overallState"], manifest["exit"], manifest["failOn"]),
           ("blocked" if any(codes) else "passed", proc.returncode, threshold), label)
    expect((manifest["trustedCommit"], manifest["candidateCommit"], manifest["candidatePath"]),
           (trusted, candidate, POLICY), label)
    expect(manifest["policySha256"], sha256(rules).hexdigest(), label)
    expect({key: manifest[key] for key in tool}, tool, label)
    (work / "candidate.v4").write_bytes(rules)
    for (mode, path), code in zip(INPUTS.items(), codes, strict=True):
        requests = (repo / path).read_bytes()
        batch = manifest["batches"][mode]
        expect((batch["exit"], batch["state"], batch["requirementsSha256"]),
               (code, "input-error" if requests == b"[]" else STATES[code], sha256(requests).hexdigest()),
               f"{label}.{mode}")
        args = ["verify", "candidate.v4", "-", "--mode", mode, "--fail-on", threshold]
        stderr = (out / f"{mode}.stderr").read_bytes()
        report = out / f"{mode}.json"
        if requests == b"[]":
            expect(stderr, run(command, args, requests, 2, cwd=work, error=True))
            expect((report.exists(), (out / f"{mode}.stdout").read_bytes()), (False, b""))
            expect("reportSha256" in batch, False)
            continue
        expect(stderr, b"")
        actual = decode_report(report.read_bytes())
        expect((batch["reportSha256"], batch["tableIndex"]),
               (sha256(report.read_bytes()).hexdigest(), actual["tableIndex"]))
        expect(actual, run(command, args, requests, code, cwd=work), f"{label}.{mode}")
        if label in FINDINGS:
            expect([d["code"] for d in actual["diagnostics"] + actual["parseDiagnostics"]], FINDINGS[label])
        if label == "narrow" and mode == "ranges":
            weak = git(repo, "show", f"{candidate}:{path}").encode()
            expect(run(command, args, weak, 0, cwd=work)["summary"]["proven"], 3)
            # None of the 16 combinations includes the sole allowed SSH source.
            probes = check_regions(actual, json.loads(requests), lambda *_: ("defaultPolicy", "DROP", 3))
            expect(actual["checks"][0]["counterexample"], 0)
            for probe in probes:
                replay(command, rules, "ipv4", *probe)
    print(f"PASS {label}: packets={codes[0]} ranges={codes[1]} gate={proc.returncode}")


def mutations(report, mode):
    checks = report["checks"]
    if mode == "packets":
        # Both give ACCEPT, so the summary and verdict checks alone cannot detect the swap.
        checks[1]["trace"], checks[3]["trace"] = checks[3]["trace"], checks[1]["trace"]
        yield "swapped traces", report
    else:
        # The two identical halves have the right total volume but leave a gap.
        regions = checks[0]["regions"]
        regions[0]["src"][1] = "192.0.2.1"
        yield "truncated source", report
        regions.append(deepcopy(regions[0]))
        yield "overlap with equal volume", report


def reject_damaged_reports(repo):
    validate = runpy.run_path(str(repo / GATE))["check_report"]
    rejected = 0
    for mode, code, field in [("packets", 0, "trace"), ("ranges", 0, "regions"), ("ranges", 4, "counterexample")]:
        label = "narrow" if code else "repaired"
        raw = (repo.parent / label / (mode + ".json")).read_bytes()
        wanted = (repo / INPUTS[mode]).read_bytes()
        validate(raw, mode, wanted, code)
        report = decode_report(raw)
        damaged = deepcopy(report)
        del damaged["checks"][0][field]
        cases = [(field, json.dumps(damaged).encode(), code), ("concatenated", raw + raw, code), ("exit", raw, 1)]
        if code == 0:
            for name, doc in mutations(deepcopy(report), mode):
                cases.append((name, json.dumps(doc).encode(), code))
            edits = [("tableIndex", False), ("checks.0.maxSteps", 1)]
            if mode == "packets":
                edits += [("checks.0.trace." + key, value) for key, value in [
                    ("packet.destinationPort", 443), ("packet.sourcePort", float("nan")),
                    ("entryChain", "FORWARD"), ("steps", [{}]), ("stopSpan", None), ("stopChain", ""),
                ]]
            else:
                edits += [("checks.0.context.proto", "udp"), ("checks.0.regions.0.dst", None),
                          ("checks.0.regions.0.src", ["192.0.2.0", "192.0.2.4"]),
                          ("checks.0.regions.0.trace.packet.sourceIp", "192.0.2.1"),
                          ("checks.0.regions.0.trace.stopSpan.line", float("inf"))]
            for path, value in edits:
                damaged = deepcopy(report)
                obj = damaged
                *parents, key = path.split(".")
                for part in parents:
                    obj = obj[int(part) if part.isdigit() else part]
                obj[key] = value
                cases.append((path, json.dumps(damaged).encode(), code))
        for name, data, status in cases:
            try:
                validate(data, mode, wanted, status)
            except (ValueError, KeyError, TypeError):
                rejected += 1
                continue
            raise ValueError(f"gate accepted damaged evidence: {mode} {name} exit={status}")
    print(f"PASS gate rejected {rejected} damaged reports or incorrect exit codes")


def reject_bad_builds(repo, candidate):
    entry = runpy.run_path(str(repo / GATE))["main"]
    output = entry.__globals__["output"]

    def malformed(cwd, *cmd):
        if cmd[:2] == ("moon", "build"):
            return b'{"$message_type":"artifact","package":"test/cmd/main"}'
        return output(cwd, *cmd)

    for label, runner, reason in [("artifact", malformed, "incomplete build artifact"),
                                  ("digest", output, "Wasm digest differs")]:
        out = repo.parent / label
        args = [GATE, candidate, "--tool", str(ROOT), "--out", str(out), "--expected-wasm", "0" * 64]
        with patch.object(sys, "argv", args), patch.dict(entry.__globals__, output=runner):
            expect(entry(), 1)
        m = json.loads((out / "gate.json").read_bytes())
        expect((m["overallState"], m["exit"], m["batches"], reason in m["reason"]),
               ("incomplete", 1, {}, True), label)
    print("PASS incomplete build metadata and wrong Wasm digest stop both batches")


def main():
    command = build(SimpleNamespace(target="wasm", release=True))
    tool = dict(toolCommit=git(ROOT, "rev-parse", "HEAD"),
                wasmSha256=sha256(Path(command[1]).read_bytes()).hexdigest(),
                toolchain=subprocess.check_output(["moon", "version", "--all"], cwd=ROOT).decode().splitlines())
    with tempfile.TemporaryDirectory(prefix="fwcheck-m9-") as folder:
        repo = Path(folder) / "trusted"
        repo.mkdir()
        git(repo, "init", "-q", "--initial-branch=main", "--object-format=sha1")
        for path in (GATE, POLICY, *INPUTS.values()):
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, repo / path)
        trusted = commit(repo, "reviewed requirements")
        cases = candidates(repo)
        for case in cases:
            check(repo, command, tool, trusted, *case)
            if case[0] == "fw007":
                check(repo, command, tool, trusted, "strict", case[1], case[2], (1, 1), "warning")
        reject_damaged_reports(repo)
        reject_bad_builds(repo, cases[-1][1])
        # A rejected packet list produces stderr only. The range batch must still run.
        (repo / INPUTS["packets"]).write_bytes(b"[]")
        invalid = commit(repo, "empty packet list")
        _, repaired, rules, _ = cases[-1]
        check(repo, command, tool, invalid, "empty", repaired, rules, (2, 0))


if __name__ == "__main__":
    main()
