"""Check compare-range reports, byte-for-byte backend agreement and failed writes."""

import argparse
import json
import os
import signal
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

from check_m8b import REPORT_LIMIT, invalid_constant, replay, unique_object
from check_m8b_ranges import expect
from cli_runner import ROOT, build


LEFT, RIGHT, RANGE = "examples/ai-order.v4", "examples/compare/after.v4", "examples/compare/range.json"
QUERY = dict(src="203.0.113.9/24", dst="198.51.100.20", proto="tcp", sport=42000, dport=[22, 443])
DOMAIN = dict(src=["203.0.113.0", "203.0.113.255"], dst=[QUERY["dst"]] * 2, sport=[42000] * 2, dport=[22, 443])
LIMITS = dict(maxSteps=10000, maxRegions=256, maxTotalSteps=50000)


def invoke(commands, args, code, data=b"", *, cwd=ROOT, error=False):
    first = None
    for command in commands:
        proc = subprocess.run([*command, "compare-range", *args], cwd=cwd, input=data,
                              capture_output=True, timeout=60)
        if proc.returncode != code or bool(proc.stderr) != error or (error and proc.stdout):
            raise ValueError(f"{args}: expected {code}, got {proc.returncode}, "
                             f"stdout={proc.stdout[:200]!r}, stderr={proc.stderr[:300]!r}")
        if first is not None and proc.stdout != first:
            raise ValueError(f"{args}: Native and Wasm stdout differ")
        first = proc.stdout
    if error:
        return proc.stderr
    if (len(first) > REPORT_LIMIT or not first.startswith(b"{") or not first.endswith(b"}\n")
            or b"\r" in first or b"\n" in first[:-1]):
        raise ValueError(f"{args}: expected one compact JSON report with a final LF within 16 MiB")
    return json.loads(first.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)


def check_reports(commands):
    expect(json.loads((ROOT / RANGE).read_bytes()), QUERY)
    full = invoke(commands, [LEFT, RIGHT, RANGE], 4)
    expect(set(full), {"model", "leftUri", "rightUri", "region", "budget", "cells",
                       "verdict", "firstDifference", "diagnostics"})
    expect(full["model"], dict(family="ipv4", proto="tcp", table="filter", chain="INPUT"))
    expect((full["leftUri"], full["rightUri"], full["region"]), (LEFT, RIGHT, DOMAIN))
    expect((full["verdict"], full["firstDifference"], full["diagnostics"]), ("DIFFERENT", 0, []))
    expect(full["budget"], LIMITS | dict(stepsUsed=15, regionsUsed=3))
    expect([c["region"] for c in full["cells"]], [DOMAIN | dict(dport=p) for p in ([22, 22], [23, 442], [443, 443])])
    first = full["cells"][0]
    expect((first["leftSteps"], first["rightSteps"], first["reason"]), (1, 4, None))
    for side, path, verdict, line in [("left", LEFT, "ACCEPT", 6), ("right", RIGHT, "DROP", 3)]:
        trace = first[side]
        expect((trace["outcome"]["verdict"], trace["stopSpan"]["line"]), (verdict, line))
        for command in commands:
            replay(command, (ROOT / path).read_bytes(), "ipv4", QUERY | dict(src=DOMAIN["src"][0], dport=22), trace, 0)

    for side, path, inputs in [("left", LEFT, ["-", RIGHT, RANGE]), ("right", RIGHT, [LEFT, "-", RANGE])]:
        report = invoke(commands, inputs, 4, (ROOT / path).read_bytes())
        expect(report, full | {side + "Uri": "stdin.iptables"})
    padded = (b"\xef\xbb\xbf" + json.dumps(QUERY).encode()).ljust(1024 * 1024)
    expect(invoke(commands, [LEFT, RIGHT, "-", "--format", "json"], 4, padded), full)
    same = invoke(commands, [LEFT, LEFT, RANGE], 0)
    expect((same["verdict"], same["firstDifference"], same["budget"]),
           ("EQUIVALENT", None, LIMITS | dict(stepsUsed=12, regionsUsed=3)))
    expect([c["region"] for c in same["cells"]], [c["region"] for c in full["cells"]])
    for cell, original in zip(same["cells"], full["cells"], strict=True):
        expect((cell["left"], cell["right"], cell["reason"]), (original["left"], original["left"], None))

    # Adding port 21 puts the same witness at index 1, with the two sides reversed.
    other = invoke(commands, [RIGHT, LEFT, "-"], 4, json.dumps(QUERY | dict(dport=[21, 443])).encode())
    expect((other["firstDifference"], other["budget"]["stepsUsed"]), (1, 23))
    expect(other["cells"][1], first | dict(left=first["right"], right=first["left"], leftSteps=4, rightSteps=1))

    # The middle cell is decisive even when neither neighbour has a complete trace.
    mixed = QUERY | dict(maxSteps=2, dport=[6378, 6380])
    for a, b in [(LEFT, RIGHT), (RIGHT, LEFT)]:
        report = invoke(commands, [a, b, "-"], 4, json.dumps(mixed).encode())
        expect((report["verdict"], report["firstDifference"], report["budget"]["stepsUsed"]), ("DIFFERENT", 1, 7))
        before, witness, after = report["cells"]
        expect((before["reason"]["kind"], witness["reason"], after["reason"]["kind"]), ("stepLimit", None, "stepLimit"))
        for command in commands:
            for side, path in [("left", a), ("right", b)]:
                replay(command, (ROOT / path).read_bytes(), "ipv4",
                       mixed | dict(src=DOMAIN["src"][0], dport=6379), witness[side], 0)

    # The initial difference needs the right-side chain default after three skips.
    for change, code, used, assigned, index, reason, side, span in [
        (dict(maxTotalSteps=4), 3, 4, 3, 0, "stepBudget", "right", (3, 6)),
        (dict(maxTotalSteps=5), 4, 5, 3, 1, "stepBudget", "left", None),
        (dict(maxSteps=1), 3, 5, 3, 0, "stepLimit", "right", (7, 2)),
        (dict(maxRegions=1), 4, 5, 1, 1, "regionLimit", None, None),
        (dict(maxRegions=0, maxTotalSteps=0), 3, 0, 0, 0, "regionLimit", None, None),
    ]:
        report = invoke(commands, [LEFT, RIGHT, "-"], code, json.dumps(QUERY | change).encode())
        expect(report["budget"], LIMITS | change | dict(stepsUsed=used, regionsUsed=assigned))
        expect((report["verdict"], report["firstDifference"]), ("DIFFERENT", 0) if code == 4 else ("UNKNOWN", None))
        cell = report["cells"][index]
        pos = dict(line=span[0], column=1, length=span[1]) if span else None
        expect(cell["reason"], dict(kind=reason, side=side, span=pos))
        expect((cell["left"], cell["right"]), (None, None))
        if code == 4:
            expect(report["cells"][0], first)
    print("PASS range evidence, trace replays, stdin, exact budgets and all three verdicts")


def check_default_budget(commands, folder):
    # Each odd port is accepted and each even port reaches the default.
    # The left side takes 24,932 steps. The extra skip on the right is
    # reached by 128 even ports and the final 8 odd ports, giving 50,000.
    prefix = b"*filter\n:INPUT DROP\n"
    skip = b"-A INPUT -p tcp --dport 443 -j ACCEPT\n"
    ports = list(range(1, 256, 2))
    groups = [
        b"-A INPUT -p tcp -m multiport --dports "
        + ",".join(map(str, ports[i:i + 15])).encode() + b" -j ACCEPT\n"
        for i in range(0, len(ports), 15)
    ]
    common = prefix + skip * 90 + b"".join(groups[:-1])
    for name, extra in [("left.v4", b""), ("right.v4", skip)]:
        (folder / name).write_bytes(common + extra + groups[-1] + b"COMMIT\n")
    query = QUERY | dict(src="192.0.2.10", dport=[0, 255])
    for limits, used, reason in [
        ({}, 50000, None),
        (dict(maxTotalSteps=49999), 49999, "stepBudget"),
        (dict(maxRegions=255), 49801, "regionLimit"),
    ]:
        data = json.dumps(query | limits).encode()
        report = invoke(commands, ["left.v4", "right.v4", "-"], 3 if reason else 0, data, cwd=folder)
        expect((report["verdict"], report["firstDifference"]), ("UNKNOWN" if reason else "EQUIVALENT", None))
        budget = LIMITS | limits
        expect(report["budget"], budget | dict(stepsUsed=used, regionsUsed=budget["maxRegions"]))
        cells = report["cells"]
        expect(len(cells), 256)
        for port, cell in enumerate(cells):
            expect(cell["region"]["dport"], [port, port])
            if port == 255 and reason:
                expect((cell["reason"]["kind"], cell["left"], cell["right"]), (reason, None, None))
                if reason == "stepBudget":
                    expect((cell["reason"]["side"], cell["reason"]["span"]["line"]), ("right", 102))
            else:
                expect(cell["reason"], None)
                for side in ("left", "right"):
                    expect(cell[side]["outcome"]["verdict"], "ACCEPT" if port % 2 else "DROP")
    print("PASS 256 regions at 50000 steps, one step short and one region short")


def check_errors(commands, folder):
    good = json.dumps(QUERY).encode()
    unsupported = b"*filter\n:INPUT DROP\n-A INPUT -j REJECT\nCOMMIT\n"
    (folder / "a b").write_bytes(unsupported)
    args = ["a b", "a b", "-"]
    report = invoke(commands, args, 3, good, cwd=folder)
    expect((report["verdict"], report["firstDifference"]), ("UNKNOWN", None))
    expect(report["budget"], LIMITS | dict(stepsUsed=0, regionsUsed=0))
    expect(report["cells"], [dict(region=DOMAIN, leftSteps=0, rightSteps=0, left=None, right=None,
                                  reason=dict(kind="unsupported", side=None, span=None))])
    expect([(d["side"], d["sourceUri"], d["tableIndex"], d["code"]) for d in report["diagnostics"]],
           [(s, "a%20b", 0, "action") for s in ("left", "right")])
    (folder / "bad").write_bytes(b"\xff")
    (folder / "over").write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    for other, extra in [("a b", []), ("over", [("right", "size")])]:
        report = invoke(commands, ["bad", other, "-"], 2, good, cwd=folder)
        expect(set(report), {"diagnostics"})
        expect([(d["side"], d["code"]) for d in report["diagnostics"]], [("left", "encoding"), *extra])
    for data in [b"[]", b'{"sport":1,' + good[1:], good.replace(b"42000", b"42e3"),
                 good.ljust(1024 * 1024 + 1), json.dumps(QUERY | dict(proto="udp")).encode()]:
        invoke(commands, args, 2, data, cwd=folder, error=True)
    invoke(commands, ["-", "-", RANGE], 2, error=True)
    invoke(commands, [LEFT, RIGHT, RANGE, "--format", "text"], 2, error=True)
    invoke(commands, ["missing", "a b", "-"], 2, good, error=True, cwd=folder)
    for command in commands:
        msg = invoke([command], ["missing-left", "missing-right", "-"], 2, b"[]", error=True, cwd=folder)
        expect(b"range object" in msg, True)
    print("PASS input diagnostics, unsupported rules, invalid requests and I/O errors")


def check_output(commands, folder):
    # Both sides repeat the escaped source URI in each diagnostic.
    name = "#" * 150
    (folder / name).write_bytes(b"*filter\n:INPUT DROP\n" + b"-A INPUT -j REJECT\n" * 19000 + b"COMMIT\n")
    for command in commands:
        detail = invoke([command], [name, name, "-"], 2, json.dumps(QUERY).encode(), cwd=folder, error=True)
        expect(b"comparison report too large" in detail, True)
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as sink:
            proc = subprocess.run([*command, "compare-range", LEFT, LEFT, RANGE], stdout=sink,
                                  stderr=subprocess.PIPE, cwd=ROOT, timeout=30)
        if os.name == "posix" and proc.returncode == -signal.SIGPIPE:
            continue
        expect(proc.returncode, 2)
        expect(b"I/O failure" in proc.stderr, True)
    print("PASS report over 16 MiB rejected without stdout, broken pipe fails")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    commands = [build(args)]
    if args.target == "native":
        commands.append(build(SimpleNamespace(target="wasm", release=args.release)))
    check_reports(commands)
    with tempfile.TemporaryDirectory() as folder:
        check_default_budget(commands, Path(folder))
        check_errors(commands, Path(folder))
        check_output(commands, Path(folder))
    print("PASS compare-range", "Native vs Wasm stdout bytes and exit codes" if len(commands) == 2 else "Wasm")


if __name__ == "__main__":
    main()
