"""Compare the browser's MoonBit JS bridge with the Wasm CLI, entirely offline."""

import json
import subprocess
import sys
import tempfile
from difflib import unified_diff
from itertools import product
from pathlib import Path
from types import SimpleNamespace

from build_web import build_bridge, range_examples
from check_m12 import check_evidence, check_trace as check_flat, expect_path, span, step
from check_range_demo import count_changes
from check_m8a import batch_cases, check_batch
from check_m8b import run
from check_m8b_ranges import check_regions, domain, expect, members
from cli_runner import ROOT, build
from tokenization_cases import check_trace, eol_name, fixture, render


# Load the generated ESM bytes independently of Node's .js defaults.
NODE = """
import { readFileSync } from 'node:fs';
const module = readFileSync(process.argv[1]).toString('base64');
try {
    const { run } = await import('data:text/javascript;base64,' + module);
    const requests = JSON.parse(readFileSync(0, 'utf8'));
    console.log(JSON.stringify(requests.map(request => JSON.parse(run(JSON.stringify(request))))));
} catch (error) {
    // A stack trace would print the base64-encoded module with each frame.
    console.error(error.message);
    process.exitCode = 1;
}
"""

BROKEN = """*filter
:INPUT DROP [0:0]
-A INPUT -m comment --comment "月🌙" -s 010.0.0.1 -j ACCEPT
-A INPUT -p tcp --dport 65536 -j ACCEPT
-A INPUT -j
-A INPUT -m comment --comment "bad
-A MISSING -j RETURN
"""

TOPOLOGY = """*filter
:INPUT DROP [0:0]
:A - [0:0]
:B - [0:0]
:ORPHAN - [0:0]
-A INPUT -p tcp --dport 1000:1010 -j ACCEPT
-A INPUT -p tcp --dport 1010:1020 -j DROP
-A INPUT -p tcp --dport 3306 -j ACCEPT
-A INPUT -p tcp -j MISSING
-A INPUT -j A
-A A -g B
-A B -j A
COMMIT
"""


def cases():
    def sample(name, folder="examples"):
        # Preserve lone CR for both readers and retain the final newline.
        return (ROOT / folder / name).read_bytes().decode("utf-8")

    def packet(dport, **extra):
        return dict(src="203.0.113.9", dst="198.51.100.20", proto="tcp",
                    sport=42000, dport=dport, table="filter", chain="INPUT") | extra

    yield "ai-order", sample("ai-order.v4"), packet(6379), 0
    yield "dual-stack v4", sample("dual-stack.v4"), packet(22), 0
    yield "dual-stack v6", sample("dual-stack.v6"), packet(
        22, src="2001:db8:1::9", dst="2001:db8::20"), 0
    for port in (22, 443):
        yield f"ufw {port}", sample("ufw.v4"), packet(port, inIface="eth0"), 0
    yield "docker deny", sample("docker-bridges.v4"), packet(
        5432, chain="FORWARD", inIface="br-app", outIface="br-db"), 0
    yield "docker unknown", sample("docker-bridges.v4"), packet(
        8080, chain="FORWARD", inIface="eth0", outIface="br-app"), 3
    for name, port, status in (("ssh-shadow", 22, 0), ("leading-zero", 22, 2),
                               ("chain-loop", 22, 3), ("mysql", 3306, 0)):
        yield name, sample(name + ".v4", "web/samples"), packet(port, inIface="eth0"), status
    yield "parse recovery", BROKEN, packet(22), 2
    yield "cycle", TOPOLOGY, packet(0, proto="udp", sport=65535), 3
    yield "static only", TOPOLOGY, None, 0


def protocol_cases():
    # Keep these new inputs separate from cases(), also used against v0.1.0.
    ipv4 = dict(src="203.0.113.9", dst="198.51.100.20", proto="esp")
    yield "ESP alias", ":INPUT DROP\n-A INPUT -p 50 -j ACCEPT", ipv4, 0
    yield "ESP extension", ":INPUT DROP\n-A INPUT -p esp -m esp --espspi 250 -j ACCEPT", ipv4, 3
    mapped = dict(src="::ffff:192.0.2.1", dst="2001:db8::1", proto="47")
    yield "mapped GRE", ":INPUT DROP\n-A INPUT -s ::ffff:192.0.2.0/120 -p gre -j ACCEPT", mapped, 0


def tokenization_cases():
    table = fixture()
    packet = dict(table["packet"], table="filter", chain="INPUT")
    for ending in table["lineEndings"]:
        for case in table["cases"]:
            request = dict(family="ipv4", rules=render(table, case, ending), packet=packet)
            yield f"tokenization {case['name']} {eol_name(ending)}", request, 0, case


def reference(command, request, status):
    packet = request.get("packet")
    args = ["trace" if packet else "analyze", "-", "--family", request["family"],
            "--format", request["format"]]
    for key, value in (packet or {}).items():
        flag = {"inIface": "in-iface", "outIface": "out-iface"}.get(key, key)
        args.extend(["--" + flag, str(value)])
    result = subprocess.run(command + args, cwd=ROOT, input=request["rules"].encode(),
                            capture_output=True, timeout=30)
    if result.returncode != status or result.stderr:
        raise ValueError(f"CLI {args} expected exit {status}, got {result.returncode}: "
                         f"{result.stderr[:500]!r}")
    return json.loads(result.stdout)


def normalize(obj):
    # The CLI reads stdin, the browser reads the editor. Keep all spans and code flows.
    if isinstance(obj, list):
        return [normalize(item) for item in obj]
    if isinstance(obj, dict):
        return {k: "<input>" if k in ("uri", "sourceUri") and isinstance(v, str) and v else normalize(v)
                for k, v in obj.items()}
    return obj


def compare(name, expected, actual):
    def lines(value):
        return json.dumps(value, sort_keys=True, indent=2).splitlines(keepends=True)

    before, after = lines(expected), lines(actual)
    if before != after:
        diff = unified_diff(before, after, "Wasm", "JS")
        raise ValueError(f"{name}\n{''.join(diff)[:3000]}")


def range_cases():
    inputs = range_examples()
    ssh = inputs["ssh"]
    yield "sampled", dict(operation="compare", family="ipv4", packets=ssh["packets"],
                          left=dict(rules=ssh["left"], sourceUri="before.v4"),
                          right=dict(rules=ssh["right"], sourceUri="after.v4")), 0
    yield "ssh", dict(operation="range", left=ssh["left"], right=ssh["right"], query=ssh["query"]), 4
    ports = inputs["ports"]
    for n, query in ports["queries"].items():
        yield f"ports-{n}", dict(operation="range", left=ports["left"], right=ports["right"],
                                  query=query), 3 if n == "12" else 4


def service_path(cell, index, side, packet):
    # RETURN resumes the caller after a jump, but reaches INPUT's policy after a goto.
    jump = side == "left"
    steps = [step("INPUT", 4, "jump" if jump else "goto", target="SVC"), step("SVC", 6, "return")]
    if jump:
        steps.append(step("INPUT", 5, "accept"))
        outcome = dict(kind="ruleVerdict", verdict="ACCEPT", message="ACCEPT")
    else:
        outcome = dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP")
    return expect_path(cell, index, side, packet, steps, "INPUT", 5 if jump else 2, outcome)


def custom_range_cases():
    query = dict(src="203.0.113.64/29", dst="198.51.100.76", sport=65000, dport=[8440, 8443], proto="tcp")
    left = ("*filter\n:INPUT DROP\n"
            "-A INPUT -s 203.0.113.64/30 -p tcp --dport 8440:8442 -j ACCEPT\nCOMMIT\n")
    right = left.replace(".64/30", ".68/30")

    def case(name, status, cells, before=left, after=right, trace=check_flat, **changes):
        request = dict(operation="range", left=before, right=after, query=json.dumps(query | changes))
        return name, request, status, cells, trace

    def stopped(kind, size, side=None, line=None):
        return dict(kind=kind, side=side, span=span(line) if line else None), size

    # Each /30 changes three ports and keeps the last. The first cell costs
    # one left hit, one right miss and the right default. Partial work is charged.
    yield case("moved allowance", 4, [("lost", 12), ("same", 4), ("gained", 12), ("same", 4)])
    pending = [stopped("stepBudget", n, "left") for n in (4, 12, 4)]
    yield case("right interrupted", 3, [stopped("stepBudget", 12, "right", 2), *pending], maxTotalSteps=2)
    yield case("known loss then interrupted", 4,
               [("lost", 12), stopped("stepBudget", 4, "left", 2), *pending[1:]], maxTotalSteps=4)
    limited = [stopped("stepLimit", n, "left", 2) for n in (4, 12, 4)]
    yield case("per-packet limit", 3, [stopped("stepLimit", 12, "right", 2), *limited], maxSteps=1)
    yield case("two unassigned tails", 4,
               [("lost", 12), stopped("regionLimit", 4), stopped("regionLimit", 16)], maxRegions=1)
    yield case("missing state", 3, [stopped("unsupported", 32)],
               after=right.replace("-j ACCEPT", "-m conntrack --ctstate NEW -j ACCEPT"))
    yield case("maximum domain", 0, [("same", 4096)], src="203.0.113.0/24", dport=[65520, 65535])
    service = "*filter\n:INPUT DROP\n:SVC -\n-A INPUT -j SVC\n-A INPUT -j ACCEPT\n-A SVC -j RETURN\nCOMMIT\n"
    yield case("service return", 4, [("lost", 1)], before=service, after=service.replace("-j SVC", "-g SVC"),
               trace=service_path, src="203.0.113.99", dport=8441)


GOALS = ("ACCEPT", "DROP", "PRESERVE")


def review_cases():
    query = dict(src="198.51.100.40/29", dst="192.0.2.8", sport=42000, dport=[8443, 8443], proto="tcp")
    before = ("*filter\n:INPUT DROP [0:0]\n"
              "-A INPUT -s 198.51.100.40/29 -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n")
    after = before.replace(".40/29", ".44/30")
    # The first four sources cost 1 + 2 steps, the last four cost 1 + 1.
    # Also test two identical policies and a gain *after* an unchanged cell.
    for name, left, right, steps, status in [
        ("8443 one step", before, after, 1, 3),
        ("8443 three steps", before, after, 3, 4),
        ("8443 five steps", before, after, 5, 4),
        ("8443 unchanged", after, after, 6, 0),
        ("8443 later gain", before.replace(".40/29", ".40/30"), before, 5, 4),
    ]:
        raw = json.dumps(query | dict(maxTotalSteps=steps))
        yield name, dict(operation="range", left=left, right=right, query=raw), status, None, check_flat


# Pin the independent oracle's coverage. An unsupported new case must never
# silently replace a checked one. The service case uses goto outside M25.
M25_CASES = {
    # steps, gained, lost, same, unknown
    "moved allowance": (14, 12, 12, 8, 0),
    "right interrupted": (2, 0, 0, 0, 32),
    "known loss then interrupted": (4, 0, 12, 0, 20),
    "per-packet limit": (5, 0, 0, 0, 32),
    "two unassigned tails": (3, 0, 12, 0, 20),
    "missing state": (0, 0, 0, 0, 32),
    "maximum domain": (4, 0, 0, 4096, 0),
    "8443 one step": (1, 0, 0, 0, 8),
    "8443 three steps": (3, 0, 4, 0, 4),
    "8443 five steps": (5, 0, 4, 4, 0),
    "8443 unchanged": (6, 0, 0, 8, 0),
    "8443 later gain": (5, 4, 0, 4, 0),
}


def check_independent(root, name, raw):
    (root / "report.json").write_bytes(raw)
    proc = subprocess.run([sys.executable, "-IB", ROOT / "scripts/check_m25.py",
                           "before.v4", "after.v4", "query.json", "report.json"],
                          cwd=root, capture_output=True, timeout=30)
    if proc.returncode or proc.stderr:
        raise ValueError(f"{name}: M25 exit {proc.returncode}, {proc.stderr[:300]!r}")
    summary, report = json.loads(proc.stdout), json.loads(raw)
    steps, gained, lost, same, unknown = M25_CASES[name]
    expected = dict(verdict=report["verdict"], firstDifference=report["firstDifference"],
                    regionsUsed=report["budget"]["regionsUsed"], stepsUsed=steps,
                    counts=dict(gained=gained, lost=lost, sameVerdict=same, unknown=unknown))
    if name == "missing state":
        expected["unsupported"] = "state"
    # The first witness has a separate schema from the full CLI evidence.
    summary.pop("first")
    if json.dumps(expected, sort_keys=True) != json.dumps(summary, sort_keys=True):
        raise ValueError(f"{name}: M25 expected {expected!r}, got {summary!r}")


def check_range(command, name, request, status, result, cells=None, trace=check_flat):
    batch = request["operation"] == "compare"
    with tempfile.TemporaryDirectory(prefix="fw-web-") as directory:
        root = Path(directory)
        for side, dest in (("left", "before.v4"), ("right", "after.v4")):
            rules = request[side]["rules"] if batch else request[side]
            (root / dest).write_bytes(rules.encode())
        (root / "query.json").write_bytes(request["packets" if batch else "query"].encode())
        proc = subprocess.run([*command, "compare" if batch else "compare-range",
                               "before.v4", "after.v4", "query.json"],
                              cwd=root, capture_output=True, timeout=30)
        if name in M25_CASES:
            check_independent(root, name, proc.stdout)
    if proc.returncode != status or proc.stderr or "error" in result:
        raise ValueError(f"{name}: Wasm exit {proc.returncode}, {proc.stderr[:180]!r}, JS {result.get('error')}")
    expected = json.loads(proc.stdout)
    compare(name, expected, result["report"])
    if not batch:
        expect((set(result), result["tables"]), ({"tables", "regions", "report"}, []), name)
        check_evidence(expected, json.loads(request["query"]), status,
                       uris=("before.v4", "after.v4"), trace_check=trace)
        observed = []
        for cell, entry in zip(expected["cells"], result["regions"], strict=True):
            counts, _ = count_changes({"model": expected["model"], "cells": [cell]})
            (kind, size), = [(k, int(n)) for k, n in counts.items() if int(n)]
            kind = "same" if kind == "sameVerdict" else kind
            compare(name, dict(kind=kind, size=size), entry)
            observed.append((cell["reason"] or kind, size))
        if cells is not None:
            compare(name, cells, observed)


def check_reviews(command, name, request, plain, responses):
    # Expand the M25-verified cover into packets, ignoring both sides of a
    # stopped pair. Neither the bridge's weights nor its review are inputs.
    query = json.loads(request["query"])
    axes = domain(query)
    cells = plain["report"]["cells"]
    known = {}
    for i, cell in enumerate(cells):
        if cell["reason"] is None:
            for point in members(cell["region"], query, axes):
                known[point] = i
    unknown = sum(point not in known for point in product(*axes))
    expect(unknown, M25_CASES[name][-1], name)

    def assess(side, goal):
        bad = []
        for i in known.values():
            cell = cells[i]
            wanted = cell["left"]["outcome"]["verdict"] if goal == "PRESERVE" else goal
            if cell[side]["outcome"]["verdict"] != wanted:
                bad.append(i)
        return dict(status="VIOLATED" if bad else "UNKNOWN" if unknown else "MET",
                    violations=len(bad), first=min(bad, default=None))

    for goal, result in zip(GOALS, responses, strict=True):
        review = dict(expect=goal, unknown=unknown, right=assess("right", goal),
                      left=None if goal == "PRESERVE" else assess("left", goal))
        # Enforce the old response verbatim, including the one shared budget.
        expect(result, plain | dict(review=review), f"{name} {goal}")
        if not unknown and goal != "PRESERVE":
            check_verify(command, name, request, query, cells, known, review)


def check_verify(command, name, request, query, cells, known, review):
    # Single-policy verify has no shared pair budget and can choose different
    # cut points. Match every packet's action and stop line, not cell indices.
    requirement = {k: v for k, v in query.items() if k not in ("maxTotalSteps", "maxRegions")}
    requirement["expect"] = review["expect"]
    with tempfile.TemporaryDirectory(prefix="fw-web-verify-") as directory:
        for side in ("left", "right"):
            def outcome(*point, side=side):
                trace = cells[known[point]][side]
                return trace["outcome"]["kind"], trace["outcome"]["verdict"], trace["stopSpan"]["line"]

            file = side + ".v4"
            (Path(directory) / file).write_bytes(request[side].encode())
            met = review[side]["status"] == "MET"
            report = run(command, ["verify", file, "-", "--mode", "ranges"],
                         json.dumps([requirement]).encode(), 0 if met else 4, cwd=directory)
            check_regions(report, [requirement], outcome)
            check, = report["checks"]
            expect(check["status"], "PROVEN" if met else "VIOLATED", f"{name} {side}")


def main():
    command = build(SimpleNamespace(target="wasm", release=True))
    bridge = build_bridge()
    tests = []
    for label, rules, packet, status in (*cases(), *protocol_cases()):
        family = "ipv6" if packet and ":" in packet["src"] else "ipv4"
        for fmt in ("json", "sarif"):
            request = dict(rules=rules, family=family, format=fmt)
            if packet:
                request["packet"] = packet
            tests.append((f"{label} {fmt}", request, status))

    token_expected = {}
    token_count = 0
    for label, request, status, case in tokenization_cases():
        for fmt in ("json", "sarif"):
            full_label = f"{label} {fmt}"
            tests.append((full_label, request | dict(format=fmt), status))
            if fmt == "json":
                token_expected[full_label] = case
        token_count += 1

    batches = list(batch_cases())
    requests = [request for _, request, _ in tests]
    requests.extend(request | dict(format=fmt) for _, request, _, _ in batches for fmt in ("json", "sarif"))
    ranges = list(range_cases())
    requests.extend(request for _, request, _ in ranges)
    custom = [*custom_range_cases(), *review_cases()]
    for name, request, *_ in custom:
        requests.append(request)
        if name in M25_CASES:
            requests.extend(request | dict(expect=goal) for goal in GOALS)
    output = subprocess.check_output(
        ["node", "--input-type=module", "-e", NODE, str(bridge)],
        cwd=ROOT, input=json.dumps(requests).encode(), timeout=60)
    seen = set()
    responses = json.loads(output)
    if len(responses) != len(requests):
        raise ValueError("JS bridge returned an unexpected number of reports")
    for (label, request, status), response in zip(tests, responses[:len(tests)], strict=True):
        if "error" in response:
            raise ValueError(f"{label}: {response['error']}")
        report = response["report"]
        expected = reference(command, request, status)
        compare(label, normalize(expected), normalize(report))
        if label in token_expected:
            trace, = report["traces"]
            check_trace(trace, token_expected[label])
        if request["format"] == "json":
            seen.update(d["code"] for d in report["parseDiagnostics"] + report["diagnostics"])
    required = {f"PARSE{i:03}" for i in range(1, 7)} | {f"FW{i:03}" for i in range(1, 9)}
    if required - seen:
        raise ValueError(f"Missing diagnostic coverage: {sorted(required - seen)}")
    print(f"PASS tokenization bridge: {token_count} LF/CRLF cases")
    print(f"PASS JS bridge vs Wasm CLI: {len(tests)} reports, {len(seen)} diagnostic codes")
    # Validate the Wasm reference independently before comparing the JS reports.
    # These inputs have identical logical filenames, so preserve every URI.
    comparisons = iter(responses[len(tests):])
    for label, request, status, token in batches:
        expected = check_batch(command, label, request, status, token)
        for fmt, report in zip(("json", "sarif"), expected, strict=True):
            response = next(comparisons)
            if "error" in response:
                raise ValueError(f"{label} {fmt}: {response['error']}")
            compare(f"{label} {fmt}", report, response["report"])
    print(f"PASS JS bridge vs Wasm CLI: {2 * len(batches)} comparison reports with source URIs")
    for label, request, status in ranges:
        check_range(command, label, request, status, next(comparisons))
    print(f"PASS range demo: {len(ranges)} JS vs Wasm reports and per-region counts")
    if sorted(case[0] for case in custom) != sorted([*M25_CASES, "service return"]):
        raise ValueError("review independent coverage for changed web cases")
    for label, request, status, cells, trace in custom:
        plain = next(comparisons)
        check_range(command, label, request, status, plain, cells, trace)
        if label in M25_CASES:
            check_reviews(command, label, request, plain, [next(comparisons) for _ in GOALS])
    print(f"PASS custom ranges: {len(custom)} JS vs Wasm reports, cell weights, paths and stop reasons")
    print(f"PASS M25 independent replay: {len(M25_CASES)} custom reports (excludes goto)")
    print(f"PASS range reviews: {len(M25_CASES) * len(GOALS)} JS responses, complete actions vs Wasm verify")


if __name__ == "__main__":
    main()
