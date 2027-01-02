"""Compare the browser's MoonBit JS bridge with the Wasm CLI, entirely offline."""

import json
import subprocess
import tempfile
from difflib import unified_diff
from pathlib import Path
from types import SimpleNamespace

from build_web import build_bridge, range_examples
from check_range_demo import count_changes
from check_m8a import batch_cases, check_batch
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


def check_range(command, name, request, status, result):
    batch = name == "sampled"
    with tempfile.TemporaryDirectory(prefix="fw-web-") as directory:
        root = Path(directory)
        for side, dest in (("left", "before.v4"), ("right", "after.v4")):
            rules = request[side]["rules"] if batch else request[side]
            (root / dest).write_bytes(rules.encode())
        (root / "query.json").write_bytes(request["packets" if batch else "query"].encode())
        proc = subprocess.run([*command, "compare" if batch else "compare-range",
                               "before.v4", "after.v4", "query.json"],
                              cwd=root, capture_output=True, timeout=30)
    if proc.returncode != status or proc.stderr or "error" in result:
        raise ValueError(f"{name}: Wasm exit {proc.returncode}, {proc.stderr[:180]!r}, JS {result.get('error')}")
    expected = json.loads(proc.stdout)
    compare(name, expected, result["report"])
    if not batch:
        for cell, entry in zip(expected["cells"], result["regions"], strict=True):
            counts, _ = count_changes({"model": expected["model"], "cells": [cell]})
            (kind, size), = [(k, int(n)) for k, n in counts.items() if int(n)]
            compare(name, dict(kind="same" if kind == "sameVerdict" else kind, size=size), entry)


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


if __name__ == "__main__":
    main()
