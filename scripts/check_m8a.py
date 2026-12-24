"""Check filter comparisons against single-packet traces and a Python oracle."""

import argparse
import json
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from check_examples import expect
from cli_runner import ROOT, build
from tokenization_cases import fixture, render


def path(trace):
    steps = []
    for step in trace["steps"]:
        event = step["event"]
        action = event.get("action", {})
        steps.append((step["chain"], event["kind"], action.get("kind"), action.get("target")))
    return steps, trace["stopChain"], trace["outcome"]["kind"]


def classify(left, right):
    a, b = (t["outcome"].get("verdict") for t in (left, right))
    if a is None or b is None:
        return "undecided"
    if a != b:
        return "verdictChanged"
    return "same" if path(left) == path(right) else "pathChanged"


def first_difference(left, right):
    def positions(trace):
        for step in trace["steps"]:
            yield (step["chain"], step["event"]), dict(kind="step", span=step["span"])
        outcome = {k: v for k, v in trace["outcome"].items() if k != "message"}
        yield (trace["stopChain"], outcome), dict(kind="stop", span=trace["stopSpan"])

    for index, ((a, pos_a), (b, pos_b)) in enumerate(zip(positions(left), positions(right))):
        if a != b or pos_a["kind"] != pos_b["kind"]:
            return dict(index=index, left=pos_a, right=pos_b)
    return None


def batch_cases():
    """Share the exact same source names, indexes and packets with the JS check."""
    examples = ROOT / "examples"
    source = (examples / "ai-order.v4").read_text(encoding="utf-8")
    after = (examples / "compare/after.v4").read_text(encoding="utf-8")
    packets = json.loads((examples / "compare/packets.json").read_bytes())
    expect(after, source.replace("-m multiport --dports 22,443,6379", "--dport 443"))

    def case(label, left, right, probes, status=0, family="ipv4", indices=(None, None)):
        req = dict(operation="compare", family=family, packets=probes)
        for side, rules, index in zip(("left", "right"), (left, right), indices, strict=True):
            req[side] = dict(rules=rules, sourceUri=side + "." + family[-2:])
            if index is not None:
                req[side]["tableIndex"] = index
        return label, req, status

    yield case("A to C", source, after, packets)
    yield case("C to A", after, source, packets)
    yield case("comments and duplicates", source, "# moved\n" + source, packets * 2)
    allow = "*filter\n:INPUT ACCEPT\nCOMMIT\n"
    deny = allow.replace("ACCEPT", "DROP")
    yield case("different default", allow, deny, packets[:1])
    yield case("missing filter and entry", "*nat\n:INPUT ACCEPT\nCOMMIT", "*filter\n:FORWARD DROP\nCOMMIT",
               packets[:1], 3)
    yield case("duplicate and incomplete", allow + deny, "# other\n*filter\n:INPUT DROP", packets[:1], 2,
               indices=(1, 0))
    # The jump itself matches on both sides. Only one side can take the next step.
    jump = "*filter\n:INPUT DROP\n-A INPUT -j A\n"
    missing = jump + "COMMIT\n"
    resolved = jump + ":A -\n-A A -j ACCEPT\nCOMMIT\n"
    yield case("stop then step", missing, resolved, packets[:1], 3)
    yield case("step then stop", resolved, missing, packets[:1], 3)
    docker = (examples / "docker-bridges.v4").read_text(encoding="utf-8")
    forward = packets[0] | dict(chain="FORWARD", inIface="eth0", outIface="br-app", dport=8080)
    yield case("state and interfaces", docker, source, [forward, packets[1]], 3)
    yield case("same unknown", docker, docker, [forward], 3)
    v6 = dict(src="2001:db8::1", dst="2001:db8::2", proto="ipv6-icmp")
    yield case("IPv6 limit", "-A INPUT -j REJECT", "-A INPUT -p udp -j ACCEPT\n-A INPUT -j DROP",
               [v6 | dict(maxSteps=1), v6], 3, "ipv6")


def run_batch(command, req, status):
    args = [*command, "compare", req["left"]["sourceUri"], req["right"]["sourceUri"], "-",
            "--family", req["family"], "--format", req.get("format", "json")]
    with tempfile.TemporaryDirectory() as folder:
        for side in ("left", "right"):
            src = req[side]
            (Path(folder) / src["sourceUri"]).write_bytes(src["rules"].encode())
            if "tableIndex" in src:
                args.extend([f"--{side}-table-index", str(src["tableIndex"])])
        proc = subprocess.run(args, cwd=folder, input=json.dumps(req["packets"]).encode(),
                              capture_output=True, timeout=30)
    if proc.returncode != status or proc.stderr:
        raise ValueError(f"compare expected exit {status}, got {proc.returncode}: {proc.stderr[:500]!r}")
    return json.loads(proc.stdout)


def check_diagnostics(command, family, src, meta, run):
    """Selecting a trace table must never filter or reorder file diagnostics."""
    uri = src["sourceUri"]
    expect(meta["sourceUri"], uri)
    if "tableIndex" in src:
        expect(meta["tableIndex"], src["tableIndex"])
    with tempfile.TemporaryDirectory() as folder:
        # Use the same relative filename to also check SARIF related locations.
        (Path(folder) / uri).write_bytes(src["rules"].encode())
        for fmt in ("json", "sarif"):
            args = [*command, "analyze", uri, "--family", family, "--format", fmt]
            result = subprocess.run(args, cwd=folder, capture_output=True, timeout=30)
            if result.returncode not in (0, 2) or result.stderr:
                raise ValueError(f"analyze {uri} {fmt} failed: {result.stderr[:500]!r}")
            single = json.loads(result.stdout)
            if fmt == "json":
                for key in ("parseDiagnostics", "diagnostics"):
                    expect(meta[key], single[key])
            else:
                reference, = single["runs"]
                expect(run["tool"], reference["tool"])
                findings = [r for r in run["results"] if r["ruleId"] != "TRACE001"]
                expect(findings, reference["results"])


def physical_location(uri, span):
    location = {"artifactLocation": {"uri": uri}}
    if span:
        location["region"] = dict(startLine=span["line"], startColumn=span["column"],
                                  endColumn=span["column"] + span["length"])
    return location


def check_sarif_traces(side, report, run):
    meta = report[side]
    source = dict(side=side, sourceUri=meta["sourceUri"], tableIndex=meta["tableIndex"])
    expect(run["properties"], source)
    traces = [r for r in run["results"] if r["ruleId"] == "TRACE001"]
    for pair, trace in zip(report["packets"], traces, strict=True):
        expected = pair[side]
        props = {key: value for key, value in expected.items() if key != "steps"}
        expect(trace["properties"], props | source | dict(
            packetIndex=pair["index"], classification=pair["classification"],
            firstDifference=pair["firstDifference"]))
        expect(run["tool"]["driver"]["rules"][trace["ruleIndex"]]["id"], "TRACE001")
        stop, = trace["locations"]
        expect(stop["physicalLocation"], physical_location(meta["sourceUri"], expected["stopSpan"]))
        if not expected["steps"]:
            expect("codeFlows" in trace, False)
            continue
        flow, = trace["codeFlows"]
        thread, = flow["threadFlows"]
        for i, (item, step) in enumerate(zip(thread["locations"], expected["steps"], strict=True), 1):
            expect(item["executionOrder"], i)
            expect(item["properties"], dict(chain=step["chain"], event=step["event"]))
            expect(item["location"]["physicalLocation"], physical_location(meta["sourceUri"], step["span"]))


def check_batch(command, label, req, status):
    report = run_batch(command, req, status)
    sarif = run_batch(command, req | dict(format="sarif"), status)
    expect(sarif["version"], "2.1.0")
    for side, run in zip(("left", "right"), sarif["runs"], strict=True):
        check_diagnostics(command, req["family"], req[side], report[side], run)
        check_sarif_traces(side, report, run)
    counts = Counter()
    for i, (pair, packet) in enumerate(zip(report["packets"], req["packets"], strict=True)):
        expect(pair["index"], i)
        for side in ("left", "right"):
            src = req[side]
            if "tableIndex" in src:
                # The single-packet CLI can only select by name.
                continue
            args = [*command, "trace", "-", "--format", "json", "--family", req["family"]]
            for key, value in packet.items():
                flag = {"inIface": "in-iface", "outIface": "out-iface", "maxSteps": "max-steps"}.get(key, key)
                args.extend(["--" + flag, str(value)])
            run = subprocess.run(args, input=src["rules"].encode(), cwd=ROOT, capture_output=True, timeout=30)
            if run.stderr or run.returncode not in (0, 2, 3):
                raise ValueError(f"{label} {side} trace {i}: {run.stderr[:500]!r}")
            single = json.loads(run.stdout)
            expect(single["traces"], [pair[side]])
        left, right = pair["left"], pair["right"]
        expect(pair["classification"], classify(left, right))
        expect(pair["firstDifference"], first_difference(left, right))
        counts[pair["classification"]] += 1
    expect(report["summary"], {k: counts[k] for k in ("same", "pathChanged", "verdictChanged", "undecided")})
    if label == "A to C":
        expect([p["classification"] for p in report["packets"]],
               ["verdictChanged", "same", "verdictChanged", "pathChanged"])
        expect([p["right"]["stopSpan"]["line"] for p in report["packets"]], [7, 6, 3, 8])
    if label == "duplicate and incomplete":
        pair, = report["packets"]
        left, right = pair["left"], pair["right"]
        expect((left["stopSpan"]["line"], left["outcome"]["reason"]), (4, "parseErrors"))
        expect((right["stopSpan"]["line"], right["outcome"]["reason"]), (2, "missingCommit"))
    if label in ("stop then step", "step then stop"):
        diff = report["packets"][0]["firstDifference"]
        stop, step = ("left", "right") if label == "stop then step" else ("right", "left")
        expect(diff["index"], 1)
        expect((diff[stop]["kind"], diff[stop]["span"]["line"]), ("stop", 3))
        expect((diff[step]["kind"], diff[step]["span"]["line"]), ("step", 5))
    return report, sarif


def check_tokenization(command):
    table = fixture()
    count = 0
    for case in table["cases"]:
        left = render(table, case, "\n")
        right = render(table, case, "\r\n")
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "left.v4").write_bytes(left.encode())
            (Path(folder) / "right.v4").write_bytes(right.encode())
            proc = subprocess.run([*command, "compare", "left.v4", "right.v4", "-"],
                                  input=json.dumps([table["packet"]]).encode(), cwd=folder,
                                  capture_output=True, timeout=30)
            if proc.returncode != 0 or proc.stderr:
                raise ValueError(f"tokenization {case['name']}: compare exit {proc.returncode}: "
                                 f"{proc.stderr[:300]!r}")
            report = json.loads(proc.stdout)
            pair, = report["packets"]
            expect(pair["classification"], "same")
            expect(pair["firstDifference"], None)
            expect(report["summary"],
                   {"verdictChanged": 0, "pathChanged": 0, "same": 1, "undecided": 0})
            for side in ("left", "right"):
                expect(report[side]["parseDiagnostics"], [])
                trace = pair[side]
                expect(trace["outcome"]["kind"], case["outcome"])
                expect(trace["outcome"]["verdict"], case["verdict"])
                expect((trace["stopSpan"]["line"], trace["stopSpan"]["column"]),
                       (case["stopLine"], case["stopColumn"]))
        count += 1
    print(f"PASS tokenization compare: {count} LF/CRLF cases")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--reference-only", action="store_true", help="run just the single-packet oracle")
    args = parser.parse_args()
    command = build(args)
    outside = "203.0.113.9"

    def trace(rules, port=22, src=outside, *, status=0, chain="INPUT", extra=()):
        argv = [*command, "trace", "-", "--format", "json", "--table", "filter", "--chain", chain,
                "--src", src, "--dst", "198.51.100.20", "--proto", "tcp", "--sport", "42000",
                "--dport", str(port), *extra]
        run = subprocess.run(argv, input=rules.encode(), cwd=ROOT, capture_output=True, timeout=30)
        if run.returncode != status or run.stderr:
            raise ValueError(f"{argv} expected exit {status}, got {run.returncode}: {run.stderr[:500]!r}")
        report = json.loads(run.stdout)
        expect([d["code"] for d in report["parseDiagnostics"]], ["PARSE002"] if status == 2 else [])
        result, = report["traces"]
        return result

    def check(left, right, expected):
        for key in ("table", "entryChain", "packet"):
            expect(left[key], right[key])
        expect(classify(left, right), expected)
        expect(classify(right, left), expected)

    source = (ROOT / "examples/ai-order.v4").read_text(encoding="utf-8")
    selector = "-m multiport --dports 22,443,6379"
    expect(source.count(selector), 1)
    changed = source.replace(selector, "--dport 443")
    for src, port, expected, verdict, line in (
        (outside, 6379, "verdictChanged", "DROP", 7),
        (outside, 443, "same", "ACCEPT", 6),
        (outside, 22, "verdictChanged", "DROP", 3),
        ("192.0.2.10", 22, "pathChanged", "ACCEPT", 8),
    ):
        left, right = trace(source, port, src), trace(changed, port, src)
        check(left, right, expected)
        expect((left["outcome"]["verdict"], left["stopSpan"]["line"]), ("ACCEPT", 6))
        expect((right["outcome"]["verdict"], right["stopSpan"]["line"]), (verdict, line))
        print(f"{src} TCP/{port}: ACCEPT L6 -> {verdict} L{line} ({expected})")

    original = trace(source)
    moved = trace("# extra comment\n" + source)
    check(original, moved, "same")
    expect(moved["stopSpan"]["line"], 7)

    accept = "*filter\n:INPUT ACCEPT\nCOMMIT\n"
    default = trace(accept)
    check(original, default, "pathChanged")
    expect(default["outcome"]["kind"], "defaultPolicy")
    drop = "*filter\n:INPUT DROP\n-A INPUT -j DROP\nCOMMIT\n"
    check(trace(drop), trace(drop.replace("-j DROP", "-j REJECT")), "verdictChanged")

    # Keep skipped events, action kind and target even when neither chain runs.
    base = "*filter\n:INPUT ACCEPT\n:A -\n:B -\n-A INPUT -p udp -j A\nCOMMIT\n"
    skipped = trace(base)
    for replacement in ("-j B", "-g A"):
        check(skipped, trace(base.replace("-j A", replacement)), "pathChanged")

    docker = (ROOT / "examples/docker-bridges.v4").read_text(encoding="utf-8")
    probe = dict(port=8080, chain="FORWARD", extra=("--in-iface", "eth0", "--out-iface", "br-app"))
    uncertain = trace(docker, status=3, **probe)
    check(uncertain, trace("*filter\n:FORWARD DROP\nCOMMIT\n", **probe), "undecided")
    check(uncertain, uncertain, "undecided")
    expect(uncertain["outcome"]["kind"], "uncertainMatch")
    expect(uncertain["stopSpan"]["line"], 12)
    expect(uncertain["steps"][-1]["event"]["reasons"][0]["kind"], "unmodeledMatch")

    duplicate = trace(accept + drop, status=2)
    incomplete = trace("# other side\n*filter\n:INPUT DROP\n", status=2)
    for result, reason, line in ((duplicate, "parseErrors", 1), (incomplete, "missingCommit", 2)):
        check(default, result, "undecided")
        expect(result["outcome"]["kind"], "incompletePolicy")
        expect(result["outcome"]["reason"], reason)
        expect(result["stopSpan"]["line"], line)
    check(duplicate, incomplete, "undecided")
    print("PASS M8a examples: comments, endings, reject, skipped actions, state and incomplete tables")
    check_tokenization(command)
    if not args.reference_only:
        batches = list(batch_cases())
        wasm = build(SimpleNamespace(target="wasm", release=args.release)) if args.target == "native" else None
        for label, req, status in batches:
            reports = check_batch(command, label, req, status)
            if wasm:
                for fmt, actual in zip(("json", "sarif"), reports, strict=True):
                    expected = run_batch(wasm, req | dict(format=fmt), status)
                    if actual != expected:
                        raise ValueError(f"{label} {fmt}: Native and Wasm differ")
        print(f"PASS {args.target} compare: {len(batches)} batches, JSON and SARIF")
        if wasm:
            print(f"PASS Native vs Wasm: {2 * len(batches)} comparison reports with source URIs")


if __name__ == "__main__":
    main()
