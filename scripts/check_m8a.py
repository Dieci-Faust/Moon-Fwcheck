"""Replay the M8a acceptance examples. The comparison is a test oracle only."""

import argparse
import json
import subprocess

from check_examples import expect
from cli_runner import ROOT, build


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    command = build(parser.parse_args())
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


if __name__ == "__main__":
    main()
