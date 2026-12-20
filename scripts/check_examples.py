"""Replay the example policies and check the offline CLI's I/O contract."""

import argparse
import json
import subprocess

from cli_runner import ROOT, build


def expect(value, expected):
    if value != expected:
        raise ValueError(f"Expected {expected!r}, got {value!r}")


def check_order_edits(run, source):
    """Change only line 6 in memory. Both ACCEPT and DROP have exit code 0."""
    selector = b"-m multiport --dports 22,443,6379"
    expect(source.count(selector), 1)
    expect(selector in source.splitlines()[5], True)
    outside, admin = "203.0.113.9", "192.0.2.10"
    packets = [(outside, 6379), (outside, 443), (outside, 22), (admin, 22)]
    allow = ("ACCEPT", 6)
    block_redis = ("DROP", 7)
    exposed = ("FW007", 6, None)
    redundant = ("FW002", 8, 6)
    versions = [
        ("A", selector, [("FW001", 7, 6), redundant, exposed], [allow] * 4),
        ("B", b"-m multiport --dports 22,443", [redundant, exposed],
         [block_redis, allow, allow, allow]),
        ("C", b"--dport 443", [], [block_redis, allow, ("DROP", 3), ("ACCEPT", 8)]),
    ]
    for version, replacement, findings, results in versions:
        rules = source.replace(selector, replacement)
        for (src, port), (verdict, line) in zip(packets, results, strict=True):
            try:
                report = json.loads(run("trace", "-", "--format", "json", "--src", src,
                                        "--dst", "198.51.100.20", "--proto", "tcp",
                                        "--sport", "42000", "--dport", str(port), data=rules))
                expect(report["parseDiagnostics"], [])
                expect(sorted((d["code"], d["line"], d["relatedLine"])
                              for d in report["diagnostics"]), findings)
                trace, = report["traces"]
                expect(trace["outcome"]["kind"], "defaultPolicy" if line == 3 else "ruleVerdict")
                expect((trace["outcome"].get("verdict"), trace["stopSpan"]["line"]), (verdict, line))
                expect(trace["stopChain"], "INPUT")
            except (KeyError, ValueError) as exc:
                raise ValueError(f"ai-order.v4 {version} {src} tcp/{port}: {exc}") from exc
    print("PASS ai-order.v4 edits A/B/C: 12 traces and static diagnostics")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    command = build(args)

    def run(*argv, status=0, data=b"", error=False):
        result = subprocess.run(command + list(argv), cwd=ROOT, input=data,
                                capture_output=True, timeout=30)
        if result.returncode != status or bool(result.stderr) != error:
            raise ValueError(f"{argv}: expected exit {status}, got {result.returncode}\n"
                             f"{result.stderr[:500]!r}\n{result.stdout[:500]!r}")
        return result.stdout.decode("utf-8")

    def probe(file, port, outcome, verdict, line, codes, *extra):
        family, src, dst = ("ipv6", "2001:db8:1::9", "2001:db8::20") if file.endswith(".v6") else (
            "ipv4", "203.0.113.9", "198.51.100.20")
        path = f"examples/{file}"
        payload = run("trace", path, "--family", family, "--format", "json", "--src", src,
                      "--dst", dst, "--proto", "tcp", "--sport", "42000", "--dport", str(port),
                      *extra, status=0 if verdict else 3)
        report = json.loads(payload)
        expect(report["sourceUri"], path)
        expect(report["parseDiagnostics"], [])
        expect(sorted(d["code"] for d in report["diagnostics"]), codes)
        trace, = report["traces"]
        expect(trace["outcome"]["kind"], outcome)
        expect(trace["outcome"].get("verdict"), verdict)
        expect(trace["stopSpan"]["line"], line)
        print(f"{file} tcp/{port} -> {verdict or outcome} ({trace['stopChain']} line {line})")

    probe("ai-order.v4", 6379, "ruleVerdict", "ACCEPT", 6, ["FW001", "FW002", "FW007"])
    probe("dual-stack.v4", 22, "defaultPolicy", "DROP", 3, [])
    probe("dual-stack.v6", 22, "ruleVerdict", "ACCEPT", 6, ["FW007"])
    probe("ufw.v4", 22, "defaultPolicy", "DROP", 3, [], "--in-iface", "eth0")
    probe("ufw.v4", 443, "ruleVerdict", "ACCEPT", 14, [], "--in-iface", "eth0")
    forward = ("--chain", "FORWARD", "--in-iface")
    probe("docker-bridges.v4", 5432, "ruleVerdict", "DROP", 24, ["FW008", "FW008"],
          *forward, "br-app", "--out-iface", "br-db")
    probe("docker-bridges.v4", 8080, "uncertainMatch", None, 12, ["FW008", "FW008"],
          *forward, "eth0", "--out-iface", "br-app")

    source = (ROOT / "examples/ai-order.v4").read_bytes()
    check_order_edits(run, source)

    # Use the actual process streams so stdout pollution and lost exit codes are visible.
    text = run("analyze", "-", "--fail-on", "error", data=b"\xef\xbb\xbf" + source, status=1)
    expect(text.startswith("Moon-Fwcheck report for stdin.iptables"), True)
    expect("[FW001]" in text, True)
    sarif = json.loads(run("analyze", "examples/ai-order.v4", "--format", "sarif"))
    expect(sarif["version"], "2.1.0")
    sarif_run, = sarif["runs"]
    catalog = sarif_run["tool"]["driver"]["rules"]
    expect(sorted(item["ruleId"] for item in sarif_run["results"]), ["FW001", "FW002", "FW007"])
    for item in sarif_run["results"]:
        expect(catalog[item["ruleIndex"]]["id"], item["ruleId"])
        location = item["locations"][0]["physicalLocation"]
        expect(location["artifactLocation"]["uri"], "examples/ai-order.v4")
    bad = json.loads(run("analyze", "-", "--format", "json", data=b"*filter\n:INPUT DROP\n",
                         status=2))
    expect([d["code"] for d in bad["parseDiagnostics"]], ["PARSE002"])
    for data in [b"", b"\xff", b":INPUT DROP\x00", b"#" * (4194304 + 1)]:
        expect(run("analyze", "-", data=data, status=2, error=True), "")
    expect(run("analyze", "examples/not-a-file.v4", status=2, error=True), "")
    expect(run("trace", "-", "--typo", status=2, error=True), "")
    print(f"PASS {args.target} examples and CLI streams")


if __name__ == "__main__":
    main()
