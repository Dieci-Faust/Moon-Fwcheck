"""Compare complete Wasm release CLI outputs with M6 or the v0.1.0 release.

Run from any working directory with Python 3.10+, Git, MoonBit and the
baseline commit available locally. No files in the source tree are replaced.
"""

import argparse
import io
import json
import random
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

from preflight import BASELINE, ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import check_web
import crosscheck


BASELINES = {"m6": BASELINE, "v0.1.0": "a91052c93dd3eb0881a28e608c5b683d1f0d1899"}
# These CLI dependencies import the root library. Native probes retire them
# after saving the CLI, before turning the library into an executable.
CLI_HELPERS = (Path("internal/compare"), Path("internal/verify"), Path("internal/path"))


def export_baseline(destination, commit):
    try:
        archive = subprocess.check_output(
            ["git", "archive", "--format=tar", commit, "--", "moon.mod", "moon.pkg",
             "README.md", "*.mbt", "cmd/main/moon.pkg", "internal/*/moon.pkg"],
            cwd=ROOT, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Cannot export {commit} from local Git history: {exc}") from None
    with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
        for item in tree:
            path = Path(item.name)
            if not item.isfile() or path.parent not in (
                Path("."), Path("cmd/main"), Path("internal/terminal"), *CLI_HELPERS
            ):
                continue
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tree.extractfile(item).read())


def build(directory, name):
    try:
        run = subprocess.run(
            ["moon", "build", "--target", "wasm", "--release", "--output-json", "cmd/main"],
            cwd=directory, stdout=subprocess.PIPE, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"{name} Wasm build failed: {exc}") from None
    if run.returncode:
        raise SystemExit(f"{name} Wasm build failed\n{run.stdout[:2000].decode(errors='replace')}")
    path, = [
        m["path"] for m in map(json.loads, run.stdout.splitlines())
        if m.get("$message_type") == "artifact" and m["package"].endswith("/cmd/main")
    ]
    return ["moonrun", str(directory / path), "--"]


def query(packet):
    if not packet:
        return ["analyze", "-"]
    family = "ipv6" if ":" in str(packet["src"]) else "ipv4"
    args = ["trace", "-", "--family", family]
    for key, value in packet.items():
        flag = {"inIface": "in-iface", "outIface": "out-iface"}.get(key, key)
        args += ["--" + flag, str(value)]
    return args


def generated(seed_number=20261219, cases=4, packets=4):
    for family in ("ipv4", "ipv6"):
        for case in range(cases):
            seed = f"{seed_number}/{family}/{case}"
            policies, chains, probes = crosscheck.generate(random.Random(seed), family, case, packets)
            rules = crosscheck.serialize(policies, chains)
            declarations = {name: i for i, name in enumerate(chains, start=2)}
            for i, (entry, packet) in enumerate(probes):
                outcome, _ = crosscheck.trace(policies, chains, declarations, entry, packet)
                src, dst, proto, sport, dport = packet
                args = query(dict(chain=entry, src=src, dst=dst, proto=proto, sport=sport, dport=dport))
                yield f"{seed}/{i}", rules, args, 0 if outcome[1] else 3


def dense_cases():
    # Keep both the source prefix and destination port set constant except
    # for wildcards, so the mixed cases still exercise adaptive indexes.
    ports = "-m multiport --dports 0,80:82,443,65535"
    for v6 in (False, True):
        any_net = "::/0" if v6 else "0.0.0.0/0"
        subnet = "2001:db8::/64" if v6 else "192.0.2.0/24"
        src = "2001:db8::1" if v6 else "192.0.2.1"
        for axis in ("sport", "dst", "both", "fallback"):
            name = ("v6-" if v6 else "v4-") + axis
            lines = ["*filter", ":INPUT DROP [0:0]", ":SITE - [0:0]", "-A INPUT -j SITE"]
            for i in range(192):
                dst = f"2001:db8:1::{i + 1:x}" if v6 else f"198.51.100.{i + 1}"
                low = 1000 + 2 * i
                dest = f"-d {dst} " if axis != "sport" else ""
                sport = f"-m multiport --sports {low}:{low + 1},{30000 + i} " if axis != "dst" else ""
                verdict = "ACCEPT" if i % 2 == 0 else "DROP"
                lines.append(f"-A SITE -s {subnet} {dest}-p tcp {sport}{ports} -j {verdict}")
            # Touch the last interval, add a broad rule, then insert a
            # narrower winner before it. Physical line order is not priority.
            lines += [
                f"-A SITE -s {subnet} -p tcp --sport 1383:2000 {ports} -j ACCEPT",
                f"-A SITE -s {subnet} -p tcp -m multiport --sports 0,1382:1383,65535 {ports} -j REJECT",
                f"-A SITE -s {any_net} -p tcp -j DROP",
                f"-I SITE 1 -s {subnet} -p tcp --sport 65535 {ports} -j ACCEPT",
                f"-A SITE -s {subnet} -p tcp --sport 65535 {ports} -j DROP",
            ]
            if axis == "fallback":
                # A different non-wildcard key in each dimension disables adaptation.
                lines.append(f"-A SITE -s {src} -p udp --dport 53 -j ACCEPT")
            rules = "\n".join(lines + ["COMMIT", ""])
            for sport, dport in ((65535, 443), (1383, 81), (30191, 65535), (0, 82)):
                args = query(dict(src=src, dst=dst, proto="tcp", sport=sport, dport=dport))
                yield f"{name}/{sport}/{dport}", rules, args, 0


def token_and_trace_cases():
    # Exercise logical-line slicing, optional counters and independent unknown
    # tuple fields. Do not normalize line endings before either CLI sees them.
    packet = dict(src="192.0.2.1", dst="198.51.100.1", proto="tcp", sport=0, dport=443)
    args = query(packet)
    for label, body, status in [
        ("crlf", '\r\n[9:81] -A INPUT -m comment --comment "月🌙 test" -j ACCEPT\r\n\r\n', 0),
        ("bad-counter", "[4:bad] -A INPUT -j DROP\n-A INPUT -j ACCEPT\n", 2),
        ("no-token", '"broken\n-A INPUT -j ACCEPT\n', 2),
        ("negated", "-A INPUT ! -s 203.0.113.0/24 -p tcp ! --dport 80 -j ACCEPT\n", 0),
        ("iface-unknown", "-A INPUT -i eth0 -o eth1 -m limit --limit 1/min -j ACCEPT\n", 3),
        ("unknown-skipped", "-A INPUT -s 192.0.2.1 -s 192.0.2.2 -p tcp --dport 22 -j ACCEPT\n", 0),
        ("unknown-stop", "-A INPUT -p tcp --dport 443 -m multiport --ports 80,443 -j ACCEPT\n", 3),
    ]:
        yield label, "*filter\r\n:INPUT DROP [0:0]\r\n" + body + "COMMIT", args, status


def limits():
    # Check first omitted pair and subsequent diagnostics both at a row
    # boundary (64 x 64) and partway through the 59th row (58 x 70 + 36).
    for width in (64, 70):
        lines = ["*filter", ":OUTPUT DROP [0:0]", ":INPUT DROP [0:0]"]
        for i in range(width):
            field = f"-s 192.0.2.{i}" if width == 64 else f"-p tcp --sport {1000 + i}"
            lines.append(f"-A OUTPUT {field} -j ACCEPT")
        lines += [f"-A OUTPUT -p tcp -d 198.51.100.{i} -j DROP" for i in range(65)]
        lines += ["-A OUTPUT -p tcp -d 198.51.100.64 -j ACCEPT",
                  "-A INPUT -p tcp --dport 22 -j ACCEPT", "COMMIT"]
        yield f"conflict-limit-{width}", "\n".join(lines), ["analyze", "-", "--fail-on", "warning"], 1
    args = query(dict(src="192.0.2.1", dst="198.51.100.1", proto="tcp", sport=0, dport=22))
    policy = "*filter\n:INPUT DROP [0:0]\n-A INPUT -j LOG\n-A INPUT -j ACCEPT\nCOMMIT\n"
    yield "step-limit", policy, args + ["--max-steps", "1"], 3


def flow_limits():
    # INPUT exhausts the shared step budget. The fallback FW008 exposes
    # candidate counters from all chains, including the large OUTPUT bucket.
    lines = ["*filter", ":INPUT DROP [0:0]", ":T - [0:0]", ":OUTPUT DROP [0:0]",
             "-A INPUT -s 0.0.0.0/1 -j ACCEPT"]
    lines += [f"-A INPUT -s 192.0.2.{i} -j T" for i in range(15)]
    actions = ("ACCEPT", "DROP")
    lines += [f"-A INPUT -p tcp --sport {1000 + i} --dport 443 -j {actions[i % 2]}" for i in range(8)]
    lines += ["-A T -j LOG"] * 90
    for kind, comparisons in (("sport", 0), ("dst", 28441)):
        output = []
        for i in range(239):
            field = f"--sport {3000 + i}" if kind == "sport" else f"-s 192.0.2.0/24 -d 198.51.100.{i}"
            output.append(f"-A OUTPUT -p tcp {field} --dport 443 -j {actions[i % 2]}")
        message = f"candidate_visits=28469, occlusion_cmp={comparisons}, overlap_cmp=14300"
        yield "flow-limit-" + kind, "\n".join(lines + output + ["COMMIT"]), message.encode()


def compare(commands, label, rules, args, expected, fmt):
    # stdin keeps the source URI identical. Compare bytes, including
    # ordering, all spans, descriptions, related evidence and stop reasons.
    def failure(reason):
        return SystemExit(f"{' vs '.join(commands)}: {label} {fmt} {reason}\n"
                          f"args: {args!r}\nstdin: {ascii(rules)}")

    results = []
    for name, command in commands.items():
        try:
            proc = subprocess.run(
                [*command, *args, "--format", fmt], input=rules.encode(), cwd=ROOT,
                capture_output=True, timeout=15,
            )
        except subprocess.TimeoutExpired:
            raise failure(f"{name} exceeded 15 seconds") from None
        results.append(proc)
    exits = f"expected exit {expected}, got {results[0].returncode} / {results[1].returncode}"
    for name, proc in zip(commands, results):
        if proc.returncode != expected or proc.stderr or not proc.stdout:
            raise failure(f"{name}: {exits}, stdout size={len(proc.stdout)}, "
                          f"stderr={proc.stderr[:300]!r}")
    before, after = (proc.stdout for proc in results)
    if before != after:
        pos = next((i for i, (a, b) in enumerate(zip(before, after)) if a != b),
                   min(len(before), len(after)))
        window = slice(max(0, pos - 80), pos + 120)
        raise failure(f"mismatch at byte {pos} ({exits})\n"
                      f"baseline: {before[window]!r}\ncheckout: {after[window]!r}")
    return before


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", choices=BASELINES, default="m6",
                        help="compare with m6 (default, pre-M7) or v0.1.0 (pre-refactor)")
    parser.add_argument("--extended", action="store_true",
                        help="also compare all probes from the 160-policy M5 run")
    options = parser.parse_args()
    commit = BASELINES[options.baseline]
    output = ROOT / "_build"
    output.mkdir(exist_ok=True)
    counts = Counter()
    with tempfile.TemporaryDirectory(dir=output) as folder:
        export_baseline(Path(folder), commit)
        commands = {commit[:7]: build(Path(folder), commit), "checkout": build(ROOT, "checkout")}
        formats = ("json", "text", "sarif")
        for label, rules, message in flow_limits():
            for fmt in formats:
                report = compare(commands, label, rules, ["analyze", "-"], 0, fmt)
                if message not in report:
                    raise SystemExit(f"{commit[:7]} {label} {fmt} did not exercise the FW008 counters")
                counts[fmt] += 1
        for label, rules, packet, status in check_web.cases():
            for fmt in formats:
                compare(commands, label, rules, query(packet), status, fmt)
                counts[fmt] += 1
        groups = [generated(), dense_cases(), token_and_trace_cases(), limits()]
        if options.extended:
            groups.append(generated(seed_number=1234567, cases=80, packets=6))
        for group in groups:
            for label, rules, args, status in group:
                compare(commands, label, rules, args, status, "json")
                counts["json"] += 1
    print(f"PASS {commit[:7]} vs checkout: {counts.total()} identical Wasm reports {dict(counts)}")


if __name__ == "__main__":
    main()
