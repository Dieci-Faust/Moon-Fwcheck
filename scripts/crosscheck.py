"""Differential test for the offline CLI. Python 3.10+, standard library only.

Generate the model first, then serialize it as iptables-save. The reference
uses ipaddress, exhaustive pair comparisons and recursive chain evaluation.
Only the generated subset is modeled. In particular, INPUT has distinct
service ports, so FW007/008 need no assumptions about aggregate exposure.
"""

import argparse
import json
import random
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, replace
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path

from cli_runner import ROOT, build


SERVICES = (22, 2375, 3306, 3389, 5432, 6379, 27017)
VERDICTS = ("accept", "drop", "reject")
ALL = ((0, 65535),)
Ports = tuple[tuple[int, int], ...]


def single(port):
    return ((port, port),)


def port_option(name, ports):
    if ports == ALL:
        return ""
    values = ",".join(str(a) if a == b else f"{a}:{b}" for a, b in ports)
    flag = f"-m multiport --{name}s" if len(ports) > 1 else f"--{name}"
    return f" {flag} {values}"


@dataclass
class Rule:
    src: IPv4Network | IPv6Network
    dst: IPv4Network | IPv6Network
    proto: str = "all"
    sport: Ports = ALL
    dport: Ports = ALL
    action: str = "count"
    target: str | None = None
    gated: bool = False
    line: int = 0

    def serialize(self, chain):
        text = f"-A {chain} -s {self.src} -d {self.dst}"
        if self.proto != "all":
            text += f" -p {self.proto}"
        text += port_option("sport", self.sport) + port_option("dport", self.dport)
        if self.gated:
            text += " -m limit --limit 5/min"
        if self.action != "count":
            flag = "-g" if self.action == "goto" else "-j"
            text += f" {flag} {self.target or self.action.upper()}"
        return text

    def matches(self, src, dst, proto, sport, dport):
        return (
            src in self.src and dst in self.dst and self.proto in ("all", proto)
            and any(a <= sport <= b for a, b in self.sport)
            and any(a <= dport <= b for a, b in self.dport)
        )

    def covers(self, other):
        # Generated multiport components are disjoint and non-adjacent.
        def includes(left, right):
            return all(any(a <= x and y <= b for a, b in left) for x, y in right)

        return (
            other.src.subnet_of(self.src) and other.dst.subnet_of(self.dst)
            and self.proto in ("all", other.proto)
            and includes(self.sport, other.sport) and includes(self.dport, other.dport)
        )

    def overlaps(self, other):
        def intersects(left, right):
            return any(max(a, x) <= min(b, y) for a, b in left for x, y in right)

        return (
            self.src.overlaps(other.src) and self.dst.overlaps(other.dst)
            and (self.proto == other.proto or "all" in (self.proto, other.proto))
            and intersects(self.sport, other.sport) and intersects(self.dport, other.dport)
        )


def generate(rng, family, case, packets):
    if family == "ipv4":
        prefixes = ("0.0.0.0/0", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.1", "198.51.100.0/24")
    else:
        prefixes = ("::/0", "2001:db8::/32", "2001:db8::/64", "2001:db8::1", "2001:db8:1::/65")
    nets = list(map(ip_network, prefixes))
    base = Rule(nets[0], nets[0])
    open_port, gated_port = rng.sample(SERVICES, 2)
    chains = {
        "INPUT": [
            replace(base, proto="tcp", dport=single(open_port), action="accept"),
            replace(base, proto="tcp", dport=single(gated_port), action="accept", gated=True),
            replace(base, proto="udp", dport=single(rng.choice(SERVICES)), action="accept"),
        ],
        "OUTPUT": [],
    }
    policies = {"INPUT": "DROP", "OUTPUT": rng.choice(("ACCEPT", "DROP"))}
    # Reserve UDP/0 for negative topology and non-verdict trace checks.
    if case % 3:
        target = "CYCLE" if case % 3 == 1 else "MISSING"
        chains["OUTPUT"].append(
            replace(base, proto="udp", dport=single(0), action="jump", target=target)
        )
        if target == "CYCLE":
            chains[target] = [replace(base, action=rng.choice(("jump", "goto")), target=target)]
    chains["OUTPUT"].append(replace(base, action="jump", target="SITE"))
    # Deliberately correlated rules guarantee real overlap and containment
    # even for /128 hosts and narrow ports, where uniform sampling rarely hits.
    p = rng.randint(1, 65515)
    deny = rng.choice(("drop", "reject"))
    first = Rule(
        rng.choice(nets[1:]), rng.choice(nets), rng.choice(("tcp", "udp")),
        ((1024, 65535),), ((p, p + 10),), "accept",
    )
    chains["SITE"] = [
        first,
        replace(first, dport=((p + 10, p + 20),), action=deny),
        replace(first, dport=single(p + 10), sport=single(65535)),
        replace(first, dport=single(p), action=deny),
        replace(base, action=rng.choice(("jump", "goto")), target="C0"),
        replace(base, proto="tcp", action="reject"),
    ]
    helpers = [f"C{i}" for i in range(rng.randint(2, 4))]
    ports = [ALL, single(0), single(65535), single(443), ((80, 443),), ((p, p + 12),)]
    for i, name in enumerate(helpers):
        rules = chains[name] = []
        later = helpers[i + 1:]
        actions = VERDICTS + ("count", "log", "return") + (("jump", "goto") if later else ())
        for _ in range(rng.randint(4, 10)):
            action = rng.choice(actions)
            target = rng.choice(later) if action in ("jump", "goto") else None
            proto = rng.choice(("tcp", "udp", "tcp", "udp", "all"))
            sport, dport = ALL, ALL
            if proto != "all":
                sport = rng.choice(ports)
                dport = rng.choice(ports + [((22, 22), (80, 82), (443, 443))])
            rules.append(
                Rule(rng.choice(nets), rng.choice(nets), proto, sport, dport, action, target)
            )
    chains["ORPHAN"] = [replace(base, action="return")]

    def sample(rule):
        def address(net):
            return net[rng.choice((0, -1, rng.randrange(net.num_addresses)))]

        def port(ranges):
            a, b = rng.choice(ranges)
            return rng.choice((a, b, rng.randint(a, b)))

        proto = rule.proto if rule.proto != "all" else rng.choice(("tcp", "udp"))
        return address(rule.src), address(rule.dst), proto, port(rule.sport), port(rule.dport)

    probes = [("OUTPUT", sample(first)), ("INPUT", sample(chains["INPUT"][case % 2]))]
    if case % 3:
        probes.append(("OUTPUT", sample(chains["OUTPUT"][0])))
    for i in range(packets):
        rule = base if i % 2 else rng.choice(chains["C0"])
        probes.append(("OUTPUT", sample(rule)))
    return policies, chains, probes


def serialize(policies, chains):
    lines = ["*filter"] + [f":{name} {policies.get(name, '-')} [0:0]" for name in chains]
    for name, rules in chains.items():
        for rule in rules:
            lines.append(rule.serialize(name))
            rule.line = len(lines)
    return "\n".join(lines + ["COMMIT", ""])


def findings(policies, chains, declarations):
    def finding(code, line, related=None):
        level = "error" if code in ("FW001", "FW004", "FW005") else "warning"
        return (code, "info" if code == "FW008" else level, "filter", name, line, related)

    reachable = set(policies)
    pending = list(policies)
    while pending:
        for rule in chains[pending.pop()]:
            if rule.target in chains and rule.target not in reachable:
                reachable.add(rule.target)
                pending.append(rule.target)
    for name, rules in chains.items():
        if name not in reachable:
            yield finding("FW006", declarations[name])
        live = []
        for rule in rules:
            # The generated graph is acyclic except for explicit self-loops.
            if rule.target == name:
                yield finding("FW004", rule.line, declarations[name])
            elif rule.target and rule.target not in chains:
                yield finding("FW005", rule.line)
            cover = next((prev for prev in live if prev.covers(rule)), None)
            if cover:
                same = (rule.action, rule.target) == (cover.action, cover.target)
                yield finding("FW002" if same else "FW001", rule.line, cover.line)
                continue
            if name == "INPUT" and rule.action == "accept" and (
                (rule.proto == "tcp" and rule.dport[0][0] in SERVICES)
                or (rule.proto == "udp" and rule.dport == single(3389))
            ):
                yield finding("FW008" if rule.gated else "FW007", rule.line)
            if rule.gated:
                continue
            if rule.action in VERDICTS:
                for prev in live:
                    if (
                        prev.action in VERDICTS
                        and (prev.action == "accept") != (rule.action == "accept")
                        and rule.overlaps(prev) and not rule.covers(prev)
                    ):
                        yield finding("FW003", rule.line, prev.line)
            if rule.action in VERDICTS + ("return", "goto"):
                live.append(rule)


def trace(policies, chains, declarations, entry, packet):
    steps = []

    def visit(name, active):
        for rule in chains[name]:
            hit = rule.matches(*packet)
            event = "skipped" if not hit else "uncertain" if rule.gated else "matched"
            steps.append((name, rule.line, event, rule.action, rule.target))
            if not hit:
                continue
            if rule.gated:
                return ("uncertainMatch", None, None, name, rule.line)
            if rule.action in VERDICTS:
                return ("ruleVerdict", rule.action.upper(), None, name, rule.line)
            if rule.action == "return":
                return None
            if rule.target:
                if rule.target not in chains:
                    return ("missingTarget", None, rule.target, name, rule.line)
                if rule.target in active:
                    return ("loop", None, rule.target, name, rule.line)
                result = visit(rule.target, active | {rule.target})
                if result or rule.action == "goto":
                    return result
        steps.append((name, declarations[name], "endOfChain", None, None))
        return None

    default = ("defaultPolicy", policies[entry], None, entry, declarations[entry])
    outcome = visit(entry, {entry}) or default
    return outcome, steps


def check(command, file, family, entry, packet, expected, static):
    src, dst, proto, sport, dport = packet
    args = [
        "trace", str(file), "--format", "json", "--family", family, "--chain", entry,
        "--src", str(src), "--dst", str(dst), "--proto", proto,
        "--sport", str(sport), "--dport", str(dport),
    ]
    run = subprocess.run(command + args, cwd=ROOT, capture_output=True, encoding="utf-8", timeout=30)
    status = 0 if expected[0][1] else 3
    if run.returncode != status:
        raise ValueError(f"exit {run.returncode}, expected {status}\n{run.stderr}\n{run.stdout[:1000]}")
    report = json.loads(run.stdout)
    if report["parseDiagnostics"]:
        raise ValueError(report["parseDiagnostics"])
    actual = Counter(
        (d["code"], d["severity"], d["table"], d["chain"], d["line"], d["relatedLine"])
        for d in report["diagnostics"]
    )
    if actual != static:
        raise ValueError(f"missing {static - actual}\nunexpected {actual - static}")
    result, = report["traces"]
    pkt = result["packet"]
    reported = (
        ip_address(pkt["sourceIp"]), ip_address(pkt["destinationIp"]), pkt["protocol"],
        pkt["sourcePort"], pkt["destinationPort"],
    )
    if (result["table"], result["entryChain"], reported) != ("filter", entry, packet):
        raise ValueError(f"unexpected trace query {result}")
    outcome = result["outcome"]
    stop = (
        outcome["kind"], outcome.get("verdict"), outcome.get("target"),
        result["stopChain"], result["stopSpan"]["line"],
    )
    steps = []
    for step in result["steps"]:
        event = step["event"]
        action = event.get("action", {})
        steps.append((
            step["chain"], step["span"]["line"], event["kind"],
            action.get("kind"), action.get("target"),
        ))
    if (stop, steps) != expected:
        raise ValueError(f"expected {expected}\nactual {(stop, steps)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261219)
    parser.add_argument("--cases", type=int, default=4, help="policies per address family")
    parser.add_argument("--packets", type=int, default=4,
                        help="random packets per policy, in addition to fixed probes")
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    if args.cases < 1 or args.packets < 1:
        parser.error("--cases and --packets must be positive")
    command = build(args)
    outcomes, codes = Counter(), Counter()
    with tempfile.TemporaryDirectory(dir=ROOT / "_build") as tmp:
        path = Path(tmp) / "rules.txt"
        for family in ("ipv4", "ipv6"):
            for case in range(args.cases):
                seed = f"{args.seed}/{family}/{case}"
                policies, chains, probes = generate(random.Random(seed), family, case, args.packets)
                text = serialize(policies, chains)
                path.write_text(text, encoding="utf-8", newline="\n")
                declarations = {name: i for i, name in enumerate(chains, start=2)}
                static = Counter(findings(policies, chains, declarations))
                codes.update(key[0] for key in static.elements())
                for entry, packet in probes:
                    expected = trace(policies, chains, declarations, entry, packet)
                    try:
                        check(command, path.relative_to(ROOT), family, entry, packet, expected, static)
                    except (ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
                        print(f"FAIL seed/family/case={seed} entry={entry} packet={packet}\n"
                              f"{text}{exc}", file=sys.stderr)
                        return 1
                    outcomes[expected[0][0]] += 1
    print(f"PASS {args.target} seed={args.seed} policies={2 * args.cases} traces={outcomes.total()}")
    print("Findings", dict(sorted(codes.items())))
    print("Outcomes", dict(sorted(outcomes.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
