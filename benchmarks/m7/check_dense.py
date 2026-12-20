"""Check long chains against the M5 exhaustive Python model on a release CLI."""

import argparse
import random
import sys
import tempfile
from collections import Counter
from dataclasses import replace
from ipaddress import ip_network
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from cli_runner import ROOT, build
from crosscheck import Rule, check, findings, serialize, single, trace


SEED = 20261219


def generate(family, axis, size):
    rng = random.Random(f"{SEED}/{family}/{axis}/{size}")
    v6 = family == "ipv6"
    src = ip_network("2001:db8::/64" if v6 else "192.0.2.0/24")
    rules = []
    groups = size // 12
    # More than 3/4 of the chain has disjoint neighbours on the selected axes.
    # The common non-wildcard source prefix and destination ports never change.
    for i, key in enumerate(rng.sample(range(256), size - 3 * groups)):
        k = key if axis != "sport" else 0
        dst = ip_network(f"2001:db8:1:{k:x}::/65" if v6 else f"198.18.{k}.0/28")
        p = 32 * key if axis != "dst" else 0
        sport = ((p, p + 4), (32768 + p, 32768 + p))
        action = "accept" if i % 2 == 0 else rng.choice(("drop", "reject"))
        rules.append(Rule(src, dst, "tcp", sport, single(443), action))

    last = rules[-1]
    for rule in rng.sample(rules, groups):
        opposite = "drop" if rule.action == "accept" else "accept"
        # A narrower duplicate, a shadowed opposite action, then a partial
        # conflict sharing both the closed endpoint and the isolated port.
        end = rule.sport[0][1]
        narrow = replace(rule, dst=ip_network(rule.dst[-1]), sport=single(end))
        rules.extend([
            narrow,
            replace(narrow, action=opposite),
            replace(rule, sport=((end, end + 2), rule.sport[1]), action=opposite),
        ])

    probes = []
    for rule in (rules[0], rules[1], last, rules[-1]):
        for port in (rule.sport[0][1], rule.sport[-1][1]):
            probes.append((src[-1], rule.dst[-1], "tcp", port, 443))
    probes.append((src[0], last.dst[0], "tcp", 65535, 443))
    return rules, probes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.set_defaults(release=True)
    args = parser.parse_args()
    command = build(args)
    policies, declarations = {"OUTPUT": "DROP"}, {"OUTPUT": 2}
    count = traces = 0
    with tempfile.TemporaryDirectory(dir=ROOT / "_build") as tmp:
        path = Path(tmp) / "rules.txt"
        for family in ("ipv4", "ipv6"):
            for axis in ("sport", "dst", "both"):
                for size in (64, 256):
                    label = f"{family}/{axis}/{size}"
                    rules, probes = generate(family, axis, size)
                    chains = {"OUTPUT": rules}
                    path.write_text(serialize(policies, chains), encoding="utf-8", newline="\n")
                    static = Counter(findings(policies, chains, declarations))
                    if {d[0] for d in static} != {"FW001", "FW002", "FW003"}:
                        raise SystemExit(f"{label} failed to exercise all three rule diagnostics")
                    for packet in probes:
                        expected = trace(policies, chains, declarations, "OUTPUT", packet)
                        try:
                            check(command, path.relative_to(ROOT), family, "OUTPUT",
                                  packet, expected, static)
                        except ValueError as exc:
                            raise SystemExit(f"FAIL {label} packet={packet}\n{exc}") from None
                        traces += 1
                    count += 1
    print(f"PASS {args.target} dense seed={SEED} policies={count} traces={traces}")


if __name__ == "__main__":
    main()
