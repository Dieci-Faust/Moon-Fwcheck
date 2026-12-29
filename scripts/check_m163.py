"""Check compare-range on fixed-seed policy pairs against exhaustive single-packet decisions."""

import argparse
import json
import random
import tempfile
from collections import Counter
from ipaddress import ip_address
from itertools import product
from pathlib import Path

from check_m8b import run_checked
from check_m8b_ranges import expect
from check_m12 import bounds, check_cell_count, check_evidence, check_order, expect_path, ip_text, step
from cli_runner import build


SEED = 0x1624D5
PAIRS = 64
POINTS = list(product(range(4), repeat=4))
NAMES = ("INPUT", "A", "B", "C")
TERMINALS = ("ACCEPT", "DROP")
FULL = dict(maxRegions=256, maxSteps=10000, maxTotalSteps=50000)
EXITS = {"EQUIVALENT": 0, "UNKNOWN": 3, "DIFFERENT": 4}


def generate(rng, transport, flat):
    """Generate integer selectors and forward-only calls among INPUT and three user chains."""
    chains = NAMES[:1] if flat else NAMES
    rules = {}
    for i, chain in enumerate(chains):
        rows = []
        for j in range(rng.randint(3, 6)):
            proto = rng.choice([transport, transport, "tcp", "udp", None])
            iface = None if flat else rng.choice([None, None, "eth+", "eth1", "lo"])
            conditions = []
            for k in range(4):
                if (k >= 2 and proto is None) or rng.random() < 0.53:
                    continue
                if k < 2:
                    width = rng.choice((1, 2))
                    first = rng.randrange(4) // width * width
                    values = tuple(range(first, first + width))
                else:
                    values = tuple(sorted(rng.sample(range(4), rng.choice([1, 2, 3]))))
                conditions.append((k, values, not flat and rng.random() < 0.50))
            target = rng.choice(TERMINALS if flat else (*TERMINALS, "RETURN"))
            goto = False
            # Keep calls acyclic. Force a guarded call at the start of each non-leaf chain.
            if i + 1 < len(chains) and (j == 0 or rng.random() < 0.35):
                target = rng.choice(chains[i + 1 :])
                goto = rng.choice((False, True))
                if j == 0:
                    proto, iface = transport, "eth+"
                    conditions = [(i, (0, 1) if i < 2 else (0, 2), rng.choice((True, False)))]
            rows.append((proto, iface, conditions, target, goto))
        rules[chain] = rows
    return rng.choice(TERMINALS), rules


def encode(policy, base, bits):
    default, rules = policy
    lines = ["*filter", f":INPUT {default} [0:0]"]
    lines.extend(f":{c} - [0:0]" for c in list(rules)[1:])
    for name, rows in rules.items():
        for proto, iface, selector, target, goto in rows:
            tokens = ["-A", name]
            if iface:
                tokens += ["-i", iface]
            if proto:
                tokens += ["-p", proto]
            for k, vals, neg in selector:
                flag = ("-s", "-d", "--sport", "--dport")[k]
                if k < 2:
                    value = f"{ip_address(base[k] + vals[0])}/{bits - int(len(vals) == 2)}"
                else:
                    value = ",".join(str(base[k] + n) for n in vals)
                    if len(vals) > 1:
                        tokens += ["-m", "multiport"]
                        flag += "s"
                if neg:
                    tokens += ["!"]
                tokens += [flag, value]
            lines.append(" ".join([*tokens, "-g" if goto else "-j", target]))
    return "\n".join([*lines, "COMMIT", ""])


def oracle(policy, point, transport, iface):
    """Evaluate selectors on integer offsets, independently of rule text and range cuts."""
    default, rules = policy
    steps = []

    def visit(chain):
        start = 2 + len(rules) + sum(len(rules[c]) for c in NAMES[:NAMES.index(chain)])
        for line, (proto, device, selectors, action, goto) in enumerate(rules[chain], start):
            incoming = device in (None, iface) or (device.endswith("+") and iface.startswith(device[:-1]))
            hit = incoming and proto in (None, transport)
            hit = hit and all((point[k] in vals) != neg for k, vals, neg in selectors)
            if action in rules:
                steps.append(step(chain, line, "goto" if goto else "jump", hit=hit, target=action))
            else:
                steps.append(step(chain, line, action.lower(), hit=hit))
            if not hit:
                continue
            if action in TERMINALS:
                return chain, line, dict(kind="ruleVerdict", verdict=action, message=action)
            if action == "RETURN":
                return None
            result = visit(action)
            if goto or result is not None:
                return result
        steps.append(step(chain, NAMES.index(chain) + 2))
        return None

    decision = visit("INPUT")
    if decision is None:
        decision = "INPUT", 2, dict(kind="defaultPolicy", verdict=default, message="default policy " + default)
    return steps, *decision


def rectangle(box, base):
    axes = []
    for (lo, hi), start in zip(box, base, strict=True):
        if not start <= lo <= hi <= start + 3:
            raise ValueError(f"outside test domain: {box}")
        axes.append(range(lo - start, hi - start + 1))
    return list(product(*axes))


def charge(traces, fuel, per_side):
    """Consume the left path first. A stopped side leaves its next step pending."""
    charges = dict(left=0, right=0)
    for side, (steps, *_) in zip(charges, traces, strict=True):
        allowed = min(fuel, per_side)
        charges[side] = min(len(steps), allowed)
        if len(steps) > allowed:
            kind = "stepBudget" if fuel < per_side else "stepLimit"
            return charges, dict(kind=kind, side=side, span=steps[allowed]["span"] if allowed else None)
        fuel -= charges[side]
    return charges, None


def check(report, expected, base, family, proto, iface, limits, stats, *, uris):
    expect(report["model"], dict(table="filter", chain="INPUT", family=family, proto=proto, inIface=iface))
    expect((report["leftUri"], report["rightUri"]), uris)
    expect(report["diagnostics"], [])
    outer = bounds(report["region"], family)
    expect(rectangle(outer, base), POINTS)
    check_cell_count(report["cells"], limits["maxRegions"])
    previous = None
    remaining = set(POINTS)
    fuel, per_side = limits["maxTotalSteps"], limits["maxSteps"]
    used, first, unknown = 0, None, False
    for i, cell in enumerate(report["cells"]):
        box = bounds(cell["region"], family)
        check_order(previous, box, outer, f"cells[{i}]")
        previous = box
        points = rectangle(box, base)
        if not remaining or points[0] != min(remaining) or not remaining.issuperset(points):
            raise ValueError(f"cell {i} out of order or overlapping")
        remaining.difference_update(points)
        if used == limits["maxRegions"]:
            # Suffix rectangles need only cover the remainder. They may merge different paths.
            charges = dict(left=0, right=0)
            reason = dict(kind="regionLimit", side=None, span=None)
        else:
            used += 1
            traces = expected[points[0]]
            if any(expected[p] != traces for p in points):
                raise ValueError(f"cell {i} contains different packet paths")
            charges, reason = charge(traces, fuel, per_side)
            fuel -= sum(charges.values())
        expect(cell["reason"], reason, f"cells[{i}].reason")
        expect((cell["leftSteps"], cell["rightSteps"]), tuple(charges.values()), f"cells[{i}].steps")
        stats[reason["kind"] if reason else "both"] += 1
        if reason:
            unknown = True
            expect((cell["left"], cell["right"]), (None, None))
            continue
        src, dst, sport, dport = (start + n for start, n in zip(base, points[0], strict=True))
        packet = dict(sourceIp=ip_text(ip_address(src)), destinationIp=ip_text(ip_address(dst)),
                      sourcePort=sport, destinationPort=dport, protocol=proto, inIface=iface, outIface=None)
        left = expect_path(cell, i, "left", packet, *traces[0])
        right = expect_path(cell, i, "right", packet, *traces[1])
        if left != right and first is None:
            first = i
    expect(remaining, set())
    expect(report["budget"], limits | dict(stepsUsed=limits["maxTotalSteps"] - fuel, regionsUsed=used))
    verdict = "DIFFERENT" if first is not None else "UNKNOWN" if unknown else "EQUIVALENT"
    expect((report["verdict"], report["firstDifference"]), (verdict, first))
    if limits == FULL:
        differs = any(a[-1]["verdict"] != b[-1]["verdict"] for a, b in expected.values())
        expect(verdict, "DIFFERENT" if differs else "EQUIVALENT")
        expect(unknown, False)
    stats[verdict] += 1
    return EXITS[verdict]


def exercise(folder, command, selected):
    rng, stats = random.Random(SEED), Counter()
    for n in range(PAIRS):
        proto = "udp" if n & 2 else "tcp"
        iface = "eth1" if n & 4 else "eth0"
        left = generate(rng, proto, n % 3 == 0)
        right = left if n % 7 == 0 else generate(rng, proto, n % 3 == 1)
        limited = dict(maxRegions=rng.choice([0, 1, 8, 17, 60, 255, 256]),
                       maxSteps=rng.randint(1, 10), maxTotalSteps=rng.randint(0, 120))
        # Advance the same generator for earlier cases when reproducing one pair.
        if selected is not None and selected != n:
            continue
        family, bits = ("ipv6", 128) if n & 1 else ("ipv4", 32)
        src, dst = ("2001:db8:1::", "2001:db8:2::") if n & 1 else ("192.0.2.0", "198.51.100.0")
        base = (int(ip_address(src)), int(ip_address(dst)), 0, 65532)
        query = dict(src=f"{src}/{bits - 2}", dst=f"{dst}/{bits - 2}", proto=proto,
                     inIface=iface, sport=[0, 3], dport=[65532, 65535])
        refs = {}
        for name, policy in (("a", left), ("b", right)):
            refs[name] = {p: oracle(policy, p, proto, iface) for p in POINTS}
            (folder / name).write_bytes(encode(policy, base, bits).encode())
        for a, b, limits in (("a", "b", FULL), ("b", "a", FULL), ("a", "b", limited)):
            answers = {p: (refs[a][p], refs[b][p]) for p in POINTS}
            try:
                args = ["compare-range", a, b, "-", "--family", family]
                data = json.dumps(query | limits).encode()
                code, report = run_checked(command, args, data, EXITS.values(), cwd=folder)
                expect(code, check(report, answers, base, family, proto, iface, limits, stats, uris=(a, b)))
            except Exception:
                print(f"FAIL seed={SEED:#x} --case {n} order={a},{b} query={query | limits}")
                for name in (a, b):
                    print((folder / name).read_text())
                raise
    pairs = PAIRS if selected is None else 1
    print(f"PASS seed={SEED:#x} pairs={pairs} packets/pair={len(POINTS)} reports={3 * pairs}", dict(stats))


def check_zero_limits(folder, command):
    """Zero shared steps still allocate the prefix. Zero slots leave one whole region."""
    rows = [f"-A INPUT -p tcp -m multiport ! --dports {2*i+1},65535 -j ACCEPT" for i in range(6000)]
    policy = "\n".join(["*filter", ":INPUT DROP", *rows, "COMMIT", ""]).encode()
    (folder / "many").write_bytes(policy)
    request = dict(src="192.0.2.1", dst="198.51.100.1", proto="tcp", sport=0, dport=[0, 65535])
    for limits, assigned in [(dict(maxRegions=0), 0), (dict(maxTotalSteps=0), 256)]:
        data = json.dumps(request | limits).encode()
        args = ["compare-range", "many", "many", "-"]
        code, report = run_checked(command, args, data, (3,), cwd=folder)
        check_evidence(report, request | limits, code, uris=("many", "many"))
        expect((report["budget"]["regionsUsed"], report["budget"]["stepsUsed"]), (assigned, 0))
        cells = report["cells"]
        expect([c["reason"]["kind"] for c in cells], ["stepBudget"] * assigned + ["regionLimit"])
        expect(cells[-1]["region"]["dport"], [assigned, 65535])
    print("PASS 6000 negated multiport rules, zero slots vs zero shared steps")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--case", type=int, choices=range(PAIRS), metavar="N", help=f"only pair N (0..{PAIRS - 1})")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        command = build(args)
        exercise(Path(folder), command, args.case)
        if args.case is None:
            check_zero_limits(Path(folder), command)


if __name__ == "__main__":
    main()
