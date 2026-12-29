"""Compare two compare-range CLIs against packet paths, never against each other's grid."""

import argparse
import hashlib
import json
import random
import subprocess
from collections import Counter
from ipaddress import ip_address
from itertools import product
from math import prod
from pathlib import Path

if __package__:
    from . import run
else:
    import run

# run also puts the repository's scripts directory on the import path.
from check_m12 import bounds, check_evidence, expect_path
from check_m163 import EXITS, FULL, charge, encode, generate, oracle
from check_m8b import replay
from check_m8b_ranges import expect


SEED = 0x1643
SIDES = ("left", "right")


def correlated(rng, proto, exclusions):
    """Keep outer axes positive in most pairs so that local filtering actually runs."""
    default, chains = generate(rng, proto, flat=False)
    for rules in chains.values():
        for _, _, selectors, _, _ in rules:
            if not exclusions:
                selectors[:] = [(k, values, neg and k == 3) for k, values, neg in selectors]
    # A singleton and a hole inside a two-address source range. Their positions
    # vary independently of the generated calls, returns and interface tests.
    for n in range(2):
        selectors = [(k, (rng.randrange(4),), k == 3 and n == 1) for k in range(4)]
        if n:
            selectors[0] = (0, rng.choice([(0, 1), (2, 3)]), False)
        chains["INPUT"].insert(0, (proto, None, selectors, ("ACCEPT", "DROP")[n], False))
    return default, chains


def cases():
    # Specify the true policy in integer coordinates before rendering either side.
    def diagonal(drop):
        return "DROP", {"INPUT": [
            ("tcp", None, [(k, (n,), False) for k in range(4)], "DROP" if n == drop else "ACCEPT", False)
            for n in (1, 4)
        ]}

    for name, drop, key, values in [
        ("same", None, "maxTotalSteps", [0, 95, 96, 50000]),
        ("slots", None, "maxRegions", [0, 16, 17, 255, 256]),
        ("early", 1, "maxTotalSteps", [25, 26, 937, 938]),
        ("late", 4, "maxTotalSteps", [71, 72, 50000]),
        ("side", 1, "maxSteps", [1, 2]),
    ]:
        for value in values:
            yield f"{name}-{value}", 8, 32, "tcp", None, (diagonal(None), diagonal(drop)), {key: value}

    rng = random.Random(SEED)
    for n in range(32):
        proto, bits = ("udp" if n & 2 else "tcp"), (128 if n & 1 else 32)
        a = correlated(rng, proto, n % 5 == 0)
        b = a if n % 7 == 0 else correlated(rng, proto, n % 5 == 0)
        limits = dict(maxRegions=rng.choice([1, 8, 17, 60, 255, 256]),
                      maxSteps=rng.randint(1, 12), maxTotalSteps=rng.randint(0, 180))
        for order, pair in (("ab", (a, b)), ("ba", (b, a))):
            for mode, budget in (("full", {}), ("limited", limits)):
                yield f"pair-{n:02}-{order}-{mode}", 4, bits, proto, "eth1", pair, budget


def prepare(width, bits, proto, iface, pair, budget):
    src, dst = ("192.0.2.0", "198.51.100.0") if bits == 32 else ("2001:db8:1::", "2001:db8:2::")
    prefix = bits - (width.bit_length() - 1)
    end = width - 1 if width == 8 else 65535
    base = (int(ip_address(src)), int(ip_address(dst)), 0, end + 1 - width)
    query = dict(src=f"{src}/{prefix}", dst=f"{dst}/{prefix}", proto=proto,
                 sport=[0, width - 1], dport=[base[3], end]) | budget
    if iface:
        query["inIface"] = iface
    expected = {p: tuple(oracle(policy, p, proto, iface) for policy in pair)
                for p in product(range(width), repeat=4)}
    files = {key: encode(policy, base, bits).encode() for key, policy in zip(SIDES, pair, strict=True)}
    files["range.json"] = json.dumps(query, sort_keys=True).encode()
    return query, files, base, expected


def prefix(traces, fuel, limit):
    """Compare only observable instructions, including the next location if started."""
    costs, reason = charge(traces, fuel, limit)
    if not reason:
        return costs, None, traces
    side = reason["side"]
    index = SIDES.index(side)
    return costs, reason, (*traces[:index], traces[index][0][:costs[side]])


def check(report, code, query, base, expected):
    family = "ipv6" if ":" in query["src"] else "ipv4"
    limits = FULL | {k: query[k] for k in FULL if k in query}

    def offsets(region):
        return [range(lo - n, hi - n + 1) for (lo, hi), n in zip(bounds(region, family), base, strict=True)]

    def path(cell, index, side, packet):
        rep = tuple(axis.start for axis in offsets(cell["region"]))
        return expect_path(cell, index, side, packet, *expected[rep][SIDES.index(side)])

    # Shape, successor order, disjointness, volume, quota, summaries and first witness.
    expect(report["diagnostics"], [])
    check_evidence(report, query, code, family=family, uris=SIDES, trace_check=path)
    fuel = limits["maxTotalSteps"]
    decided = {}
    for i, cell in enumerate(report["cells"]):
        if i >= limits["maxRegions"]:
            expect(cell["reason"], dict(kind="regionLimit", side=None, span=None))
            continue
        points = product(*offsets(cell["region"]))
        rep = next(points)
        evidence = prefix(expected[rep], fuel, limits["maxSteps"])
        costs, reason, _ = evidence
        expect(cell["reason"], reason, f"cells[{i}].reason")
        expect([cell[s + "Steps"] for s in SIDES], list(costs.values()), f"cells[{i}].cost")
        if not reason:
            actions = tuple(cell[s]["outcome"]["verdict"] for s in SIDES)
            decided[rep] = actions
        for p in points:
            # A different unexecuted suffix is legal after an interruption.
            if expected[p] != expected[rep] and prefix(expected[p], fuel, limits["maxSteps"]) != evidence:
                raise ValueError(f"cells[{i}]: paths disagree at {rep} and {p}")
            if not reason:
                decided[p] = actions
        fuel -= sum(costs.values())
    expect(report["budget"]["stepsUsed"], limits["maxTotalSteps"] - fuel)
    return decided


def compare(before, after, expected):
    new = after.keys() - before.keys()
    lost = before.keys() - after.keys()
    common = before.keys() & after.keys()
    changes = {p for p, (l, r) in expected.items() if l[-1]["verdict"] != r[-1]["verdict"]}
    return dict(packets=len(expected), different=len(changes), common=len(common), gained=len(new),
                gainedDifferent=len(new & changes), lost=len(lost), lostDifferent=len(lost & changes),
                conflicts=sum(before[p] != after[p] for p in common),
                bothUnknown=len(expected) - len(common) - len(new) - len(lost),
                missedDifferent=len(changes - before.keys() - after.keys()))


def control(role, name, report, decided):
    if name.startswith("pair-"):
        if name.endswith("-full"):
            expect(len(decided), 256, f"{role}/{name}")
        return
    # Independent volumes in traversal order. At source 1 or 4 the local
    # grid has three nested prefixes, one hit, then three suffixes.
    budget = report["budget"]
    if role == "global":
        volumes = [prod(p) for p in product((1, 1, 2, 1, 3), repeat=4)]
        hits = (156, 468)
    else:
        volumes = [512, 64, 8, 1, 1, 6, 48, 384, 1024, 256, 32, 4, 1, 3, 24, 192, 1536]
        hits = (4, 12)
    changed = {"early": hits[0], "side": hits[0], "late": hits[1]}.get(name.split("-")[0])
    assigned = volumes[:budget["maxRegions"]]
    limit, fuel = budget["maxSteps"], budget["maxTotalSteps"]
    spent = known = 0
    first = None
    for i, volume in enumerate(assigned):
        cost = 1 if i == hits[0] else 2 if i == hits[1] else 3
        # Both policies follow the same path up to the terminal action.
        spent += 2 * cost if cost <= limit else limit
        if spent <= fuel and cost <= limit:
            known += volume
            if i == changed:
                first = i
    expect((budget["regionsUsed"], budget["stepsUsed"], len(decided), report["firstDifference"]),
           (len(assigned), min(fuel, spent), known, first), f"{role}/{name}")


def save(path, data):
    path.write_text(json.dumps(data, separators=(",", ":")) + "\n", encoding="utf-8")


def execute(command, folder, query, files, base, expected):
    family = "ipv6" if ":" in query["src"] else "ipv4"
    args = ["compare-range", *SIDES, "range.json", "--family", family]
    proc = subprocess.run([*command, *args], cwd=folder, capture_output=True, timeout=30)
    data = proc.stdout
    (folder / "report.json").write_bytes(data)
    (folder / "stderr.txt").write_bytes(proc.stderr)
    save(folder / "exit.json", proc.returncode)
    if (proc.returncode not in EXITS.values() or proc.stderr or len(data) > run.REPORT_LIMIT
            or not data.endswith(b"}\n") or data.count(b"\n") != 1 or b"\r" in data):
        raise ValueError(f"{folder}: exit {proc.returncode}, stderr={proc.stderr[:250]!r}")
    report = json.loads(data.decode(), object_pairs_hook=run.unique_object, parse_constant=run.invalid_constant)
    decisions = check(report, proc.returncode, query, base, expected)
    first = report["firstDifference"]
    if first is not None:
        cell = report["cells"][first]
        request = {k: cell["region"][k][0] for k in ("src", "dst", "sport", "dport")}
        request.update(proto=query["proto"], maxSteps=report["budget"]["maxSteps"])
        if "inIface" in query:
            request["inIface"] = query["inIface"]
        for side in SIDES:
            replay(command, files[side], family, request, cell[side], 0)
    return report, decisions


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def suite(binaries, output, target, frozen):
    hashes = {role: digest(path) for role, path in binaries.items()}
    if hashes["global"] == hashes["local"]:
        raise ValueError("identical executables")
    if frozen:
        for role, path in (("global", run.REFERENCE), ("local", run.LOCAL)):
            expect(hashes[role], json.loads(path.read_bytes())["meta"]["executables"]["wasm"], role)
    output.mkdir(parents=True)
    summary = dict(seed=SEED, target=target, executables=hashes, cases={})
    totals = Counter()
    for name, *inputs in cases():
        query, files, base, expected = prepare(*inputs)
        root = output / name
        root.mkdir()
        # Map each point in lexicographic order to its pair of full model paths.
        paths, indexes = {}, []
        for pair in expected.values():
            key = json.dumps(pair, separators=(",", ":"))
            indexes.append(paths.setdefault(key, len(paths)))
        save(root / "oracle.json", dict(base=base, paths=list(map(json.loads, paths)), indexes=indexes))
        row = dict(inputSHA256=run.fingerprint(files))
        decisions = {}
        for role, binary in binaries.items():
            folder = root / role
            folder.mkdir()
            for filename, data in files.items():
                (folder / filename).write_bytes(data)
            command = ["moonrun", str(binary), "--"] if target == "wasm" else [str(binary)]
            try:
                report, decided = execute(command, folder, query, files, base, expected)
                control(role, name, report, decided)
            except Exception:
                print(f"FAIL {folder}")
                raise
            decisions[role] = decided
            row[role] = dict(verdict=report["verdict"], firstDifference=report["firstDifference"],
                             decided=len(decided), steps=report["budget"]["stepsUsed"],
                             outputSHA256=digest(folder / "report.json"))
        row["coverage"] = compare(decisions["global"], decisions["local"], expected)
        summary["cases"][name] = row
        totals.update(row["coverage"])
    expect({role: digest(path) for role, path in binaries.items()}, hashes)
    summary["totals"] = dict(totals)
    save(output / "summary.json", summary)
    expect((totals["lost"], totals["conflicts"]), (0, 0))
    expect(totals["gainedDifferent"] > 0, True)
    print(f"PASS {len(summary['cases'])} paired runs, seed={SEED:#x} {dict(totals)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path, help="new evidence directory")
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--frozen", action="store_true", help="require the archived A and B2 Wasm digests")
    args = parser.parse_args()
    if args.frozen and args.target != "wasm":
        parser.error("--frozen requires Wasm")
    suite({"global": args.baseline.resolve(), "local": args.candidate.resolve()},
          args.output, args.target, args.frozen)
