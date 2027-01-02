"""Replay M25 archives. With --rebuild, check both partitions on Native and Wasm."""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples/range-demo"
COMPARE = ROOT / "examples/compare"
FILES = ("before.v4", "after.v4", "query.json", "report.json")
GAIN = (3, 13, "192.0.2.0", 24, 2, 3)
LOSS = (5, 20, "192.0.2.2", 22, 3, 2)


def summary(steps, regions, counts, gained=None, lost=None):
    """Hand counts and first confirmations, independent of the CLI and archived JSON."""
    def witness(item):
        if item is not None:
            return dict(zip(("cell", "steps", "sourceIp", "destinationPort", "leftLine", "rightLine"),
                            item, strict=True))

    index = min((item[0] for item in (gained, lost) if item), default=None)
    verdict = "DIFFERENT" if index is not None else "UNKNOWN" if counts[-1] else "EQUIVALENT"
    return dict(verdict=verdict, firstDifference=index, stepsUsed=steps, regionsUsed=regions,
                counts=dict(zip(("gained", "lost", "sameVerdict", "unknown"), counts, strict=True)),
                first=dict(gained=witness(gained), lost=witness(lost)))


ARCHIVE = {
    12: summary(12, 12, (0, 0, 6, 26)),
    13: summary(13, 12, (2, 0, 6, 24), GAIN),
    41: summary(41, 12, (6, 2, 24, 0), GAIN, LOSS),
}


UFW_LOSS = (0, 6, "192.0.2.10", 80, 5, 2)
UFW = {
    "new": summary(8, 1, (0, 0, 2, 0)),
    "established": summary(4, 1, (0, 0, 2, 0)),
    "related": summary(6, 1, (0, 2, 0, 0), lost=UFW_LOSS),
    "missing": dict(summary(0, 0, (0, 0, 0, 2)), unsupported="state"),
    "related-5": summary(5, 1, (0, 0, 0, 2)),
    "related-6": summary(6, 1, (0, 2, 0, 0), lost=UFW_LOSS),
}


def check(folder, label, expected, mode=None):
    options = [] if mode is None else ["--partition", mode]
    proc = subprocess.run([sys.executable, "-IB", "check_m25.py", *FILES, *options],
                          cwd=folder, capture_output=True, timeout=15)
    if expected is None:
        if proc.returncode != 2 or proc.stdout or not proc.stderr.startswith(b"M25 rejected"):
            raise SystemExit(f"{label}: expected a clean rejection, got {proc.returncode}, {proc.stderr!r}")
        return
    if proc.returncode or proc.stderr:
        raise SystemExit(f"{label}: checker exit {proc.returncode}, stderr={proc.stderr!r}")
    result = json.loads(proc.stdout)
    if json.dumps(result, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise SystemExit(f"{label}: expected {expected}, got {result}")
    return result


def build(folder, target):
    cmd = ["moon", "build", "--release", "--target", target, "--target-dir", str(folder),
           "--output-json", "cmd/main"]
    raw = subprocess.check_output(cmd, cwd=ROOT, timeout=240)
    messages = (json.loads(line) for line in raw.splitlines())
    path, = (item["path"] for item in messages if item.get("$message_type") == "artifact"
             and item["package"].endswith("/cmd/main"))
    return ["moonrun", path, "--"] if target == "wasm" else [path]


def produce(folder, command, label, code, mode, output, error=None):
    proc = subprocess.run([*command, "compare-range", *FILES[:3], "--partition", mode],
                          cwd=folder, capture_output=True, timeout=30)
    expected_errors = [] if error is None else [error]
    if proc.returncode != code or proc.stderr.splitlines() != expected_errors or (error and proc.stdout):
        raise SystemExit(f"{label}: CLI exit {proc.returncode}, stderr={proc.stderr!r}")
    (folder / FILES[3]).write_bytes(proc.stdout)
    if output is not None:
        dest = output / label
        dest.mkdir(parents=True)
        for name in FILES:
            shutil.copyfile(folder / name, dest / name)
        if proc.stderr:
            (dest / "stderr.txt").write_bytes(proc.stderr)
    return proc.stdout


def rebuild(folder, command, label, expected, mode="global", output=None):
    code = {"UNKNOWN": 3, "DIFFERENT": 4, "EQUIVALENT": 0}[expected["verdict"]]
    raw = produce(folder, command, label, code, mode, output)
    check(folder, label, expected, mode)
    return raw


def stage(folder, left, right, query):
    for name, raw in zip(FILES[:3], (left, right, query), strict=True):
        (folder / name).write_bytes(raw)


def examples(folder, commands, output):
    left = (ROOT / "examples/compare/eth-prefix.v4").read_bytes()
    right = (ROOT / "examples/compare/exclusions.v4").read_bytes()
    decided = unknown = 0
    for limit, expected in ARCHIVE.items():
        name = f"ports-{limit}.json"
        stage(folder, left, right, (DEMO / name).read_bytes())
        raw = (DEMO / "reports" / name).read_bytes()
        (folder / FILES[3]).write_bytes(raw)
        result = check(folder, name, expected)
        counts = result["counts"]
        decided += counts["gained"] + counts["lost"] + counts["sameVerdict"]
        unknown += counts["unknown"]
        print(name, json.dumps(result, separators=(",", ":")))
        for target, command in commands.items():
            for mode in ("global", "local"):
                label = f"{target}/{mode}/ports-{limit}"
                # The child has already checked this raw stream against both texts
                # and the query when we additionally compare the archived bytes.
                if rebuild(folder, command, label, expected, mode, output) != raw:
                    raise SystemExit(f"{label}: CLI bytes changed")
    print(f"PASS archives: {decided + unknown} memberships, {decided} decided, {unknown} unknown")


def ufw_examples(folder, commands, output):
    left = (COMPARE / "ufw-before.v4").read_bytes()
    right = (COMPARE / "ufw-after.v4").read_bytes()
    original = COMPARE / "ufw-related.json"
    base = json.loads(original.read_bytes())
    if base.pop("ctstate") != "RELATED":
        raise SystemExit("ufw-related.json: expected RELATED")
    for name, expected in UFW.items():
        path = original if name == "related" else DEMO / "state" / f"{name}.json"
        query = path.read_bytes()
        state, _, fuel = name.partition("-")
        request = base.copy()
        if state != "missing":
            request["ctstate"] = state.upper()
        if fuel:
            request["maxTotalSteps"] = int(fuel)
        if json.loads(query) != request:
            raise SystemExit(f"{path}: unexpected changes from ufw-related.json")
        stage(folder, left, right, query)
        raw = (DEMO / "state" / f"{name}-report.json").read_bytes()
        for mode in ("global", "local"):
            label = f"{mode}/ufw-{name}"
            (folder / FILES[3]).write_bytes(raw)
            check(folder, label, expected, mode)
            for target, cmd in commands.items():
                if rebuild(folder, cmd, f"{target}/{label}", expected, mode, output) != raw:
                    raise SystemExit(f"{target}/{label}: CLI bytes changed")
    print(f"PASS {len(UFW)} UFW archives x 2 partitions: NEW, ESTABLISHED, RELATED, missing, 5/6 steps")


def table(default, *rules):
    lines = ["*filter", f":INPUT {default} [0:0]", *("-A INPUT " + r for r in rules), "COMMIT"]
    return ("\n".join(lines) + "\n").encode()


def boundaries():
    left = (ROOT / "examples/compare/eth-prefix.v4").read_bytes()
    right = (ROOT / "examples/compare/exclusions.v4").read_bytes()
    query = json.loads((DEMO / "ports-41.json").read_bytes())
    # Stop before the first cell, inside a row, at a row boundary and just after.
    for slots, expected in (
        (0, summary(0, 0, (0, 0, 0, 32))),
        (3, summary(10, 3, (0, 0, 6, 26))),
        (4, summary(13, 4, (2, 0, 6, 24), GAIN)),
        (5, summary(17, 5, (2, 0, 8, 22), GAIN)),
    ):
        yield f"regions-{slots}", left, right, dict(query, maxRegions=slots), expected

    left = table("DROP", "-p tcp --dport 23 -j ACCEPT")
    right = table("DROP", "-p tcp --dport 23 -j DROP")
    query = dict(src="192.0.2.0", dst="198.51.100.20", sport=0, dport=[22, 23],
                 proto="tcp", inIface="eth1")
    # 22 needs 2+2, 23 needs 1+1. A one-step cap can leave enough for 23.
    for fuel in range(7):
        same, lost = int(fuel >= 4), int(fuel == 6)
        first = (1, 6, query["src"], 23, 3, 3) if lost else None
        expected = summary(fuel, 2, (0, lost, same, 2 - same - lost), lost=first)
        yield f"shared-{fuel}", left, right, dict(query, maxSteps=2, maxTotalSteps=fuel), expected
    for fuel in (1, 3):
        expected = (summary(1, 2, (0, 0, 0, 2)) if fuel == 1 else
                    summary(3, 2, (0, 1, 0, 1), lost=(1, 3, query["src"], 23, 3, 3)))
        yield f"per-side-{fuel}", left, right, dict(query, maxSteps=1, maxTotalSteps=fuel), expected

    # The roadmap's two-port counterexample. A confirmed change can precede an unknown tail.
    left = table("DROP", "-p tcp --dport 81 -j DROP", "-p tcp -j ACCEPT")
    right = table("DROP", "-p tcp -j ACCEPT")
    for start, slots, expected in (
        (80, 1, summary(3, 1, (0, 0, 1, 1))),
        (80, 2, summary(5, 2, (1, 0, 1, 0), (1, 5, query["src"], 81, 3, 3))),
        (81, 1, summary(2, 1, (1, 0, 0, 1), (0, 2, query["src"], 81, 3, 3))),
    ):
        request = dict(query, dport=[start, start + 1], maxRegions=slots)
        yield f"two-ports-{start}-{slots}", left, right, request, expected

    # Interface miss, first hit before a competing action, and default ACCEPT.
    left = table("ACCEPT", "-i eth2 -p tcp -j DROP", "-s 192.0.2.2/31 -p tcp --dport 0 -j DROP",
                 "-p tcp --dport 0 -j ACCEPT")
    right = table("DROP", "-p tcp --dport 0 -j ACCEPT")
    query = dict(query, src="192.0.2.0/30", sport=65535, dport=[0, 1])
    yield "first-hit", left, right, query, summary(
        19, 4, (2, 4, 2, 0), (2, 13, "192.0.2.2", 0, 4, 3), (1, 10, "192.0.2.0", 1, 2, 2))
    left = table("DROP", "-s 192.0.2.0/31 -p tcp -j ACCEPT", "-s 192.0.2.0 -p tcp --dport 1 -j DROP")
    yield "shadow", left, table("ACCEPT"), query, summary(
        6, 2, (4, 0, 4, 0), gained=(1, 6, "192.0.2.2", 0, 2, 2))
    query = dict(query, src="255.255.255.255", dport=[65535, 65535], maxSteps=1)
    yield "pending-rule", table("ACCEPT"), left, query, summary(2, 1, (0, 0, 0, 1))
    yield "equal", table("ACCEPT"), table("ACCEPT"), query, summary(2, 1, (0, 0, 1, 0))
    left = table("ACCEPT", "-i eth1 -p tcp ! --dport 0 -j DROP")
    right = table("DROP", "-p tcp -m multiport --dports 0,65535 -j ACCEPT")
    yield "first-zero", left, right, dict(query, chain="INPUT", maxTotalSteps=2), summary(
        2, 1, (1, 0, 0, 0), gained=(0, 2, query["src"], 65535, 3, 3))


def partitions():
    """Hand calculations, in global then local order. No report is an oracle."""
    a, b, c = "192.0.2.0", "192.0.2.1", "192.0.2.2"
    query = dict(src=a + "/30", dst="198.51.100.20", sport=42000, dport=[80, 81],
                 proto="tcp", inIface="eth1")
    left = table("DROP", f"-s {a} -p tcp --dport 80 -j DROP", f"-s {c}/31 -p tcp -j ACCEPT")
    right = table("DROP")
    # Cumulative fees 2,6,10,14,17,20 vs 2,6,10,13. The same .2:80
    # witness represents two packets in one partition and four in the other.
    full = summary(13, 4, (0, 4, 4, 0), lost=(3, 13, c, 80, 4, 2))
    none = summary(0, 0, (0, 0, 0, 8))
    for slots, fuel, whole, local in (
        (6, 20, summary(20, 6, (0, 4, 4, 0), lost=(4, 17, c, 80, 4, 2)), full),
        (4, 20, summary(14, 4, (0, 0, 4, 4)), full),
        (6, 12, summary(12, 6, (0, 0, 3, 5)), summary(12, 4, (0, 0, 4, 4))),
        (6, 13, summary(13, 6, (0, 0, 3, 5)), full),
        (6, 17, summary(17, 6, (0, 2, 4, 2), lost=(4, 17, c, 80, 4, 2)), full),
        (0, 0, none, none),
        (1, 20, summary(2, 1, (0, 0, 1, 7)), summary(2, 1, (0, 0, 1, 7))),
        (2, 20, summary(6, 2, (0, 0, 2, 6)), summary(6, 2, (0, 0, 2, 6))),
        (3, 20, summary(10, 3, (0, 0, 3, 5)), summary(10, 3, (0, 0, 4, 4))),
        (4, 0, summary(0, 4, (0, 0, 0, 8)), summary(0, 4, (0, 0, 0, 8))),
    ):
        request = dict(query, maxRegions=slots, maxTotalSteps=fuel)
        yield f"eight-{slots}-{fuel}", left, right, request, (whole, local)

    # The misses that would reach the default stop after line 4. Later
    # regions can still finish. Swapping sides adds one step per interruption.
    capped = dict(query, maxSteps=2, maxTotalSteps=20)
    yield "left-limit", left, right, capped, (
        summary(14, 6, (0, 4, 1, 3), lost=(4, 11, c, 80, 4, 2)),
        summary(9, 4, (0, 4, 1, 3), lost=(3, 9, c, 80, 4, 2)))
    yield "right-limit", right, left, capped, (
        summary(17, 6, (4, 0, 1, 3), gained=(4, 14, c, 80, 2, 4)),
        summary(11, 4, (4, 0, 1, 3), gained=(3, 11, c, 80, 2, 4)))

    other = table("DROP", f"-s {b} -p tcp -j ACCEPT")
    yield "both-directions", left, other, query, (
        summary(24, 6, (2, 4, 2, 0), (2, 12, b, 80, 2, 3), (4, 20, c, 80, 4, 2)),
        summary(16, 4, (2, 4, 2, 0), (2, 12, b, 80, 2, 3), (3, 16, c, 80, 4, 2)))

    # An interior exclusion on the right forces both policies' global cuts,
    # even with no port test on that side. A skipped interface cannot do so.
    hole = f"! -s {b} -p tcp -j DROP"
    fallback = summary(22, 6, (0, 4, 4, 0), lost=(4, 19, c, 80, 4, 3))
    yield "other-side-hole", left, table("DROP", hole), query, (fallback, fallback)
    skipped = (
        summary(26, 6, (0, 4, 4, 0), lost=(4, 22, c, 80, 4, 2)),
        summary(17, 4, (0, 4, 4, 0), lost=(3, 17, c, 80, 4, 2)))
    yield "inactive-hole", left, table("DROP", "-i eth2 " + hole), query, skipped
    yield "outside-port", left, table("DROP", f"! -s {b} -p tcp --dport 82 -j DROP"), query, skipped
    yield "unreachable-hole", left, table("DROP", "-p tcp -j DROP", hole), query, (
        summary(20, 6, (0, 4, 4, 0), lost=(4, 17, c, 80, 4, 3)),
        summary(13, 4, (0, 4, 4, 0), lost=(3, 13, c, 80, 4, 3)))
    # The excluded address is outside the query. The port cut applies to every row.
    outside = table("DROP", "! -s 192.0.2.4 -p tcp --dport 81 -j ACCEPT")
    same_grid = summary(23, 6, (2, 2, 4, 0), (1, 7, a, 81, 2, 3), (4, 20, c, 80, 4, 2))
    yield "outside-source", left, outside, query, (same_grid, same_grid)

    # Intervening interface rule does not replace the last exact selector.
    shadow = table("DROP", f"-s {a}/31 -p tcp -j ACCEPT", f"-i eth1 -s {c}/31 -p tcp --dport 80 -j DROP",
                   f"-s {a} -p tcp --dport 81 -j DROP")
    yield "local-shadow", shadow, right, query, (
        summary(12, 4, (0, 4, 4, 0), lost=(0, 2, a, 80, 3, 2)),
        summary(10, 3, (0, 4, 4, 0), lost=(0, 2, a, 80, 3, 2)))

    # Different sides supply cuts in the first and last row. Four slots
    # reach .1:80 globally, .2:80 locally, at the same total cost.
    early = table("DROP", f"-s {a} -p tcp --dport 80 -j ACCEPT")
    late = table("DROP", f"-s {c}/31 -p tcp --dport 81 -j ACCEPT")
    request = dict(query, dport=[80, 82])
    loss = (0, 3, a, 80, 3, 2)
    yield "loss-first", early, late, request, (
        summary(34, 9, (2, 1, 9, 0), (7, 30, c, 81, 2, 3), loss),
        summary(22, 6, (2, 1, 9, 0), (4, 18, c, 81, 2, 3), loss))
    yield "inner-tail", early, late, dict(request, maxRegions=4), (
        summary(15, 4, (0, 1, 3, 8), lost=loss), summary(15, 4, (0, 1, 7, 4), lost=loss))

    # Only port 82 matches the negated list. Excluding a boundary address
    # leaves one interval, excluding .1 leaves two and disables local cuts.
    request = dict(query, dport=[80, 83])
    both = summary(25, 9, (0, 3, 13, 0), lost=(1, 5, a, 82, 3, 2))
    for excluded, whole, local in (
        (a, summary(17, 6, (0, 3, 13, 0), lost=(4, 14, b, 82, 3, 2)),
         summary(11, 4, (0, 3, 13, 0), lost=(2, 8, b, 82, 3, 2))),
        ("192.0.2.3", summary(17, 6, (0, 3, 13, 0), lost=(1, 5, a, 82, 3, 2)),
         summary(11, 4, (0, 3, 13, 0), lost=(1, 5, a, 82, 3, 2))),
        (b, both, both),
    ):
        rule = f"! -s {excluded} -p tcp -m multiport ! --dports 83,81,80 -j ACCEPT"
        yield f"exclude-{excluded}", table("DROP", rule), right, request, (whole, local)


def user_table(*rows):
    return ("\n".join(("*filter", ":INPUT DROP [0:0]", ":REVIEW - [0:0]", *rows, "COMMIT")) + "\n").encode()


def user_chains():
    """Two-port hand counts, then caller bounds and fallback counterexamples."""
    a, b, c = "192.0.2.0", "192.0.2.1", "192.0.2.2"
    query = dict(src=a + "/32", dst="198.51.100.20", sport=42000, dport=[80, 81],
                 proto="tcp", inIface="eth1", maxRegions=2)
    jump, allow = "-A INPUT -j REVIEW", "-A INPUT -j ACCEPT"
    deny = "-A REVIEW -p tcp --dport 81 -j DROP"
    back = "-A REVIEW -j RETURN"
    after = table("DROP", "-j ACCEPT")
    empty = table("DROP")
    fall = user_table(jump, allow, deny)
    for name, before in (("explicit", user_table(jump, allow, deny, back)), ("fallthrough", fall)):
        for fuel in range(9):
            done = int(fuel == 8)
            same = int(fuel >= 5)
            first = (1, 8, a, 81, 6, 3) if done else None
            expected = summary(fuel, 2, (done, 0, same, 2 - same - done), first)
            request = dict(query, maxTotalSteps=fuel)
            yield f"{name}-{fuel}", before, after, request, (expected, expected)
            if fuel in (7, 8):
                loss = (1, 8, a, 81, 3, 6) if done else None
                reverse = summary(fuel, 2, (0, done, 1, 1 - done), lost=loss)
                yield f"{name}-reverse-{fuel}", after, before, request, (reverse, reverse)

        # 80 stops inside REVIEW or immediately after returning to INPUT.
        # 81 still finishes in 2+1 steps, even with the cap set to two.
        for limit in (2, 3):
            request = dict(query, maxTotalSteps=8, maxSteps=limit)
            l = summary(limit + 3, 2, (1, 0, 0, 1), (1, limit + 3, a, 81, 6, 3))
            r = summary(limit + 4, 2, (0, 1, 0, 1), lost=(1, limit + 4, a, 81, 3, 6))
            yield f"{name}-left-{limit}", before, after, request, (l, l)
            yield f"{name}-right-{limit}", after, before, request, (r, r)
        tie = summary(2, 2, (0, 0, 0, 2))
        request = dict(query, maxTotalSteps=2, maxSteps=2)
        yield f"{name}-tie", before, after, request, (tie, tie)

    # Both sides call a chain with the same name but different instructions.
    # 80 costs 4+2. Only at 12 does 81 also have a confirmed verdict pair.
    other = user_table(jump, allow, deny.replace("81", "80"), back)
    loss = (0, 6, a, 80, 5, 6)
    gain = (1, 12, a, 81, 6, 5)
    for fuel in (11, 12):
        expected = (summary(11, 2, (0, 1, 0, 1), lost=loss) if fuel == 11 else
                    summary(12, 2, (1, 1, 0, 0), gain, loss))
        yield f"dual-{fuel}", fall, other, dict(query, maxTotalSteps=fuel), (expected, expected)
    swap = summary(12, 2, (1, 1, 0, 0), (0, 6, a, 80, 6, 5), (1, 12, a, 81, 5, 6))
    yield "dual-swap", other, fall, query, (swap, swap)

    # A jump at the end still has a continuation: charge the INPUT policy.
    for name, before, cost in (
        ("empty", user_table(jump), 3),
        ("twice", user_table(jump, jump), 5),
        ("return-last", user_table(jump, back), 3),
        ("hidden-cut", user_table(jump, back, deny), 3),
        ("after-stop", user_table("-A INPUT -j DROP", jump, deny), 1),
        ("iface-miss", user_table("-A INPUT -i eth2 -j REVIEW", deny), 2),
        ("port-miss", user_table("-A INPUT -p tcp --dport 82 -j REVIEW", deny), 2),
    ):
        expected = summary(cost + 1, 1, (0, 0, 2, 0))
        yield name, before, empty, query, (expected, expected)
    pending = summary(2, 1, (0, 0, 0, 2))
    yield "pending-policy", user_table(jump), empty, dict(query, maxSteps=2), (pending, pending)
    resumed = user_table(jump, "-A INPUT -p tcp --dport 80 -j ACCEPT", back)
    both = summary(9, 2, (0, 1, 1, 0), lost=(0, 4, a, 80, 5, 2))
    yield "resumed-cut", resumed, empty, query, (both, both)
    repeated = user_table(":MARK - [0:0]", jump, back, "-A INPUT -j MARK",
                          "-A MARK -p tcp --dport 81 -j ACCEPT", jump)
    both = summary(14, 2, (0, 1, 1, 0), lost=(1, 14, a, 81, 8, 2))
    yield "interleaved", repeated, empty, query, (both, both)

    request = dict(query, src=a + "/30", maxRegions=8)
    caller = f"-A INPUT -s {a}/31 -j REVIEW"
    hit = (1, 8, a, 81, 6, 3)
    local = summary(16, 4, (1, 0, 7, 0), hit)
    global_grid = summary(24, 6, (1, 0, 7, 0), hit)
    for name, cond in (("clipped", f"-s {a}"), ("clipped-neg", f"! -s {b}")):
        child = user_table(caller, allow, f"-A REVIEW {cond} -p tcp --dport 81 -j DROP")
        yield name, child, after, request, (global_grid, local)
        tail = summary(18, 4, (1, 0, 3, 4), hit)
        yield name + "-tail", child, after, dict(request, maxRegions=4), (tail, local)
    # Negated source calls retain the parent bound for scanning only.
    hidden = user_table(f"-A INPUT ! -s {a} -j REVIEW", f"-A REVIEW -s {a} -p tcp --dport 80 -j DROP")
    yield "negated-caller", hidden, empty, request, (
        summary(16, 4, (0, 0, 8, 0)), summary(11, 3, (0, 0, 8, 0)))
    # An explicit tcp terminal cannot shadow an all-protocol jump.
    terminal = f"-A INPUT -s {a}/31 -p tcp -j DROP"
    mixed = user_table(terminal, f"-A INPUT -s {a} -j REVIEW", deny)
    yield "protocol-shadow", mixed, empty, request, (
        summary(16, 6, (0, 0, 8, 0)), summary(10, 4, (0, 0, 8, 0)))
    shadow = user_table(terminal, f"-A INPUT -s {a} -p tcp -j REVIEW", deny)
    same = summary(6, 2, (0, 0, 8, 0))
    yield "shadowed-call", shadow, empty, request, (same, same)

    # A partial RETURN can shadow a more specific terminal inside REVIEW.
    covered = user_table(jump, f"-A REVIEW -s {a}/31 -j RETURN",
                         f"-A REVIEW -s {a} -p tcp --dport 81 -j ACCEPT")
    same = summary(10, 2, (0, 0, 8, 0))
    yield "return-shadow", covered, empty, request, (same, same)
    # A hole inside the right chain globalizes the left side's port cut.
    sparse = table("DROP", f"-s {a} -p tcp --dport 80 -j ACCEPT")
    hole = user_table(jump, f"-A REVIEW ! -s {b} -j DROP")
    globalized = summary(27, 6, (0, 1, 7, 0), lost=(0, 3, a, 80, 3, 5))
    yield "opposite-hole", sparse, hole, request, (globalized, globalized)

    # The call admits 80,81,84,85. Child port 82 must not split 82-83.
    ports = dict(query, dport=[80, 85], maxRegions=6)
    call = "-A INPUT -p tcp -m multiport ! --dports 82,83 -j REVIEW"
    for neg, pos, steps, port in (("", 0, 3, 80), ("! ", 1, 8, 81)):
        child = user_table(call, f"-A REVIEW -p tcp -m multiport {neg}--dports 80,82,85 -j ACCEPT")
        same = summary(19, 5, (0, 2, 4, 0), lost=(pos, steps, a, port, 5, 2))
        yield f"discrete-{port}", child, empty, ports, (same, same)

    # The exclusion is interior to the incoming /30, not just the query /29.
    wide = dict(request, src=a + "/29", maxRegions=16)
    prefix = f"-A INPUT -s {a}/30 -j REVIEW"
    interior = user_table(prefix, f"-A REVIEW ! -s {b} -p tcp --dport 80 -j ACCEPT")
    same = summary(32, 8, (0, 3, 13, 0), lost=(0, 3, a, 80, 5, 2))
    yield "child-hole", interior, empty, wide, (same, same)
    swapped = summary(32, 8, (3, 0, 13, 0), (0, 3, a, 80, 2, 5))
    yield "child-hole-right", empty, interior, wide, (swapped, swapped)
    edge = user_table(prefix, f"-A REVIEW ! -s {a} -p tcp --dport 80 -j ACCEPT")
    yield "child-edge", edge, empty, wide, (
        summary(24, 6, (0, 3, 13, 0), lost=(2, 13, b, 80, 5, 2)),
        summary(16, 4, (0, 3, 13, 0), lost=(1, 8, b, 80, 5, 2)))

    # A third distinct call adds a full-query scan. A duplicate does not.
    def shared(third):
        return user_table(*(f"-A INPUT -s {ip} -j REVIEW" for ip in (a, b, third)),
                          "-A REVIEW -s 192.0.2.5 -p tcp --dport 80 -j ACCEPT")
    yield "third-call", shared(c), empty, wide, (
        summary(72, 12, (0, 0, 16, 0)), summary(41, 7, (0, 0, 16, 0)))
    same = summary(21, 3, (0, 0, 16, 0))
    yield "duplicate-call", shared(b), empty, wide, (same, same)

    # The second caller alone exposes 81.
    second = user_table(f"-A INPUT -s {a} -j REVIEW", f"-A INPUT -s {b} -j REVIEW",
                        f"-A REVIEW -s {b} -p tcp --dport 81 -j ACCEPT")
    yield "second-call", second, empty, request, (
        summary(30, 6, (0, 1, 7, 0), lost=(3, 22, b, 81, 6, 2)),
        summary(20, 4, (0, 1, 7, 0), lost=(2, 16, b, 81, 6, 2)))
    conditional = user_table(jump, allow, "-A REVIEW -p tcp --dport 80 -j RETURN",
                             "-A REVIEW -j DROP")
    both = summary(8, 2, (0, 1, 1, 0), lost=(0, 4, a, 80, 5, 2))
    yield "conditional-return", conditional, empty, query, (both, both)


def state_cases():
    """The same state can enable a call, suppress a cut, or stop a chain."""
    a = "192.0.2.0"
    query = dict(src=a + "/30", dst="198.51.100.20", sport=42000, dport=[80, 81],
                 proto="tcp", inIface="eth1", ctstate="RELATED")
    match = "-m conntrack --ctstate"
    call = f"-A INPUT -i eth+ -s {a}/31 {match} established,RELATED -j REVIEW"
    deny = f"-A REVIEW -s {a} -p tcp --dport 81 {match} RELATED -j DROP"
    before = user_table(call, "-A INPUT -j ACCEPT", deny)
    # Only .0:81 differs. The skipped NEW exclusion on the right must
    # neither split .0-.1 nor force the global port grid.
    after = table("DROP", f"! -s 192.0.2.1 {match} NEW -j DROP", "-j ACCEPT")
    first = (1, 10, a, 81, 6, 4)
    yield "state-call", before, after, query, (
        summary(30, 6, (1, 0, 7, 0), first), summary(20, 4, (1, 0, 7, 0), first))
    allow = table("DROP", "-j ACCEPT")
    missed = summary(3, 1, (0, 0, 8, 0))
    for name, request in (("jump", dict(query, ctstate="NEW")), ("iface", dict(query, inIface="wan0"))):
        yield f"state-miss-{name}", before, allow, request, (missed, missed)

    # Even a matching state test is not an exact five-tuple for shadow pruning.
    shadow = table("DROP", f"-s {a}/31 {match} RELATED -j ACCEPT", f"-s {a} -p tcp --dport 80 -j DROP")
    loss = (0, 2, a, 80, 3, 2)
    empty = table("DROP")
    yield "state-shadow", shadow, empty, query, (
        summary(16, 6, (0, 4, 4, 0), lost=loss), summary(10, 4, (0, 4, 4, 0), lost=loss))
    back = user_table("-A INPUT -j REVIEW", f"-A REVIEW {match} NEW,RELATED -j RETURN", deny)
    returned = summary(4, 1, (0, 0, 8, 0))
    yield "state-return", back, empty, query, (returned, returned)

    request = dict(query)
    del request["ctstate"]
    unused = summary(2, 1, (0, 0, 8, 0))
    yield "state-unused", user_table(deny), empty, request, (unused, unused)
    # Diagnostics follow declaration order, not interleaved source lines.
    hidden = user_table("-A INPUT -j DROP", deny, "-A INPUT -i wan0 -j REVIEW",
                        f"-A INPUT {match} ESTABLISHED -j DROP")
    missing = dict(summary(0, 0, (0, 0, 0, 8)), unsupported="state")
    yield "state-static", empty, hidden, dict(request, maxRegions=0, maxTotalSteps=0), (missing, missing)
    limited = summary(0, 0, (0, 0, 0, 8))
    yield "state-zero", empty, hidden, dict(query, maxRegions=0), (limited, limited)

    left = (COMPARE / "ufw-before.v4").read_bytes()
    right = (COMPARE / "ufw-after.v4").read_bytes()
    original = json.loads((COMPARE / "ufw-related.json").read_bytes())
    reverse = summary(6, 1, (2, 0, 0, 0), gained=(0, 6, original["src"], 80, 2, 5))
    yield "state-reverse", right, left, original, (reverse, reverse)
    capped = summary(5, 1, (0, 0, 0, 2))
    yield "state-tie", left, right, dict(original, maxSteps=3, maxTotalSteps=5), (capped, capped)


def invalid_chains():
    """Actual CLI results may be diagnoses, unknowns or valid out-of-profile comparisons."""
    query = dict(src="192.0.2.0/32", dst="198.51.100.20", sport=42000, dport=[80, 81],
                 proto="tcp", inIface="eth1", maxRegions=2, maxTotalSteps=8)
    jump = "-A INPUT -j REVIEW"
    for name, code, rows in (
        ("goto", 4, ["-A INPUT -g REVIEW"]),
        ("nested", 4, [":Z - [0:0]", jump, "-A REVIEW -j Z"]),
        ("input-return", 4, ["-A INPUT -j RETURN"]),
        ("missing", 3, ["-A INPUT -j BAD"]),
        ("self", 3, [jump, "-A REVIEW -j REVIEW"]),
        ("builtin", 3, ["-A INPUT -j INPUT"]),
        ("duplicate", 2, [":REVIEW - [0:0]", jump]),
        ("undeclared", 2, ["-A BAD -j ACCEPT"]),
    ):
        yield name, user_table(*rows), table("DROP", "-j ACCEPT"), query, code


def compare_grids(folder, commands, output, scenarios):
    count = different = 0
    for label, left, right, request, expected in scenarios:
        stage(folder, left, right, json.dumps(request).encode())
        grids = []
        for mode, result in zip(("global", "local"), expected, strict=True):
            reports = [rebuild(folder, cmd, f"{target}/{mode}/{label}", result, mode, output)
                       for target, cmd in commands.items()]
            if reports[0] != reports[1]:
                raise SystemExit(f"{label}/{mode}: Native and Wasm bytes differ")
            grids.append(reports[0])
        if grids[0] != grids[1]:
            different += 1
            for raw, wrong in zip(grids, ("local", "global"), strict=True):
                (folder / FILES[3]).write_bytes(raw)
                check(folder, f"{label}/wrong-{wrong}", None, wrong)
        count += 1
    print(f"PASS {count} cases x 2 partitions x 2 targets: identical across targets, "
          f"{different} different grids rejected in both wrong modes")


def check_negative_output(label, code, raw, parse_code="PARSE003"):
    # A syntax rejection alone would also succeed with an empty CLI stream.
    obj = json.loads(raw)
    if code == 2:
        valid = set(obj) == {"diagnostics"} and obj["diagnostics"][0]["code"] == parse_code
    else:
        cell, = obj["cells"]
        if code == 3:
            valid = (obj["verdict"] == "UNKNOWN" and obj["diagnostics"]
                     and cell["reason"]["kind"] == "unsupported" and not obj["budget"]["stepsUsed"])
        else:
            valid = (obj["verdict"] == "DIFFERENT" and obj["firstDifference"] == 0
                     and not obj["diagnostics"] and cell["left"] and cell["right"])
    if not valid:
        raise SystemExit(f"{label}: unexpected out-of-profile CLI evidence")


def reject_chains(folder, commands, output):
    for name, left, right, request, code in invalid_chains():
        stage(folder, left, right, json.dumps(request).encode())
        reports = []
        for target, cmd in commands.items():
            label = f"rejected/{target}/{name}"
            raw = produce(folder, cmd, label, code, "global", output)
            check_negative_output(label, code, raw)
            check(folder, label, None, "global")
            reports.append(raw)
        if reports[0] != reports[1]:
            raise SystemExit(f"{name}: Native and Wasm rejection inputs differ")
    print("PASS invalid and out-of-profile chains on Native and Wasm")


def reject_states(folder, commands, output):
    left = (COMPARE / "ufw-before.v4").read_bytes()
    right = (COMPARE / "ufw-after.v4").read_bytes()
    query = (COMPARE / "ufw-related.json").read_bytes()
    error = b"moon-fwcheck: ctstate must be NEW, ESTABLISHED or RELATED"
    for name, before, request, code, stderr in (
        ("bad-query", left, query.replace(b"RELATED", b"related"), 2, error),
        ("empty-member", left.replace(b",RELATED", b","), query, 2, None),
        ("invalid-member", left.replace(b",RELATED", b",INVALID"), query, 3, None),
        ("negated", left.replace(b"--ctstate", b"! --ctstate"), query, 3, None),
    ):
        stage(folder, before, right, request)
        for mode in ("global", "local"):
            reports = []
            for target, cmd in commands.items():
                label = f"rejected/{target}/{mode}/state-{name}"
                raw = produce(folder, cmd, label, code, mode, output, stderr)
                if stderr is None:
                    check_negative_output(label, code, raw, "PARSE004")
                    diagnostic, = json.loads(raw)["diagnostics"]
                    expected = ("left", "before.v4", 0, 5, "PARSE004" if code == 2 else "state")
                    actual = (diagnostic["side"], diagnostic["sourceUri"], diagnostic["tableIndex"],
                              diagnostic["span"]["line"], diagnostic["code"])
                    if actual != expected:
                        raise SystemExit(f"{label}: unexpected state diagnostic {actual!r}")
                check(folder, label, None, mode)
                reports.append(raw)
            if reports[0] != reports[1]:
                raise SystemExit(f"{name}/{mode}: Native and Wasm rejection inputs differ")
    print("PASS invalid queries, malformed rules and unsupported state selectors on both targets and partitions")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="build and run both CLI targets")
    parser.add_argument("--output", type=Path, help="retain builds and four-file cases in a new directory")
    args = parser.parse_args()
    with ExitStack() as stack:
        if args.output is None:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="fw-m25-")))
        else:
            if not args.rebuild:
                parser.error("--output requires --rebuild")
            root = args.output.resolve()
            if root.exists():
                parser.error("--output must be a new directory")
            root.mkdir(parents=True)
        folder = root / "portable"
        folder.mkdir()
        shutil.copyfile(ROOT / "scripts/check_m25.py", folder / "check_m25.py")
        commands = {t: build(root / "build", t) for t in ("native", "wasm")} if args.rebuild else {}
        examples(folder, commands, args.output)
        ufw_examples(folder, commands, args.output)
        if commands:
            count = 0
            for label, left, right, query, expected in boundaries():
                stage(folder, left, right, json.dumps(query).encode())
                reports = [rebuild(folder, cmd, f"{target}/global/{label}", expected, output=args.output)
                           for target, cmd in commands.items()]
                if reports[0] != reports[1]:
                    raise SystemExit(f"{label}/global: Native and Wasm bytes differ")
                count += 1
            print(f"PASS 3 CLI reports x 2 partitions and {count} boundary cases: identical across targets")
            compare_grids(folder, commands, args.output, partitions())
            compare_grids(folder, commands, args.output, user_chains())
            compare_grids(folder, commands, args.output, state_cases())
            reject_chains(folder, commands, args.output)
            reject_states(folder, commands, args.output)


if __name__ == "__main__":
    main()
