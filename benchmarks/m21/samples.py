"""M23: keep the independently enumerated packets separate from observed CLI cells."""

import subprocess
import sys
from collections import Counter
from ipaddress import IPv4Address
from itertools import product
from pathlib import Path

if __package__:
    from .workloads import Case
else:
    from workloads import Case

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
sys.path.insert(0, str(ROOT / "scripts"))
from m165 import run as negated
from check_m12 import bounds
from check_m8b_ranges import expect
from check_range_demo import DEMO, decode, read_inputs


GROUPS = {
    "ports": {"00": 18, "01": 6, "10": 2, "11": 6},
    "ssh": {"001000": 255, "001001": 1},
    "negated": {"0000": 4091, "1010": 4, "0101": 1},
}


def cases():
    # Use only input bytes from the demo. No measured report enters the oracle.
    catalog = decode((DEMO / "expected.json").read_bytes())
    inputs = read_inputs(catalog["inputSHA256LF"])
    for name in ("ports-12", "ports-13", "ports-41", "ssh"):
        entry = catalog["cases"][name]
        left, right, query = [inputs[entry[k]] for k in ("left", "right", "query")]
        yield Case(name, left.count(b"-A "), left, right, decode(query), name.split("-")[0])
    left = negated.BEFORE.replace(b"-s 192.0.2.0/30", b"! -s 192.0.2.4/30")
    right = left.replace(b"2006 -j ACCEPT", b"2006 -j DROP")
    yield Case("negated", 2, left, right, negated.QUERY, "negated")


def generate():
    return subprocess.check_output(["moon", "run", "benchmarks/m21/oracle", "--target", "wasm", "--release"],
                                   cwd=ROOT, timeout=120).replace(b"\r\n", b"\n")


def check_reference(case, partition, digest):
    # Independent expected packets are generated separately. Pin the original
    # rectangles, paths and budget suffixes too, using the existing public fixtures.
    if case.kind == "negated":
        expected = negated.LOCAL_SHA if partition == "local" else negated.GLOBAL_SHA
    else:
        expected = decode((DEMO / "expected.json").read_bytes())["cases"][case.name]["stdoutSHA256"]
    expect(digest, expected, case.name + " original report")


def load_truth(raw):
    """Index by full coordinates, never by the bounding box of a group."""
    truth = {k: {} for k in GROUPS}
    groups = {k: Counter() for k in GROUPS}
    # observed/ uses the zero-based position in each sample as the packet ID.
    sample_index = {name: i for i, name in enumerate(GROUPS)}
    previous = None
    for line in raw.splitlines():
        p = decode(line)
        sample = p["sample"]
        point = int(IPv4Address(p["src"])), int(IPv4Address(p["dst"])), p["sport"], p["dport"]
        if sample not in sample_index or any(type(x) is not int for x in point):
            raise ValueError(f"invalid {sample} point {point}")
        position = sample_index[sample], point
        if previous is not None and position <= previous:
            raise ValueError(f"duplicate or out-of-order M23 point: {sample} {point}")
        previous = position
        bits = []
        for side in ("left", "right"):
            matches = p[side]["matches"]
            if len(matches) != {"ports": 1, "ssh": 3, "negated": 2}[sample] or any(type(x) is not bool for x in matches):
                raise ValueError("expected one boolean per rule")
            bits.extend("1" if x else "0" for x in matches)
        groups[sample]["".join(bits)] += 1
        truth[sample][point] = p
    expect({k: dict(c) for k, c in groups.items()}, GROUPS, "M23 group sizes")
    return truth


def check_path(side, answer, trace, sample):
    """Check the observed visits, including failed conditions, against hand-written rule order."""
    start = 6 if sample == "ssh" else 3
    actions = {"ports": ["accept"], "ssh": ["accept", "drop", "accept"],
               "negated": ["accept", "accept" if side == "left" else "drop"]}[sample]
    expect((trace["outcome"]["verdict"], trace["stopSpan"]["line"], len(trace["steps"])),
           (answer["verdict"], answer["line"], answer["steps"]))
    for i, step in enumerate(trace["steps"]):
        if i == len(actions):
            expect((step["span"]["line"], step["event"]), (3 if sample == "ssh" else 2, {"kind": "endOfChain"}))
        else:
            event = dict(kind="matched" if answer["matches"][i] else "skipped", action=dict(kind=actions[i]))
            expect((step["span"]["line"], step["event"]), (start + i, event))


def observe(case, report, expected):
    """One entry per oracle point, in sample order. Cell numbers refer to the unfiltered report."""
    seen = {}
    for i, cell in enumerate(report["cells"]):
        axes = [range(a, b + 1) for a, b in bounds(cell["region"], "ipv4")]
        for point in product(*axes):
            if point in seen or point not in expected:
                raise ValueError(f"repeated or unexpected point {point}")
            reason = cell["reason"]
            if reason is None:
                for side in ("left", "right"):
                    check_path(side, expected[point][side], cell[side], case.kind)
            # Do not project the known truth into an unresolved cell.
            seen[point] = dict(cell=i, reason=reason["kind"] if reason else None)
    if seen.keys() != expected.keys():
        raise ValueError("missing M23 packets")
    return [seen[point] for point in expected]
