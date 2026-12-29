"""Inject one fault at a time into the range CLI and require the specific evidence error."""

import json
import shutil
import tempfile
from pathlib import Path

from check_m8b import run
from check_m8b_mutations import build_cli
from check_m8b_ranges import expect
from cli_runner import ROOT


QUERY = dict(src="192.0.2.1", dst="198.51.100.1", proto="tcp", sport=1000, dport=[22, 23])
EMPTY = "*filter\n:INPUT DROP\nCOMMIT\n"
PORT = EMPTY.replace("COMMIT", "-A INPUT -p tcp --dport 23 -j ACCEPT\nCOMMIT")
CHILD = EMPTY.replace("COMMIT", ":X -\n-A INPUT -i eth+ -g X\n-A X -p udp ! --dport 22 -j ACCEPT\nCOMMIT")
# The controls include charges and first difference, not just CLI status.
CONTROLS = {
    "right": (EMPTY, PORT, QUERY, ("DIFFERENT", 1, 5)),
    "iface": (EMPTY, PORT.replace("-A INPUT ", "-A INPUT -i eth+ "),
              QUERY | dict(inIface="eth1"), ("DIFFERENT", 1, 5)),
    "address": (EMPTY, EMPTY.replace("COMMIT", "-A INPUT -s 192.0.2.1 -j ACCEPT\nCOMMIT"),
                QUERY | dict(src="192.0.2.0/31"), ("DIFFERENT", 1, 5)),
    "successor": (EMPTY.replace("DROP", "ACCEPT"), PORT.replace("23", "21:22"), QUERY, ("DIFFERENT", 1, 5)),
    "child": (EMPTY, CHILD, QUERY | dict(src="2001:db8::1", dst="2001:db8:1::1",
                                      proto="udp", inIface="eth1"), ("DIFFERENT", 1, 7)),
    "carry": (EMPTY, EMPTY.replace("COMMIT", "-A INPUT -s 2001:db8:0:1::/64 -j ACCEPT\nCOMMIT"),
              QUERY | dict(src="2001:db8::/63", dst="2001:db8:1::1"), ("DIFFERENT", 1, 5)),
    "pending": (EMPTY, PORT, QUERY | dict(dport=22, maxTotalSteps=2), ("UNKNOWN", None, 2)),
    "zero": (EMPTY, EMPTY, QUERY | dict(maxRegions=0), ("UNKNOWN", None, 0)),
    "equal": (EMPTY, EMPTY, QUERY, ("EQUIVALENT", None, 2)),
}
MIXED = "nonuniform comparison cell"
SUMMARY = "comparison summary changed after evaluation"
CASES = [
    ("right", "match_space", "other.ranges[i].end < a.start", "other.ranges[i].end <= a.start", MIXED),
    ("address", "ipv4", "self.start <= other.end && other.start <= self.end",
     "self.start < other.end && other.start <= self.end", MIXED),
    ("iface", "partition", "name.has_prefix(prefix)", "name == p && name.has_prefix(prefix)", MIXED),
    ("right", "comparison_regions", "comparison_cuts(self.right, domain, self.in_iface, cuts, on_cut?)", "", MIXED),
    ("successor", "partition", "if lo <= end && end < hi {",
     "if lo <= end && end < hi && !(start < lo && end == lo) {", MIXED),
    ("child", "partition", "if scope is Partial {", "if scope is Partial && name == entry {", MIXED),
    ("carry", "partition", "cut(raw.start, raw.end) },\n        next_ipv6,",
     "if raw.start.hi == r.start.hi { cut(raw.start, raw.end) } },\n        next_ipv6,", MIXED),
    ("pending", "comparison_regions", "StepBudget(side, Some(span))",
     "StepBudget(side, Some(@lib.SourceSpan::new(99, 1, 1)))", "inconsistent pending comparison instruction"),
    ("zero", "iptables_adapter", "    origin,\n    ipv6: parsed.policy.is_ipv6,",
     '    origin: { ..origin, chain: "OUTPUT", },\n    ipv6: parsed.policy.is_ipv6,',
     "comparison policy does not match the admitted input"),
    ("right", "comparison", "    verdict,\n    original_query:",
     "    verdict: if verdict is Different(_) { Different(0) } else { verdict },\n    original_query:", SUMMARY),
    ("equal", "comparison", "    steps_used,\n    cells,",
     "    steps_used: steps_used + 1,\n    cells,", SUMMARY),
]


def check_case(tree, command, name, error=None):
    left, right, query, result = CONTROLS[name]
    (tree / "left").write_bytes(left.encode())
    (tree / "right").write_bytes(right.encode())
    family = "ipv6" if ":" in query["src"] else "ipv4"
    args = ["compare-range", "left", "right", "-", "--family", family]
    data = json.dumps(query).encode()
    if error:
        # run also requires empty stdout. Build errors, timeouts and unrelated failures propagate.
        stderr = run(command, args, data, 2, cwd=tree, error=True)
        expect(stderr, f"moon-fwcheck: {error}\n".encode(), name)
    else:
        code = {"DIFFERENT": 4, "UNKNOWN": 3, "EQUIVALENT": 0}[result[0]]
        report = run(command, args, data, code, cwd=tree)
        expect((report["verdict"], report["firstDifference"], report["budget"]["stepsUsed"]), result, name)


def controls(tree):
    command = build_cli(tree)
    for name in CONTROLS:
        check_case(tree, command, name)


def main():
    with tempfile.TemporaryDirectory(prefix="fwcheck-m163-") as tmp:
        tree = Path(tmp)
        for file in [*ROOT.glob("*.mbt"), ROOT / "README.md", ROOT / "moon.pkg", ROOT / "moon.mod"]:
            shutil.copyfile(file, tree / file.name)
        for folder in ("internal", "cmd/main"):
            shutil.copytree(ROOT / folder, tree / folder)
        controls(tree)
        for name, source, old, new, error in CASES:
            folder = tree if source in ("match_space", "ipv4") else tree / "internal/verify"
            path = folder / f"{source}.mbt"
            original = path.read_bytes()
            text = original.decode().replace("\r\n", "\n")
            if text.count(old) != 1 or old == new:
                raise ValueError(f"{name}: expected one unique change in {source}")
            try:
                path.write_bytes(text.replace(old, new).encode())
                check_case(tree, build_cli(tree), name, error)
                print("killed", source, name, flush=True)
            finally:
                path.write_bytes(original)
        controls(tree)
    print(f"PASS {len(CASES)} M16.3 mutations, {len(CONTROLS)} CLI controls before and after")


if __name__ == "__main__":
    main()
