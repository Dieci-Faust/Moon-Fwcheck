"""Check the eleven M11 review regressions, one change per isolated Wasm run."""

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple

from check_m8b_mutations import MODULE, difference
from cli_runner import ROOT


VERIFY = "internal/verify"
REGIONS = "comparison_regions.mbt"
REFERENCE = "m11_reference_wbtest.mbt"
CELLS = "m11_regions_wbtest.mbt"
IPV4 = "m11_ipv4_wbtest.mbt"
CONSISTENCY = "m11_consistency_wbtest.mbt"
CONTROLS = {CELLS: 9, IPV4: 2}
LIMITS = "M11 shorter aggregate fuel, ties and subsequent cells have distinct stops"
OVERLAP = "M11 four insertions, overlapping CIDRs, sparse ports and every step boundary"
PREDICTION = "assert_eq(self.model.predict(p, limit), hand)"


class Mutation(NamedTuple):
    label: str
    source: str
    old: str
    new: str
    test: str
    title: str
    assertion: str
    message: str
    context: str = ""


# Match the complete output of the existing MoonBit assertions. In particular
# the IPv4 fixtures print the failing packet or rule before the shared assertion.
CASES = [
    Mutation("disjoint", REGIONS, "if !rule.space.overlaps(domain) {\n      continue\n    }", "", CELLS,
             "M11 irrelevant boundaries do not spend the last region or erase trace steps",
             'assert_eq(cells.map(c => c.region.dport.to_string()), ["0:255", "256"])',
             difference('["0", "1", "2:256"]', '["0:255", "256"]')),
    # Skip the terminal instead of stopping. Retaining it as a shadow would
    # mask this fault by pruning the very cuts the mutation must expose.
    Mutation("terminal", REGIONS, "if rule.space.contains(domain) {\n      break\n    }",
             "if rule.space.contains(domain) {\n      continue\n    }", CELLS,
             "M11 prunes only outside the full tuple and stops each side independently",
             'assert_eq(cells.map(c => c.region.dport.to_string()), [\n    "0:4", "5", "6", "7", "8:9",\n  ])',
             difference('["0:3", "4", "5", "6", "7", "8:9"]', '["0:4", "5", "6", "7", "8:9"]')),
    Mutation("right-cuts", REGIONS, "comparison_cuts(self.right, domain, cuts, on_cut?)", "", CELLS,
             "M11 genuinely relevant odd ports keep the final unallocated cell",
             "assert_eq(cells.length(), 257)", difference(1, 257)),
    Mutation("tie", REGIONS, "remaining < max_steps", "remaining <= max_steps", CELLS, LIMITS,
             r'fail("wrong stopping side or reason, steps=\{steps} total=\{total}")',
             "wrong stopping side or reason, steps=1 total=1"),
    Mutation("right-fuel", REGIONS, "remaining - left_steps,", "remaining,", CELLS,
             "M11 only full original traces are paired at the exact shared limit",
             "assert_eq(spent, prefix[i].min(total))", difference(21, 20)),
    Mutation("zero-fuel", REGIONS, "partition(r, cuts, self.max_regions)",
             "partition(r, cuts, if self.max_total_steps == 0 { 0 } else { self.max_regions })", CELLS,
             "M11 zero steps still allocate the exact region prefix",
             "assert_eq(cells.length(), 6)", difference(1, 6)),
    Mutation("short-trace", REGIONS, "max_steps: limit,", "max_steps: limit.min(1),", CELLS, LIMITS,
             r'fail("\{msg}, steps=\{steps} total=\{total}")',
             "incomplete comparison step allowance, steps=2 total=2"),
    Mutation("source-low", REFERENCE, "r.src.0 <= p.src", "(r.src.0 == 0U || r.src.0 < p.src)", IPV4,
             "M11 independent IPv4 source and destination checks for every prefix", PREDICTION,
             difference("{ stop: Pending, steps: 1, position: (2, 1, 6) }",
                        "{ stop: Hit(Permit, 0), steps: 1, position: (5, 1, 2) }",
                        "{\n  stop: -Pending +Hit(Permit, 0),\n  steps: 1,\n  position: (-2 +5, 1, -6 +2),\n}"),
             "left source/1 TCP 128.0.0.0:0 -> 127.255.255.255:65535 limit=1\n"),
    Mutation("destination-high", REFERENCE, "p.dst <= r.dst.1", "p.dst < r.dst.1", IPV4, OVERLAP, PREDICTION,
             difference("{ stop: Pending, steps: 1, position: (7, 1, 2) }",
                        "{ stop: Hit(Permit, 0), steps: 1, position: (9, 1, 2) }",
                        "{ stop: -Pending +Hit(Permit, 0), steps: 1, position: (-7 +9, 1, 2) }"),
             "left overlap TCP 203.0.113.255:42 -> 192.1.0.0:8000 limit=1\n"),
    Mutation("reference-limit", REFERENCE, "if terminal >= limit", "if terminal > limit", IPV4, OVERLAP, PREDICTION,
             difference("{ stop: Hit(Deny, 1), steps: 2, position: (7, 1, 2) }",
                        "{ stop: Pending, steps: 1, position: (7, 1, 2) }",
                        "{ stop: -Hit(Deny, 1) +Pending, steps: -2 +1, position: (7, 1, 2) }"),
             "left overlap TCP 203.0.113.255:42 -> 192.0.255.255:8000 limit=1\n"),
    Mutation("adapter-action", "iptables_adapter.mbt", "Accept => Accept", "Accept => Drop", IPV4, OVERLAP,
             "assert_eq(m11_action(actual.action), expected.action)", difference("Deny", "Permit"),
             "rule at line 9\n"),
]


def witness(tree, case):
    """Resolve the current test and assertion spans without pinning source line numbers."""
    text = (tree / VERIFY / case.test).read_text(encoding="utf-8")
    header = f'test "{case.title}" {{'
    if text.count(header) != 1:
        raise ValueError(f"{case.label}: expected one test named {case.title!r}")
    start = text.index(header)
    line = text.count("\n", 0, start) + 1
    if case.test == IPV4:
        file = CONSISTENCY
        text = (tree / VERIFY / file).read_text(encoding="utf-8")
        start = 0
    else:
        file = case.test
        text = text[:start] + text[start:].partition("\n///|")[0]
    if text.count(case.assertion, start) != 1:
        raise ValueError(f"{case.label}: expected one assertion in {file}")
    i = text.index(case.assertion, start)

    def position(offset):
        row = text.count("\n", 0, offset) + 1
        column = offset - text.rfind("\n", 0, offset)
        return f"{row}:{column}"

    span = f"{position(i)}-{position(i + len(case.assertion))}"
    return (f'{case.context}[{MODULE}] test {VERIFY}/{case.test}:{line} ("{case.title}") '
            f"failed: {VERIFY}/{file}:{span}@{MODULE} FAILED: {case.message}\n"
            "Total tests: 1, passed: 0, failed: 1.\n")


def run_test(tree, test, case=None):
    cmd = ["moon", "test", f"{VERIFY}/{test}", "--target", "wasm", "--release"]
    if case:
        cmd += ["--filter", case.title]
        code, output = 2, witness(tree, case)
    else:
        n = CONTROLS[test]
        code, output = 0, f"Total tests: {n}, passed: {n}, failed: 0.\n"
    p = subprocess.run(cmd, cwd=tree, capture_output=True, timeout=90, encoding="utf-8")
    if (p.returncode, p.stdout, p.stderr) != (code, output, ""):
        label = case.label if case else test
        raise RuntimeError(f"{label}: expected exit {code}\n{output}got exit {p.returncode}\n"
                           f"{p.stdout[-1200:]}\n{p.stderr[-1200:]}")


def inject(tree, case):
    path = tree / VERIFY / case.source
    original = path.read_bytes()
    old, new = case.old.encode(), case.new.encode()
    if original.replace(b"\r\n", b"\n").count(old) != 1 or old == new:
        raise ValueError(f"{case.label}: expected one unique change in {case.source}")
    if old not in original:
        old = old.replace(b"\n", b"\r\n")
        if old not in original:
            raise ValueError(f"{case.label}: mixed line endings in replacement site")
    try:
        path.write_bytes(original.replace(old, new))
        run_test(tree, case.test, case)
    finally:
        path.write_bytes(original)


def main():
    with tempfile.TemporaryDirectory(prefix="fwcheck-m11-") as tmp:
        tree = Path(tmp)
        for source in [*ROOT.glob("*.mbt"), ROOT / "moon.pkg", ROOT / "moon.mod", ROOT / "README.md"]:
            shutil.copyfile(source, tree / source.name)
        shutil.copytree(ROOT / "internal", tree / "internal")
        for test in CONTROLS:
            run_test(tree, test)
        for case in CASES:
            inject(tree, case)
            print("killed", case.label, flush=True)
        for test in CONTROLS:
            run_test(tree, test)
    print(f"PASS {len(CASES)} M11 mutations, {sum(CONTROLS.values())} tests before and after")


if __name__ == "__main__":
    main()
