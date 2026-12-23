"""Inject the 14 M8b audit regressions in an isolated checkout, one at a time."""

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from check_m8b import check_limits, check_range_limit, write_limit_policy
from cli_runner import ROOT


CLI = "cmd/main/main.mbt"
RANGE = "internal/verify/range.mbt"
REPORT = "internal/verify/range_report.mbt"
TABLE = "@verify.evaluate_ranges(\n          parsed,\n          batch,\n          source_uri~,\n          table_index~"
BUDGET = "let mut remaining = max_total_steps\n  let checks = []\n  for i, req in validated {"
MODULE = "Dieci-Faust/moon_fwcheck"
MAIN_TEST = "cmd/main/verify_wbtest.mbt"
RANGE_TEST = "internal/verify/range_wbtest.mbt"
FORWARD = "range verification uses FORWARD in the selected filter and keeps errors in nat"
UPPER = "range requests preserve a violation on the final port and reject item 17"
MIXED = "unmodeled input and exhausted budgets never erase a definite violation"
PACKETS = "verify reports all 256 packets and rejects item 257"
LAST_PORT = "only the last port violates the default DROP expectation"
PRIORITY = "verify prioritizes parse errors, violations, unknowns and thresholds"
COVERAGE = "UDP rules consume TCP trace steps but only split the UDP request"


def difference(actual, expected, diff=None):
    return f"`{actual} != {expected}`\ndiff:\n" + (diff or f"-{actual} +{expected}")


# Match the entire assertion, including the inline diffs printed for arrays.
# Line numbers can move when adding tests, but the file and title must match.
FALSE = "`false` is not true"
WITNESSES = {
    FORWARD: (MAIN_TEST, {FALSE, difference(0, 4), difference(4, 2)}),
    UPPER: (MAIN_TEST, {FALSE, "rejected 16 valid ranges"}),
    MIXED: (RANGE_TEST, {
        difference("[Some(1), None, None, Some(1)]", "[Some(1), None, None, Some(0)]",
                   "[Some(1), None, None, Some(-1 +0)]"),
        difference("[Violated, Violated]", "[Violated, Unknown]", "[Violated, -Violated +Unknown]"),
    }),
    PACKETS: (MAIN_TEST, {"rejected 256 valid packets"}),
    LAST_PORT: ("internal/verify/partition_wbtest.mbt", {difference('["65533:65535"]', '["65533:65534", "65535"]')}),
    PRIORITY: (MAIN_TEST, {difference(3, 4)}),
    COVERAGE: (RANGE_TEST, {difference("Proven", "Unknown")}),
}

# Each title must select exactly one test. The real 50,000-step boundary
# uses the process-level check instead of a unit test with a reduced budget.
CASES = [
    ("entry", RANGE, "chain: self.chain", 'chain: "INPUT"', FORWARD),
    ("table", CLI, TABLE, TABLE.replace("table_index~", "table_index=None"), FORWARD),
    ("diagnostics", REPORT, "let out = Writer::start(",
     "parsed.diagnostics.clear()\n  let out = Writer::start(", FORWARD),
    ("steps", REPORT, "Traced(result) => self.evidence(result)",
     "Traced(result) => { if result.status == Satisfied { result.trace.steps.clear() }; self.evidence(result) }", UPPER),
    ("packet-limit", CLI, "max_packets=256))", "max_packets=255))", PACKETS),
    ("step-limit", CLI, "let max_total_steps = 50000",
     "let max_total_steps = if opts.ranges { 49999 } else { 50000 }", None),
    ("interface", RANGE, "out_iface?=self.out_iface", "out_iface?=self.in_iface", FORWARD),
    ("witness", REPORT, "check.counterexample.map(@json.to_json).unwrap_or(Json::null())", "Json::null()", UPPER),
    ("first-violation", RANGE, "if counterexample is None && result.status == Violated",
     "if result.status == Violated", MIXED),
    ("upper-cut", "internal/verify/partition.mbt", "lo < start && start <= hi",
     "lo < start && start < hi", LAST_PORT),
    ("no-accept", "internal/verify/verify.mbt", "(Some(Accept), NoAccept) => Violated",
     "(Some(Accept), NoAccept) => Satisfied", PRIORITY),
    ("coverage", RANGE, "part.evidence is Traced({ status: Satisfied, .. })",
     "part.evidence is Traced({ status: Satisfied, .. }) || part.evidence is RegionLimit",
     COVERAGE),
    ("shared-budget", RANGE, BUDGET,
     "let checks = []\n  for i, req in validated {\n    let mut remaining = max_total_steps", MIXED),
    ("range-limit", CLI, "max_ranges=16", "max_ranges=15", UPPER),
]


def classify(code, stdout, stderr, title=None, *, witnesses=WITNESSES):
    """Only a named assertion failure is evidence. Unexpected output stops the run."""
    # moon test exits 2 for a failed assertion. A compiler error can also
    # return a nonzero code, so require the witness and the entire summary.
    lines = stdout.removesuffix("\n").split("\n")
    if not stderr and code == 0 and len(lines) == 1:
        summary = re.fullmatch(r"Total tests: ([1-9]\d*), passed: \1, failed: 0\.", lines[0])
        if summary and (title is None or summary[1] == "1"):
            return "pass", int(summary[1])
    if (not stderr and code == 2 and title in witnesses and len(lines) in (2, 4)
            and lines[-1] == "Total tests: 1, passed: 0, failed: 1."):
        file, assertions = witnesses[title]
        header = (re.escape(f"[{MODULE}] test {file}:") + r"[1-9]\d*"
                  + re.escape(f' ("{title}") failed: {file}:') + r"[1-9]\d*:[1-9]\d*-[1-9]\d*:[1-9]\d*"
                  + re.escape(f"@{MODULE} FAILED: "))
        match = re.match(header, lines[0])
        if match and "\n".join([lines[0][match.end():], *lines[1:-1]]) in assertions:
            return "killed", 1
    raise RuntimeError(f"Unexpected moon test result for {title!r}, exit={code}\n{stdout[-1200:]}\n{stderr[-1200:]}")


def run_tests(tree, title=None):
    cmd = ["moon", "test", "cmd/main", "internal/verify", "--release", "--target", "wasm"]
    if title:
        cmd += ["--filter", title]
    p = subprocess.run(cmd, cwd=tree, capture_output=True, timeout=90, encoding="utf-8")
    return classify(p.returncode, p.stdout, p.stderr, title)


def build_cli(tree):
    p = subprocess.run(["moon", "build", "cmd/main", "--target", "wasm", "--release", "--output-json"],
                       cwd=tree, capture_output=True, timeout=90, check=True)
    path, = [m["path"] for m in map(json.loads, p.stdout.splitlines()) if m.get("$message_type") == "artifact"]
    return ["moonrun", str(tree / path), "--"]


def budget_test(tree):
    write_limit_policy(tree)
    return check_range_limit(build_cli(tree), tree, 249) == 249


def control(tree):
    _, total = run_tests(tree)
    check_limits([build_cli(tree)], tree)
    return total


def main():
    with tempfile.TemporaryDirectory(prefix="fwcheck-m8b-") as tmp:
        tree = Path(tmp)
        for file in [*ROOT.glob("*.mbt"), ROOT / "README.md", ROOT / "moon.pkg", ROOT / "moon.mod"]:
            shutil.copyfile(file, tree / file.name)
        for folder in ("internal", "cmd/main"):
            shutil.copytree(ROOT / folder, tree / folder)
        total = control(tree)
        survivors = []
        for label, name, old, new, title in CASES:
            path = tree / name
            original = path.read_text(encoding="utf-8")
            if original.count(old) != 1 or old == new:
                raise ValueError(f"{label}: expected one unique change in {name}")
            try:
                path.write_text(original.replace(old, new), encoding="utf-8")
                killed = run_tests(tree, title)[0] == "killed" if title else budget_test(tree)
            finally:
                path.write_text(original, encoding="utf-8")
            if not killed:
                survivors.append(label)
            print("killed" if killed else "SURVIVED", label, flush=True)
        if control(tree) != total:
            raise RuntimeError("Restored test count differs from baseline")
    if survivors:
        raise SystemExit(f"Survivors: {survivors}")
    print(f"PASS {len(CASES)} M8b mutations and restored controls")


if __name__ == "__main__":
    main()
