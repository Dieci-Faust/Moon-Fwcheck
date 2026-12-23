"""Run the M8c regression tests against isolated, single-change Wasm builds."""

import shutil
import subprocess
import tempfile
from pathlib import Path

from check_m8b_mutations import classify
from cli_runner import ROOT


FORWARD = "forwarding uses both rewritten fields and selects FORWARD"
MAPPING = "expected DNAT to 198.51.100.20:8080"
PATH_TEST = "internal/path/path_wbtest.mbt"
EVIDENCE_TEST = "internal/path/evidence_wbtest.mbt"
ENDPOINTS = "a bare DNAT and unsupported target forms never infer an address or port"
PATH_CASES = [
    ("address", "V4(address),", "{ ignore(address); original.dst_ip },",
     FORWARD, MAPPING),
    ("port", "port.unwrap_or(original.dst_port)", "{ ignore(port); original.dst_port }",
     FORWARD, MAPPING),
    ("wrong-chain", 'else { "FORWARD" }', 'else { "INPUT" }',
     FORWARD, "expected a route to FORWARD"),
    ("early-accept", "Unchanged => query.packet",
     "Unchanged => return { nat, routing: None, filter: None, verdict: Some(Accept), stop, }",
     "local delivery continues past NAT default ACCEPT", "expected INPUT to decide after NAT ACCEPT"),
    ("unknown-accept", "DefaultPolicy(v), .. }) => Some(v)\n    _ => None",
     "DefaultPolicy(v), .. }) => Some(v)\n    _ => Some(Accept)",
     "unknown output interface never implies acceptance", "expected an unknown verdict for a missing interface"),
    ("reset-budget", "    stage.remaining,", "    query.max_steps,",
     "no new budget is granted at the filter entrance", "expected zero remaining steps at filter entry"),
    ("pre-nat-route", "dst == @lib.V4(route.dst)", "query.packet.dst_ip == @lib.V4(route.dst)",
     "route is checked after DNAT even with no steps left", "expected stale routing to stop before filtering"),
    ("skip-joined", "if !joined.is_empty() {", 'if !joined.is_empty() && table != "nat" {',
     "a joined selector cannot be skipped to another mapping or verdict", "expected to stop before the joined selector"),
    ("joined-filter", "if !joined.is_empty() {", 'if !joined.is_empty() && table != "filter" {',
     "a joined filter selector stops at the visited rule with the exact prefix",
     "expected the filter prefix to end at the joined selector"),
    ("stale-evidence", "nat,\n      routing: Some({ dst, entry: None, }),",
     "nat: if query.route is Some(_) { Some((stage, Unchanged)) } else { nat },\n"
     "      routing: Some({ dst, entry: None, }),",
     "a stale route cannot erase the mapping evidence", "expected the original DNAT evidence despite a stale route"),
    ("missing-route-before", "nat,\n      routing: Some({ dst, entry: None, }),",
     "nat: if query.route is None { Some(({ ..stage, packet, }, result)) } else { nat },\n"
     "      routing: Some({ dst, entry: None, }),",
     "a missing route preserves both sides of the rewrite", "expected both original and rewritten packets without a route"),
    ("nat-rule-drop", "DefaultPolicy(Drop) => (Drop, stop)\n    RuleVerdict(Drop) | RuleVerdict(Reject)",
     "RuleVerdict(Drop) | DefaultPolicy(Drop) => (Drop, stop)\n    RuleVerdict(Reject)",
     "a NAT rule cannot use DROP or REJECT as a supported action", "expected unsupported NAT rules to stay undecided"),
]

CASES = [("internal/path/path.mbt", PATH_TEST, *case) for case in PATH_CASES] + [
    ("lexer.mbt", PATH_TEST, "comment-boundaries", r"c == ' ' || c == '\t'",
     r"c == ' ' || c == '\t' || c == '\u{000B}' || c == '\u{000C}'",
     "control characters in a comment do not create a source selector",
     "expected a literal comment and an unconditional DROP"),
    ("lexer.mbt", PATH_TEST, "quoted-interface", r"if next != '\n' && next != '\r' {",
     "if next == '\"' || next == '\\\\' {",
     "escaped input interface preserves both DNAT matching and the rule location",
     "expected an escaped interface to match eth0"),
    ("internal/path/evidence.mbt", EVIDENCE_TEST, "port-zero", "range.start > 0", "range.start >= 0",
     ENDPOINTS, "expected unsupported DNAT endpoint: 192.0.2.1:0"),
    ("internal/path/evidence.mbt", EVIDENCE_TEST, "earlier-target",
     'if token.kind is Flag("--to-destination")', 'if token.kind is Flag("--other")',
     ENDPOINTS, "expected unsupported DNAT option: --to-destination 192.0.2.1 -j DNAT --to-destination 192.0.2.2"),
    ("internal/path/report.mbt", PATH_TEST, "omit-raw", 'table.name is ("nat" | "filter")',
     'table.name is ("nat" | "filter" | "raw")',
     "ignored tables are listed in file order even when entry is blocked",
     "expected all out-of-scope tables in source order"),
    ("cmd/main/main.mbt", "cmd/main/path_wbtest.mbt", "empty-table",
     "parse_policy(rules, false, None, allow_empty_tables=true)", "parse_policy(rules, false, None)",
     "trace-path reports a missing entry for a declared empty nat table",
     "expected a report for a declared empty nat table"),
]


def run_tests(tree, test_file=None, title=None, message=None):
    packages = [Path(test_file).parent.as_posix()] if test_file else ["internal/path", "cmd/main"]
    command = ["moon", "test", *packages, "--target", "wasm", "--release"]
    witnesses = {}
    if title:
        command.extend(["--filter", title])
        witnesses[title] = (test_file, {message})
    proc = subprocess.run(command, cwd=tree, capture_output=True, timeout=90, encoding="utf-8")
    return classify(proc.returncode, proc.stdout, proc.stderr, title, witnesses=witnesses)


def main():
    with tempfile.TemporaryDirectory(prefix="fwcheck-m8c-") as tmp:
        tree = Path(tmp)
        for file in [*ROOT.glob("*.mbt"), ROOT / "moon.pkg", ROOT / "moon.mod", ROOT / "README.md"]:
            shutil.copyfile(file, tree / file.name)
        shutil.copytree(ROOT / "internal", tree / "internal")
        shutil.copytree(ROOT / "cmd/main", tree / "cmd/main")
        baseline = run_tests(tree)
        survivors = []
        for name, test_file, label, old, new, title, message in CASES:
            source = tree / name
            original = source.read_text(encoding="utf-8")
            if original.count(old) != 1 or old == new:
                raise ValueError(f"{label}: expected one unique change")
            try:
                source.write_text(original.replace(old, new), encoding="utf-8")
                result, _ = run_tests(tree, test_file, title, message)
            finally:
                source.write_text(original, encoding="utf-8")
            print(result, label, flush=True)
            if result != "killed":
                survivors.append(label)
        if run_tests(tree) != baseline:
            raise RuntimeError("Restored tests do not match the control")
        if survivors:
            raise SystemExit(f"Survivors: {survivors}")
        print(f"PASS {len(CASES)} M8c mutations, {baseline[1]} tests before and after")


if __name__ == "__main__":
    main()
