"""Exercise the M8b mutation runner and wire checks without a MoonBit installation."""

import json
import subprocess
import unittest
from unittest.mock import patch

from check_m8b import SSH, check_range_limit, decode_report
from check_m8b_mutations import FORWARD, build_cli, classify, run_tests


PASS = "Total tests: 1, passed: 1, failed: 0.\n"
FAIL = "Total tests: 1, passed: 0, failed: 1.\n"
WITNESS = ('[Dieci-Faust/moon_fwcheck] test cmd/main/verify_wbtest.mbt:98 '
           '("range verification uses FORWARD in the selected filter and keeps errors in nat") '
           'failed: cmd/main/verify_wbtest.mbt:139:3-145:4@Dieci-Faust/moon_fwcheck FAILED: `false` is not true\n')
DIFF = WITNESS.replace("139:3-145:4", "111:3-111:21").replace("`false` is not true", "`0 != 4`\ndiff:\n-0 +4")


class MoonTestResult(unittest.TestCase):
    def test_controls_and_survivor(self):
        self.assertEqual(classify(0, PASS, "", FORWARD), ("pass", 1))
        self.assertEqual(classify(0, "Total tests: 28, passed: 28, failed: 0.\n", ""), ("pass", 28))

    def test_named_assertion_only(self):
        for witness in (WITNESS, DIFF):
            self.assertEqual(classify(2, witness + FAIL, "", FORWARD), ("killed", 1))

    def test_rejects_wrong_witness_or_corrupt_diff(self):
        for witness in (
            WITNESS.replace("cmd/main/", "internal/verify/"),
            WITNESS.replace("verify_wbtest", "other_wbtest"),
            WITNESS.replace("verify_wbtest", "other_wbtest", 1),
            WITNESS.replace("Dieci-Faust/moon_fwcheck", "other"),
            WITNESS.replace(FORWARD, FORWARD + " again"),
            WITNESS.replace("in the selected filter and keeps errors in nat", "in filter"),
            WITNESS.replace("`false` is not true", "panic"),
            WITNESS + "diff:\n-0 +4\n",
            DIFF.replace("-0 +4", "panic"),
            DIFF.replace("-0 +4", "-0 +3"),
            DIFF.replace("-0 +4", "-0 +4 panic"),
            DIFF.replace("diff:\n-0 +4\n", ""),
        ):
            with self.subTest(witness=witness), self.assertRaises(RuntimeError):
                classify(2, witness + FAIL, "", FORWARD)

    def test_rejects_unreliable_results(self):
        failed = WITNESS + FAIL
        for code, out, err in (
            (2, "", "compile error"), (2, failed, "compile error"), (-9, failed, ""), (1, failed, ""),
            (0, failed, ""), (2, PASS, ""), (2, FAIL, ""), (2, WITNESS + PASS, ""),
            (2, failed.replace(FORWARD, "other case"), ""), (2, failed.replace("FAILED:", "panic:"), ""),
            (2, failed + FAIL, ""), (2, WITNESS + failed, ""), (2, failed + "panic\n", ""),
            (0, "Total tests: 0, passed: 0, failed: 0.\n", ""), (0, PASS + PASS, ""),
            (0, "Total tests: 2, passed: 2, failed: 0.\n", ""), (0, "failed: 0.", ""),
        ):
            with self.subTest(code=code, out=out, err=err), self.assertRaises(RuntimeError):
                classify(code, out, err, FORWARD)
        with self.assertRaises(RuntimeError):
            classify(2, failed, "")

    def test_build_failure_and_timeout_propagate(self):
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(2, "moon")):
            with self.assertRaises(subprocess.CalledProcessError):
                build_cli(".")
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("moon", 90)):
            with self.assertRaises(subprocess.TimeoutExpired):
                run_tests(".", FORWARD)


def budget_trace(port):
    # Fixture for ports 0 and 1. Only port 1 matches an odd-port LOG rule.
    steps = []
    for line in range(3, 203):
        matched = 4 <= line <= 76 or (port == 1 and line == 77) or line == 202
        action = "drop" if line in (3, 202) else "log"
        steps.append(dict(chain="INPUT", span=dict(line=line, column=1, length=2),
                          event=dict(kind="matched" if matched else "skipped", action=dict(kind=action))))
    packet = dict(sourceIp=SSH["src"], destinationIp=SSH["dst"], protocol="tcp", sourcePort=SSH["sport"],
                  destinationPort=port, inIface=None, outIface=None)
    return dict(table="filter", entryChain="INPUT", packet=packet, steps=steps,
                outcome=dict(kind="ruleVerdict", message="DROP", verdict="DROP"),
                stopChain="INPUT", stopSpan=dict(line=202, column=1, length=2))


def budget_report(complete=False):
    # Two regions stand in for the last completed probe and first uncovered one.
    bounds = {key: [SSH[key]] * 2 for key in ("src", "dst", "sport")}
    regions = [
        bounds | dict(dport=[0, 0], status="satisfied", actual="DROP", trace=budget_trace(0)),
        bounds | dict(dport=[1, 1], status="undecided", actual=None, trace=None, reason="stepBudget"),
    ]
    check = dict(index=0, expect="DROP", maxSteps=10000, status="UNKNOWN", counterexample=None,
                 context=dict(chain="INPUT", proto="tcp", inIface=None, outIface=None), regions=regions)
    report = dict(sourceUri="limits.v4", family="ipv4", tableIndex=0, parseDiagnostics=[], diagnostics=[],
                  summary=dict(proven=0, violated=0, unknown=1), checks=[check])
    if complete:
        regions[1] = bounds | dict(dport=[1, 1], status="satisfied", actual="DROP", trace=budget_trace(1))
        check["status"] = "PROVEN"
        report["summary"] = dict(proven=1, violated=0, unknown=0)
    return json.dumps(report, separators=(",", ":")).encode() + b"\n"


class BudgetResult(unittest.TestCase):
    def completed(self, code, out, err=b""):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], code, out, err)):
            return check_range_limit(["cli"], ".", 1)

    def test_budget_witness(self):
        self.assertEqual(self.completed(3, budget_report()), 1)
        self.assertEqual(self.completed(0, budget_report(complete=True)), 2)

    def test_rejects_invalid_completed_trace(self):
        for path, value in (
            (("table",), "nat"), (("entryChain",), "OUTPUT"), (("stopChain",), "FORWARD"),
            (("stopSpan", "column"), True), (("outcome", "message"), "ACCEPT"),
            (("packet", "sourceIp"), "bad"), (("packet", "destinationIp"), "192.0.2.1"),
            (("packet", "protocol"), "udp"), (("packet", "sourcePort"), 22),
            (("packet", "destinationPort"), False), (("packet", "outIface"), "eth0"),
            (("steps",), [None] * 200), (("steps",), [{}] * 200), (("steps", 100), None),
            (("steps", 0, "event", "kind"), "matched"), (("steps", 1, "chain"), "OUTPUT"),
            (("steps", 73, "event", "action"), None), (("steps", 74, "event", "kind"), "matched"),
            (("steps", 130, "span", "line"), 132), (("steps", -1, "event", "action", "kind"), "log"),
        ):
            report = json.loads(budget_report())
            node = report["checks"][0]["regions"][0]["trace"]
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, r"regions\[0\]\.trace"):
                self.completed(3, json.dumps(report).encode() + b"\n")

    def test_rejects_missing_odd_port_match_in_control(self):
        report = json.loads(budget_report(complete=True))
        report["checks"][0]["regions"][1]["trace"]["steps"][74]["event"]["kind"] = "skipped"
        with self.assertRaisesRegex(ValueError, r"regions\[1\]\.trace\.steps\[74\]"):
            self.completed(0, json.dumps(report).encode() + b"\n")

    def test_rejects_bad_output(self):
        valid = budget_report()
        for data in (
            valid[:-1], valid + b"\n", valid[:-1] + b"\r\n", valid.replace(b"{", b"{\n", 1),
            valid.replace(b"{", b'{"extra":true,', 1), valid.replace(b'"index":', b'"index":0,"index":'),
            valid.replace(b'"unknown":1', b'"unknown":NaN'), valid.replace(b'"family"', b'"typo"'),
        ):
            with self.subTest(output=data[:180]), self.assertRaises(ValueError):
                decode_report(data)

    def test_requires_consistent_evidence(self):
        valid = budget_report()
        for code, out, err in (
            (3, b"", b""), (3, valid, b"error"), (0, valid, b""), (2, valid, b""), (-9, valid, b""),
            (3, valid.replace(b"stepBudget", b"regionLimit"), b""),
            (3, valid.replace(b"UNKNOWN", b"PROVEN"), b""),
            (3, valid.replace(b'"unknown":1', b'"unknown":true'), b""),
            (3, valid.replace(b'"trace":null', b'"trace":{}'), b""),
        ):
            with self.subTest(code=code, err=err), self.assertRaises(ValueError):
                self.completed(code, out, err)

    def test_null_completed_trace_reports_its_position(self):
        report = json.loads(budget_report())
        report["checks"][0]["regions"][0]["trace"] = None
        with self.assertRaisesRegex(ValueError, r"regions\[0\]\.trace"):
            self.completed(3, json.dumps(report).encode() + b"\n")


if __name__ == "__main__":
    unittest.main()
