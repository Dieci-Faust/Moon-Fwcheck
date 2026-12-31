"""Exercise the independent decoder without requiring a rebuilt CLI."""

import json
import subprocess
import sys
import tempfile
import unittest
from itertools import combinations
from pathlib import Path
from unittest.mock import patch

if __package__:
    from . import expand
else:
    import expand


REPORTS = Path(__file__).resolve().parents[2] / "examples/range-demo/reports"


def wire(doc):
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def fixture(original):
    """Tiny test encoder for the frozen #26 documents, independent of MoonBit."""
    report = json.loads(original)
    tables = {"left": [], "right": []}
    for cell in report["cells"]:
        for parity, (side, table) in enumerate(tables.items()):
            trace = cell[side]
            if trace is not None:
                refs = []
                for step in trace.pop("steps"):
                    if step not in table:
                        table.append(step)
                    refs.append(2 * table.index(step) + parity)
                trace["stepRefs"] = refs
    return {"format": "fwcheck-range-steps-v1", **report, "stepTables": tables}


class StepTables(unittest.TestCase):
    original = (REPORTS / "ssh.json").read_bytes()

    def test_frozen_reports(self):
        for name in ("ssh", "ports-12", "ports-13", "ports-41", "ipv6-wide"):
            with self.subTest(name=name):
                original = (REPORTS / (name + ".json")).read_bytes()
                self.assertEqual(expand.verify(wire(fixture(original)), original), original)

    def with_ctstate(self, state):
        report = json.loads(self.original)
        report["model"]["ctstate"] = state
        for cell in report["cells"]:
            for side in ("left", "right"):
                cell[side]["packet"]["ctstate"] = state
        return wire(report)

    def test_fixed_ctstate_is_optional_and_bound_to_both_packets(self):
        for state in ("NEW", "ESTABLISHED", "RELATED", "INVALID", None, ["NEW"], "NEW,RELATED"):
            original = self.with_ctstate(state)
            doc = fixture(original)
            with self.subTest(state=state):
                if state not in ("NEW", "ESTABLISHED", "RELATED"):
                    self.assert_rejected(doc, original)
                    continue
                self.assertEqual(expand.verify(wire(doc), original), original)
                # A consistent substitution still needs a trusted original to detect it.
                with self.assertRaisesRegex(ValueError, "trusted full report"):
                    expand.verify(wire(doc), self.original)
                del doc["model"]["ctstate"]
                self.assert_rejected(doc, original)
                doc = fixture(original)
                del doc["cells"][0]["left"]["packet"]["ctstate"]
                self.assert_rejected(doc, original)
                doc = fixture(original)
                doc["cells"][-1]["right"]["packet"]["ctstate"] = "NEW" if state != "NEW" else "RELATED"
                self.assert_rejected(doc, original)

    def test_ctstate_substitution_requires_all_packets_and_a_trusted_original(self):
        original = self.with_ctstate("RELATED")
        groups = ("model", "left", "right")
        for count in (1, 2, 3):
            for changed in combinations(groups, count):
                with self.subTest(changed=changed):
                    doc = fixture(original)
                    for key in changed:
                        if key == "model":
                            doc[key]["ctstate"] = "NEW"
                        else:
                            for cell in doc["cells"]:
                                cell[key]["packet"]["ctstate"] = "NEW"
                    if changed != groups:
                        self.assert_rejected(doc, original)
                    else:
                        raw = wire(doc)
                        self.assertEqual(expand.expand(raw), self.with_ctstate("NEW"))
                        with self.assertRaisesRegex(ValueError, "trusted full report"):
                            expand.verify(raw, original)

    def test_model_and_packet_require_cli_field_order(self):
        for original in (self.original, self.with_ctstate("RELATED")):
            for key in ("model", "left", "right"):
                doc = fixture(original)
                parent, field = (doc, key) if key == "model" else (doc["cells"][0][key], "packet")
                with self.subTest(key=key, state=doc["model"].get("ctstate")):
                    # Move the last field (ctstate when present) to the front, preserving values.
                    obj = parent[field]
                    last = next(reversed(obj))
                    parent[field] = {last: obj[last], **obj}
                    self.assert_rejected(doc, original)

    def test_exact_utf8_limits(self):
        doc = json.loads(self.original)
        doc["leftUri"] = '例/"\\\n\u001f'
        original = wire(doc)
        raw = wire(fixture(original))
        with patch.object(expand, "REPORT_LIMIT", len(raw)), patch.object(expand, "EXPANDED_LIMIT", len(original)):
            self.assertEqual(expand.expand(raw), original)
        with patch.object(expand, "REPORT_LIMIT", len(raw) - 1), self.assertRaisesRegex(ValueError, "compact"):
            expand.expand(raw)
        with patch.object(expand, "EXPANDED_LIMIT", len(original) - 1), self.assertRaisesRegex(ValueError, "expanded"):
            expand.expand(raw)

    def test_version_duplicate_key_and_framing(self):
        raw = wire(fixture(self.original))
        for bad in (raw.replace(b"-v1", b"-v2"), b'{"verdict":null,' + raw[1:], raw[:-1], raw + b"\n"):
            with self.assertRaises(ValueError):
                expand.expand(bad)

    def test_repeated_large_step_is_bounded_before_expansion(self):
        doc = fixture(self.original)
        doc["stepTables"]["left"][0]["chain"] = "界" * 1024
        doc["cells"][0]["left"]["stepRefs"] += [0] * 100
        doc["cells"][0]["leftSteps"] += 100
        doc["budget"]["stepsUsed"] += 100
        raw = wire(doc)
        self.assertLess(len(raw), 16384)
        with patch.object(expand, "EXPANDED_LIMIT", 16384), self.assertRaisesRegex(ValueError, "expanded"):
            expand.expand(raw)

    def test_file_limit_before_allocation_and_size_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file"
            path.write_bytes(b"abc")
            self.assertEqual(expand.read_bounded(path, 3), b"abc")
            with self.assertRaisesRegex(ValueError, "input exceeds"):
                expand.read_bounded(path, 2)
            for size in (2, 4):
                with patch.object(expand.os, "fstat") as stat:
                    stat.return_value.st_size = size
                    with self.assertRaisesRegex(ValueError, "size changed"):
                        expand.read_bounded(path, 4)

    def test_cli_requires_matching_evidence_before_creating_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, output = Path(tmp) / "compact", Path(tmp) / "full"
            source.write_bytes(wire(fixture(self.original)))
            command = [sys.executable, expand.__file__, source, output, "--expect"]
            wrong = subprocess.run([*command, REPORTS / "ports-13.json"], capture_output=True)
            self.assertEqual(wrong.returncode, 2)
            self.assertIn(b"trusted full report", wrong.stderr)
            self.assertFalse(output.exists())
            subprocess.run([*command, REPORTS / "ssh.json"], check=True)
            self.assertEqual(output.read_bytes(), self.original)
            output.write_bytes(b"keep")
            self.assertEqual(subprocess.run(command[:-1], capture_output=True).returncode, 2)
            self.assertEqual(output.read_bytes(), b"keep")

    def test_invalid_references(self):
        for ref in (-2, 1, 2, 999998, False, 0.0, "0", None):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                doc = fixture(self.original)
                doc["cells"][0]["left"]["stepRefs"][0] = ref
                expand.expand(wire(doc))

    def test_unused_but_valid_entry_is_rejected(self):
        doc = fixture(self.original)
        table = doc["stepTables"]["left"]
        table.append(dict(table[0], chain="X"))
        with self.assertRaisesRegex(ValueError, "unused left steps"):
            expand.expand(wire(doc))

    def test_table_and_charge_corruption(self):
        mutations = (
            lambda d: d["stepTables"]["right"].append(d["stepTables"]["right"][0]),
            lambda d: d["cells"][0]["right"]["stepRefs"].pop(),
            lambda d: d["budget"].update(stepsUsed=0),
            lambda d: d["budget"].update(regionsUsed=False),
            lambda d: d["budget"].update(regionsUsed=2),
            lambda d: d["budget"].update(maxSteps=1),
            lambda d: d["budget"].update(maxSteps=0),
            lambda d: d["budget"].update(maxRegions=0),
            lambda d: d["budget"].update(maxTotalSteps=19),
            lambda d: d["cells"][0].update(reason={"kind": "regionLimit"}),
        )
        for change in mutations:
            doc = fixture(self.original)
            change(doc)
            with self.assertRaises(ValueError):
                expand.expand(wire(doc))

    def assert_rejected(self, doc, original):
        raw = wire(doc)
        with self.assertRaises(ValueError):
            expand.expand(raw)
        with self.assertRaises(ValueError):
            expand.verify(raw, original)

    def test_inconsistent_evidence_is_rejected_without_an_original(self):
        original = (REPORTS / "ports-13.json").read_bytes()
        mutations = (
            lambda d: d.update(verdict="BOGUS"),
            lambda d: d.update(verdict="UNKNOWN"),
            lambda d: d.update(firstDifference=2),
            lambda d: d.update(firstDifference=-1),
            lambda d: d.update(firstDifference=False),
            lambda d: d.update(leftUri=False),
            lambda d: d.update(model=None),
            lambda d: d.update(region=None),
            lambda d: d.update(diagnostics="x"),
            lambda d: d["cells"][0].update(region={}),
            lambda d: d["cells"][0]["left"].update(table=123),
            lambda d: d["cells"][0]["left"].update(packet=None),
            lambda d: d["cells"][0]["left"]["packet"].update(sourcePort=80),
            lambda d: d["cells"][0]["left"].update(stopSpan=False),
            lambda d: d["cells"][0]["left"]["stopSpan"].update(line=12),
            lambda d: d["cells"][0]["left"]["outcome"].update(verdict="REJECT"),
            lambda d: d["cells"][0]["left"]["outcome"].update(kind="bogus"),
            lambda d: d["cells"][2]["left"]["stepRefs"].reverse(),
            lambda d: d["stepTables"]["right"][0].update(chain=False),
            lambda d: d["stepTables"]["right"][0]["span"].update(line=True),
            lambda d: d["stepTables"]["right"][0].update(event=None),
            lambda d: d["cells"][-1]["reason"].update(kind="stepLimit"),
            lambda d: d["cells"][-1]["reason"].update(side=True),
            lambda d: d["cells"][-1]["reason"].update(span=dict(line=999, column=1, length=2)),
            lambda d: d["budget"].update(maxTotalSteps=14),  # contradicts stepBudget
        )
        for i, change in enumerate(mutations):
            with self.subTest(case=i):
                doc = fixture(original)
                change(doc)
                self.assert_rejected(doc, original)
        # In Python False == 0. In the SSH example 0 is the correct first index.
        doc = fixture(self.original)
        doc["firstDifference"] = False
        self.assert_rejected(doc, self.original)

    def test_unassigned_suffix_must_follow_the_last_slot_in_grid_order(self):
        # First cell covers source .0 and port 22, then port 23 and the other source.
        report = json.loads(self.original)
        first = report["cells"][0]
        first["region"]["src"][1] = "192.0.2.0"
        report["region"].update(src=["192.0.2.0", "192.0.2.1"], dport=[22, 23])
        report["budget"].update(maxRegions=1, regionsUsed=1, stepsUsed=7)

        def tail(source, ports):
            region = dict(first["region"], src=[source] * 2, dport=ports)
            return dict(region=region, leftSteps=0, rightSteps=0, left=None, right=None,
                        reason=dict(kind="regionLimit", side=None, span=None))

        report["cells"] = [first, tail("192.0.2.0", [23, 23]), tail("192.0.2.1", [22, 23])]
        original = wire(report)
        self.assertEqual(expand.verify(wire(fixture(original)), original), original)
        doc = fixture(original)
        doc["cells"][1:] = reversed(doc["cells"][1:])
        self.assert_rejected(doc, original)
        doc = fixture(original)
        doc["cells"].append(doc["cells"][-1])
        self.assert_rejected(doc, original)
        doc = fixture(original)
        doc["budget"]["maxRegions"] = 2
        self.assert_rejected(doc, original)

    def test_plausible_changes_require_a_trusted_original(self):
        # An unused allowance or an earlier skipped rule cannot be inferred
        # from the remaining fields. Even valid same-side IDs can be wrong.
        mutations = (
            lambda d: d["budget"].update(maxSteps=9999),
            lambda d: d["budget"].update(maxTotalSteps=49999),
            lambda d: d["budget"].update(maxRegions=255),
            lambda d: d.update(rightUri="elsewhere"),
            lambda d: d["stepTables"]["right"][0]["span"].update(line=999),
            lambda d: d["cells"][-1]["left"].update(stepRefs=[2, 2, 4]),
        )
        for i, change in enumerate(mutations):
            with self.subTest(case=i):
                doc = fixture(self.original)
                change(doc)
                raw = wire(doc)
                self.assertNotEqual(expand.expand(raw), self.original)
                with self.assertRaisesRegex(ValueError, "trusted full report"):
                    expand.verify(raw, self.original)


if __name__ == "__main__":
    unittest.main()
