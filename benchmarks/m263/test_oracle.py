"""Synthetic reports exercise the fixed M26.3 oracle without building a CLI."""

import json
import sys
import unittest
from pathlib import Path

if __package__:
    from . import oracle
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import oracle


def encode(report):
    return json.dumps(report).encode()


class OracleTest(unittest.TestCase):
    def test_inputs(self):
        before, after, query = oracle.inputs(25, 135)
        self.assertNotIn(b"\r", before + after + query)
        self.assertEqual(before.replace(b"2006 -j ACCEPT", b"2006 -j DROP"), after)
        budget = {k: v for k, v in json.loads(query).items() if k.startswith("max")}
        self.assertEqual(budget, dict(maxRegions=25, maxTotalSteps=135))
        for args in [(True, 1), (-1, 0), (257, 0), (1, 1.0), (1, -1), (1, 50001)]:
            with self.assertRaises(ValueError):
                oracle.inputs(*args)

    def test_boundaries(self):
        self.assertEqual(len(list(oracle._grid(False))), 625)
        for candidate, slots, fuel, decided, steps, first, regions in [
            (False, 256, 136, 116, 136, None, 256),
            (False, 256, 50000, 2066, 1532, None, 256),
            (True, 0, 50000, 0, 0, None, 0),
            (True, 25, 0, 0, 0, None, 25),
            (True, 24, 50000, 3510, 132, None, 24),
            (True, 25, 135, 3510, 135, None, 25),
            (True, 25, 136, 3511, 136, 24, 25),
            (True, 256, 136, 3511, 136, 24, 35),
            (True, 35, 191, 3712, 191, 24, 35),
            (True, 35, 192, 4096, 192, 24, 35),
            (True, 256, 50000, 4096, 192, 24, 35),
        ]:
            with self.subTest(candidate=candidate, slots=slots, fuel=fuel):
                report, _ = oracle._expected(slots, fuel, candidate)
                self.assertEqual(oracle.verify(encode(report), slots, fuel, candidate),
                                 dict(decided=decided, unknown=4096 - decided,
                                      steps=steps, first=first, regions=regions))

    def test_interruption(self):
        for fuel, left, right, side, line in [
            (132, 0, 0, "left", None), (133, 1, 0, "left", 4),
            (134, 2, 0, "right", None), (135, 2, 1, "right", 4),
        ]:
            with self.subTest(fuel=fuel):
                report, _ = oracle._expected(25, fuel, True)
                cell = report["cells"][24]
                span = dict(line=line, column=1, length=2) if line else None
                self.assertEqual(cell["reason"], dict(kind="stepBudget", side=side, span=span))
                self.assertEqual((cell["leftSteps"], cell["rightSteps"]), (left, right))
                self.assertEqual((cell["left"], cell["right"]), (None, None))
                cell["reason"]["side"] = "right" if side == "left" else "left"
                with self.assertRaises(ValueError):
                    oracle.verify(encode(report), 25, fuel, True)

    def test_premature_confirmation(self):
        report, _ = oracle._expected(25, 135, True)
        complete, _ = oracle._expected(25, 136, True)
        report["cells"][24]["reason"]["span"]["line"] = 3
        with self.assertRaises(ValueError):
            oracle.verify(encode(report), 25, 135, True)
        complete["budget"].update(maxTotalSteps=135, stepsUsed=135)
        with self.assertRaises(ValueError):
            oracle.verify(encode(complete), 25, 135, True)

    def test_tampering(self):
        for path, value in [
            ("leftUri", "after.v4"), ("model.proto", "udp"), ("verdict", "UNKNOWN"),
            ("firstDifference", 25), ("budget.stepsUsed", 135), ("budget.maxSteps", 9999),
            ("cells.0.region.src.1", "192.0.2.0"), ("cells.1.region.dst.0", "198.51.100.0"),
            ("cells.3.leftSteps", True), ("cells.3.rightSteps", 1.0),
            ("cells.3.left.steps.0.event.kind", "skipped"),
            ("cells.24.left.packet.sourcePort", 1005), ("cells.24.right.stopSpan.line", 2),
            ("cells.24.right.steps.1.event.action.kind", "accept"),
            ("cells.24.left.outcome.verdict", "DROP"),
            ("cells.24.right.outcome.kind", "defaultPolicy"),
            ("cells.25.reason.kind", "stepBudget"), ("cells.25.leftSteps", 1),
            ("cells.25.region.dport.0", 2006), ("cells.25.extra", None),
        ]:
            with self.subTest(path=path):
                report, _ = oracle._expected(25, 136, True)
                target = report
                keys = [int(k) if k.isdigit() else k for k in path.split(".")]
                for key in keys[:-1]:
                    target = target[key]
                target[keys[-1]] = value
                with self.assertRaises(ValueError):
                    oracle.verify(encode(report), 25, 136, True)

    def test_malformed_and_misaligned(self):
        report, _ = oracle._expected(25, 136, True)
        raw = encode(report)
        for args in [(24, 136, True), (25, 135, True), (25, 136, False)]:
            with self.assertRaises(ValueError):
                oracle.verify(raw, *args)
        cells = report["cells"]
        cells[0], cells[1] = cells[1], cells[0]
        swapped = encode(report)
        cells[0], cells[1] = cells[1], cells[0]
        cells.pop()
        for bad in (swapped, encode(report), b'{"verdict":"DIFFERENT",' + raw[1:],
                    raw + b"{}", raw[:-1], b"\xff", b"[]"):
            with self.assertRaises(ValueError):
                oracle.verify(bad, 25, 136, True)


if __name__ == "__main__":
    unittest.main()
