"""Exercise M25.1 as a standalone process with only four input files."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent
EXAMPLES = SCRIPTS.parent / "examples"
DEMO = EXAMPLES / "range-demo"
LEFT = (EXAMPLES / "compare/eth-prefix.v4").read_bytes().replace(b"\r\n", b"\n")
RIGHT = (EXAMPLES / "compare/exclusions.v4").read_bytes().replace(b"\r\n", b"\n")


def fixture(steps):
    name = f"ports-{steps}.json"
    return (DEMO / name).read_bytes(), (DEMO / "reports" / name).read_bytes()


class PortableCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="m25 standalone ")
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name)
        shutil.copyfile(SCRIPTS / "check_m25.py", cls.folder / "check_m25.py")

    def check(self, steps=41, *, ok=False, **changes):
        query, report = fixture(steps)
        files = dict(left=LEFT, right=RIGHT, query=query, report=report)
        for name, value in changes.items():
            self.assertIn(name, files)
            files[name] = value if isinstance(value, bytes) else json.dumps(value).encode()
        for name, raw in files.items():
            (self.folder / name).write_bytes(raw)
        proc = subprocess.run([sys.executable, "-IB", "check_m25.py", *files],
                              cwd=self.folder, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0 if ok else 2, (proc.stdout[:300], proc.stderr[:500]))
        if ok:
            self.assertFalse(proc.stderr)
            self.assertIsInstance(json.loads(proc.stdout), dict)
        else:
            self.assertEqual(proc.stdout, b"")
            self.assertTrue(proc.stderr.strip())
            self.assertNotIn(b"Traceback", proc.stderr)

    def test_controls(self):
        for steps in (12, 13, 41):
            with self.subTest(steps=steps):
                self.check(steps, ok=True)
        self.check(ok=True, left=LEFT.replace(b"\n", b"\r\n"), right=RIGHT.replace(b"\n", b"\r\n"))

    def test_cover_and_order(self):
        for variant in ("missing", "duplicate", "out of bounds", "reordered", "moved cut"):
            with self.subTest(variant=variant):
                report = json.loads(fixture(13)[1])
                cells = report["cells"]
                if variant == "missing":
                    cells.pop()
                    report["budget"]["regionsUsed"] -= 1
                elif variant == "duplicate":
                    cells[10] = cells[8]  # Equal volume, equal fee, a hole and an overlap.
                elif variant == "out of bounds":
                    cells[-1]["region"]["dport"][1] = 25
                elif variant == "reordered":
                    cells[4], cells[5] = cells[5], cells[4]
                else:
                    # Still covers each point once. Only unstarted cells change.
                    for i in range(4, 8):
                        cells[i]["region"]["src"][1] = "192.0.2.4"
                        cells[i + 4]["region"]["src"][0] = "192.0.2.5"
                self.check(13, report=report)

    def test_direction_and_representative(self):
        self.check(left=RIGHT, right=LEFT)
        report = json.loads(fixture(41)[1])
        cell = report["cells"][5]
        for key in ("", "Steps"):
            a, b = "left" + key, "right" + key
            cell[a], cell[b] = cell[b], cell[a]
        self.check(report=report)  # Same cost, firstDifference and top-level verdict.
        report = json.loads(fixture(41)[1])
        for side in ("left", "right"):
            report["cells"][5][side]["packet"]["sourceIp"] = "192.0.2.3"
        self.check(report=report)  # In the cell, but not its lower corner.

    def test_false_equivalence(self):
        # Both traces at .0:22 hit line 3. Restricting only the left rule
        # changes .0:23, even though the claimed box covers both.
        query, report = map(json.loads, fixture(41))
        query.update(src="192.0.2.0", dport=[22, 23], maxRegions=1)
        cell = report["cells"][1]
        cell["region"].update(src=[query["src"]] * 2, dport=[22, 23])
        report.update(region=cell["region"], cells=[cell], verdict="EQUIVALENT", firstDifference=None)
        report["budget"].update(stepsUsed=2, regionsUsed=1, maxRegions=1)
        wildcard = LEFT.replace(b" --dport 22", b"")
        self.check(ok=True, left=wildcard, right=wildcard, query=query, report=report)
        self.check(right=wildcard, query=query, report=report)

    def test_claims(self):
        for steps, path, value in (
            (41, "model.chain", "OUTPUT"),
            (41, "leftUri", "../before.v4"),
            (41, "rightUri", "before.v4"),
            (41, "region.sport.1", 42001),
            (41, "verdict", "EQUIVALENT"),
            (41, "firstDifference", 5),
            (41, "cells.5.left.stopSpan.line", 2),
            (41, "cells.5.right.stopSpan.line", 3),
            (41, "cells.5.right.steps.0.event.kind", "matched"),
            (41, "cells.5.right.steps.1.span.column", True),
            (41, "cells.5.left.outcome.message", "DROP"),
            (41, "cells.5.leftSteps", 1.0),
            (41, "cells.11.right.packet.destinationPort", 23),
            (41, "budget.stepsUsed", 40),
            (41, "budget.maxSteps", 1),
            (13, "cells.4.leftSteps", False),
            (12, "cells.3.reason.kind", "stepLimit"),
            (12, "cells.3.reason.side", "left"),
            (12, "cells.3.reason.span", dict(line=3, column=1, length=2)),
            (12, "cells.3.left", json.loads(fixture(41)[1])["cells"][3]["left"]),
            (12, "cells.4.reason", None),
            (12, "diagnostics", [{}]),
        ):
            with self.subTest(path=path):
                report = json.loads(fixture(steps)[1])
                obj = report
                *keys, field = path.split(".")
                for key in keys:
                    obj = obj[int(key) if isinstance(obj, list) else key]
                obj[int(field) if isinstance(obj, list) else field] = value
                self.check(steps, report=report)

    def test_budget(self):
        for allowed, claimed in ((12, 13), (13, 12), (12, 41)):
            with self.subTest(allowed=allowed, claimed=claimed):
                report = json.loads(fixture(claimed)[1])
                report["budget"]["maxTotalSteps"] = allowed
                self.check(allowed, report=report)
        report = json.loads(fixture(12)[1])
        report["cells"][3].update(leftSteps=1, rightSteps=1)
        self.check(12, report=report)
        query, report = map(json.loads, fixture(41))
        query["maxSteps"] = report["budget"]["maxSteps"] = 1
        self.check(query=query, report=report)

    def test_interruption(self):
        # One miss consumes the last available step. With both caps at 1,
        # the per-side limit wins. No later cell can start in either case.
        for cap, reason in ((1, "stepLimit"), (2, "stepBudget")):
            with self.subTest(cap=cap):
                query, report = map(json.loads, fixture(12))
                query.update(maxSteps=cap, maxTotalSteps=1)
                report["budget"].update(maxSteps=cap, maxTotalSteps=1, stepsUsed=1)
                for cell in report["cells"]:
                    cell.update(leftSteps=0, rightSteps=0, left=None, right=None,
                                reason=dict(kind="stepBudget", side="left", span=None))
                first = report["cells"][0]
                first["leftSteps"] = 1
                pending = dict(line=2, column=1, length=6)
                first["reason"].update(kind=reason, span=pending)
                self.check(ok=True, query=query, report=report)
                first["reason"]["kind"] = "stepBudget" if cap == 1 else "stepLimit"
                self.check(query=query, report=report)
                first["reason"].update(kind=reason, span=None)
                self.check(query=query, report=report)
                first["reason"]["span"] = dict(line=3, column=1, length=2)
                self.check(query=query, report=report)

    def test_region_limit(self):
        query, report = map(json.loads, fixture(12))
        query["maxRegions"] = 0
        report["budget"].update(maxRegions=0, regionsUsed=0, stepsUsed=0)
        tail = dict(region=report["region"], leftSteps=0, rightSteps=0, left=None, right=None,
                    reason=dict(kind="regionLimit", side=None, span=None))
        report["cells"] = [tail]
        self.check(ok=True, query=query, report=report)
        self.check(query=json.dumps(query).replace('"maxRegions": 0', '"maxRegions": -0').encode(),
                   report=report)
        self.check(query=query, report=json.dumps(report).replace('"stepsUsed": 0', '"stepsUsed": -0').encode())
        tail["reason"].update(kind="stepBudget", side="left")
        self.check(query=query, report=report)
        tail["reason"].update(kind="regionLimit", side=None)
        tail["leftSteps"] = report["budget"]["stepsUsed"] = 1
        self.check(query=query, report=report)

    def test_rules(self):
        for old, new in (
            (b"COMMIT", b""),
            (b"COMMIT", b"COMMIT\n*filter\nCOMMIT"),
            (b"\n", b"\r"),
            (b"eth+", b"eth+\x00"),
            (b"-p tcp", b"-p tcp -m conntrack --ctstate NEW"),
            (b"--dport 22", b"--dport 22 --dport 22"),
            (b"--dport 22", b"--dport 65536"),
            (b"ACCEPT", b"RETURN"),
            (b"DROP", b"ACCEPT"),
            (b"eth+", b"eth2"),
        ):
            with self.subTest(new=new):
                self.check(left=LEFT.replace(old, new, 1))
        self.check(right=RIGHT.replace(b"! -s", b"-s"))
        self.check(right=RIGHT.replace(b"21,23", b"21,,23"))
        self.check(left=b" " * 65536 + LEFT)

    def test_unreachable_rules(self):
        # Only .0:22 remains. Both sides must stop at their first ACCEPT.
        query, report = map(json.loads, fixture(41))
        query.update(src="192.0.2.0/32", dport=[22, 22])
        cell = report["cells"][1]
        cell["region"]["src"][1] = "192.0.2.0"
        report.update(region=cell["region"], cells=[cell], verdict="EQUIVALENT", firstDifference=None)
        report["budget"].update(stepsUsed=2, regionsUsed=1)
        drop = b"-A INPUT -p tcp -j DROP\n"
        for suffix, ok in ((drop * 31, True), (drop * 32, False), (b"-A INPUT -j RETURN\n", False)):
            left = LEFT.replace(b"COMMIT", suffix + b"COMMIT")
            self.check(ok=ok, left=left, query=query, report=report)

    def test_bad_json(self):
        query, report = fixture(41)
        for name, raw in (
            ("query", query.replace(b'"src":', b'"src":"192.0.2.0/29","src":')),
            ("query", query.replace(b"42000", b"true")),
            ("query", query.replace(b"42000", b"NaN")),
            ("query", query.replace(b"42000", b"9" * 5000)),
            ("query", query.replace(b'"src":', br'"s\u0072c":"192.0.2.0/29","src":')),
            ("query", query.replace(b"tcp", b"udp")),
            ("query", query.replace(b"{", b'{"ctstate":"NEW",', 1)),
            ("report", report.replace(b'"line":3', b'"line":3,"line":3', 1)),
            ("report", report.replace(b'"leftSteps":2', br'"left\u0053teps":2,"leftSteps":2', 1)),
            ("report", report.replace(b"{", b'{"extra":null,', 1)),
            ("report", report[:-10]),
            ("report", report + b"{}"),
            ("report", b"\xff"),
            ("report", b"[]"),
            ("report", b"[" * 2000 + b"]" * 2000),
        ):
            with self.subTest(file=name, sample=raw[:60], size=len(raw)):
                self.check(**{name: raw})

    def test_limits(self):
        query, report = fixture(41)
        for name, raw, limit in (("query", query, 16 * 1024), ("report", report, 4 * 1024**2)):
            with self.subTest(file=name):
                self.check(ok=True, **{name: raw.ljust(limit)})
                self.check(**{name: raw.ljust(limit + 1)})
        # No further predicate changes above 24. Enlarge only the final port band.
        query, report = map(json.loads, (query, report))
        for end in (532, 533):
            query["dport"][1] = report["region"]["dport"][1] = end
            for i in (3, 7, 11):
                report["cells"][i]["region"]["dport"][1] = end
            self.check(ok=end == 532, query=query, report=report)


if __name__ == "__main__":
    unittest.main()
