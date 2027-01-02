"""Exercise M25 as a standalone process with only four input files."""

import copy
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


LOCAL = ("--partition", "local")
GLOBAL = ("--partition", "global")
BEFORE = (b"*filter\n:INPUT DROP [0:0]\n"
          b"-A INPUT -s 192.0.2.0 -p tcp --dport 80 -j DROP\n"
          b"-A INPUT -s 192.0.2.2/31 -p tcp -j ACCEPT\nCOMMIT\n")
AFTER = b"*filter\n:INPUT DROP [0:0]\nCOMMIT\n"


def ufw(name="related"):
    compare = EXAMPLES / "compare"
    state = DEMO / "state"
    query = compare / "ufw-related.json" if name == "related" else state / f"{name}.json"
    return dict(left=(compare / "ufw-before.v4").read_bytes().replace(b"\r\n", b"\n"),
                right=(compare / "ufw-after.v4").read_bytes().replace(b"\r\n", b"\n"),
                query=json.loads(query.read_bytes()),
                report=json.loads((state / f"{name}-report.json").read_bytes()))


def change_claim(obj, path, value):
    *keys, field = path.split(".")
    for key in keys:
        obj = obj[int(key) if isinstance(obj, list) else key]
    obj[int(field) if isinstance(obj, list) else field] = value


def moved(default="DROP"):
    """Handwritten /29 example. Neither the web cases nor a CLI report are imported."""
    left = (f"*filter\n:INPUT {default}\n"
            "-A INPUT -s 203.0.113.64/30 -p tcp --dport 8440:8442 -j ACCEPT\nCOMMIT\n").encode()
    query = dict(src="203.0.113.64/29", dst="198.51.100.76", sport=65000, dport=[8440, 8443], proto="tcp")
    model = dict(family="ipv4", proto="tcp", table="filter", chain="INPUT")
    budget = dict(maxRegions=256, maxSteps=10000, maxTotalSteps=50000, stepsUsed=14, regionsUsed=4)

    def box(a, b, p, q):
        return dict(src=[f"203.0.113.{a}", f"203.0.113.{b}"], dst=[query["dst"]] * 2,
                    sport=[65000] * 2, dport=[p, q])

    def trace(region, hit):
        packet = dict(sourceIp=region["src"][0], destinationIp=query["dst"], protocol="tcp",
                      sourcePort=65000, destinationPort=region["dport"][0], inIface=None, outIface=None)
        event = dict(kind="matched" if hit else "skipped", action=dict(kind="accept"))
        steps = [dict(chain="INPUT", span=dict(line=3, column=1, length=2), event=event)]
        outcome = dict(kind="ruleVerdict", verdict="ACCEPT", message="ACCEPT")
        if not hit:
            steps.append(dict(chain="INPUT", span=dict(line=2, column=1, length=6), event=dict(kind="endOfChain")))
            outcome = dict(kind="defaultPolicy", verdict=default, message=f"default policy {default}")
        return dict(table="filter", entryChain="INPUT", packet=packet, steps=steps,
                    stopChain="INPUT", stopSpan=steps[-1]["span"].copy(), outcome=outcome)

    def cell(region, a, b):
        return dict(region=region, reason=None, left=trace(region, a == 1), right=trace(region, b == 1),
                    leftSteps=a, rightSteps=b)

    cells = [cell(box(64, 67, 8440, 8442), 1, 2), cell(box(64, 67, 8443, 8443), 2, 2),
             cell(box(68, 71, 8440, 8442), 2, 1), cell(box(68, 71, 8443, 8443), 2, 2)]
    report = dict(verdict="DIFFERENT" if default == "DROP" else "EQUIVALENT",
                  firstDifference=0 if default == "DROP" else None, model=model,
                  leftUri="before.v4", rightUri="after.v4", region=box(64, 71, 8440, 8443),
                  budget=budget, cells=cells, diagnostics=[])
    return dict(left=left, right=left.replace(b".64/30", b".68/30"), query=query, report=report)


def eight(local=True):
    """Handwritten grid and four possible paths, independent of both programs."""
    query = dict(src="192.0.2.0/30", dst="198.51.100.20", proto="tcp", inIface="eth1",
                 sport=42000, dport=[80, 81], maxRegions=6, maxTotalSteps=20)
    model = dict(family="ipv4", proto="tcp", table="filter", chain="INPUT", inIface="eth1")

    def box(a, b, p, q):
        return dict(src=[f"192.0.2.{a}", f"192.0.2.{b}"], dst=[query["dst"]] * 2,
                    sport=[42000, 42000], dport=[p, q])

    def step(line, kind, action=None):
        event = dict(kind=kind)
        if action:
            event["action"] = dict(kind=action)
        return dict(chain="INPUT", span=dict(line=line, column=1, length=6 if line == 2 else 2),
                    event=event)

    end = step(2, "endOfChain")
    skip = step(3, "skipped", "drop")
    hit = [step(3, "matched", "drop")]
    miss = [skip, step(4, "skipped", "accept"), end]
    loss = [skip, step(4, "matched", "accept")]

    def trace(region, path):
        packet = dict(sourceIp=region["src"][0], destinationIp=query["dst"], protocol="tcp",
                      sourcePort=42000, destinationPort=region["dport"][0], inIface="eth1", outIface=None)
        verdict = "ACCEPT" if path == loss else "DROP"
        outcome = (dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP")
                   if path[-1] == end else dict(kind="ruleVerdict", verdict=verdict, message=verdict))
        return dict(table="filter", entryChain="INPUT", packet=packet, steps=copy.deepcopy(path),
                    stopChain="INPUT", stopSpan=path[-1]["span"].copy(), outcome=outcome)

    def cell(region, path):
        return dict(region=region, leftSteps=len(path), rightSteps=1, reason=None,
                    left=trace(region, path), right=trace(region, [end]))

    cells = [cell(box(0, 0, 80, 80), hit), cell(box(0, 0, 81, 81), miss)]
    if local:
        cells += [cell(box(1, 1, 80, 81), miss), cell(box(2, 3, 80, 81), loss)]
    else:
        cells += [cell(box(1, 1, p, p), miss) for p in (80, 81)]
        cells += [cell(box(2, 3, p, p), loss) for p in (80, 81)]
    budget = dict(maxRegions=6, maxSteps=10000, maxTotalSteps=20,
                  stepsUsed=13 if local else 20, regionsUsed=4 if local else 6)
    report = dict(verdict="DIFFERENT", firstDifference=3 if local else 4, model=model,
                  leftUri="before.v4", rightUri="after.v4", region=box(0, 3, 80, 81),
                  budget=budget, cells=cells, diagnostics=[])
    return dict(left=BEFORE, right=AFTER, query=query, report=report)


def review(explicit=True, *, reverse=False, fuel=8, limit=10000):
    """The two hand-calculated cells in ROADMAP.md. No producer or checker imports."""
    before = (b"*filter\n:INPUT DROP [0:0]\n:REVIEW - [0:0]\n"
              b"-A INPUT -j REVIEW\n-A INPUT -j ACCEPT\n"
              b"-A REVIEW -p tcp --dport 81 -j DROP\n"
              + (b"-A REVIEW -j RETURN\n" if explicit else b"") + b"COMMIT\n")
    after = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -j ACCEPT\nCOMMIT\n"
    query = dict(src="192.0.2.0/32", dst="198.51.100.20", proto="tcp", inIface="eth1",
                 sport=42000, dport=[80, 81], maxRegions=2, maxTotalSteps=fuel, maxSteps=limit)
    region = dict(src=["192.0.2.0"] * 2, dst=[query["dst"]] * 2, sport=[42000] * 2, dport=[80, 81])

    def span(line, length=2):
        return dict(line=line, column=1, length=length)

    def step(chain, line, action, kind="matched"):
        return dict(chain=chain, span=span(line), event=dict(kind=kind, action=action))

    def trace(port, verdict, *steps):
        packet = dict(sourceIp="192.0.2.0", destinationIp=query["dst"], protocol="tcp",
                      sourcePort=42000, destinationPort=port, inIface="eth1", outIface=None)
        return dict(table="filter", entryChain="INPUT", packet=packet, steps=list(steps),
                    outcome=dict(kind="ruleVerdict", verdict=verdict, message=verdict),
                    stopChain=steps[-1]["chain"], stopSpan=steps[-1]["span"].copy())

    def complete(port):
        jump = step("INPUT", 4, dict(kind="jump", target="REVIEW"))
        if port == 80:
            back = (step("REVIEW", 7, dict(kind="return")) if explicit else
                    dict(chain="REVIEW", span=span(3, 7), event=dict(kind="endOfChain")))
            old = trace(80, "ACCEPT", jump, step("REVIEW", 6, dict(kind="drop"), "skipped"),
                        back, step("INPUT", 5, dict(kind="accept")))
        else:
            old = trace(81, "DROP", jump, step("REVIEW", 6, dict(kind="drop")))
        new = trace(port, "ACCEPT", step("INPUT", 3, dict(kind="accept")))
        a, b = (new, old) if reverse else (old, new)
        return dict(region=dict(region, dport=[port] * 2), left=a, right=b, reason=None,
                    leftSteps=len(a["steps"]), rightSteps=len(b["steps"]))

    def unknown(port, left, right, side, pending, kind="stepBudget"):
        reason = dict(kind=kind, side=side, span=pending)
        return dict(region=dict(region, dport=[port] * 2), left=None, right=None, reason=reason,
                    leftSteps=left, rightSteps=right)

    if limit in (2, 3):
        pending = span(5) if limit == 3 else span(7) if explicit else span(3, 7)
        first = (unknown(80, 1, limit, "right", pending, "stepLimit") if reverse else
                 unknown(80, limit, 0, "left", pending, "stepLimit"))
        used = limit + int(reverse)
        last = complete(81) if fuel == 8 else unknown(81, 0, 0, "left", None)
        assert fuel in (used, 8)
        used += 3 if fuel == 8 else 0
    else:
        assert fuel in (7, 8) and limit == 10000
        first = complete(80)
        if fuel == 8:
            last = complete(81)
        elif reverse:
            last = unknown(81, 1, 1, "right", span(6))
        else:
            last = unknown(81, 2, 0, "right", None)
        used = fuel
    budget = dict(maxRegions=2, maxSteps=limit, maxTotalSteps=fuel, stepsUsed=used, regionsUsed=2)
    model = dict(family="ipv4", proto="tcp", table="filter", chain="INPUT", inIface="eth1")
    report = dict(verdict="DIFFERENT" if fuel == 8 else "UNKNOWN", firstDifference=1 if fuel == 8 else None,
                  model=model, leftUri="before.v4", rightUri="after.v4", region=region,
                  budget=budget, cells=[first, last], diagnostics=[])
    left, right = (after, before) if reverse else (before, after)
    return dict(left=left, right=right, query=query, report=report)


class PortableCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="m25 standalone ")
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name)
        shutil.copyfile(SCRIPTS / "check_m25.py", cls.folder / "check_m25.py")

    def check(self, steps=41, *, ok=False, options=(), **changes):
        query, report = fixture(steps)
        files = dict(left=LEFT, right=RIGHT, query=query, report=report)
        for name, value in changes.items():
            self.assertIn(name, files)
            files[name] = value if isinstance(value, bytes) else json.dumps(value).encode()
        for name, raw in files.items():
            (self.folder / name).write_bytes(raw)
        proc = subprocess.run([sys.executable, "-IB", "check_m25.py", *files, *options],
                              cwd=self.folder, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0 if ok else 2, (proc.stdout[:300], proc.stderr[:500]))
        if ok:
            self.assertFalse(proc.stderr)
            result = json.loads(proc.stdout)
            self.assertIsInstance(result, dict)
            return result
        else:
            self.assertEqual(proc.stdout, b"")
            self.assertTrue(proc.stderr.strip())
            self.assertNotIn(b"Traceback", proc.stderr)

    def test_moved_allowance(self):
        for options in (GLOBAL, LOCAL):
            result = self.check(ok=True, options=options, **moved())
            self.assertEqual(result["counts"], dict(gained=12, lost=12, sameVerdict=8, unknown=0))
            self.assertEqual(result["first"]["lost"], dict(cell=0, steps=3, sourceIp="203.0.113.64",
                             destinationPort=8440, leftLine=3, rightLine=2))
            self.assertEqual(result["first"]["gained"], dict(cell=2, steps=10, sourceIp="203.0.113.68",
                             destinationPort=8440, leftLine=2, rightLine=3))
            result = self.check(ok=True, options=options, **moved("ACCEPT"))
            self.assertEqual(result["counts"]["sameVerdict"], 32)
            # Clipping, complement and mixed declarations preserve this particular grid.
            case = moved()
            case["left"] = case["left"].replace(b"8440:8442", b"0:8442")
            case["right"] = case["right"].replace(b"--dport 8440:8442", b"! --dport 8443:65535")
            case["right"] = case["right"].replace(b":INPUT DROP", b":INPUT DROP [0:0]")
            self.check(ok=True, options=options, **case)
        for path, bad in (("cells.0.left.packet.destinationPort", 8441),
                          ("cells.2.right.steps.0.event.kind", "skipped"),
                          ("cells.1.right.stopSpan.length", 5), ("budget.stepsUsed", 13),
                          ("firstDifference", 2)):
            case = moved()
            change_claim(case["report"], path, bad)
            self.check(**case)
        # The submitted report no longer fits if the rules lose their upper endpoint.
        case = moved()
        for side in ("left", "right"):
            case[side] = case[side].replace(b"8440:8442", b"8440:8441")
        self.check(**case)

    def test_closed_interval_edges(self):
        # The jump covers every port. In REVIEW only the second packet hits DROP.
        for ports, condition in (([0, 1], b"! --dport 0:0"), ([65534, 65535], b"--dport 65535:65535")):
            case = review()
            case["left"] = case["left"].replace(b"-j REVIEW", b"-p tcp --dport 0:65535 -j REVIEW")
            case["left"] = case["left"].replace(b"--dport 81", condition)
            case["query"]["dport"] = case["report"]["region"]["dport"] = ports
            for port, cell in zip(ports, case["report"]["cells"], strict=True):
                cell["region"]["dport"] = [port, port]
                for side in ("left", "right"):
                    cell[side]["packet"]["destinationPort"] = port
            result = self.check(ok=True, options=LOCAL, **case)
            self.assertEqual(result["first"]["gained"]["destinationPort"], ports[1])
            self.check(**dict(case, left=case["left"].replace(b"--dport 0:65535", b"! --dport 0:65535")))

    def test_moved_partial(self):
        case = moved()
        report = case["report"]
        case["query"]["maxTotalSteps"] = 4
        report["budget"].update(maxTotalSteps=4, stepsUsed=4)
        for i, cell in enumerate(report["cells"][1:]):
            span = None if i else dict(line=2, column=1, length=6)
            cell.update(left=None, right=None, leftSteps=0 if i else 1, rightSteps=0,
                        reason=dict(kind="stepBudget", side="left", span=span))
        result = self.check(ok=True, **case)
        self.assertEqual(result["counts"], dict(gained=0, lost=12, sameVerdict=0, unknown=20))
        for path, bad in (("cells.1.reason.span", None), ("cells.1.reason.side", "right"),
                          ("cells.1.reason.kind", "stepLimit"), ("verdict", "UNKNOWN")):
            wrong = copy.deepcopy(report)
            change_claim(wrong, path, bad)
            self.check(**dict(case, report=wrong))
        report["budget"]["stepsUsed"] = 3
        report["cells"][1]["leftSteps"] = 0
        self.check(**case)

    def test_interval_cuts_before_execution(self):
        # With zero steps, only independent partitioning can expose fabricated cuts.
        case = moved()
        case["query"].update(maxTotalSteps=0, dport=[0, 5])
        report = case["report"]
        report["region"]["dport"] = [0, 5]
        report.update(verdict="UNKNOWN", firstDifference=None)
        report["budget"].update(maxTotalSteps=0, stepsUsed=0)
        case["right"] = AFTER
        halves = [(0, 2), (3, 5)]
        for first, second, cuts in (
            ("--dport 0:2", "--dport 1:2", halves),  # shadow
            ("--dport 0:2", "--dport 3:5", halves),  # adjacent rules
            ("--dport 0:2", "-m multiport --dports 0,2", halves),
            ("-m multiport --dports 0,1,2", "--dport 1:2", halves),
            ("-m multiport --dports 0,2,3,4", "--dport 0:3", [(0, 0), (1, 1), (2, 3), (4, 4), (5, 5)]),
            ("--dport 3:5", "--dport 4:6", [(0, 2), (3, 3), (4, 5)]),  # compare before clipping
            ("! --dport 1:3", "--dport 0:0", [(0, 0), (1, 3), (4, 5)]),
            ("! --dport 0:65535", "--dport 65535:65535", [(0, 5)]),
        ):
            with self.subTest(first=first, second=second):
                case["left"] = (f"*filter\n:INPUT DROP\n-A INPUT -p tcp {first} -j ACCEPT\n"
                                f"-A INPUT -p tcp {second} -j DROP\nCOMMIT\n").encode()
                report["cells"] = [dict(region=dict(report["region"], dport=[lo, hi]), left=None, right=None,
                                        leftSteps=0, rightSteps=0, reason=dict(kind="stepBudget", side="left", span=None))
                                   for lo, hi in cuts]
                report["budget"]["regionsUsed"] = len(cuts)
                self.check(ok=True, **case)
                if len(cuts) > 1:
                    cells = report["cells"]
                    cells[0]["region"]["dport"][1] = cells.pop(1)["region"]["dport"][1]
                    report["budget"]["regionsUsed"] -= 1
                    self.check(**case)

    def test_interval_grammar_and_missing_state(self):
        # Even absent state and zero budgets cannot hide malformed ports or declarations.
        case = moved()
        case["right"] = case["right"].replace(b"-j ACCEPT", b"-m conntrack --ctstate NEW -j ACCEPT")
        case["query"].update(maxTotalSteps=0, maxRegions=0)
        report = case["report"]
        report["budget"].update(maxTotalSteps=0, maxRegions=0, stepsUsed=0, regionsUsed=0)
        diagnostic = dict(side="right", sourceUri="after.v4", tableIndex=0, span=dict(line=3, column=1, length=2),
                          code="state", message="supply ctstate for conntrack state conditions")
        cell = dict(region=report["region"], leftSteps=0, rightSteps=0, left=None, right=None,
                    reason=dict(kind="unsupported", side=None, span=None))
        report.update(verdict="UNKNOWN", firstDifference=None, diagnostics=[diagnostic], cells=[cell])
        self.assertEqual(self.check(ok=True, **case)["unsupported"], "state")
        for bad in (b":", b":3", b"2:", b"2::3", b"1:2:3", b"1-3", b"3:2", b"01:3", b"1:03",
                    b"-1:3", b"1:+3", b"0:65536", b"65536:65536", b"1:2,3", b"1:2 --dport 3"):
            with self.subTest(bad=bad):
                self.check(**dict(case, left=case["left"].replace(b"8440:8442", bad)))
        for old, bad in ((b"--dport", b"-m multiport --dports"), (b"-p tcp ", b""),
                         (b"DROP", b"DROP [0:1]"), (b"DROP", b"ACCEPT [0:0] [0:0]"),
                         (b"DROP", b"DROP "), (b"DROP", b"DROP\n:SVC ACCEPT")):
            self.check(**dict(case, left=case["left"].replace(old, bad)))
        report["diagnostics"].clear()
        cell["reason"]["kind"] = "regionLimit"
        self.check(**case)

    def test_ufw_archives(self):
        for name, verdict, steps in (
            ("new", "EQUIVALENT", 8), ("established", "EQUIVALENT", 4),
            ("related", "DIFFERENT", 6), ("missing", "UNKNOWN", 0),
            ("related-5", "UNKNOWN", 5), ("related-6", "DIFFERENT", 6),
        ):
            for options in (GLOBAL, LOCAL):
                with self.subTest(name=name, options=options):
                    result = self.check(ok=True, options=options, **ufw(name))
                    self.assertEqual(result["verdict"], verdict)
                    self.assertEqual(result["stepsUsed"], steps)
                    self.assertEqual(result["regionsUsed"], int(name != "missing"))
                    self.assertEqual(result.get("unsupported"), "state" if name == "missing" else None)
                    self.assertEqual(result["counts"], dict(gained=0, lost=2 * (verdict == "DIFFERENT"),
                                     sameVerdict=2 * (verdict == "EQUIVALENT"), unknown=2 * (verdict == "UNKNOWN")))
                    if verdict == "DIFFERENT":
                        self.assertEqual(result["first"]["lost"], dict(cell=0, steps=6, sourceIp="192.0.2.10",
                                         destinationPort=80, leftLine=5, rightLine=2))

    def test_ufw_binding(self):
        for name, path, value in (
            ("related", "model.ctstate", "NEW"),
            ("related", "model.inIface", None),
            ("related", "cells.0.left.packet.inIface", "eth1"),
            ("related", "cells.0.left.packet.ctstate", None),
            ("related", "cells.0.right.packet.ctstate", "ESTABLISHED"),
            ("related", "cells.0.right.steps.1.event.kind", "matched"),
            ("related", "cells.0.right.steps.2.span.length", 2),
            ("related", "cells.0.left.stopChain", "INPUT"),
            ("related-5", "model.ctstate", "ESTABLISHED"),
            ("related-5", "cells.0.reason.span.line", 3),
            ("related-5", "cells.0.reason.kind", "unsupported"),
            ("related-5", "cells.0.left", ufw()["report"]["cells"][0]["left"]),
            ("missing", "model.ctstate", None),
            ("missing", "budget.regionsUsed", 1),
            ("missing", "cells.0.reason.kind", "regionLimit"),
            ("missing", "cells.0.rightSteps", False),
            ("missing", "cells.0.region.dport.1", 80),
            ("missing", "diagnostics", []),
            ("missing", "diagnostics.0.side", "right"),
            ("missing", "diagnostics.1.sourceUri", "before.v4"),
            ("missing", "diagnostics.0.code", "interface"),
            ("missing", "diagnostics.1.span.line", 4),
            ("missing", "diagnostics.0.message", "unsupported state condition or additional match"),
        ):
            with self.subTest(name=name, path=path):
                case = ufw(name)
                change_claim(case["report"], path, value)
                self.check(options=LOCAL, **case)
        for side in ("left", "right"):
            case = ufw()
            del case["report"]["cells"][0][side]["packet"]["ctstate"]
            self.check(**case)
        case = ufw("related-5")
        case["report"]["cells"][0].update(leftSteps=3, rightSteps=2)
        self.check(**case)
        # False proof with the correct state everywhere but another state's path.
        case = ufw("established")
        case["query"]["ctstate"] = case["report"]["model"]["ctstate"] = "RELATED"
        for side in ("left", "right"):
            case["report"]["cells"][0][side]["packet"]["ctstate"] = "RELATED"
        self.check(**case)
        self.check(**dict(ufw("related-5"), report=ufw("related-6")["report"]))
        self.check(**dict(ufw("missing"), query=ufw()["query"]))
        self.check(**dict(ufw(), query=ufw("missing")["query"]))

    def test_state_input(self):
        for value in ("", "related", "NEW ", "NEW,RELATED", "INVALID", None, ["NEW"], {}, 1, True):
            with self.subTest(value=value):
                case = ufw()
                # Keep even the forged model and packets consistent with the bad input.
                case["query"]["ctstate"] = case["report"]["model"]["ctstate"] = value
                for side in ("left", "right"):
                    case["report"]["cells"][0][side]["packet"]["ctstate"] = value
                self.check(**case)
        case = ufw()
        raw = json.dumps(case["query"]).encode()
        self.check(**dict(case, query=raw.replace(b"{", b'{"ctstate":"RELATED",', 1)))
        self.check(**dict(case, query=dict(case["query"], inIface=None)))
        # With no allocated cells, only parsing and preflight can reject these.
        report = case["report"]
        case["query"]["maxRegions"] = 0
        report["budget"].update(maxRegions=0, regionsUsed=0, stepsUsed=0)
        report.update(verdict="UNKNOWN", firstDifference=None, cells=[dict(
            region=report["region"], leftSteps=0, rightSteps=0, left=None, right=None,
            reason=dict(kind="regionLimit", side=None, span=None))])
        self.check(ok=True, **case)
        condition = b"-m conntrack --ctstate ESTABLISHED"
        for bad in (b"--ctstate NEW", b"-m state --state NEW", b"-m conntrack ! --ctstate NEW",
                    b"-m conntrack --ctstate ! NEW", condition + b",", condition + b",,NEW",
                    condition + b",INVALID", condition + b" --ctstate RELATED",
                    b"-m conntrack " + condition, condition + b" -m mark --mark 1",
                    b"-i eth+ " + condition):
            with self.subTest(condition=bad):
                self.check(**dict(case, right=case["right"].replace(condition, bad)))

    def test_state_line_limit_before_deduplication(self):
        # Equivalent state membership cannot excuse an overlong physical line.
        case = ufw()
        for option, repeats, size in ((b" -s 192.0.2.10", 2538, 10238), (b" -p tcp", 2540, 10239)):
            left = case["left"].replace(b" -m conntrack", option + b" -m conntrack")
            left = left.replace(b"ESTABLISHED", b"NEW," * repeats + b"ESTABLISHED")
            self.assertEqual(len(left.splitlines()[4]), size)
            for eol, mode in ((b"\n", GLOBAL), (b"\r\n", LOCAL)):
                self.check(ok=size == 10238, options=mode, **dict(case, left=left.replace(b"\n", eol)))

    def test_state_static_calls(self):
        # A disconnected chain is inspected for syntax but does not need a state.
        case = ufw("missing")
        case["left"] = case["left"].replace(b"-A INPUT -j ufw-before-input\n", b"")
        case["report"]["diagnostics"].pop(0)
        self.check(ok=True, **case)
        self.check(**dict(case, left=case["left"].replace(b"RELATED", b"INVALID")))
        # A jump behind an unconditional verdict is still a static edge.
        case["right"] = case["right"].replace(b"-A INPUT", b"-A INPUT -j ACCEPT\n-A INPUT")
        case["report"]["diagnostics"][0]["span"]["line"] = 6
        self.check(ok=True, options=LOCAL, **case)
        case["report"]["diagnostics"].clear()
        self.check(**case)

    def test_state_grids(self):
        for local in (False, True):
            case = eight(local)
            case["left"] = BEFORE.replace(b"-j DROP", b"-m conntrack --ctstate new,RELATED -j DROP")
            case["query"]["ctstate"] = case["report"]["model"]["ctstate"] = "NEW"
            for cell in case["report"]["cells"]:
                for side in ("left", "right"):
                    cell[side]["packet"]["ctstate"] = "NEW"
            options = LOCAL if local else GLOBAL
            self.check(ok=True, options=options, **case)
            self.check(options=GLOBAL if local else LOCAL, **case)
            self.check(options=options, **dict(case, left=case["left"].replace(b"new,", b"")))
            # An otherwise identical trace from a different fixed packet must fail.
            case["report"]["cells"][-1]["right"]["packet"]["ctstate"] = "RELATED"
            self.check(options=options, **case)

    def test_review_handoffs(self):
        for explicit in (True, False):
            for reverse in (False, True):
                for fuel, limit in ((7, 10000), (8, 10000), (8, 2), (8, 3), (2 + int(reverse), 2)):
                    with self.subTest(explicit=explicit, reverse=reverse, fuel=fuel, limit=limit):
                        case = review(explicit, reverse=reverse, fuel=fuel, limit=limit)
                        result = self.check(ok=True, options=LOCAL if reverse else (), **case)
                        if fuel != 8:
                            self.assertEqual(result["first"], dict(gained=None, lost=None))
                            self.assertEqual(result["counts"]["unknown"], 1 if fuel == 7 else 2)
                            continue
                        direction = "lost" if reverse else "gained"
                        self.assertEqual(result["first"][direction], dict(
                            cell=1, steps=8 if limit == 10000 else limit + 3 + int(reverse),
                            sourceIp="192.0.2.0", destinationPort=81,
                            leftLine=3 if reverse else 6, rightLine=6 if reverse else 3))
                        self.assertEqual(result["counts"]["unknown"], int(limit < 4))

    def test_review_forgery(self):
        for variant in ("target", "goto", "miss", "declaration", "skipped", "return", "tail",
                        "resume", "repeat", "omit", "stop", "outcome", "first", "bill", "swap"):
            with self.subTest(variant=variant):
                case = review(variant not in ("declaration", "tail"))
                report = case["report"]
                first, last = report["cells"]
                path = first["left"]["steps"]
                if variant == "target":
                    path[0]["event"]["action"]["target"] = "INPUT"
                elif variant == "goto":
                    path[0]["event"]["action"]["kind"] = "goto"
                elif variant == "miss":
                    path[0]["event"]["kind"] = "skipped"
                elif variant == "declaration":
                    path[2]["span"]["length"] = 2
                elif variant == "skipped":
                    path[1]["event"]["action"]["kind"] = "accept"
                elif variant == "return":
                    path[2]["event"] = dict(kind="endOfChain")
                elif variant == "tail":
                    path[2]["event"] = dict(kind="matched", action=dict(kind="return"))
                elif variant == "resume":
                    path[3]["chain"] = first["left"]["stopChain"] = "REVIEW"
                elif variant == "repeat":
                    path[3] = path[0]
                elif variant == "omit":
                    path.pop(2)
                    first["leftSteps"] -= 1
                    report["budget"]["stepsUsed"] -= 1
                elif variant == "stop":
                    last["left"]["stopChain"] = "INPUT"
                elif variant == "outcome":
                    last["left"]["outcome"] = dict(kind="defaultPolicy", verdict="DROP",
                                                    message="default policy DROP")
                elif variant == "first":
                    report["firstDifference"] = 0
                elif variant == "bill":
                    last.update(leftSteps=1, rightSteps=2)
                else:
                    case["left"], case["right"] = case["right"], case["left"]
                self.check(options=LOCAL, **case)

    def test_review_interruption(self):
        for variant in ("filled", "partial", "bill", "side", "line", "length", "kind", "resume", "tie"):
            with self.subTest(variant=variant):
                if variant in ("filled", "partial", "bill", "side"):
                    case = review(fuel=7)
                    report = case["report"]
                    last = report["cells"][1]
                    if variant == "filled":
                        # Borrow an entire genuine 8-step cell and change the summary too.
                        report["cells"][1] = review()["report"]["cells"][1]
                        report.update(verdict="DIFFERENT", firstDifference=1)
                        report["budget"]["stepsUsed"] = 8
                    elif variant == "partial":
                        last["left"] = review()["report"]["cells"][1]["left"]
                    elif variant == "bill":
                        last.update(leftSteps=1, rightSteps=1)
                    else:
                        last["reason"]["side"] = "left"
                else:
                    case = review(False, fuel=2 if variant == "tie" else 8,
                                  limit=3 if variant == "resume" else 2)
                    reason = case["report"]["cells"][0]["reason"]
                    if variant in ("kind", "tie"):
                        reason["kind"] = "stepBudget"
                    elif variant == "length":
                        reason["span"]["length"] = 2
                    else:
                        reason["span"]["line"] = 4 if variant == "resume" else 7
                self.check(**case)

    def test_review_grammar_without_execution(self):
        # No grid or trace changes can mask an accidentally accepted syntax.
        case = review()
        case["query"]["maxRegions"] = 0
        report = case["report"]
        report["budget"].update(maxRegions=0, regionsUsed=0, stepsUsed=0)
        tail = dict(region=report["region"], leftSteps=0, rightSteps=0, left=None, right=None,
                    reason=dict(kind="regionLimit", side=None, span=None))
        report.update(verdict="UNKNOWN", firstDifference=None, cells=[tail])
        self.check(ok=True, **case)
        original = case["left"]
        decl = b":REVIEW - [0:0]"
        names = b"".join(f":C{i} - [0:0]\n".encode() for i in range(31))
        many = original.replace(decl, names + decl).replace(b"COMMIT", b"-A REVIEW -j DROP\n" * 28 + b"COMMIT")
        self.check(ok=True, **dict(case, left=many))
        self.check(**dict(case, left=many.replace(decl, b":EXTRA - [0:0]\n" + decl)))
        self.check(**dict(case, left=many.replace(b"COMMIT", b"-A INPUT -j ACCEPT\nCOMMIT")))
        for name in (b"INPUT", b"OUTPUT", b"FORWARD", b"LOG", b"QUEUE", b"REJECT", b"DROP",
                     b"ACCEPT", b"RETURN", b"!", b"-A", b"A"*29):
            with self.subTest(name=name):
                self.check(**dict(case, left=original.replace(b"REVIEW", name)))
        for old, new in (
            (decl, decl + b"\n" + decl), (decl, b":REVIEW DROP [0:0]"),
            (decl, b":REVIEW - [1:0]"), (decl, b":OTHER - [0:0]"),
            (b"-j REVIEW", b"-j INPUT"), (b"-j REVIEW", b"-j OUTPUT"),
            (b"-j REVIEW", b"--goto REVIEW"),
            (b"-j REVIEW", b"-j RETURN"), (b"-j REVIEW", b"-j REVIEW -j ACCEPT"),
            (b"-A REVIEW", b"-A UNKNOWN"), (b"-p tcp --dport", b"--dport"),
            (b"COMMIT", b":LATE - [0:0]\nCOMMIT"),
            (b"COMMIT", b"-A REVIEW -j REVIEW\nCOMMIT"),
            (b"COMMIT", b"-A REVIEW -j INPUT\nCOMMIT"),
            (b"COMMIT", b"-A REVIEW -j MISSING\nCOMMIT"),
            (decl, decl + b"\n:B - [0:0]\n-A B -j REVIEW\n-A REVIEW -j B"),
        ):
            with self.subTest(new=new):
                self.check(**dict(case, left=original.replace(old, new)))
        for old, new in (
            (b"-j REVIEW", b"-g REVIEW"),
            (decl, decl + b"\n:B - [0:0]\n-A B -j REVIEW"),
        ):
            with self.subTest(new=new):
                self.check(ok=True, **dict(case, left=original.replace(old, new)))
        self.check(**dict(case, right=case["right"].replace(b"COMMIT", b"-A INPUT -j BAD\nCOMMIT")))

    def test_partition_argument(self):
        for options in (GLOBAL, LOCAL):
            self.check(ok=True, options=options)  # The 09 grids coincide.
        for bad in (("--part", "local"), ("--partition",), ("--partition", "auto"),
                    ("--partition=LOCAL",), (*LOCAL, *GLOBAL), (*GLOBAL, *LOCAL),
                    (*LOCAL, "--partition=local"), (*GLOBAL, *GLOBAL)):
            with self.subTest(options=bad):
                self.check(options=bad)
        for key in ("query", "report"):
            case = eight()
            case[key]["partition"] = "local"
            self.check(options=LOCAL, **case)

    def test_partition_choice(self):
        # Even a fully consistent report from the other mode must fail.
        local, whole = eight(), eight(False)
        self.check(**local)
        self.check(options=GLOBAL, **local)
        self.check(options=LOCAL, **whole)
        self.check(ok=True, **whole)
        for case, options, index, fuel in ((local, LOCAL, 3, 13), (whole, GLOBAL, 4, 17)):
            result = self.check(ok=True, options=options, **case)
            self.assertEqual(result["first"]["lost"], dict(
                cell=index, steps=fuel, sourceIp="192.0.2.2", destinationPort=80, leftLine=4, rightLine=2))
            self.assertEqual(result["counts"], dict(gained=0, lost=4, sameVerdict=4, unknown=0))

    def test_local_mutations(self):
        for variant in ("omit", "repeat", "order", "boundary", "representative", "charge", "first",
                        "early merge", "late split", "hidden rule"):
            with self.subTest(variant=variant):
                case = eight()
                report = case["report"]
                cells = report["cells"]
                if variant == "omit":
                    cells.pop(2)
                    report.update(firstDifference=2)
                    report["budget"].update(regionsUsed=3, stepsUsed=9)
                elif variant == "repeat":
                    cells[2] = cells[1]
                elif variant == "order":
                    cells[1], cells[2] = cells[2], cells[1]
                elif variant == "boundary":
                    cells[2]["region"]["src"][1] = "192.0.2.2"
                    cells[3]["region"]["src"][0] = "192.0.2.3"
                    for side in ("left", "right"):
                        cells[3][side]["packet"]["sourceIp"] = "192.0.2.3"
                elif variant == "representative":
                    for side in ("left", "right"):
                        cells[3][side]["packet"]["destinationPort"] = 81
                elif variant == "charge":
                    cells[3].update(leftSteps=1, rightSteps=2)
                elif variant == "first":
                    report["firstDifference"] = 2
                elif variant == "early merge":
                    # Same verdict, different paths at .0:80 and .0:81.
                    cells[0]["region"]["dport"][1] = 81
                    cells.pop(1)
                    report.update(firstDifference=2)
                    report["budget"].update(regionsUsed=3, stepsUsed=9)
                elif variant == "late split":
                    cells[3:] = eight(False)["report"]["cells"][4:]
                    report["budget"].update(regionsUsed=5, stepsUsed=16)
                else:
                    # All four lower corners still match the claimed paths.
                    case["left"] = BEFORE.replace(b"/31 -p tcp", b"/31 -p tcp --dport 80")
                self.check(options=LOCAL, **case)

    def test_local_tail(self):
        case = eight()
        report = case["report"]
        case["query"]["maxRegions"] = 2
        report.update(firstDifference=None, verdict="UNKNOWN")
        report["budget"].update(maxRegions=2, regionsUsed=2, stepsUsed=6)
        for cell in report["cells"][2:]:
            cell.update(left=None, right=None, leftSteps=0, rightSteps=0,
                        reason=dict(kind="regionLimit", side=None, span=None))
        self.check(ok=True, options=LOCAL, **case)
        for variant in ("merged", "moved", "charged", "started", "filled"):
            with self.subTest(variant=variant):
                bad = copy.deepcopy(report)
                cells = bad["cells"]
                if variant == "merged":
                    cells[2]["region"]["src"][1] = "192.0.2.3"
                    cells.pop()
                elif variant == "moved":
                    cells[2]["region"]["src"][1] = "192.0.2.2"
                    cells[3]["region"]["src"][0] = "192.0.2.3"
                elif variant == "charged":
                    bad["budget"]["stepsUsed"] = 7
                    cells[2]["leftSteps"] = 1
                elif variant == "started":
                    cells[3]["reason"].update(kind="stepBudget", side="left")
                else:
                    cells[3] = eight()["report"]["cells"][3]
                    bad.update(firstDifference=3, verdict="DIFFERENT")
                    bad["budget"].update(stepsUsed=9, regionsUsed=3)
                self.check(options=LOCAL, **dict(case, report=bad))

    def test_local_partial(self):
        case = eight()
        report = case["report"]
        case["query"]["maxTotalSteps"] = 12
        report["budget"].update(maxTotalSteps=12, stepsUsed=12)
        report.update(firstDifference=None, verdict="UNKNOWN")
        last = report["cells"][3]
        last.update(left=None, right=None, rightSteps=0,
                    reason=dict(kind="stepBudget", side="right", span=None))
        self.check(ok=True, options=LOCAL, **case)
        last["reason"].update(side="left", span=dict(line=2, column=1, length=6))
        self.check(options=LOCAL, **case)
        last["reason"].update(side="right", span=None)
        last.update(leftSteps=1, rightSteps=1)
        self.check(options=LOCAL, **case)

    def test_unknown_after_difference(self):
        case = eight(False)
        report = case["report"]
        case["query"]["maxTotalSteps"] = 17
        report["budget"].update(maxTotalSteps=17, stepsUsed=17)
        report["cells"][5].update(left=None, right=None, leftSteps=0, rightSteps=0,
                                  reason=dict(kind="stepBudget", side="left", span=None))
        result = self.check(ok=True, **case)
        self.assertEqual(result["counts"], dict(gained=0, lost=2, sameVerdict=4, unknown=2))
        self.check(options=LOCAL, **case)
        report.update(firstDifference=None, verdict="UNKNOWN")
        self.check(**case)

    def test_local_zero_fuel(self):
        # The partition still determines every assigned rectangle.
        case = eight()
        report = case["report"]
        case["query"]["maxTotalSteps"] = 0
        report["budget"].update(maxTotalSteps=0, stepsUsed=0)
        report.update(firstDifference=None, verdict="UNKNOWN")
        for cell in report["cells"]:
            cell.update(left=None, right=None, leftSteps=0, rightSteps=0,
                        reason=dict(kind="stepBudget", side="left", span=None))
        self.check(ok=True, options=("--partition=local",), **case)
        self.check(**case)
        report["cells"][3]["reason"].update(kind="regionLimit", side=None)
        self.check(options=LOCAL, **case)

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
                change_claim(report, path, value)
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


    def test_expanded_subsets(self):
        root = Path(__file__).resolve().parents[1] / "examples" / "m25-subsets"
        cases = (
            ("ssh", (), "lost", 255),
            ("udp", (), "gained", 2),
            ("ipv6", ("--family", "ipv6"), "lost", 2),
            ("multi", (), "lost", 1),
        )
        for name, options, direction, count in cases:
            folder = root / name
            proc = subprocess.run(
                [sys.executable, "-IB", str(SCRIPTS / "check_m25.py"),
                 str(folder / "before.v4"), str(folder / "after.v4"),
                 str(folder / "query.json"), str(folder / "report.json"), *options],
                capture_output=True, timeout=15)
            self.assertEqual(proc.returncode, 0, (name, proc.stderr[:400]))
            result = json.loads(proc.stdout)
            self.assertEqual(result["counts"][direction], count, name)


if __name__ == "__main__":
    unittest.main()
