"""Exercise only public data, including corruptions held in memory."""
import hashlib
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run


class PublicReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.command = [sys.executable, "-IB", str(run.HERE / "run.py")]
        plan = subprocess.check_output([*cls.command, "--plan-only"], cwd=run.ROOT).decode().splitlines()
        cls.stamp = plan[-1].split()[-1]
        raw = subprocess.check_output([*cls.command, "--expect-registration", cls.stamp], cwd=run.ROOT)
        cls.folder = Path(raw.decode().splitlines()[0])
        print("Public test evidence", cls.folder)
        cls.reg = run.read((cls.folder / "registration.json").read_bytes())
        cls.windows = cls.reg["public"]["windows"]
        cls.refs = run.references()
        cls.points = [p for w in cls.windows for p in w["points"]]
        cls.predictions = {}
        for window in cls.windows:
            key = window["variant"]
            report = run.read((cls.folder / (key + ".stdout")).read_bytes())
            code = run.read((cls.folder / (key + ".exit.json")).read_bytes())["exit"]
            cls.predictions.update(run.project(window, report, code))

    def test_wrong_registration_stops_before_predictions(self):
        result = subprocess.run([*self.command, "--expect-registration", "0" * 64], cwd=run.ROOT,
                                capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"registration changed", result.stderr)
        folder = Path(result.stdout.decode().splitlines()[0])
        self.assertFalse(list(folder.glob("pilot*.stdout")))

    def test_counts_and_nonrepresentatives(self):
        summary = run.read((self.folder / "summary.json").read_bytes())
        stats = summary["statistics"]
        self.assertEqual((stats["attempts"], stats["comparable"]), (14, 12))
        self.assertEqual(stats["noComparison"], {"insufficient": 2})
        self.assertEqual(stats["amongComparable"], dict(decided=9, correct=9, wrong=0, unknown=3,
                                                        modelTimeout=0, modelError=0))
        self.assertEqual(summary["failed"], [])
        self.assertEqual(self.predictions["pilot01-p09-v4-dport-15345"]["model"], "ACCEPT")
        self.assertEqual(self.predictions["pilot01-p07-v4-dport-13109"]["unknown"], "regionLimit")

    def test_wrong_actions_do_not_cancel(self):
        w = self.windows[1]
        report = run.read((self.folder / (w["variant"] + ".stdout")).read_bytes())
        for cell, action in zip(report["cells"], ["DROP", "ACCEPT"], strict=True):
            for side in ("left", "right"):
                trace = cell[side]
                trace["outcome"].update(verdict=action, message=action)
                trace["steps"][-1]["event"]["action"]["kind"] = action.lower()
        result = run.compare(w["points"], self.refs, run.project(w, report, 0))
        self.assertEqual((result["falseAccept"], result["falseDrop"]), (1, 1))
        self.assertEqual(result["failed"], [p["id"] for p in w["points"]])

    def test_right_verdict_wrong_line_or_hit(self):
        for key, value in (("stopLine", 1), ("matchedLines", [])):
            pred = deepcopy(self.predictions)
            id_ = self.points[1]["id"]
            pred[id_][key] = value
            self.assertEqual(run.compare(self.points, self.refs, pred)["failed"], [id_])

    def test_changed_chain_and_unrelated_diagnostics(self):
        w = self.windows[1]
        report = run.read((self.folder / (w["variant"] + ".stdout")).read_bytes())
        for side in ("left", "right"):
            trace = report["cells"][0][side]
            trace["stopChain"] = trace["steps"][-1]["chain"] = "NO_SUCH_CHAIN"
        with self.assertRaisesRegex(ValueError, "step chain"):
            run.project(w, report, 0)
        w = self.windows[3]
        report = run.read((self.folder / (w["variant"] + ".stdout")).read_bytes())
        report["diagnostics"][0]["code"] = "state"
        with self.assertRaisesRegex(ValueError, "interface diagnostics"):
            run.project(w, report, 3)

    def test_missing_and_swapped(self):
        with self.assertRaises(ValueError):
            run.compare(self.points[:-1], self.refs, self.predictions)
        with self.assertRaises(ValueError):
            run.compare(self.points * 2, self.refs, self.predictions)
        w = deepcopy(self.windows[1])
        w["cases"].reverse()
        with self.assertRaises(ValueError):
            run.points(w, run.inventory()[1][w["variant"]])

    def test_bad_counter_and_wrong_domain(self):
        row = run.inventory()[1]["pilot01-p03-v4"]
        records = (run.probe.HERE / "round1.jsonl").read_bytes().splitlines()
        rec = next(run.read(r) for r in records if b'"id":"pilot01-p03-v4-00"' in r)
        rec["after"] = rec["after"].replace("[1:", "[2:")
        with self.assertRaisesRegex(ValueError, "counter problems"):
            run.probe.recompute(rec, row["rules"], rec["packet"], rec["id"])
        report = run.read((self.folder / "pilot01-p03-v4.stdout").read_bytes())
        report["cells"][0]["region"]["dport"][1] += 1
        with self.assertRaisesRegex(ValueError, "overlaps"):
            run.project(self.windows[1], report, 0)

    def test_timeouts_and_malformed_output(self):
        w = self.windows[1]
        folder = Path(tempfile.mkdtemp(dir=self.folder))
        for suffix in ("", ".json"):
            name = w["variant"] + suffix
            (folder / name).write_bytes((self.folder / name).read_bytes())
        with patch("run.subprocess.run", side_effect=subprocess.TimeoutExpired("test", 10, output=b"partial")):
            timed = run.predict(folder, [], w, 10)
        self.assertEqual((folder / (w["variant"] + ".stdout")).read_bytes(), b"partial")
        with patch("run.subprocess.run", return_value=subprocess.CompletedProcess([], 0, b'{"a":1,"a":2}', b"")):
            errors = run.predict(folder, [], w, 10)
        self.assertEqual([p["model"] for p in timed.values()], ["timeout"] * 2)
        self.assertEqual([p["model"] for p in errors.values()], ["error"] * 2)
        ids = list(timed)
        result = run.compare(w["points"], self.refs, {ids[0]: timed[ids[0]], ids[1]: errors[ids[1]]})
        self.assertEqual(result["failed"], ids)
        result["rows"]["no-ref"] = dict(reference="timeout", model="DROP")
        score = run.moon_script(folder, "score", dict(scope="rehearsal", planned=ids + ["no-ref"], rows=result["rows"]))
        self.assertEqual(score["comparable"], 2)
        self.assertEqual(score["noComparison"], {"timeout": 1})
        self.assertEqual(score["amongComparable"], dict(decided=0, correct=0, wrong=0, unknown=0,
                                                        modelTimeout=1, modelError=1))
        self.assertIsNone(score["accuracy"])

    def test_public_digests_and_lineage_cannot_qualify(self):
        # In-memory schema fixture only. No source, review or environment is claimed.
        def dummy(token):
            return hashlib.sha256(("unit-test-" + token).encode()).hexdigest()

        env = dict(kernel="test", backend="test", iptables="test", ip6tables="test",
                   modulesSha256=dummy("modules"), probeSha256=dummy("probe"))
        g = dict(family="schema-test", ancestors=["fixture"], review="independent", license="test",
                 originalSha256LF=dummy("a"), rulesSha256LF=dummy("b"), reviewSha256=dummy("review"),
                 af=4, packet=dict(src="192.0.2.1", dst="198.51.100.1", sport=1, dport=2, proto="tcp"),
                 intent="DROP")

        def check(groups, environment=env, registration=self.reg):
            return run.check_preregistration(groups, environment, registration, self.stamp)

        self.assertEqual(run.read(check([g]))["families"], [g])
        for variant in ("pilot01-p09-v4", "pilot01-p09-v6"):
            for change in (dict(family=variant), dict(ancestors=[variant])):
                with self.assertRaisesRegex(ValueError, "seen or related"):
                    check([g | change])
        for ancestors in ([g["family"]], ["fixture", "fixture"]):
            with self.assertRaisesRegex(ValueError, "cyclic source"):
                check([g | dict(ancestors=ancestors)])
        for field in ("intent", "af", "packet", "review"):
            with self.assertRaises(ValueError):
                check([g | {field: "invalid"}])
        for family, hashes in self.reg["holdoutProtocol"]["excluded"].items():
            for change in (dict(family=family), dict(ancestors=[family]), dict(originalSha256LF=hashes[0]),
                           dict(rulesSha256LF=hashes[-1])):
                with self.assertRaisesRegex(ValueError, "seen or related"):
                    check([g | change])
        with self.assertRaises(ValueError):
            check([g, g])
        with self.assertRaises(ValueError):
            check([g], env | dict(probeSha256=""))
        with self.assertRaisesRegex(ValueError, "registration changed"):
            check([g], registration=self.reg | dict(versions={}))


if __name__ == "__main__":
    unittest.main()
