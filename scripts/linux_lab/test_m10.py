"""Offline M10 regressions built from copies of the committed WSL2 evidence."""

from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest

if __package__:
    from . import m10
else:
    import m10


ROOT = Path(__file__).resolve().parents[2] / "benchmarks"
PROBE = Path("m10/probe")
# Allow tests in a source snapshot without a Git history or private lab archives.
PINNED = {
    "probe_evidence.py": "d5266de3245412f52e569347b60064af51e9543bcbe9b4a3ac524e79a83da9d1",
    "m10/probe/probe.py": "12a986d20135492414f28d1605e505e3269adff90f98400cf1ba50c7c940f0ba",
    "m10/probe/verify_probe.py": "01a5bb2f34e58da1cd03bd5bcd79d06fdc1be74c243e7c3a2fd26a2f0ac6ee46",
    "m10/pilot.json": "89e967c1822711e414ac2055f12266a9e4e72e5830e40f131ef43529f2c6ed5f",
    "m10/observations.json": "43e55260ce6c2c3d8d94285dc9a9b80d5904685f595f73f95d340142a79e1d67",
}


class M10Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "benchmarks"
        self.probe = root / PROBE
        self.probe.mkdir(parents=True)
        for name, digest in PINNED.items():
            data = (ROOT / name).read_bytes()
            self.assertEqual(m10._sha(data), digest, name)
            (root / name).write_bytes(data)
        for name in ("environment.json", "round1.jsonl", "round2.jsonl"):
            (self.probe / name).write_bytes((ROOT / PROBE / name).read_bytes())
        self.environment = self.probe / "environment.json"
        self.first = self.probe / "round1.jsonl"
        self.enterContext(redirect_stdout(io.StringIO()))

    def synthetic(self, mutate=lambda rows: None):
        # Simulate successful read statuses, then rehash *after* mutations so
        # semantic failures cannot be masked by a stale file digest.
        env = json.loads((ROOT / PROBE / "environment.json").read_bytes())
        env["linux"]["kernel"] = "synthetic"
        env["parserSha256LF"] = PINNED["probe_evidence.py"]
        env["probe"]["sha256LF"] = PINNED["m10/probe/probe.py"]
        for name, item in zip(("round1.jsonl", "round2.jsonl"), env["rounds"], strict=True):
            rows = [json.loads(line) for line in (ROOT / PROBE / name).read_bytes().splitlines()]
            for row in rows:
                row["reads"] = {key: {"exit": 0, "stderr": ""}
                                for key in ("preRules", "before", "after")}
            if name == "round1.jsonl":
                mutate(rows)
            data = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
            (self.probe / name).write_bytes(data)
            item["sha256LF"] = m10._sha(data)
        self.environment.write_bytes(json.dumps(env).encode())

    def test_no_native_fallback(self):
        with self.assertRaisesRegex(ValueError, "historical"):
            m10.verify(self.probe)
        self.environment.write_bytes(self.environment.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "historical"):
            m10.verify(self.probe, historical=True)

    def test_archived_manifest_binds_rounds(self):
        self.first.write_bytes(self.first.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "round1 digest"):
            m10.verify(self.probe, historical=True)

    def test_control_cannot_follow_first_query(self):
        self.synthetic(lambda rows: rows.insert(8, rows.pop(7)))
        with self.assertRaisesRegex(ValueError, "out of order"):
            m10.verify(self.probe)

    def test_log_cannot_come_from_a_different_batch(self):
        self.synthetic()
        with self.assertRaisesRegex(ValueError, "run.log"):
            m10.verify(self.probe, log=b"unrelated completed run\n")

    def test_progress_cannot_be_missing_reordered_or_report_failure(self):
        self.synthetic()
        with redirect_stdout(io.StringIO()) as verified:
            m10.verify(self.probe)
        header = b"fwcheck 20270101T062510Z synthetic 3.12.3\n"
        progress = b"".join(
            f"round {i}: {step}\n".encode()
            for i in (1, 2)
            for step in ("calibrations", "40/240", "80/240", "120/240", "160/240",
                         "200/240", "240/240", f"wrote round{i}.jsonl"))
        tail = self.environment.read_bytes() + verified.getvalue().encode()
        m10.verify(self.probe, log=header + progress + tail)
        for changed in (progress.replace(b"round 2: 40/240\n", b""),
                        progress.replace(b"40/240\nround 1: 80", b"80/240\nround 1: 40"),
                        b"one or more probe records failed\n" + progress):
            with self.subTest(progress=changed), self.assertRaisesRegex(ValueError, "run.log"):
                m10.verify(self.probe, log=header + changed + tail)

    def test_missing_or_failed_reads(self):
        for key, change in (("preRules", {}), ("before", {"exit": 1, "stderr": "error"}),
                            ("after", {"exit": 0})):
            with self.subTest(key=key):
                self.synthetic(lambda rows: rows[0]["reads"].update({key: change}))
                with self.assertRaisesRegex(ValueError, f"reads.{key}"):
                    m10.verify(self.probe)

    def test_native_probe_and_parser_are_bound(self):
        self.synthetic()
        env = json.loads(self.environment.read_bytes())
        for obj, key, expected in ((env["probe"], "sha256LF", "environment probe digest"),
                                   (env, "parserSha256LF", "counter parser digest")):
            with self.subTest(key=key):
                original = obj[key]
                obj[key] = "0" * 64
                self.environment.write_bytes(json.dumps(env).encode())
                with self.assertRaisesRegex(ValueError, expected):
                    m10.verify(self.probe)
                obj[key] = original

    def test_altered_packet_and_byte_counters(self):
        for replacement, expected in (("[0:0]", "matchedLines"), ("[1:59]", "byte counter")):
            with self.subTest(replacement=replacement):
                self.synthetic(lambda rows: rows[0].update(
                    after=rows[0]["after"].replace("[1:60]", replacement, 1)))
                with self.assertRaisesRegex(ValueError, expected):
                    m10.verify(self.probe)

    def test_ambiguous_json_and_equal_python_numbers(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            m10._load(b'{"exit":1,"exit":0}')
        for change in ({"matchedLines": [5.0]}, {"inputPolicyDelta": False},
                       {"terminalHits": [[5, "ACCEPT", "INPUT", False]]}):
            with self.subTest(change=change):
                self.synthetic(lambda rows: rows[0].update(change))
                with self.assertRaisesRegex(ValueError, "non-integer|boolean|coordinates"):
                    m10.verify(self.probe)

    def test_impossible_lengths_even_if_all_hits_agree(self):
        for old in ("[1:60]", "[1:40]"):
            with self.subTest(old=old):
                self.synthetic(lambda rows: rows[0].update(
                    after=rows[0]["after"].replace(old, "[1:1]")))
                with self.assertRaisesRegex(ValueError, "OUTPUT"):
                    m10.verify(self.probe)

    def test_invalid_output_reply_lengths(self):
        for index, size, invalid in ((0, 40, (20, 41, 84)), (4, 60, (40, 61, 104)),
                                     (2, 65, (55, 66)), (6, 105, (95, 106))):
            for length in invalid:
                with self.subTest(index=index, length=length):
                    self.synthetic(lambda rows: rows[index].update(
                        after=rows[index]["after"].replace(
                            f"[1:{size}] -A OUTPUT -j DROP", f"[1:{length}] -A OUTPUT -j DROP")))
                    with self.assertRaisesRegex(ValueError, "OUTPUT drop counter"):
                        m10.verify(self.probe)

    def test_same_ids_and_counts_do_not_prove_agreement(self):
        wsl = m10.verify(self.probe, historical=True)
        self.synthetic()
        first = m10.verify(self.probe)
        with self.assertRaisesRegex(ValueError, "reused"):
            m10.compare(first, first, wsl)
        mixed = replace(first, digests=("synthetic", first.digests[0]))
        with self.assertRaisesRegex(ValueError, "reused"):
            m10.compare(first, mixed, wsl)
        second = replace(first, digests=("synthetic1", "synthetic2"))
        m10.compare(first, second, wsl)
        for rid in ("calibration-01", "pilot01-p01-v4-00"):
            for change in ({"verdict": "DROP"}, {"stop": 6}, {"hits": (5, 6)}):
                with self.subTest(rid=rid, change=change):
                    altered = second.rounds[1].copy()
                    altered[rid] = altered[rid]._replace(**change)
                    bad = replace(second, rounds=(second.rounds[0], altered))
                    with self.assertRaisesRegex(ValueError, rid):
                        m10.compare(first, bad, wsl)


if __name__ == "__main__":
    unittest.main()
