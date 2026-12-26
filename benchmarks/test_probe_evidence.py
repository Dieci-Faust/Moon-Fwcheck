"""Offline regressions. Never invoke a worker, firewall command or real probe."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from baseline import check_baseline as baseline, probe_examples as examples
from m10.probe import probe, verify_probe as pilot
from probe_evidence import check_reads, parse_save, parser_digest


def successful_reads():
    return {key: {"exit": 0, "stderr": ""} for key in ("preRules", "before", "after")}


def example_fixture():
    # Exercise the new format in memory only. Never backfill archived files.
    kernel = json.loads(baseline.KERNEL.read_bytes())
    env = kernel["environment"]
    env["probe"]["sha256LF"] = baseline.sha256_lf(baseline.PROBE.read_bytes())
    env["worker"]["sha256LF"] = baseline.sha256_lf(baseline.WORKER.read_bytes())
    env["parserSha256LF"] = parser_digest()
    for record in kernel["queries"]:
        record["reads"] = successful_reads()
    return kernel


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        # Any unexpected attempt to launch a subprocess must fail the test.
        block = patch("subprocess.run", side_effect=AssertionError("unexpected subprocess"))
        block.start()
        self.addCleanup(block.stop)

    def test_save_failure_is_not_an_empty_table(self):
        for field in ("preRules", "before", "after"):
            out = {}
            with self.subTest(field=field), patch.object(probe, "run", return_value=(1, "", "error")):
                with self.assertRaisesRegex(RuntimeError, field):
                    probe.read_snapshot("save", field, out)
                self.assertEqual(out["reads"][field], {"exit": 1, "stderr": "error"})
        with patch.object(probe, "run", return_value=(0, "", "")):
            self.assertEqual(probe.read_snapshot("save", "preRules", {}), ({}, []))
            with self.assertRaises(ValueError):
                probe.read_snapshot("save", "before", {})

    def test_read_status_is_required_for_each_snapshot(self):
        reads = successful_reads()
        record = {"id": "test", "reads": reads}
        check_reads(record)
        for field in list(reads):
            for bad in (None, {}, {"exit": 0}, {"exit": False, "stderr": ""}, {"exit": 1, "stderr": ""}):
                with self.subTest(field=field, bad=bad), patch.dict(reads, {field: bad}):
                    with self.assertRaisesRegex(ValueError, field):
                        check_reads(record)

    def test_malformed_snapshots(self):
        table = json.loads(baseline.KERNEL.read_bytes())["queries"][0]["before"]
        for old, new in (("[0:0] -A", "-A"), ("*filter", "*nat"), ("COMMIT", ""),
                         (":FORWARD", ":INPUT"), ("COMMIT", "unknown\nCOMMIT")):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                parse_save(table.replace(old, new, 1))

    def test_example_archive_exception_is_bound_to_original_bytes(self):
        data = baseline.KERNEL.read_bytes()
        if baseline.sha256_lf(data) == baseline.ARCHIVED_KERNEL_SHA256:
            with self.assertRaisesRegex(ValueError, "probe digest"):
                baseline.validate_static(data + b" ")
        kernel = example_fixture()
        del kernel["queries"][0]["reads"]
        with self.assertRaisesRegex(ValueError, "reads.preRules"):
            baseline.validate_static(json.dumps(kernel).encode())
        kernel["queries"][0]["reads"] = successful_reads()
        baseline.validate_static(json.dumps(kernel).encode())
        kernel["queries"][0]["after"] = kernel["queries"][0]["after"].replace(
            ":FORWARD DROP [0:0]", ":FORWARD DROP [2:120]"
        )
        with self.assertRaisesRegex(ValueError, "FORWARD policy counter"):
            baseline.validate_static(json.dumps(kernel).encode())

    def test_pilot_archive_exception_is_bound_to_original_manifest(self):
        data = pilot.ENVIRONMENT.read_bytes()
        with patch.object(pilot, "ENVIRONMENT") as manifest, patch.object(pilot, "HERE") as folder:
            if pilot.sha256_lf(data) == pilot.ARCHIVED_ENV_SHA256:
                manifest.read_bytes.return_value = data + b" "
                with self.assertRaisesRegex(ValueError, "probe digest"):
                    pilot.verify()
            env = json.loads(data)
            env["probe"]["sha256LF"] = pilot.sha256_lf(pilot.PROBE.read_bytes())
            env["parserSha256LF"] = parser_digest()
            first = env["rounds"][0]
            lines = (pilot.PROBE.parent / first["file"]).read_bytes().splitlines()
            row = json.loads(lines[0])
            row.pop("reads", None)
            lines[0] = json.dumps(row).encode()
            damaged = b"\n".join(lines)
            first["sha256LF"] = pilot.sha256_lf(damaged)
            folder.__truediv__.return_value.read_bytes.return_value = damaged
            manifest.read_bytes.return_value = json.dumps(env).encode()
            with self.assertRaisesRegex(ValueError, "reads.preRules"):
                pilot.verify()

    def test_only_successful_collection_replaces_the_baseline(self):
        fixture = example_fixture()
        queries = {r["id"]: r for r in fixture["queries"]}
        worker = Mock()
        worker.run_worker.side_effect = lambda spec: queries[spec["id"]]
        host = SimpleNamespace(geteuid=lambda: 1000, stat=lambda _: SimpleNamespace(st_ino=1),
                               replace=os.replace)
        with (
            tempfile.TemporaryDirectory() as tmp,
            redirect_stdout(io.StringIO()),
            patch.multiple(examples, os=host, sys=SimpleNamespace(platform="linux", argv=[]),
                           OUT=Path(tmp) / "kernel.json", environment=Mock(return_value=fixture["environment"]),
                           load_m10_probe=Mock(return_value=(worker, None))),
            patch.object(examples, "acceptance") as accept,
        ):
            out = examples.OUT
            out.write_bytes(b"previous")
            for value in (None, False, 1, 0.0):
                accept.return_value = {"exit": value}
                with self.subTest(exit=value), self.assertRaisesRegex(SystemExit, "restore --test"):
                    examples.main()
                self.assertEqual(out.read_bytes(), b"previous")
            accept.return_value = {"exit": 0}
            record = fixture["queries"][0]
            with patch.dict(record, ok=False), self.assertRaisesRegex(SystemExit, "query failed"):
                examples.main()
            with patch.dict(record, reads={}), self.assertRaisesRegex(ValueError, "reads.preRules"):
                examples.main()
            self.assertEqual(out.read_bytes(), b"previous")
            with patch.object(host, "replace", side_effect=OSError("write failed")):
                with self.assertRaises(OSError):
                    examples.main()
            self.assertEqual(list(out.parent.iterdir()), [out])
            self.assertEqual(out.read_bytes(), b"previous")
            examples.main()
            self.assertEqual(len(json.loads(out.read_bytes())["acceptance"]), 7)


if __name__ == "__main__":
    unittest.main()
