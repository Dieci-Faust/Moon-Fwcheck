"""Offline M21.3 invariants; performance is never a pass/fail criterion."""

import csv
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

if __package__:
    from . import experiment as exp
else:
    import experiment as exp


class BuildTests(unittest.TestCase):
    def test_scoped_changes(self):
        src = exp.stage.r6_sources()
        archived = exp.decode((exp.HERE / "archive.json").read_bytes())["builds"]["builds"]
        self.assertEqual(src, exp.builds.transform(src, "plain", "original"))
        for mode in exp.MODES:
            left, right = (exp.builds.transform(src, mode, v) for v in exp.VARIANTS)
            self.assertEqual(exp.stage.fingerprint(left), archived[f"{mode}-original"]["source"])
            self.assertEqual(exp.stage.fingerprint(right), archived[f"{mode}-reuse"]["source"])
            self.assertEqual(set(left), set(right))
            self.assertEqual({k for k in left if left[k] != right[k]}, {"parser.mbt", exp.builds.ADAPTER})
            self.assertNotIn(b"m213_parse_once", left["parser.mbt"])
            self.assertEqual(right["parser.mbt"].count(b"let lex = lex_iptables(input)"), 1)
            self.assertNotIn(b"lex_iptables(", right[exp.builds.ADAPTER])
            self.assertIn(b"let (parsed, lex) = @lib.m213_parse_once(text, self.ipv6)", right[exp.builds.ADAPTER])
            self.assertEqual(b"m213_scan_count" in right["lexer.mbt"], mode == "timed")
            for key in ("parser.mbt", exp.builds.ADAPTER):
                with self.assertRaises(ValueError):
                    exp.builds.transform(src | {key: src[key] * 2}, mode, "reuse")

    def test_verify_rejects_changed_original_even_with_matching_manifest(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            plain = root / "plain-original"
            (plain / "internal").mkdir(parents=True)
            (plain / "moon.mod").write_bytes(b"unexpected")
            info = exp.decode((exp.HERE / "archive.json").read_bytes())["builds"]
            info["builds"]["plain-original"]["source"] = exp.stage.fingerprint(exp.stage.sources(plain))
            exp.baseline.write(root / "builds.json", info)
            with self.assertRaisesRegex(ValueError, "historical M21.3"):
                exp.builds.verify(root)

    def test_alternating_pairs(self):
        names = ["a", "b", "c"]
        seq = list(exp.schedule(names, 5))
        self.assertEqual(len(seq), 5 * 3 * 4 * 2)
        leads = Counter()
        for a, b in zip(seq[::2], seq[1::2], strict=True):
            self.assertEqual(a[:-1], b[:-1])
            self.assertEqual({a[-1], b[-1]}, set(exp.VARIANTS))
            if a[0]:
                leads[a[1:]] += 1
        self.assertEqual(set(leads.values()), {2})
        self.assertEqual(len(leads), 3 * 4 * 2)
        self.assertEqual(seq[0], (0, "a", "native", "global", "original"))
        self.assertEqual(seq[24], (1, "b", "native", "local", "original"))

    def test_bad_load_and_swapped_run(self):
        names = ["a"]
        record = dict(meta=dict(warmups=0, rounds=1, system=dict(os="Windows-11")),
                      loads=[dict(mode=m, index=0, busyPercent=[31, 10]) for m in exp.MODES],
                      samples=[dict(mode=m, index=i, name=n, target=t, grid=g, variant=v, ns=1, peakBytes=1)
                               for m in exp.MODES for i, n, t, g, v in exp.schedule(names, 1)])
        exp.validate_order(record, names)
        for load in ([], [99], [1, 2], [100, -1], [True]):
            record["loads"][0]["busyPercent"] = load
            with self.assertRaises(ValueError):
                exp.validate_order(record, names)
        record["loads"][0]["busyPercent"] = [0.1]
        seq = record["samples"]
        seq[0], seq[1] = seq[1], seq[0]
        with self.assertRaises(ValueError):
            exp.validate_order(record, names)

    def test_raw_equality(self):
        sample = dict(mode="plain")
        result = SimpleNamespace(returncode=4, stdout=b"{}\n", stderr=b"")
        exp.check_sample(result, sample, (4, b"{}\n"))
        for pair in ((3, b"{}\n"), (4, b"{} \n")):
            with self.assertRaises(ValueError):
                exp.check_sample(result, sample, pair)
        result.stderr = b"unexpected"
        with self.assertRaises(ValueError):
            exp.check_sample(result, sample, None)

    def test_probe_scan_counts_and_early_return(self):
        case = SimpleNamespace(name="edge-invalid-lexer", kind="edge")
        counts = [1, 1, 2, 0, 0, 0, 0, 0, 1, 0, 0, 1, 512]
        spans = [1, 9, 7, 0, 0, 0, 0, 0, 2, 0, 0, 1, 5]

        def read(scans=2, variant="reuse", code=2, ns=50000):
            data = json.dumps([spans, counts, [0, 0, 0], 10, scans]).encode()
            return exp.phases(data, case, "global", variant, code, ns)

        self.assertEqual(read()["admission"], 2)
        for bad in (dict(scans=4), dict(variant="original", scans=4), dict(code=0), dict(ns=1000)):
            with self.assertRaises(ValueError):
                read(**bad)
        spans[3] = 2
        with self.assertRaises(ValueError):
            read()
        counts[3] = 2
        self.assertEqual(read(4, "original")["otherAdmission"], 0)
        spans[3] = 3
        with self.assertRaises(ValueError):
            read(4, "original")

    def test_paired_ratio_is_not_ratio_of_medians(self):
        rows = {}
        for variant, values in (("original", [1, 100, 15]), ("reuse", [3, 30, 60])):
            rows["plain", variant] = [dict(ns=v, peakBytes=1) for v in values]
            rows["timed", variant] = [dict(ns=v, peakBytes=1, fields={"parse": 2}) for v in values]
        original, reuse = exp.statistics({("case", "native", "global"): rows})
        self.assertEqual(reuse["pairedRatio"], 3)
        self.assertEqual((original["medianNs"], reuse["medianNs"]), (15, 30))
        self.assertEqual((reuse["minNs"], reuse["maxNs"]), (3, 60))

    def test_empty_cut_marker_is_only_for_admitted_local_ufw(self):
        case = SimpleNamespace(kind="edge", name="edge-ufw-related")
        counts = [1, 1, 2, 0, 1, 1, 1, 1, 1, 1, 1, 1, 512]
        spans = [1, 9, 7, 0, 1, 1, 1, 1, 5, 4, 3, 1, 5]

        def read(grid, flag):
            data = json.dumps([spans, counts, [0, flag, 0], 10, 2]).encode()
            return exp.phases(data, case, grid, "reuse", 4, 50000)

        read("local", 1)
        read("global", 0)
        for grid, bad in (("local", 0), ("global", 1)):
            with self.assertRaises(ValueError):
                read(grid, bad)


class ArchiveTests(unittest.TestCase):
    def test_finish_restores_only_missing_summaries(self):
        summary = dict(rows=[dict(name="☽", scans=2)])
        for existing in (None, "summary.json", "medians.csv"):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                output, medians = folder / "summary.json", folder / "medians.csv"
                if existing == output.name:
                    exp.baseline.write(output, summary)
                elif existing == medians.name:
                    medians.write_bytes(exp.table(summary))
                exp.write_summaries(folder, summary, resume=True)
                exp.write_summaries(folder, summary, resume=True)
                self.assertEqual(exp.decode(output.read_bytes()), summary)
                self.assertEqual(medians.read_bytes(), exp.table(summary))

    def test_finish_checks_surviving_file_before_any_write(self):
        for name in ("summary.json", "medians.csv"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                existing = folder / name
                existing.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, name):
                    exp.write_summaries(folder, dict(rows=[dict(scans=2)]), resume=True)
                self.assertEqual(list(folder.iterdir()), [existing])
                self.assertEqual(existing.read_bytes(), b"changed")

    def test_historical_builds_and_loads(self):
        data = (exp.HERE / "archive.json").read_bytes().replace(b"\r\n", b"\n")
        history = exp.decode(data)
        info, meta = history["builds"], history["meta"]
        self.assertEqual(exp.digest(exp.json_bytes(info)), meta["buildsSHA256"])
        self.assertEqual((meta["warmups"], meta["rounds"]), (1, 4))
        self.assertEqual(meta["phases"], list(exp.stage.PHASES))
        self.assertEqual(meta["flags"], list(exp.stage.FLAGS))
        exp.validate_loads(meta, history["loads"])
        self.assertEqual(set(info["builds"]), {f"{m}-{v}" for m in exp.MODES for v in exp.VARIANTS})
        for build in info["builds"].values():
            self.assertEqual(set(build["binaries"]), set(exp.baseline.TARGETS))
            for env in (meta, info["environment"]):
                exp.baseline.check_metadata(dict(env, sourceSHA256=build["source"], executables=build["hashes"],
                                                 warmups=meta["warmups"], rounds=meta["rounds"],
                                                 timeoutSeconds=meta["timeoutSeconds"]))
        for key in ("measurementsSHA256", "summarySHA256"):
            self.assertRegex(history[key], r"^[0-9a-f]{64}$")
        lines = (exp.HERE / "README.md").read_text(encoding="utf-8").splitlines()
        self.assertEqual([line for line in lines if line.startswith("archive.json SHA-256")],
                         [f"archive.json SHA-256 (LF) `{exp.digest(data)}`"])

    def test_references_and_ledger(self):
        history = exp.decode((exp.HERE / "archive.json").read_bytes())
        fixed = {}
        for key, path in (("large", exp.HERE.parent / "m212/reference.json"), ("small", exp.HERE / "edges.json"),
                          ("medians", exp.HERE / "medians.csv")):
            data = path.read_bytes().replace(b"\r\n", b"\n")
            self.assertEqual(exp.digest(data), history["sha256"][key])
            if key != "medians":
                fixed.update(exp.decode(data))
        workloads = [*exp.cases.cases(), *exp.edges.cases()]
        self.assertEqual(set(fixed), {c.name for c in workloads})
        for c in workloads:
            self.assertEqual(fixed[c.name]["inputs"], {k: exp.digest(v) for k, v in c.files().items()})
        expected = {(c.name, t, g, v) for c in workloads for t, g in exp.measure.ORDER for v in exp.VARIANTS}
        for row in csv.DictReader(data.decode().splitlines()):
            expected.remove(tuple(row[k] for k in ("name", "target", "grid", "variant")))
            self.assertEqual(float(row["scans"]), 4 if row["variant"] == "original" else 2)
        self.assertFalse(expected)
        self.assertEqual(history["invocations"], 2080)
