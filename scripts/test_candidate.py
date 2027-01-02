"""Check package consumers, provenance and no-clobber export."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from hashlib import sha256
from pathlib import Path
from unittest.mock import call, patch

import check_candidate as candidate
import check_package as package
from check_package import MODULE, ROOT, module_version


class CandidateTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.output = self.work / "candidate copy.zip"
        self.version = module_version(ROOT)

    def test_real_package_and_refuse_overwrite(self):
        command = [sys.executable, "-B", candidate.__file__, "--output", self.output]
        result = subprocess.run(command, cwd=self.work, capture_output=True, text=True, timeout=360)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = self.output.read_bytes()
        self.assertIn(f"{MODULE}@{self.version}", result.stdout)
        self.assertIn("check_ssh 255/128/0", result.stdout)
        self.assertIn(f"bytes={len(data)} sha256={sha256(data).hexdigest()}", result.stdout)
        with zipfile.ZipFile(self.output) as archive:
            for name in ("moon.mod", "README.md", "range/query.mbt"):
                self.assertEqual(archive.read(name), (ROOT / name).read_bytes())
        retry = subprocess.run(command, cwd=self.work, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(retry.returncode, 0)
        self.assertIn("already exists", retry.stderr)
        self.assertEqual(self.output.read_bytes(), data)

    def test_export_checks_digest_and_late_collision(self):
        data = b"original"
        with self.assertRaisesRegex(ValueError, "SHA256"):
            candidate.export(data, self.output, sha256(b"other").hexdigest())
        self.assertFalse(self.output.exists())
        self.output.write_bytes(b"user file")
        with self.assertRaises(FileExistsError):
            candidate.export(data, self.output, sha256(data).hexdigest())
        self.assertEqual(self.output.read_bytes(), b"user file")

    def test_dependency_must_point_directly_to_extracted_version(self):
        consumer, library = self.work / "consumer", self.work / "library"
        dep = dict(name=MODULE, version=self.version, source=dict(kind="local", path=str(library)))
        edge = {"from": 0, "to": 1, "name": MODULE, "kind": "regular"}
        root = dict(source=dict(kind="local", path=str(consumer)))
        graph = dict(status="success", root=0, modules=[root, dep], edges=[edge])
        package.check_dependency(graph, consumer, self.version, local=library)
        for change in (
            dict(edges=[]), dict(edges=[edge, edge]), dict(edges=[edge | {"from": 1}]),
            dict(modules=[root, dep | dict(version="0.0.0")]),
            dict(modules=[root, dep | dict(source=dict(kind="registry"))]),
            dict(modules=[root, dep | dict(source=dict(kind="local", path=str(ROOT)))]),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                package.check_dependency(graph | change, consumer, self.version, local=library)

    def registry_graph(self):
        consumer = self.work / "consumer"
        consumer.mkdir()
        root = dict(source=dict(kind="local", path=str(consumer)), workspace_member=False)
        dep = dict(name=MODULE, version="0.3.0", source=dict(kind="registry"), workspace_member=False)
        edge = {"from": 1, "to": 0, "name": MODULE, "kind": "regular"}
        return consumer, dict(status="success", root=1, modules=[dep, root], edges=[edge])

    def test_registry_range_is_opt_in_and_requires_the_installed_package(self):
        consumer, graph = self.registry_graph()
        installed = consumer / ".mooncakes" / MODULE
        installed.mkdir(parents=True)
        (installed / "moon.mod").write_text(f'name = "{MODULE}"\nversion = "0.3.0"\n', encoding="utf-8")
        responses = [b"", json.dumps(graph).encode()] * 2
        with patch.object(package, "moon", side_effect=responses), patch.object(package, "check_readme") as readme:
            package.check_consumer(consumer, "0.3.0", False)
            with self.assertRaisesRegex(ValueError, "has no range package"):
                package.check_consumer(consumer, "0.3.0", False, with_range=True)
            readme.assert_called_once_with(consumer, installed)

    def test_registry_range_runs_both_backends(self):
        consumer, graph = self.registry_graph()
        graph["modules"][0]["version"] = self.version
        installed = consumer / ".mooncakes" / MODULE
        (installed / "range").mkdir(parents=True)
        (installed / "range/moon.pkg").touch()
        (installed / "moon.mod").write_bytes((ROOT / "moon.mod").read_bytes())
        responses = [b"", json.dumps(graph).encode(), b"report", b"255\n128\n0\n", b"255\n128\n0\n"]
        with patch.object(package, "moon", side_effect=responses) as run, \
                patch.object(package, "check_readme", return_value=b"report") as readme:
            package.check_consumer(consumer, self.version, True, with_range=True)
            readme.assert_called_once_with(consumer, installed)
            self.assertEqual(run.call_args_list[-2:], [
                call(consumer, "run", "ssh", "--target", target, "--release", "--frozen")
                for target in ("wasm", "js")
            ])

    def test_registry_requires_exact_direct_dependency_before_running_examples(self):
        consumer, graph = self.registry_graph()
        dep, root = graph["modules"]
        edge, = graph["edges"]
        for change in (
            dict(status="error"), dict(root=0), dict(edges=[]), dict(edges=[edge, edge]),
            dict(edges=[edge | {"from": 0}]), dict(edges=[edge | dict(kind="dev")]),
            dict(edges=[edge | dict(to=-2)]),
            dict(edges=[edge | dict(name="other/module")]),
            dict(modules=[dep, root | dict(workspace_member=True)]),
            dict(modules=[dep | dict(name="other/module"), root]),
            dict(modules=[dep | dict(version="0.3.1"), root]),
            dict(modules=[dep | dict(workspace_member=True), root]),
            dict(modules=[dep | dict(source=dict(kind="local", path=str(ROOT))), root]),
            dict(modules=[dep | dict(source=dict(kind="git")), root]),
        ):
            responses = [b"", json.dumps(graph | change).encode()]
            with self.subTest(change=change), patch.object(package, "moon", side_effect=responses) as run:
                with self.assertRaises(ValueError):
                    package.check_consumer(consumer, "0.3.0", True, with_range=True)
                self.assertEqual(run.call_args_list, [
                    call(consumer, "add", "--no-update", f"{MODULE}@0.3.0"),
                    call(consumer, "tree", "--json"),
                ])

    def test_registry_refuses_parent_workspace_before_installation(self):
        (self.work / "moon.work").write_text('members = []\n', encoding="utf-8")
        with patch.object(package, "moon") as run, self.assertRaisesRegex(SystemExit, "workspace"):
            package.check_consumer(self.work / "consumer", "0.3.0", False)
        run.assert_not_called()

    def test_reject_changed_or_unsafe_archive_members(self):
        manifest = (ROOT / "moon.mod").read_bytes()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("moon.mod", manifest)
        with self.assertRaisesRegex(ValueError, "missing package file: LICENSE"):
            candidate.unpack(buffer.getvalue(), self.work / "incomplete", self.version)
        for name, data in (("README.md", b"changed"), ("../moon.mod", manifest),
                           ("MOON.MOD", manifest), ("C:/moon.mod", manifest)):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("moon.mod", manifest)
                archive.writestr(name, data)
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(ValueError, "unsafe or duplicate|package differs"):
                    candidate.unpack(buffer.getvalue(), Path(tmp) / "library", self.version)

    def test_reject_compiler_outputs_even_when_present_in_source(self):
        for name in ("check.ast", "sub/check.typechecked"):
            source = self.work / name
            source.parent.mkdir(exist_ok=True)
            source.write_bytes(b"intermediate")
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(name, source.read_bytes())
            with patch.object(candidate, "ROOT", self.work), self.assertRaisesRegex(ValueError, "compiler output"):
                candidate.unpack(buffer.getvalue(), self.work / "unpacked", self.version)

    def test_wrong_package_name_or_extra_archive(self):
        def fake_package(folder, *args):
            dest = Path(args[-1]) / "publish"
            dest.mkdir(parents=True)
            for name in files:
                (dest / name).write_bytes(b"unexpected")

        expected = f"{MODULE.replace('/', '-')}-{self.version}.zip"
        for files in (["old.zip"], [expected, "extra.zip"]):
            with patch.object(candidate, "moon", fake_package), self.assertRaisesRegex(ValueError, "only"):
                candidate.check_candidate(self.output)
            self.assertFalse(self.output.exists())

    def test_do_not_skip_an_unexpected_first_m12_block(self):
        (self.work / "docs").mkdir()
        original = (ROOT / "docs/m12.md").read_text(encoding="utf-8")
        (self.work / "docs/m12.md").write_text("```moonbit\nfn other {}\n```\n" + original, encoding="utf-8")
        with patch.object(package, "ROOT", self.work), self.assertRaisesRegex(ValueError, "first M12"):
            package.ssh_example()


if __name__ == "__main__":
    unittest.main()
