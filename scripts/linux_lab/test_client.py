"""Offline archive, source selection and transfer tests. Never contacts a host."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

if __package__:
    from . import client, evidence, pinned
else:
    import client
    import evidence
    import pinned


RUN = "20270101T000000Z-docker-1234abcd"
MANIFEST = b'{"files":{"docker_smoke.py":"pinned"}}'
LOG = (b"docker 20270101T000001Z Linux 3.12\nDocker 29.10.2\nCompose 5.8.1\n"
       b"PASS Docker offline container: only lo, container and image removed\n")


def archive(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.SYMTYPE
                info.linkname = "../other"
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def reply(data):
    return pinned.sha(data).encode() + b"\n" + data


class ClientTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lab = self.root / "_build/linux-lab"
        self.job = dict(id=RUN, task="docker", state="passed", version=pinned.sha(MANIFEST),
                        queued="20270101T000001Z", started="20270101T000001Z",
                        kernel="Linux", python="3.12", finished="20270101T000002Z")
        self.entries = [("manifest.json", MANIFEST), ("run.log", LOG)]
        self.enterContext(patch.dict(pinned.HISTORY, {self.job["version"]: {}}))
        self.enterContext(patch.object(client, "ROOT", self.root))
        self.ssh = self.enterContext(patch.object(client, "ssh", side_effect=AssertionError))
        self.enterContext(redirect_stdout(io.StringIO()))

    def pack(self):
        return archive([("job.json", json.dumps(self.job).encode()), *self.entries])

    def reject(self):
        with self.assertRaises(ValueError):
            evidence.unpack(self.pack(), RUN)

    def portable(self, data):
        dest = self.lab / RUN
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "result.tar.gz").write_bytes(data)
        (dest / "SHA256SUMS").write_text(pinned.sha(data) + "  result.tar.gz\n", encoding="ascii")
        return dest

    def test_path_escape_and_extra_members(self):
        for name in ("../bad", "/job.json", r"..\job.json", "job.json:stream", "check_linux.py"):
            with self.subTest(name=name):
                self.entries.append((name, b"extra"))
                self.reject()
                self.entries.pop()
        self.entries[-1] = ("run.log", None)
        self.reject()

    def test_no_duplicates_or_second_stream(self):
        data = self.pack()
        with self.assertRaises(ValueError):
            evidence.unpack(data + data, RUN)
        self.entries.append(("run.log", b"another"))
        self.reject()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            evidence.unpack(archive([("job.json", b'{"id":1,"id":2}'), ("run.log", LOG)]), RUN)

    def test_wrong_task_id_or_status(self):
        for key, value in [("task", "nftcheck"), ("id", RUN[:-1] + "e"), ("state", "running"),
                           ("queued", "20270101T000003Z"), ("kernel", "other")]:
            with self.subTest(key=key), patch.dict(self.job, {key: value}):
                self.reject()
        for bad in ("../" + RUN, RUN + "/file", RUN + ":extra", RUN.replace("docker", "other")):
            with self.assertRaises(ValueError):
                client.fetch("dummy", bad)
            with self.assertRaises(ValueError):
                client.review(bad, self.lab)
        self.ssh.assert_not_called()

    def test_missing_success_file(self):
        self.entries.pop()
        self.reject()

    def test_different_probe_with_matching_manifest_hash(self):
        data = MANIFEST.replace(b"pinned", b"different")
        self.entries[0] = ("manifest.json", data)
        self.reject()
        self.job["version"] = pinned.sha(data)
        self.reject()

    def test_failure_before_copying_manifest_preserves_partial_data(self):
        run = RUN.replace("docker", "fwcheck")
        self.job.update(id=run, task="fwcheck", state="failed")
        self.entries = [("run.log", b"aborted\n"), ("round1.jsonl", b"partial")]
        self.ssh.side_effect = None
        self.ssh.return_value = reply(self.pack())
        with patch.object(pinned, "export", side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, "job failed"):
                client.fetch("dummy", run)
            with self.assertRaisesRegex(ValueError, "job failed"):
                client.review(run, self.lab)
        self.assertEqual((self.lab / run / "round1.jsonl").read_bytes(), b"partial")
        self.assertEqual((self.lab / run / "run.log").read_bytes(), b"aborted\n")

    def test_repeat_fetch_preserves_local_results(self):
        self.ssh.side_effect = None
        self.ssh.return_value = reply(self.pack())
        with patch.object(pinned, "export", side_effect=AssertionError):
            client.fetch("dummy", RUN)
            client.fetch("dummy", RUN)
            client.review(RUN, self.lab)
        log = self.lab / RUN / "run.log"
        log.write_text("already here", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            client.fetch("dummy", RUN)
        with self.assertRaisesRegex(ValueError, "expanded"):
            client.review(RUN, self.lab)
        self.assertEqual(log.read_text(encoding="utf-8"), "already here")

    def test_wrong_download_digest(self):
        self.ssh.side_effect = None
        self.ssh.return_value = b"bad\n" + self.pack()
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            client.fetch("dummy", RUN)
        self.assertFalse(self.lab.exists())

    def test_portable_copy_and_exact_checksum(self):
        data = self.pack()
        dest = self.portable(data)
        client.main(["review", RUN, "--root", str(self.lab)])
        self.ssh.assert_not_called()
        self.assertEqual(len(list(dest.iterdir())), 2)
        for line in ("0" * 64 + "  result.tar.gz\n", pinned.sha(data) + "  ../result.tar.gz\n"):
            (dest / "SHA256SUMS").write_bytes(line.encode())
            with self.assertRaisesRegex(ValueError, "digest"):
                client.review(RUN, self.lab)

    def test_repeat_fetch_keeps_identical_portable_copy(self):
        data = self.pack()
        dest = self.portable(data)
        original = {p.name: p.read_bytes() for p in dest.iterdir()}
        self.ssh.side_effect = None
        self.ssh.return_value = reply(data)
        with patch.object(client, "verify", wraps=client.verify) as verify:
            client.fetch("dummy", RUN)
            verify.assert_called_once()
        self.entries[-1] = ("run.log", LOG.replace(b"29.10.2", b"29.10.3"))
        self.ssh.return_value = reply(self.pack())
        with self.assertRaises(FileExistsError):
            client.fetch("dummy", RUN)
        self.assertEqual({p.name: p.read_bytes() for p in dest.iterdir()}, original)
        (dest / "run.log").write_bytes(LOG)
        with self.assertRaises(FileExistsError):
            evidence.save(self.lab, RUN, data)

    def test_history_rejects_repacked_data_and_mixed_versions(self):
        data = self.pack()
        self.portable(data)
        trusted = {RUN: pinned.sha(data)}
        with patch.dict(pinned.HISTORY, {self.job["version"]: trusted}):
            client.review(RUN, self.lab)
            self.entries[-1] = ("run.log", LOG.replace(b"29", b"30"))
            self.portable(self.pack())
            with self.assertRaisesRegex(ValueError, "historical"):
                client.review(RUN, self.lab)
        with patch.dict(pinned.HISTORY, {pinned.FIRST: trusted}):
            with self.assertRaisesRegex(ValueError, "manifest"):
                evidence.unpack(data, RUN)

    def test_missing_batches_report_each_id(self):
        output = io.StringIO()
        with patch.object(client, "wsl", side_effect=FileNotFoundError), redirect_stderr(output):
            with self.assertRaisesRegex(ValueError, "unverified"):
                client.review("all", self.lab)
        for runs in pinned.HISTORY.values():
            for run in runs:
                self.assertIn("UNVERIFIED " + run, output.getvalue())
        self.ssh.assert_not_called()

    def test_linked_local_result(self):
        dest = self.portable(self.pack())
        file = dest / "result.tar.gz"
        other = self.root / "elsewhere"
        file.rename(other)
        try:
            file.symlink_to(other)
        except OSError:
            # Windows may lack symlink privileges. Exercise the junction guard.
            with patch.object(Path, "is_junction", lambda path: path == dest):
                with self.assertRaisesRegex(ValueError, "linked"):
                    client.review(RUN, self.lab)
        else:
            with self.assertRaisesRegex(ValueError, "linked"):
                client.review(RUN, self.lab)

    def test_docker_log_requires_cleanup(self):
        self.entries[-1] = ("run.log", LOG.replace(b"removed", b"retained"))
        self.portable(self.pack())
        with self.assertRaisesRegex(ValueError, "cleanup"):
            client.review(RUN, self.lab)

    def test_hardlinked_evidence_is_rejected_on_review_and_repeat_save(self):
        data = self.pack()
        evidence.save(self.lab, RUN, data)
        for name in ("result.tar.gz", "SHA256SUMS", "run.log"):
            with self.subTest(name=name):
                file = self.lab / RUN / name
                alias = self.root / name
                try:
                    alias.hardlink_to(file)
                except OSError as exc:
                    self.skipTest(f"hard links unavailable: {exc}")
                with self.assertRaisesRegex(ValueError, "linked"):
                    client.review(RUN, self.lab)
                with self.assertRaisesRegex(ValueError, "linked"):
                    evidence.save(self.lab, RUN, data)
                self.assertTrue(alias.samefile(file))
                alias.unlink()

    def test_docker_and_compose_versions(self):
        for original in (b"29.10.2", b"5.8.1"):
            for changed in (b"", b"ERROR", b"29", b"1.2.3 failed", b"1.2.3-"):
                with self.subTest(original=original, changed=changed):
                    self.entries[-1] = ("run.log", LOG.replace(original, changed))
                    self.portable(self.pack())
                    with self.assertRaisesRegex(ValueError, "version"):
                        client.review(RUN, self.lab)
        self.entries[-1] = ("run.log", LOG.replace(b"29.10.2", b"28.0.1+dfsg1").replace(
            b"5.8.1", b"v2.35.0-desktop.1"))
        self.portable(self.pack())
        client.review(RUN, self.lab)

    def test_changed_replay_source_or_cached_library_stops_before_execution(self):
        task = "playgrounds"
        manifest = {"commits": {task: pinned.SOURCES[task][1]}, "files": {}}
        with patch.object(pinned, "export", return_value={pinned.CASES + "main.mbt": b"wrong"}):
            with self.assertRaisesRegex(ValueError, "scripts or inputs"):
                pinned.prepare(self.root, task, manifest)
        package = self.root / "cache/deps/v1/sources/Dieci-Faust/moon_fwcheck/0.3.0"
        (package / "internal/terminal").mkdir(parents=True)
        (package / "moon.mod").write_bytes(b"modified")
        with patch.dict(pinned.os.environ, {"MOON_HOME": str(self.root)}):
            with self.assertRaisesRegex(ValueError, "Mooncakes"):
                pinned.consumer_library(self.root)
        self.assertFalse((self.root / pinned.CONSUMER).exists())

    def test_nftcheck_rejects_wrong_order_digest_and_exit_type(self):
        row = dict(id="nft-base", target="nft", tool="accept")
        checks = {"cases": lambda: [(row, b"input")], "classify": lambda *args: "accept"}
        lines = ["Linux Linux, Python 3.12, isolated user + net", "nft: test"]
        for change in (dict(id="next"), dict(sha256="changed"), dict(exit=False)):
            item = dict(id=row["id"], sha256=pinned.sha(b"input"), detail="", exit=0,
                        expected="accept", actual="accept")
            with self.subTest(change=change), patch.object(client.runpy, "run_path", return_value=checks):
                with self.assertRaisesRegex(ValueError, "unexpected result|invalid tool"):
                    client.nftcheck(self.root, self.job, lines + [json.dumps(item | change)])

    def test_single_repo_fetch_and_offline_review_ignore_changed_checkout(self):
        for task, script in [("playgrounds", "scripts/check_kernel.py"),
                             ("nftcheck", "scripts/check_linux.py")]:
            repo, revision, _ = pinned.SOURCES[task]
            run = RUN.replace("docker", task)
            fake = self.root / repo.name / script
            fake.parent.mkdir(parents=True)
            fake.write_bytes(b"raise SystemExit('checkout was executed')")
            raw = io.BytesIO()
            with ZipFile(raw, "w") as z:
                z.writestr(script, b"pinned")
            manifest = json.dumps({"commits": {task: revision},
                                   "files": {task + "/" + script: pinned.sha(b"pinned")}}).encode()
            version = pinned.sha(manifest)
            self.job.update(id=run, task=task, version=version)
            self.entries = [("manifest.json", manifest), ("run.log", LOG.replace(b"docker", task.encode()))]
            if task == "playgrounds":
                self.entries.append(("observations.json", b"{}"))
            self.ssh.side_effect = None
            self.ssh.return_value = reply(self.pack())

            def inspect(folder, *_):
                self.assertEqual((folder / script).read_bytes(), b"pinned")
                self.assertNotEqual(folder, fake.parents[1])

            drift = io.StringIO()
            with (self.subTest(task=task), redirect_stderr(drift),
                  patch.dict(pinned.HISTORY, {version: {}}),
                  patch.dict(pinned.SOURCES, {task: (self.root / repo.name, revision, [script])}, clear=True),
                  patch.dict(pinned.PLAYBACK, {}, clear=True), patch.object(pinned, "consumer_library"),
                  patch.object(pinned.subprocess, "check_output", return_value=raw.getvalue()) as git,
                  patch.object(client, task, side_effect=inspect) as verify):
                client.fetch("dummy", run)
                client.review(run, self.lab)
                self.assertEqual(verify.call_count, 2)
                self.assertEqual(git.call_count, 2)
                self.assertIn(revision, git.call_args.args[0])
                self.assertIn("WORKTREE DIFF", drift.getvalue())
                with patch.object(pinned, "export", return_value={script: b"modified"}):
                    with self.assertRaisesRegex(ValueError, "scripts or inputs"):
                        client.review(run, self.lab)
                self.assertEqual(verify.call_count, 2)


if __name__ == "__main__":
    unittest.main()
