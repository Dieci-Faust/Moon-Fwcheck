"""Offline archive and transfer regression checks. Does not call SSH or Docker."""
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import client
else:
    import client


RUN = "20270101T000000Z-docker-1234abcd"
MANIFEST = json.dumps({"files": {"docker_smoke.py": "pinned"}}).encode()


def archive(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


class ClientTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.job = dict(id=RUN, task="docker", state="passed", version=client.sha(MANIFEST))
        self.entries = [("manifest.json", MANIFEST), ("run.log", b"PASS Docker offline container: ok")]
        self.mock = patch.object(client, "sources", return_value={"manifest.json": MANIFEST})
        self.mock.start()
        self.addCleanup(self.mock.stop)

    def pack(self):
        return archive([("job.json", json.dumps(self.job).encode()), *self.entries])

    def reject(self):
        with self.assertRaises(ValueError):
            client.unpack(self.pack(), self.root, RUN, "docker")

    def test_path_escape(self):
        self.entries.append(("../bad", b"extra"))
        self.reject()

    def test_no_duplicates(self):
        self.entries.append(("run.log", b"another"))
        self.reject()

    def test_wrong_task(self):
        self.job["task"] = "nftcheck"
        self.reject()

    def test_missing_success_file(self):
        self.entries.pop()
        self.reject()

    def test_different_probe_with_matching_manifest_hash(self):
        data = MANIFEST.replace(b"pinned", b"different")
        self.entries[0] = ("manifest.json", data)
        self.job["version"] = client.sha(data)
        self.reject()

    def test_failure_before_copying_manifest(self):
        self.entries.pop(0)
        self.job["state"] = "failed"
        job = client.unpack(self.pack(), self.root, RUN, "docker")
        self.assertEqual(job["state"], "failed")

    def test_repeat_fetch_preserves_local_results(self):
        data = self.pack()
        reply = client.sha(data).encode() + b"\n" + data
        with patch.object(client, "ROOT", self.root), patch.object(client, "ssh", return_value=reply):
            client.fetch("dummy", RUN)
            client.fetch("dummy", RUN)
            log = self.root / "_build" / "linux-lab" / RUN / "run.log"
            log.write_text("already here", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                client.fetch("dummy", RUN)
            self.assertEqual(log.read_text(encoding="utf-8"), "already here")

    def test_wrong_download_digest(self):
        with patch.object(client, "ssh", return_value=b"bad\n" + self.pack()):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                client.fetch("dummy", RUN)


if __name__ == "__main__":
    unittest.main()
