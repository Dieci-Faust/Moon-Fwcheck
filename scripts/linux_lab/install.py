"""Transmitted by client.py over stdin. Install atomically under the SSH user's home."""

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def check(version, folder):
    raw = (folder / "manifest.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != version:
        raise ValueError("manifest mismatch")
    for name, digest in json.loads(raw)["files"].items():
        if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"bad file: {name}")


def install(encoded, version):
    if not os.geteuid() or sys.platform != "linux" or sys.version_info < (3, 12):
        raise SystemExit("requires an ordinary Linux account with Python 3.12+")
    os.umask(0o077)
    root = Path.home() / "moon-lab"
    if not root.exists():
        root.mkdir()
        (root / ".moon-lab-v1").touch()
    if root.is_symlink() or not (root / ".moon-lab-v1").is_file():
        raise SystemExit("refusing unrelated ~/moon-lab")
    for folder in (root, root / "runs", root / "releases"):
        folder.mkdir(exist_ok=True)
        if folder.is_symlink() or folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
            raise SystemExit("expected private lab directories")
    release = root / "releases" / version
    if not release.exists():
        with TemporaryDirectory(dir=root) as tmp:
            stage = Path(tmp) / "files"
            stage.mkdir()
            with ZipFile(io.BytesIO(base64.b64decode(encoded))) as archive:
                for info in archive.infolist():
                    path = stage / info.filename
                    if not path.is_relative_to(stage) or ".." in path.parts:
                        raise ValueError("invalid file name")
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with path.open("xb") as f:
                        f.write(archive.read(info))
            check(version, stage)
            (stage / "lab.py").chmod(0o700)
            stage.rename(release)
    check(version, release)
    active = root / "lab"
    if active.exists() and not active.is_symlink():
        raise SystemExit("refusing to overwrite a non-symlink")
    link = root / (".install-" + secrets.token_hex(8))
    link.symlink_to((release / "lab.py").relative_to(root))
    link.replace(active)
    print(version)
