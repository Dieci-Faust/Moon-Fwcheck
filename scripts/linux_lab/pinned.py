"""Trust anchors for the two lab releases, and offline source selection."""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROBE = "benchmarks/m10/probe/"
CONSUMER = "bridges/minimal-consumer/"
CASES = CONSUMER + "cases/"
# Both installed manifests have identical task files. Only lab.py changed.
FIRST = "77cc81116118d91754b4033ac238b7d8ad36599de187ca3119260c7fae37064b"
CURRENT = "a8dc628b9edeaaff3ec9b7bbc56300a9f29154126ffc5a94dca045e9dd0f115f"
HISTORY = {
    FIRST: {
        "20270101T062510Z-fwcheck-5a2ea816": "c69602c8bd6b42d240d3b0e221debfe939098c70b5c5f066bb5d4e18db6a2fa8",
        "20270101T062510Z-playgrounds-7e6c6d97": "3ac84391a723016d388bf489bf9ac1b0e1e8627931a6da9742620518161ba2bd",
        "20270101T062510Z-nftcheck-f1cdebdf": "54417600a63173d214af3ce405a5606324dc8d4677dfc869a8c34f1a8b824c37",
        "20270101T062510Z-docker-e275c379": "decd6cbae41407b92fee0504a4358054acc0646f37d73678062686c2f5e03230",
    },
    CURRENT: {
        "20270101T062728Z-fwcheck-b3908d28": "ffdeb3f3ce9b6d3c74d87d0eda774b6cde72f5386c84b3ff97c0a3771c067688",
        "20270101T062728Z-playgrounds-f287b57a": "f7fa4c120d8b12fc30366360b7e89a208d6a77db46f05efc856dcfa396259a15",
        "20270101T062728Z-nftcheck-6762b0cd": "501690c9d66377a5bc7ab1b076b205d9085967fb30d26734c320e191401a71f9",
        "20270101T062728Z-docker-d5ebc0a5": "9f9e25dcf4c408bd36b07bd6fcec1275f3237f5698b22a773c58fd613302d8f0",
    },
}
SOURCES = {
    "fwcheck": (ROOT, "edc4929a51e2c5f88b28d604b37c9fb2abff3743", [
        "benchmarks/probe_evidence.py", "benchmarks/m10/pilot.json",
        "benchmarks/m10/observations.json", PROBE + "probe.py", PROBE + "verify_probe.py",
    ]),
    "playgrounds": (ROOT.parent / "Moon-Fwcheck-playgrounds",
                    "0d9341fd2029d4b822ca149dc87d8d41e8e94869", [
        "scripts/probe_kernel.py", "scripts/kernel_cases.py", "scripts/check_kernel.py",
        "scripts/check_cases.py", "scripts/check_consumer.py", CASES + "catalog.json",
        CASES + "fixtures/", "bridges/policy/fixtures/access/before.v4",
        "bridges/policy/fixtures/access/after.v4",
    ]),
    "nftcheck": (ROOT.parent / "Moon-Ntwcheck",
                 "93f2d96a88e1390951c3a6df82bae71cd0a964b3", [
        "scripts/check_linux.py", "fixtures/input.nft", "fixtures/after.v4",
        "fixtures/official.json",
    ]),
}
# These files are used only for replay, never uploaded to the collector.
PLAYBACK = {
    CONSUMER + "moon.mod": "484016e854ff55b388e182328f84b58f16a2e1ddcaa4734e895fb432ef44d3ec",
    CASES + "moon.pkg": "76c5318514cb470f5b678829f1dd78693c345b5ca77053477a7c773141cdff8c",
    CASES + "main.mbt": "4ebf2d59c4fb2882c589d0ca5077432b75dce3effc8cf54ca560f97337669f25",
}
# Pin the standalone WSL review even if no native archive is present.
FW_SOURCES = "1b770cd54034ac36aa70c8bae4649b3707b0dddad0588d5a5331c409cb2c2b7c"
LIBRARY = "bf21207ad3536a811890dab85b4ca77cb5069fad95474b130b0ccee374c4b105"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hashes(files):
    return {name: sha(data) for name, data in files.items()}


def summary(files):
    return sha(json.dumps(hashes(files), sort_keys=True).encode())


def matches_checkout(repo, name, data):
    """Advisory only. Never follow a link or depend on a readable checkout."""
    path = repo
    try:
        for segment in name.split("/"):
            path = path / segment
            if path.is_symlink() or path.is_junction():
                return False
        return (path.is_file() and path.stat().st_size <= 2 * len(data)
                and path.read_bytes().replace(b"\r\n", b"\n") == data)
    except OSError:
        return False


def export(task, *, playback=False, projects=None):
    repo, revision, paths = SOURCES[task]
    if projects is not None:
        repo = projects / ("Moon-Fwcheck" if task == "fwcheck" else repo.name)
    if playback and task == "playgrounds":
        paths = [*paths, *PLAYBACK]
    raw = subprocess.check_output(
        ["git", "-C", str(repo), "-c", "core.autocrlf=false", "-c", "core.eol=lf",
         "archive", "--format=zip", revision, "--", *paths],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
                 GIT_ALLOW_PROTOCOL=""),
    )
    with ZipFile(io.BytesIO(raw)) as archive:
        files = {entry.filename: archive.read(entry)
                 for entry in archive.infolist() if not entry.is_dir()}
    for name, data in files.items():
        if name not in paths and not any(p.endswith("/") and name.startswith(p) for p in paths):
            raise ValueError(f"unexpected Git export: {name}")
        if name.endswith((".py", ".mbt", ".pkg", ".mod")) and not matches_checkout(repo, name, data):
            print(f"WORKTREE DIFF {task}/{name}, using {revision}", file=sys.stderr)
    return files


def installation():
    files = {name: (HERE / name).read_bytes().replace(b"\r\n", b"\n")
             for name in ("lab.py", "docker_smoke.py")}
    for task in SOURCES:
        files.update({task + "/" + k: v for k, v in export(task).items()})
    meta = {"commits": {name: cfg[1] for name, cfg in SOURCES.items()}, "files": hashes(files)}
    files["manifest.json"] = json.dumps(meta, sort_keys=True, indent=2).encode() + b"\n"
    if sha(files["manifest.json"]) != CURRENT:
        raise ValueError("unreviewed installation manifest")
    return files


def materialize(folder, files):
    # Only validated names in a fresh directory. Never overwrite existing files.
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)


def consumer_library(folder):
    # Only the published root and internal/terminal are used by cases/main.mbt.
    # Check all compilation inputs before starting moon. No dependency install.
    home = Path(os.environ.get("MOON_HOME", Path.home() / ".moon"))
    module = Path("Dieci-Faust/moon_fwcheck")
    src = home / "cache/deps/v1/sources" / module / "0.3.0"
    files = {}
    for base in (src, src / "internal/terminal"):
        for path in base.iterdir():
            if path.name in ("moon.mod", "moon.pkg") or (
                    path.suffix == ".mbt" and not path.name.endswith("test.mbt")):
                files[path.relative_to(src).as_posix()] = path.read_bytes().replace(b"\r\n", b"\n")
    if summary(files) != LIBRARY:
        raise ValueError("unexpected Mooncakes moon_fwcheck@0.3.0 sources")
    materialize(folder / CONSUMER / ".mooncakes" / module, files)


def prepare(folder, task, manifest=None, projects=None):
    """Select only this task. No input paths or revisions come from the archive."""
    files = export(task, playback=True, projects=projects)
    if manifest is None:
        if task != "fwcheck" or summary({"fwcheck/" + k: v for k, v in files.items()}) != FW_SOURCES:
            raise ValueError("different WSL verifier or input")
    else:
        if manifest["commits"][task] != SOURCES[task][1]:
            raise ValueError("different probe revision")
        prefix = task + "/"
        expected = {k[len(prefix):]: v for k, v in manifest["files"].items() if k.startswith(prefix)}
        if task == "playgrounds":
            expected.update(PLAYBACK)
        if hashes(files) != expected:
            raise ValueError(f"different {task} scripts or inputs")
    materialize(folder, files)
    if task == "playgrounds":
        consumer_library(folder)
