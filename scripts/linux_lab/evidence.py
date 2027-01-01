"""Parse lab archives as data. All public reads are relative to a selected lab root."""

from datetime import datetime
import io
import json
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import zlib

if __package__:
    from . import pinned
else:
    import pinned


OUTPUTS = {"fwcheck": {"environment.json", "round1.jsonl", "round2.jsonl"},
           "playgrounds": {"observations.json"}, "docker": set(), "nftcheck": set()}
LIMIT = 8 << 20
TRANSFER_FILES = {"result.tar.gz", "SHA256SUMS"}


def task_of(run):
    match = re.fullmatch(r"([0-9]{8}T[0-9]{6}Z)-([a-z]+)-[a-f0-9]{8}", run)
    if not match or match[2] not in OUTPUTS:
        raise ValueError("expected a run ID from lab status")
    datetime.strptime(match[1], "%Y%m%dT%H%M%SZ")
    return match[2]


def unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"duplicate field: {name}")
        result[name] = value
    return result


def entries(data, task):
    # Bound decompression *before* tarfile parses PAX headers. Reject additional
    # gzip streams, links, sparse files and duplicate or nested member names.
    if len(data) > LIMIT:
        raise ValueError("archive too large")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = decoder.decompress(data, 32 << 20)
    if not decoder.eof or decoder.unused_data:
        raise ValueError("incomplete, oversized or concatenated archive")
    allowed = {"job.json", "run.log", "manifest.json"} | OUTPUTS[task]
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for item in tar:
            if (item.name not in allowed or item.name in files or item.sparse is not None
                    or item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or not 0 <= item.size <= LIMIT):
                raise ValueError("unexpected archive entry")
            files[item.name] = tar.extractfile(item).read()
        if len(raw) < tar.offset + 1024 or any(raw[tar.offset:]):
            raise ValueError("invalid tar end")
    if not {"job.json", "run.log"} <= files.keys():
        raise ValueError("missing job or log")
    return files


def unpack(data, run):
    task = task_of(run)
    digest = pinned.sha(data)
    for runs in pinned.HISTORY.values():
        if run in runs and digest != runs[run]:
            raise ValueError("historical archive digest mismatch")
    files = entries(data, task)
    job = json.loads(files["job.json"], object_pairs_hook=unique)
    if job["id"] != run or job["task"] != task or job["state"] not in ("passed", "failed"):
        raise ValueError("wrong run, task or status")
    # A failed run may predate the manifest copy. Save the partial evidence,
    # without treating it as a verified result or requiring any repositories.
    if job["state"] == "passed":
        if not (OUTPUTS[task] | {"manifest.json"}) <= files.keys():
            raise ValueError("incomplete result")
        version = job["version"]
        if (version not in pinned.HISTORY or pinned.sha(files["manifest.json"]) != version
                or any(run in runs and version != key for key, runs in pinned.HISTORY.items())):
            raise ValueError("wrong or unreviewed manifest")
        times = [job[key] for key in ("queued", "started", "finished")]
        for stamp in times:
            if datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").strftime("%Y%m%dT%H%M%SZ") != stamp:
                raise ValueError("bad job timestamp")
        # start() allocates the directory between reading the ID and queued times.
        if times != sorted(times) or times[0] < run.split("-")[0]:
            raise ValueError("inconsistent run timestamps")
        header = f"{task} {job['started']} {job['kernel']} {job['python']}\n".encode()
        if not files["run.log"].startswith(header):
            raise ValueError("log does not match job")
    return job, files


def no_links(path):
    if path.is_symlink() or path.is_junction():
        raise ValueError(f"refusing linked evidence path: {path}")


def read(path, limit=LIMIT):
    no_links(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError(f"invalid evidence file: {path}")
    if info.st_nlink > 1:
        raise ValueError(f"refusing hard-linked evidence file: {path}")
    return path.read_bytes()


def directory(root, run):
    task_of(run)
    no_links(root.parent)
    no_links(root)
    dest = root / run
    no_links(dest)
    return dest


def load(root, run):
    dest = directory(root, run)
    data = read(dest / "result.tar.gz")
    checksum = read(dest / "SHA256SUMS", 128).replace(b"\r\n", b"\n")
    if checksum != f"{pinned.sha(data)}  result.tar.gz\n".encode():
        raise ValueError("archive digest mismatch")
    job, files = unpack(data, run)
    # A portable copy may contain just the two original transfer files.
    # If there are expanded files, require the entire set to match the tar.
    extra = {path.name for path in dest.iterdir()} - TRANSFER_FILES
    if extra and (extra != files.keys() or any(read(dest / k) != v for k, v in files.items())):
        raise ValueError("expanded evidence differs from archive")
    return job, files


def save(root, run, data):
    dest = directory(root, run)
    job, files = unpack(data, run)
    root.mkdir(parents=True, exist_ok=True)
    expected = dict(files)
    expected["result.tar.gz"] = data
    expected["SHA256SUMS"] = f"{pinned.sha(data)}  result.tar.gz\n".encode()
    if dest.exists():
        # A matching portable copy stays portable. Never fill a partially expanded directory.
        names = {p.name for p in dest.iterdir()}
        if names != TRANSFER_FILES and names != expected.keys():
            raise FileExistsError(f"preserving a different local result: {dest}")
        for name in names:
            existing = read(dest / name)
            if name == "SHA256SUMS":
                existing = existing.replace(b"\r\n", b"\n")
            if existing != expected[name]:
                raise FileExistsError(f"preserving a different local result: {dest}")
    else:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            folder = Path(tmp) / "new"
            pinned.materialize(folder, expected)
            folder.rename(dest)
    return job, files
