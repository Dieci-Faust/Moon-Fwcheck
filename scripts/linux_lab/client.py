"""Install the pinned Linux probes, or fetch one completed run over SSH."""

import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CASES = "bridges/minimal-consumer/cases/"
PROBE = "benchmarks/m10/probe/"
# Use committed sources, never working trees, credentials or earlier observations from the server.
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


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    files = {name: (HERE / name).read_bytes().replace(b"\r\n", b"\n")
             for name in ("lab.py", "docker_smoke.py")}
    for project, (repo, revision, paths) in SOURCES.items():
        raw = subprocess.check_output(["git", "-C", str(repo), "-c", "core.autocrlf=false",
                                       "-c", "core.eol=lf", "archive",
                                       "--format=zip", revision, "--", *paths])
        with ZipFile(io.BytesIO(raw)) as archive:
            for item in archive.infolist():
                if not item.is_dir():
                    files[project + "/" + item.filename] = archive.read(item)
    meta = {"commits": {name: cfg[1] for name, cfg in SOURCES.items()},
            "files": {path: sha(data) for path, data in files.items()}}
    files["manifest.json"] = json.dumps(meta, sort_keys=True, indent=2).encode() + b"\n"
    return files


def ssh(host, command, data=b""):
    if not re.fullmatch(r"[A-Za-z0-9][\w.@-]*", host):
        raise ValueError("use a configured SSH host alias")
    options = ["BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no",
               "ForwardAgent=no", "ClearAllForwardings=yes", "ConnectTimeout=20"]
    cmd = ["ssh", "-T", *["-o" + opt for opt in options], host, command]
    return subprocess.run(cmd, input=data, stdout=subprocess.PIPE,
                          check=True, timeout=120).stdout


def install(host):
    files = sources()
    version = sha(files["manifest.json"])
    stream = io.BytesIO()
    with ZipFile(stream, "w", ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    encoded = base64.b64encode(stream.getvalue())
    code = (HERE / "install.py").read_bytes().replace(b"\r\n", b"\n")
    code += b"\ninstall(" + repr(encoded).encode() + b", '" + version.encode() + b"')\n"
    reply = ssh(host, "/usr/bin/python3 -IB -", code).decode().strip()
    if reply != version:
        raise ValueError(f"unexpected installation response: {reply}")
    print(f"Installed {version} ({len(files)} files). Run: ssh {host} ~/moon-lab/lab status")


OUTPUTS = {"fwcheck": {"environment.json", "round1.jsonl", "round2.jsonl"},
           "playgrounds": {"observations.json"}, "docker": set(), "nftcheck": set()}


def unpack(data, folder, run, task):
    required = {"job.json", "run.log"}
    allowed = required | {"manifest.json"} | OUTPUTS[task]
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar:
            if member.name not in allowed or not member.isfile() or not 0 <= member.size <= 8 << 20:
                raise ValueError("unexpected archive entry")
            allowed.remove(member.name)
            (folder / member.name).write_bytes(tar.extractfile(member).read())
    if allowed & required:
        raise ValueError("missing job or log")
    job = json.loads((folder / "job.json").read_bytes())
    if job["id"] != run or job["task"] != task or job["state"] not in ("passed", "failed"):
        raise ValueError("wrong run, task or status")
    if job["state"] == "passed":
        if allowed:
            raise ValueError("incomplete result")
        raw = (folder / "manifest.json").read_bytes()
        if sha(raw) != job["version"]:
            raise ValueError("wrong manifest")
        manifest = json.loads(raw)
        local = json.loads(sources()["manifest.json"])
        if task != "docker" and manifest["commits"][task] != local["commits"][task]:
            raise ValueError("different probe revision")
        for name, digest in local["files"].items():
            if name.startswith(task + "/") or (task == "docker" and name == "docker_smoke.py"):
                if manifest["files"].get(name) != digest:
                    raise ValueError(f"different source: {name}")
    return job


def fetch(host, run):
    match = re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-([a-z]+)-[a-f0-9]{8}", run)
    if not match or match[1] not in OUTPUTS:
        raise ValueError("expected a run ID from lab status")
    raw = ssh(host, "~/moon-lab/lab fetch " + run)
    digest, _, data = raw.partition(b"\n")
    if digest != sha(data).encode():
        raise ValueError("archive digest mismatch")
    root = ROOT / "_build" / "linux-lab"
    root.mkdir(parents=True, exist_ok=True)
    dest = root / run
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        folder = Path(tmp) / "new"
        folder.mkdir()
        job = unpack(data, folder, run, match[1])
        (folder / "result.tar.gz").write_bytes(data)
        (folder / "SHA256SUMS").write_text(f"{sha(data)}  result.tar.gz\n", encoding="ascii")
        if not dest.exists():
            folder.rename(dest)
        elif any((dest / p.name).read_bytes() != p.read_bytes() for p in folder.iterdir()):
            raise FileExistsError(f"preserving a different local result: {dest}")
    print(dest, sha(data), job["state"], flush=True)
    if job["state"] != "passed":
        raise SystemExit("job failed, see run.log")
    verify(dest, job["task"])


def verify(dest, task):
    if task == "fwcheck":
        # Only run the verifier from the local pinned commit. Never execute downloaded files.
        files = sources()
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            for name, content in files.items():
                if name.startswith("fwcheck/"):
                    path = Path(tmp) / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
            probe = Path(tmp) / "fwcheck" / PROBE
            for name in ("environment.json", "round1.jsonl", "round2.jsonl"):
                (probe / name).write_bytes((dest / name).read_bytes())
            subprocess.run([sys.executable, "-IB", str(probe / "verify_probe.py")], check=True)
    elif task == "playgrounds":
        repo = SOURCES[task][0]
        subprocess.run([sys.executable, "-B", "scripts/check_kernel.py",
                        str(dest / "observations.json")], cwd=repo, check=True)
    elif task == "nftcheck":
        checks = runpy.run_path(str(SOURCES[task][0] / "scripts/check_linux.py"))
        lines = (dest / "run.log").read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines if line.startswith("{")]
        for (row, data), item in zip(checks["cases"](), records, strict=True):
            label = checks["classify"](row, item["exit"], item["detail"])
            if (item["id"] != row["id"] or sha(data) != item["sha256"]
                    or not label == item["expected"] == item["actual"] == row["tool"]):
                raise ValueError(f"unexpected result: {row['id']}")
        print(f"PASS {len(records)} check-only inputs")
    elif "PASS Docker offline container:" not in (dest / "run.log").read_text(encoding="utf-8"):
        raise ValueError("missing Docker self-check result")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="SSH alias")
    sub = parser.add_subparsers(required=True, dest="action")
    sub.add_parser("install")
    sub.add_parser("fetch").add_argument("run")
    args = parser.parse_args()
    if args.action == "install":
        install(args.host)
    else:
        fetch(args.host, args.run)
