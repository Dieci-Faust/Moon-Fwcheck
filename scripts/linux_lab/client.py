"""Review local Linux lab archives, or install/fetch over SSH."""

import argparse
import base64
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
import zlib
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if __package__:
    from . import evidence, m10, pinned
else:
    sys.path.insert(0, str(HERE))  # Also support python -IB client.py.
    import evidence
    import m10
    import pinned


def ssh(host, command, data=b""):
    if not re.fullmatch(r"[A-Za-z0-9][\w.@-]*", host):
        raise ValueError("use a configured SSH host alias")
    options = ["BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no",
               "ForwardAgent=no", "ClearAllForwardings=yes", "ConnectTimeout=20"]
    cmd = ["ssh", "-T", *["-o" + opt for opt in options], host, command]
    return subprocess.run(cmd, input=data, stdout=subprocess.PIPE,
                          check=True, timeout=120).stdout


def install(host):
    files = pinned.installation()
    version = pinned.sha(files["manifest.json"])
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


def fetch(host, run):
    evidence.task_of(run)
    raw = ssh(host, "~/moon-lab/lab fetch " + run)
    digest, _, data = raw.partition(b"\n")
    if digest != pinned.sha(data).encode():
        raise ValueError("archive digest mismatch")
    root = ROOT / "_build" / "linux-lab"
    job, files = evidence.save(root, run, data)
    print(root / run, digest.decode(), job["state"], flush=True)
    verify(job, files)


def nftcheck(folder, job, lines):
    # Import only the verified local copy. Never call main(), isolate() or run().
    checks = runpy.run_path(str(folder / "scripts/check_linux.py"))
    header = f"Linux {job['kernel']}, Python {job['python']}, isolated user + net"
    if not lines or lines[0] != header:
        raise ValueError("wrong nftcheck environment")
    index, target, accepted, count = 1, None, 0, 0
    for row, data in checks["cases"]():
        if row["target"] != target:
            target = row["target"]
            if not lines[index].startswith(target + ": ") or (
                    target == "iptables" and "(nf_tables)" not in lines[index]):
                raise ValueError("wrong tool or backend")
            index += 1
        item = json.loads(lines[index], object_pairs_hook=evidence.unique)
        index += 1
        if (type(item["exit"]) is not int or not 0 <= item["exit"] <= 255
                or not isinstance(item["detail"], str)):
            raise ValueError("invalid tool diagnostic")
        label = checks["classify"](row, item["exit"], item["detail"])
        if (item["id"] != row["id"] or pinned.sha(data) != item["sha256"]
                or not label == item["expected"] == item["actual"] == row["tool"]):
            raise ValueError(f"unexpected result: {row['id']}")
        accepted += label == "accept"
        count += 1
    if lines[index:] != ["PASS: 28 check-only inputs, no packet tests"] or (count, accepted) != (28, 20):
        raise ValueError("incomplete nftcheck log")
    print("PASS 28 check-only inputs (20 accepted, 8 rejected), no packet tests")


def playgrounds(folder, job, lines, data):
    obs = json.loads(data, object_pairs_hook=evidence.unique)
    if (any(obs["environment"][key] != job[key] for key in ("kernel", "python"))
            or lines != ["measured " + row["id"] for row in obs["records"]]):
        raise ValueError("observations do not match job log")
    (folder / "observations.json").write_bytes(data)
    bootstrap = (
        "import runpy,sys; sys.path.insert(0, 'scripts'); "
        "runpy.run_path('scripts/check_kernel.py', run_name='__main__')"
    )
    subprocess.run([sys.executable, "-IBS", "-c", bootstrap, "observations.json"],
                   cwd=folder, check=True, timeout=300)


def fwcheck(folder, files, historical=False):
    probe = folder / pinned.PROBE
    pinned.materialize(probe, {k: files[k] for k in evidence.OUTPUTS["fwcheck"]})
    return m10.verify(probe, historical=historical, log=files.get("run.log"))


def verify(job, files, projects=None):
    if job["state"] != "passed":
        raise ValueError("job failed, see preserved run.log")
    task = job["task"]
    lines = files["run.log"].decode("utf-8").splitlines()[1:]
    if task == "docker":
        if (len(lines) != 3
                or lines[2] != "PASS Docker offline container: only lo, container and image removed"):
            raise ValueError("missing Docker self-check or cleanup result")
        # Docker packages can include distro suffixes. Compose may prefix the version with v.
        version = r"v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+~][a-zA-Z0-9]+(?:[.+~-][a-zA-Z0-9]+)*)?"
        if (not re.fullmatch("Docker " + version, lines[0])
                or not re.fullmatch("Compose " + version, lines[1])):
            raise ValueError("invalid Docker or Compose version")
        print("PASS Docker offline self-check log")
        return
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        manifest = json.loads(files["manifest.json"])
        pinned.prepare(folder, task, manifest, projects)
        if task == "fwcheck":
            result = fwcheck(folder, files)
            if (result.kernel, result.python) != (job["kernel"], job["python"]):
                raise ValueError("M10 environment does not match job")
            return result
        if task == "playgrounds":
            playgrounds(folder, job, lines, files["observations.json"])
        elif task == "nftcheck":
            nftcheck(folder, job, lines)
        else:
            raise ValueError("unknown task")


def wsl(projects):
    probe = ROOT / pinned.PROBE
    for path in (probe, probe.parent, probe.parent.parent):
        evidence.no_links(path)
    files = {name: evidence.read(probe / name) for name in evidence.OUTPUTS["fwcheck"]}
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        pinned.prepare(folder, "fwcheck", projects=projects)
        return fwcheck(folder, files, historical=True)


ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError,
          subprocess.SubprocessError, tarfile.TarError, BadZipFile, zlib.error)


def review(target, root, projects=None):
    if target not in ("all", "m10", "wsl"):
        job, files = evidence.load(root, target)
        result = verify(job, files, projects)
        print("PASS", target, job["version"], flush=True)
        return result

    batches, incomplete = [], []
    for runs in pinned.HISTORY.values():
        for run in runs:
            if target == "wsl" or (target == "m10" and evidence.task_of(run) != "fwcheck"):
                continue
            try:
                result = review(run, root, projects)
                if result is not None:
                    batches.append(result)
            except ERRORS as error:
                print("UNVERIFIED", run, error, file=sys.stderr)
                incomplete.append(run)
    try:
        historical = wsl(projects)
        print("PASS WSL2 historical digest only for missing read statuses")
        if len(batches) == 2:
            m10.compare(*batches, historical)
    except ERRORS as error:
        print("UNVERIFIED WSL2/M10", error, file=sys.stderr)
        incomplete.append("WSL2/M10")
    if incomplete:
        raise ValueError("unverified: " + ", ".join(incomplete))


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="Offline: client.py review {ID,all,m10,wsl} --help")
    if argv[:1] == ["review"]:
        parser.add_argument("target", help="run ID, all, m10 or wsl")
        parser.add_argument("--root", type=Path, default=ROOT / "_build/linux-lab",
                            help="directory containing the original run directories")
        parser.add_argument("--projects", type=Path, help="parent of local Git repositories")
        args = parser.parse_args(argv[1:])
        return review(args.target, args.root, args.projects)
    parser.add_argument("host", help="SSH alias")
    sub = parser.add_subparsers(required=True, dest="action")
    sub.add_parser("install")
    sub.add_parser("fetch").add_argument("run")
    args = parser.parse_args(argv)
    if args.action == "install":
        install(args.host)
    else:
        fetch(args.host, args.run)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except ERRORS as exc:
        raise SystemExit(f"Lab verification failed: {exc}") from None
