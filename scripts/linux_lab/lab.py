#!/usr/bin/python3 -IB
"""Run a fixed test in a detached tmux session, one job at a time."""

from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import traceback

RELEASE = Path(__file__).resolve().parent
ROOT = RELEASE.parents[1]
RUNS = ROOT / "runs"
TASKS = ("fwcheck", "playgrounds", "nftcheck", "docker")
ID = re.compile(r"\d{8}T\d{6}Z-[a-z]+-[a-f0-9]{8}")
TMUX = ["/usr/bin/tmux", "-L", "moon-lab-v1", "-f", "/dev/null"]
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8",
       "HOME": str(Path.home()), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}


def now():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def save(folder, job, state):
    job["state"] = state
    temp = folder / ".job.tmp"
    temp.write_text(json.dumps(job, indent=2) + "\n")
    temp.replace(folder / "job.json")


def start(task):
    if task not in TASKS:
        raise SystemExit("unknown task")
    run = f"{now()}-{task}-{secrets.token_hex(4)}"
    folder = RUNS / run
    folder.mkdir()
    job = dict(id=run, version=RELEASE.name, task=task, queued=now())
    save(folder, job, "queued")
    try:
        subprocess.run([*TMUX, "new-session", "-d", "-s", run, "/usr/bin/python3",
                        "-IB", str(RELEASE / "lab.py"), "_worker", run],
                       cwd=folder, env=ENV, check=True)
    except Exception:
        save(folder, job, "launch-failed")
        raise
    print(run)


def execute(folder, job, log, lock):
    raw = (RELEASE / "manifest.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != job["version"]:
        raise ValueError("manifest changed")
    (folder / "manifest.json").write_bytes(raw)
    task = job["task"]
    for name, digest in json.loads(raw)["files"].items():
        if name.split("/")[0] not in (task, "lab.py", "docker_smoke.py"):
            continue
        data = (RELEASE / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"unexpected input: {name}")
        if name.startswith(task + "/"):
            dest = folder / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    if shutil.disk_usage(folder).free < 1024**3:
        raise RuntimeError("less than 1 GiB free")
    print(task, job["started"], platform.release(), platform.python_version(), file=log)

    def run(cwd, *args):
        subprocess.run(["/usr/bin/timeout", "-k", "30", "900", "/usr/bin/python3", *args],
                       check=True, cwd=cwd, env=ENV, stdin=subprocess.DEVNULL,
                       stdout=log, stderr=subprocess.STDOUT, pass_fds=(lock.fileno(),))

    work = folder / task
    if task == "fwcheck":
        probe = Path("benchmarks/m10/probe")
        run(work, "-IB", probe / "probe.py", "--rounds", "2", "--out", probe)
        run(work, "-IB", probe / "verify_probe.py")
    elif task == "playgrounds":
        out = folder / "observations.json"
        run(work, "-B", "scripts/probe_kernel.py", "--out", out)
    elif task == "nftcheck":
        run(work, "-IB", "scripts/check_linux.py")
    elif task == "docker":
        run(folder, "-IB", RELEASE / "docker_smoke.py")
    else:
        raise ValueError("unknown task")


def evidence(folder, task):
    # Keep partial measurements even if collection or the offline checks failed.
    if task == "fwcheck":
        probe = folder / task / "benchmarks/m10/probe"
        return [probe / name for name in ("environment.json", "round1.jsonl", "round2.jsonl")]
    if task == "playgrounds":
        return [folder / "observations.json"]
    return []


def worker(folder, job):
    if job["state"] != "queued" or job["version"] != RELEASE.name:
        raise SystemExit("not queued for this version")
    os.nice(10)
    with (folder / "run.log").open("x", buffering=1) as log, (ROOT / "queue.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            job.update(started=now(), kernel=platform.release(), python=platform.python_version())
            save(folder, job, "running")
            execute(folder, job, log, lock)
            outcome = "passed"
        except Exception:
            traceback.print_exc(file=log)
            outcome = "failed"
        job["finished"] = now()
        job["state"] = outcome
        log.flush()
        try:
            report = folder / ".final.json"
            report.write_text(json.dumps(job, indent=2) + "\n")
            with tarfile.open(folder / "result.tar.gz", "x:gz") as tar:
                tar.add(report, arcname="job.json", recursive=False)
                for path in [folder / "run.log", folder / "manifest.json", *evidence(folder, job["task"])]:
                    if path.is_file() and not path.is_symlink():
                        tar.add(path, arcname=path.name, recursive=False)
                    elif outcome == "passed":
                        raise ValueError(f"missing evidence: {path.name}")
            digest = hashlib.sha256((folder / "result.tar.gz").read_bytes()).hexdigest()
            (folder / "SHA256SUMS").write_text(digest + "  result.tar.gz\n")
        except Exception:
            traceback.print_exc(file=log)
            outcome = "archive-failed"
        save(folder, job, outcome)


def status(folder, job):
    state = job["state"]
    if state in ("queued", "running"):
        alive = subprocess.run([*TMUX, "has-session", "-t", "=" + folder.name],
                               env=ENV, capture_output=True).returncode == 0
        if not alive:
            state = "interrupted" if not (folder / "SHA256SUMS").exists() else "finishing"
    print(folder.name, state, job.get("started", "-"), job.get("finished", "-"))


def main(args):
    if os.getuid() == 0 or os.geteuid() == 0 or not (ROOT / ".moon-lab-v1").is_file():
        raise SystemExit("use the installed lab as an ordinary user")
    os.umask(0o077)
    if not args or args == ["status"]:
        print("release", RELEASE.name)
        for folder in sorted(RUNS.iterdir(), reverse=True)[:20]:
            if ID.fullmatch(folder.name) and (folder / "job.json").is_file():
                status(folder, json.loads((folder / "job.json").read_bytes()))
        return
    if args == ["start", "all"]:
        for task in TASKS:
            start(task)
        return
    if len(args) == 2 and args[0] == "start":
        return start(args[1])
    if len(args) == 2 and ID.fullmatch(args[1]):
        action, run = args
        folder = RUNS / run
        job = json.loads((folder / "job.json").read_bytes())
        if action == "_worker":
            return worker(folder, job)
        if action == "status":
            return status(folder, job)
        if action == "log":
            print((folder / "run.log").read_text(), end="")
            return
        if action == "fetch" and job["state"] in ("passed", "failed"):
            digest = (folder / "SHA256SUMS").read_text().split()[0]
            sys.stdout.buffer.write(digest.encode() + b"\n" + (folder / "result.tar.gz").read_bytes())
            return
    raise SystemExit("lab start {fwcheck,playgrounds,nftcheck,docker,all} | status [ID] | log ID | fetch ID")


if __name__ == "__main__":
    main(sys.argv[1:])
