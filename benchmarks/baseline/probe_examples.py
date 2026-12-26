#!/usr/bin/env python3
"""Measure real-kernel verdicts for a fixed set of repository example queries.

Runs inside WSL2/Linux as an unprivileged user.  Every query uses a fresh
``unshare -Urn`` user+network namespace through the same worker as the M10.2
probe (benchmarks/m10/probe/probe.py), so no host firewall rule is read or
changed and no external network is reachable.  Also asks ``iptables-restore
--test`` / ``ip6tables-restore --test`` whether each example file is accepted.

Output: benchmarks/baseline/kernel.json, checked offline by check_baseline.py.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "benchmarks"))
from probe_evidence import parser_digest  # noqa: E402

MANIFEST = HERE / "manifest.json"
OUT = HERE / "kernel.json"
UNSHARE = shutil.which("unshare") or "/usr/bin/unshare"
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = dict(os.environ)
ENV["PATH"] = PATH


def sha256_lf(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def load_m10_probe():
    path = REPO / "benchmarks/m10/probe/probe.py"
    spec = importlib.util.spec_from_file_location("m10_probe", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, path


def run(args, text_in=None):
    p = subprocess.run(args, input=text_in, capture_output=True, text=True, env=ENV)
    return p.returncode, p.stdout, p.stderr


def accept_worker():
    af = int(sys.argv[sys.argv.index("--accept-worker") + 2])
    path = Path(sys.argv[sys.argv.index("--accept-worker") + 1])
    tool = "ip6tables-restore" if af == 6 else "iptables-restore"
    data = path.read_text(encoding="utf-8")
    rc, so, se = run([tool, "--test"], text_in=data)
    json.dump({"exit": rc, "stdout": so, "stderr": se.strip()}, sys.stdout, sort_keys=True)


def acceptance(path, af):
    cmd = [UNSHARE, "-Urn", "--", sys.executable, os.path.abspath(__file__),
           "--accept-worker", str(path), str(af)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=ENV)
    if p.returncode != 0 or not p.stdout.strip():
        return {"exit": None, "stdout": "", "stderr": f"worker rc={p.returncode}: {p.stderr[-1000:]}"}
    return json.loads(p.stdout)


def worker_result(label, worker, *args):
    try:
        result = worker(*args)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"{label}: worker failed: {exc}") from exc
    if not isinstance(result, dict):
        raise SystemExit(f"{label}: invalid worker result")
    return result


def environment(manifest_bytes, probe_path):
    pretty = ""
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                pretty = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    tools = {}
    for name, args in [("iptables", ["iptables", "--version"]),
                       ("ip6tables", ["ip6tables", "--version"]),
                       ("nft", ["nft", "--version"])]:
        rc, so, se = run(args)
        tools[name] = (so or se).strip()
    return {
        "scope": "repository-examples-loopback-01",
        "manifest": {"path": "benchmarks/baseline/manifest.json",
                     "sha256LF": sha256_lf(manifest_bytes)},
        "probe": {"path": "benchmarks/baseline/probe_examples.py",
                  "sha256LF": sha256_lf(Path(__file__).read_bytes())},
        "worker": {"path": "benchmarks/m10/probe/probe.py",
                   "sha256LF": sha256_lf(probe_path.read_bytes())},
        "parserSha256LF": parser_digest(),
        "host": {"uid": os.geteuid(), "netnsInode": os.stat("/proc/self/ns/net").st_ino},
        "linux": {
            "kernel": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "os": pretty,
        },
        "python": platform.python_version(),
        "tools": tools,
        "isolation": "one fresh unshare -Urn user and network namespace per query",
    }


def main():
    if "--accept-worker" in sys.argv:
        accept_worker()
        return
    from baseline.check_baseline import validate_static

    if not sys.platform.startswith("linux"):
        raise SystemExit("probe_examples.py must run inside WSL2 or Linux")
    host_uid = os.geteuid()
    if host_uid == 0:
        raise SystemExit("refusing to run as root: the probe must be unprivileged")
    host_netns = os.stat("/proc/self/ns/net").st_ino

    manifest_bytes = MANIFEST.read_bytes()
    manifest = json.loads(manifest_bytes)
    m10, m10_path = load_m10_probe()

    queries = []
    for item in manifest["queries"]:
        rules_path = REPO / item["rules"]
        rules = rules_path.read_text(encoding="utf-8")
        spec = {
            "kind": "example", "id": item["id"], "af": item["af"], "rules": rules,
            "src": item["src"], "dst": item["dst"], "proto": item["proto"],
            "sport": item["sport"], "dport": item["dport"],
            "hostUid": host_uid, "hostNetns": host_netns,
        }
        res = worker_result(item["id"], m10.run_worker, spec)
        if res.get("ok") is not True:
            reason = res.get("error") or res.get("problems") or "missing or invalid success flag"
            raise SystemExit(f'{item["id"]}: query failed: {reason}')
        rec = {
            "id": item["id"], "rules": item["rules"],
            "rulesSha256LF": sha256_lf(rules_path.read_bytes()),
            "af": item["af"],
            "packet": {k: item[k] for k in ("src", "dst", "proto", "sport", "dport")},
        }
        rec.update(res)
        queries.append(rec)
        print(f'{item["id"]}: ok={rec.get("ok")} stop={rec.get("stopLine")} verdict={rec.get("verdict")}', flush=True)

    acceptances = []
    for item in manifest["acceptance"]:
        path = REPO / item["path"]
        result = worker_result(item["path"], acceptance, path, item["af"])
        rc = result.get("exit")
        if type(rc) is not int or rc != 0:
            raise SystemExit(f'{item["path"]}: restore --test failed (exit={rc!r}): {result.get("stderr", "")}')
        acceptances.append({
            "path": item["path"], "af": item["af"],
            "sha256LF": sha256_lf(path.read_bytes()),
            "restoreTest": result,
        })
        print(f'{item["path"]}: restore --test exit={result.get("exit")}', flush=True)

    out = {
        "scope": "repository-examples-loopback-01",
        "environment": environment(manifest_bytes, m10_path),
        "queries": queries,
        "acceptance": acceptances,
    }
    temp = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=OUT.parent, prefix=OUT.name + ".", delete=False
    )
    try:
        with temp:
            json.dump(out, temp, indent=2, sort_keys=True)
            temp.write("\n")
        validate_static(Path(temp.name).read_bytes())
        os.replace(temp.name, OUT)
    finally:
        Path(temp.name).unlink(missing_ok=True)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
