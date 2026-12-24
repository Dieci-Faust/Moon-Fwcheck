"""Check the seen inventory and rehearse M10 without a kernel or a holdout."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace

from check_m8b import run, unique_object
from check_m8b_ranges import expect
from cli_runner import ROOT, build


M10 = ROOT / "benchmarks/m10"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, timeout=30)


def digest(data):
    return sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def invoke(name, data, status=0):
    with tempfile.TemporaryDirectory(prefix="m10-") as temp:
        path = Path(temp) / "input.json"
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        proc = subprocess.run(
            ["moon", "run", M10 / f"{name}.mbtx", "--target", "wasm", "--deny-warn", "--", path],
            cwd=ROOT, capture_output=True, timeout=90,
        )
    expect(proc.returncode, status, proc.stderr.decode(errors="replace"))
    if status:
        expect(proc.stdout, b"")
        return None
    return json.loads(proc.stdout, object_pairs_hook=unique_object)


def check_inventory():
    register = json.loads((M10 / "seen.json").read_bytes(), object_pairs_hook=unique_object)
    base = register["baseCommit"]
    tracked = set(git("ls-files", "--", "*.v4", "*.v6", "examples/tokenization-cases.json").decode().splitlines())
    entries = {p: (g["family"], h) for g in register["families"] for p, h in g["sha256LF"].items()}
    expect(set(entries), tracked, "review the inventory when changing example files")
    candidates = []
    for i, (path, (family, sha)) in enumerate(entries.items()):
        expect(digest(git("show", f"{base}:{path}")), sha, f"baseline {path}")
        expect(digest((ROOT / path).read_bytes()), sha, f"working tree {path}")
        candidates.append(dict(id=f"file-{i}", family=family, sha256LF=sha))
    result = invoke("screen", candidates)
    expect((result["baseCommit"], result["excluded"], result["pending"]), (base, len(entries), 0))
    expect(len(result["groups"]), len(register["families"]))
    # A fresh digest cannot erase the lineage. A renamed copy also taints its siblings.
    a = (ROOT / "examples/ai-order.v4").read_bytes()
    b = a.replace(b"22,443,6379", b"22,443")
    expect(a != b, True)
    probe = invoke("screen", [
        dict(id="b", family="rule-order", sha256LF=digest(b)),
        dict(id="edited", family="renamed", sha256LF=digest(a + b"\n")),
        dict(id="copied", family="renamed", sha256LF=digest(a)),
    ])
    expect({g["family"]: g["reason"] for g in probe["groups"]},
           {"rule-order": "seenFamily", "renamed": "seenContent"})
    expect(probe["excluded"], 3)
    invoke("screen", b'[{"id":"x","id":"y","family":"renamed","sha256LF":"' + digest(a).encode() + b'"}]', 2)
    print(f'PASS {len(entries)} development files in {len(result["groups"])} groups excluded')


def rehearse():
    command = build(SimpleNamespace(target="wasm", release=True))
    planned = [f"{name}-{i}" for name in ("before", "after") for i in range(4)] + ["bridge"]
    rows = {}
    for label, policy, code in [("before", "ai-order.v4", 4), ("after", "compare/after.v4", 0)]:
        report = run(command, ["verify", f"examples/{policy}", "examples/verify/requirements.json"], b"", code)
        for item in report["checks"]:
            rows[f'{label}-{item["index"]}'] = dict(reference="offline", model=item["actual"])
    bridge = run(command, [
        "trace", "examples/docker-bridges.v4", "--chain", "FORWARD", "--in-iface", "eth0",
        "--out-iface", "br-app", "--src", "203.0.113.9", "--dst", "198.51.100.20",
        "--proto", "tcp", "--sport", "42000", "--dport", "8080", "--format", "json",
    ], b"", 3)
    expect(bridge["traces"][0]["outcome"]["kind"], "uncertainMatch")
    rows["bridge"] = dict(reference="offline", model="unknown")
    data = dict(scope="rehearsal", planned=planned, rows=rows)
    result = invoke("score", data)
    expect(result["allModelResults"], {"ACCEPT": 6, "DROP": 2, "unknown": 1})
    expect((result["attempts"], result["comparable"], result["noComparison"]), (9, 0, {"offline": 9}))
    expect((result["decidedRate"], result["accuracy"]), (None, None))
    print("PASS", json.dumps(result, sort_keys=True))
    del rows["bridge"]
    invoke("score", data, 2)


if __name__ == "__main__":
    for name in ("screen", "score"):
        script = M10 / f"{name}.mbtx"
        subprocess.run(["moon", "fmt", script, "--check"], cwd=ROOT, check=True)
        subprocess.run(["moon", "test", script, "--deny-warn", "--target", "wasm"], cwd=ROOT, check=True)
    check_inventory()
    rehearse()
