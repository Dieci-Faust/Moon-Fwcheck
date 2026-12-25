"""Check the seen inventory and rehearse M10 without a kernel or a holdout."""

from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace

from check_m8b import run, unique_object
from check_m8b_ranges import expect
from cli_runner import ROOT, build


M10 = ROOT / "benchmarks/m10"
BASE = "510dd4b2c1c8c556c5b3bf6670f2654f1805d622"

# Handwritten expectations for collection only. These are never kernel labels.
EXPECTED = {
    "before-0": "ACCEPT", "before-1": "ACCEPT", "before-2": "ACCEPT", "before-3": "ACCEPT",
    "after-0": "DROP", "after-1": "ACCEPT", "after-2": "DROP", "after-3": "ACCEPT",
    "bridge": "unknown",
}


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


def current_entries(register):
    return {p: (g["family"], h) for g in register["families"] for p, h in g["sha256LF"].items()}


def check_versions(entries, history):
    versions = {path: {sha} for path, (_, sha) in entries.items()}
    for item in history:
        path, commit, sha = item["path"], item["commit"], item["sha256LF"]
        if path not in entries or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ValueError(f"invalid history source for {path}")
        expect(git("cat-file", "-t", commit).strip(), b"commit", f"source for {path}")
        git("merge-base", "--is-ancestor", commit, "HEAD")
        expect(digest(git("show", f"{commit}:{path}")), sha, f"history {commit}:{path}")
        versions[path].add(sha)
    for path, (_, sha) in entries.items():
        expect(digest((ROOT / path).read_bytes()), sha, f"working tree {path}")
        expect(digest(git("show", f"{BASE}:{path}")) in versions[path], True, f"baseline {path}")

    # A second edit must not silently discard the first edit's fingerprint.
    manifest = "benchmarks/m10/seen.json"
    for rev in git("log", "--reverse", "--format=%H", f"{BASE}..HEAD", "--", manifest).decode().splitlines():
        previous = json.loads(git("show", f"{rev}:{manifest}"), object_pairs_hook=unique_object)
        for path, (family, sha) in current_entries(previous).items():
            expect(path in entries, True, f"lost path {rev}:{path}")
            expect(entries[path][0], family, f"family {rev}:{path}")
            expect(sha in versions[path], True, f"lost version {rev}:{path}")
        # A backfilled revision may never have appeared as a current entry.
        for old in previous.get("history", []):
            path = old["path"]
            expect(old["sha256LF"] in versions[path], True, f"lost history {rev}:{path}")
    return versions


def check_inventory():
    register = json.loads((M10 / "seen.json").read_bytes(), object_pairs_hook=unique_object)
    expect(register["baseCommit"], BASE, "fixed inventory baseline")
    tracked = set(git("ls-files", "--", "*.v4", "*.v6", "examples/tokenization-cases.json").decode().splitlines())
    entries = current_entries(register)
    expect(set(entries), tracked, "review the inventory when changing example files")
    versions = check_versions(entries, register["history"])
    candidates = [dict(id=f"file-{i}", family=family, sha256LF=sha)
                  for i, (family, sha) in enumerate(entries.values())]
    result = invoke("screen", candidates)
    expect((result["baseCommit"], result["excluded"], result["pending"]), (BASE, len(entries), 0))
    expect(len(result["groups"]), len(register["families"]))
    # Probe every digest in a separate, unfamiliar family so neither family
    # matching nor a sibling's content can hide a missing index entry.
    hashes = [sha for values in versions.values() for sha in sorted(values)]
    copies = [dict(id=f"file-{i}", family=f"copy-{i}", sha256LF=sha) for i, sha in enumerate(hashes)]
    copied = invoke("screen", copies)
    expect(copied["excluded"], len(copies))
    expect([group["reason"] for group in copied["groups"]], ["seenContent"] * len(copies))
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
    print(f'PASS {len(entries)} development files in {len(result["groups"])} groups, {len(hashes)} digests excluded')


def collect(reports, bridge):
    rows = {}
    for label in ("before", "after"):
        checks = reports[label]["checks"]
        expect([item["index"] for item in checks], [0, 1, 2, 3], f"{label}.indices")
        for item in checks:
            rows[f'{label}-{item["index"]}'] = dict(reference="offline", model=item["actual"])
    expect([t["outcome"]["kind"] for t in bridge["traces"]], ["uncertainMatch"], "bridge.traces")
    rows["bridge"] = dict(reference="offline", model="unknown")
    expect(rows, {key: dict(reference="offline", model=value) for key, value in EXPECTED.items()}, "rows")
    return rows


def check_collection_rejections(reports, bridge):
    first, second, *rest = reports["after"]["checks"]
    swapped = [dict(first, actual=second["actual"]), dict(second, actual=first["actual"]), *rest]
    # Both swaps preserve the totals. Swapping the complete records even
    # preserves the ID-to-verdict mapping, but breaks the order contract.
    for bad, field in [
        (swapped, "rows.after-0.model"),
        ([second, first, *rest], "after.indices[0]"),
        ([dict(first, index=False), second, *rest], "after.indices[0]"),
        ([first, first, *rest], "after.indices[1]"),
        ([second, *rest], "after.indices.length"),
        ([first, second, *rest, first], "after.indices.length"),
    ]:
        try:
            collect(dict(reports, after={"checks": bad}), bridge)
        except ValueError as exc:
            if not str(exc).startswith(field + ":"):
                raise
        else:
            raise ValueError(f"collection accepted damaged {field}")
    print("PASS rejected swapped verdicts, reordered checks and malformed indices")


def rehearse():
    command = build(SimpleNamespace(target="wasm", release=True))
    reports = {}
    for label, policy, code in [("before", "ai-order.v4", 4), ("after", "compare/after.v4", 0)]:
        reports[label] = run(command, ["verify", f"examples/{policy}", "examples/verify/requirements.json"], b"", code)
    bridge = run(command, [
        "trace", "examples/docker-bridges.v4", "--chain", "FORWARD", "--in-iface", "eth0",
        "--out-iface", "br-app", "--src", "203.0.113.9", "--dst", "198.51.100.20",
        "--proto", "tcp", "--sport", "42000", "--dport", "8080", "--format", "json",
    ], b"", 3)
    rows = collect(reports, bridge)
    check_collection_rejections(reports, bridge)
    data = dict(scope="rehearsal", planned=list(EXPECTED), rows=rows)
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
