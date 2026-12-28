"""Check M10 offline, including replay of the retired synthetic loopback pilot."""

from functools import partial
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace

from check_m8b import run, unique_object
from check_m8b_ranges import expect
from cli_runner import ROOT, build


M10 = ROOT / "benchmarks/m10"
MANIFEST = "benchmarks/m10/seen.json"
BASE = "510dd4b2c1c8c556c5b3bf6670f2654f1805d622"

# Handwritten expectations for collection only. These are never kernel labels.
EXPECTED = {
    "before-0": "ACCEPT", "before-1": "ACCEPT", "before-2": "ACCEPT", "before-3": "ACCEPT",
    "after-0": "DROP", "after-1": "ACCEPT", "after-2": "DROP", "after-3": "ACCEPT",
    "bridge": "unknown",
}


def git(*args, cwd=ROOT):
    env = None
    if cwd != ROOT:
        # A caller such as a Git hook may export its own worktree or index.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.check_output(["git", *args], cwd=cwd, env=env, timeout=30)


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


def check_versions(entries, history, *, repo=ROOT, base=BASE):
    read = partial(git, cwd=repo)
    # A separately fetched baseline can be readable across a shallow boundary.
    if read("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError("M10 requires full Git history. Run 'git fetch --unshallow' in this shallow clone.")
    try:
        read("merge-base", "--is-ancestor", base, "HEAD")
    except subprocess.CalledProcessError as exc:
        if exc.returncode != 1:
            raise
        raise ValueError(
            f"M10 baseline {base} is not an ancestor of HEAD. Check out a branch containing this commit."
        ) from None

    versions = {path: {sha} for path, (_, sha) in entries.items()}
    for item in history:
        path, commit, sha = item["path"], item["commit"], item["sha256LF"]
        if path not in entries or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ValueError(f"invalid history source for {path}")
        expect(read("cat-file", "-t", commit).strip(), b"commit", f"source for {path}")
        read("merge-base", "--is-ancestor", commit, "HEAD")
        expect(digest(read("show", f"{commit}:{path}")), sha, f"history {commit}:{path}")
        versions[path].add(sha)
    # Newly published examples did not exist at the fixed baseline. Their
    # first registered version is covered by the manifest walk below.
    baseline_paths = set(read("ls-tree", "-r", "-z", "--name-only", base).decode().split("\0"))
    for path, (_, sha) in entries.items():
        expect(digest((repo / path).read_bytes()), sha, f"working tree {path}")
        if path in baseline_paths:
            expect(digest(read("show", f"{base}:{path}")) in versions[path], True, f"baseline {path}")

    # A merge can keep one parent's manifest while the other parent has
    # already reverted a registration. Walk both sides, oldest parents first.
    revisions = read("rev-list", "--full-history", "--topo-order", "--reverse",
                     f"{base}..HEAD", "--", MANIFEST)
    checked = set()
    for rev in revisions.decode().splitlines():
        entry = read("ls-tree", rev, "--", MANIFEST)
        if not entry:  # Not yet created or deleted. Git errors still propagate.
            continue
        mode, kind, blob = entry.split(b"\t", 1)[0].decode().split()
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ValueError(f"expected a regular file at {rev}:{MANIFEST}")
        if blob in checked:
            continue
        checked.add(blob)
        previous = json.loads(read("cat-file", "blob", blob), object_pairs_hook=unique_object)
        for path, (family, sha) in current_entries(previous).items():
            expect(path in entries, True, f"lost path {rev}:{path}")
            expect(entries[path][0], family, f"family {rev}:{path}")
            expect(sha in versions[path], True, f"lost version {rev}:{path}")
        # A backfilled revision may never have appeared as a current entry.
        for old in previous.get("history", []):
            path = old["path"]
            expect(old["sha256LF"] in versions[path], True, f"lost history {rev}:{path}")
    return versions


def expect_version_error(reason, entries, history, *, repo, base):
    try:
        check_versions(entries, history, repo=repo, base=base)
    except ValueError as exc:
        if not str(exc).startswith(reason):
            raise
    else:
        raise ValueError(f"expected rejection: {reason}")


def check_merge_history():
    """A merged branch may have registered content absent from both merge parents."""
    with tempfile.TemporaryDirectory(prefix="m10-merge-") as folder:
        repo = Path(folder) / "full"
        repo.mkdir()
        local = partial(git, "-c", "user.name=M10 Test", "-c", "user.email=m10@example.invalid",
                        "-c", "commit.gpgSign=false", "-c", "core.autocrlf=false",
                        "-c", "core.hooksPath=.no-hooks", cwd=repo)
        local("init", "-q", "--initial-branch=main", "--object-format=sha1")
        path = "sample.v4"
        manifest = repo / MANIFEST

        def commit(label):
            local("commit", "-qm", label)
            return local("rev-parse", "HEAD").decode().strip()

        def register(content, history):
            (repo / path).write_bytes(content)
            group = {"family": "dev", "sha256LF": {path: digest(content)}}
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(json.dumps({"families": [group], "history": history}), encoding="utf8")
            local("add", "--", path, MANIFEST)
            return commit(content.decode())

        (repo / path).write_bytes(b"original")
        local("add", "--", path)
        base = commit("before inventory")
        original = dict(path=path, commit=base, sha256LF=digest(b"original"))
        register(b"original", [])
        local("switch", "-qc", "side")
        side = register(b"intermediate", [original])
        local("rm", "-q", "--", MANIFEST)
        commit("temporarily remove inventory")
        restored = register(b"original", [])
        local("switch", "-q", "main")

        # Fetching the baseline alone leaves a shallow boundary at HEAD.
        shallow = Path(folder) / "shallow"
        local("clone", "-q", "--no-local", "--depth=1", ".", shallow)
        local("fetch", "-q", "--depth=1", "origin", base, cwd=shallow)
        expect(local("show", f"{base}:{path}", cwd=shallow), b"original")
        entries = {path: ("dev", original["sha256LF"])}
        expect_version_error("M10 requires full Git history", entries, [], repo=shallow, base=base)

        # The restored sample matches the baseline bytes on a separate branch.
        register(b"current", [original])
        entries = {path: ("dev", digest(b"current"))}
        expect_version_error(f"M10 baseline {restored} is not an ancestor of HEAD",
                             entries, [original], repo=repo, base=restored)
        print("PASS rejected shallow history with a readable baseline and a divergent baseline")

        local("merge", "-q", "--no-ff", "-m", "merge restored inventory", "side")
        prior = dict(path=path, commit=side, sha256LF=digest(b"intermediate"))
        check_versions(entries, [original, prior], repo=repo, base=base)
        expect_version_error(f"lost version {side}:{path}:", entries, [original], repo=repo, base=base)
        expect_version_error(f"baseline {path}:", entries, [prior], repo=repo, base=base)

        added = "added.v4"
        (repo / added).write_bytes(b"first")
        inventory = json.loads(manifest.read_bytes())
        inventory["families"][0]["sha256LF"][added] = digest(b"first")
        manifest.write_text(json.dumps(inventory), encoding="utf8")
        local("add", "--", added, MANIFEST)
        first = commit("register a new example after the baseline")
        (repo / added).write_bytes(b"second")
        entries[added] = ("dev", digest(b"second"))
        expect_version_error(f"lost version {first}:{added}:", entries, [original, prior], repo=repo, base=base)
        history = [original, prior, dict(path=added, commit=first, sha256LF=digest(b"first"))]
        check_versions(entries, history, repo=repo, base=base)
        print("PASS retained baseline content and first registration of later examples")
    print("PASS merged inventory retains intermediate content across deletion and restoration")


def check_inventory():
    register = json.loads((ROOT / MANIFEST).read_bytes(), object_pairs_hook=unique_object)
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


def replay_pilot(command):
    evidence = (M10 / "observations.json").read_bytes()
    expect(digest(evidence), "43e55260ce6c2c3d8d94285dc9a9b80d5904685f595f73f95d340142a79e1d67",
           "frozen pilot observations")
    raw = (M10 / "pilot.json").read_bytes()
    expect(digest(raw), json.loads(evidence, object_pairs_hook=unique_object)["sha256"]["pilot.json"],
           "frozen pilot inputs")
    pilot = json.loads(raw, object_pairs_hook=unique_object)
    copies, edits, batches = {}, {}, {}
    with tempfile.TemporaryDirectory(prefix="m10-replay-") as folder:
        for row in pilot:
            family, af = row["family"], row["af"]
            key = f"{family}-v{af}"
            rules = row["rules"].encode()
            sha = digest(rules)
            expect(sha, row["sha256LF"], key)
            copies[sha] = dict(id=key, family=f"copy-{key}", sha256LF=sha)
            edits[family] = dict(id=key, family=family, sha256LF=digest(rules + b"\n"))
            path = Path(folder) / key
            path.write_bytes(rules)
            # Fix the same expectation for all packets. Every variant includes
            # drops, so exit 4 is required. The replay checks each actual verdict.
            packets = [dict(src=src, dst=dst, proto=proto, sport=sport, dport=dport,
                            chain="INPUT", inIface="lo", expect="ACCEPT")
                       for src, dst, proto, sport, dport, _ in row["cases"]]
            report = run(command, ["verify", key, "-", "--family", f"ipv{af}"],
                         json.dumps(packets).encode(), 4, cwd=folder)
            expect((report["family"], report["tableIndex"], report["parseDiagnostics"]),
                   (f"ipv{af}", 0, []), key)
            for item, query in zip(report["checks"], packets, strict=True):
                packet = item["trace"]["packet"]
                for field, name in [("sourceIp", "src"), ("destinationIp", "dst")]:
                    expect(isinstance(packet[field], str), True, f"{key}.{field}")
                    expect(ip_address(packet[field]), ip_address(query[name]), key)
                expect([packet[k] for k in ("protocol", "sourcePort", "destinationPort", "inIface", "outIface")],
                       [query["proto"], query["sport"], query["dport"], "lo", None], key)
            batches[key] = report["checks"]
    for candidates, reason, count in [(copies, "seenContent", 18), (edits, "seenFamily", 10)]:
        result = invoke("screen", list(candidates.values()))
        expect([g["reason"] for g in result["groups"]], [reason] * count)
        expect(result["excluded"], count)
    result = invoke("pilot", batches)
    expect(result, dict(scope="offline-replay", packets=240, accepted=98, dropped=142))
    print("PASS offline replay of 240 pilot verdicts and stop lines, 10 families retired")


def rehearse(command):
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
    for name in ("screen", "score", "pilot"):
        script = M10 / f"{name}.mbtx"
        subprocess.run(["moon", "fmt", script, "--check"], cwd=ROOT, check=True)
        subprocess.run(["moon", "test", script, "--deny-warn", "--target", "wasm"], cwd=ROOT, check=True)
    check_merge_history()
    check_inventory()
    command = build(SimpleNamespace(target="wasm", release=True))
    rehearse(command)
    replay_pilot(command)
    subprocess.run(
        [sys.executable, str(M10 / "probe/verify_probe.py")], cwd=ROOT, check=True
    )
    subprocess.run(
        [sys.executable, str(M10.parent / "test_probe_evidence.py")], cwd=ROOT, check=True
    )
