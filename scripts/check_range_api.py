"""Build a separate MoonBit change reviewer and check it against compare-range."""

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

from check_package import MODULE, moon
from cli_runner import ROOT, build


EXAMPLES = ROOT / "examples"


def reviewer(work, target):
    consumer = work / "review"
    consumer.mkdir()
    for name in ("moon.mod", "moon.pkg", "main.mbt"):
        shutil.copyfile(EXAMPLES / "range-review" / name, consumer / name)
    (consumer / "ssh").mkdir()
    for name in ("moon.pkg", "main.mbt"):
        shutil.copyfile(EXAMPLES / "range-review/ssh" / name, consumer / "ssh" / name)
    members = ["./review", ROOT.as_posix()]
    (work / "moon.work").write_text("members = " + json.dumps(members, ensure_ascii=False) + "\n", encoding="utf-8")
    graph = json.loads(moon(consumer, "tree", "--json"))
    edges = [e for e in graph["edges"] if e["from"] == graph["root"]]
    if len(edges) != 1 or edges[0]["name"] != MODULE:
        raise ValueError("the reviewer must only depend on moon_fwcheck")
    source = graph["modules"][edges[0]["to"]]["source"]
    if source["kind"] != "local" or Path(source["path"]).resolve() != ROOT:
        raise ValueError("reviewer did not resolve the source checkout")
    output = moon(consumer, "run", "ssh", "--target", target, "--release", "--frozen", "--deny-warn")
    if output.splitlines() != [b"budget=1 steps=1 complete=false", b"UNKNOWN", b"budget=5 steps=5 complete=true",
                               b"DIFFERENT 203.0.113.36 ACCEPT -> DROP"]:
        raise ValueError(f"unexpected typed SSH example: {output!r}")
    print(f"PASS typed SSH ({target}): unknown at 1 step, loss at 5")
    artifacts = moon(consumer, "build", ".", "--target", target, "--release", "--frozen",
                     "--output-json", "--deny-warn")
    path, = [consumer / obj["path"] for obj in map(json.loads, artifacts.splitlines())
             if obj.get("$message_type") == "artifact" and obj["package"] == "example/range_review"]
    return ["moonrun", path, "--"] if target == "wasm" else [path]


def cases():
    before = (EXAMPLES / "compare/after.v4").read_bytes()
    after = (EXAMPLES / "range-demo/candidate.v4").read_bytes()
    ssh = (EXAMPLES / "range-demo/ssh.json").read_bytes()
    yield "same", before, before, ssh, 0, 0
    yield "loss", before, after, ssh, 4, 4
    yield "gain", after, before, ssh, 4, 0
    yield "bad-policy", before, b"\xff", ssh, 2, 2
    yield "bad-query", before, after, b"{}", 2, 2
    old = (EXAMPLES / "compare/eth-prefix.v4").read_bytes()
    new = (EXAMPLES / "compare/exclusions.v4").read_bytes()
    for steps, cli_code, gate in ((12, 3, 3), (13, 4, 3), (20, 4, 4), (41, 4, 4)):
        q = json.loads((EXAMPLES / "compare/exclusions.json").read_bytes())
        q["maxTotalSteps"] = steps
        yield f"ports-{steps}", old, new, json.dumps(q).encode(), cli_code, gate
    left = (EXAMPLES / "compare/ufw-before.v4").read_bytes()
    right = (EXAMPLES / "compare/ufw-after.v4").read_bytes()
    state = json.loads((EXAMPLES / "compare/ufw-related.json").read_bytes())
    yield "related", left, right, json.dumps(state).encode(), 4, 4
    yield "short", left, right, json.dumps(state | {"maxTotalSteps": 5}).encode(), 3, 3
    del state["ctstate"]
    yield "missing-state", left, right, json.dumps(state).encode(), 3, 3
    # The same witness is in cell 4 at 20 total steps globally, 3 at 13 locally.
    left = (b"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 192.0.2.0 -p tcp --dport 80 -j DROP\n"
            b"-A INPUT -s 192.0.2.2/31 -p tcp -j ACCEPT\nCOMMIT\n")
    right = b"*filter\n:INPUT DROP [0:0]\nCOMMIT\n"
    eight = dict(src="192.0.2.0/30", dst="198.51.100.20", proto="tcp", sport=42000, dport=[80, 81],
                 maxRegions=6, maxTotalSteps=20)
    yield "distinct-grids", left, right, json.dumps(eight).encode(), 4, 4


def expected(name, proc):
    if name == "bad-policy":
        diagnostic, = json.loads(proc.stdout)["diagnostics"]
        if proc.stderr or (diagnostic["side"], diagnostic["code"]) != ("right", "encoding"):
            raise ValueError("unexpected CLI policy diagnostics")
        return [], ["after encoding"]
    if name == "bad-query":
        if proc.stdout or not proc.stderr:
            raise ValueError("expected a CLI query error")
        return [], ["invalid query"]
    if proc.stderr:
        raise ValueError(proc.stderr)
    r = json.loads(proc.stdout)
    cells = r["cells"]
    complete = all(c["reason"] is None for c in cells)
    verdict = r["verdict"]
    if verdict == "DIFFERENT":
        verdict += f'[{r["firstDifference"]}]'
    status = f'{verdict} steps={r["budget"]["stepsUsed"]} complete={str(complete).lower()}'
    for i, cell in enumerate(cells):
        if cell["reason"] is not None:
            continue
        if (cell["left"]["outcome"]["verdict"] == "ACCEPT" and
                cell["right"]["outcome"]["verdict"] != "ACCEPT"):
            packet = cell["left"]["packet"]
            return [status, f'BLOCK cell={i} src={packet["sourceIp"]} dport={packet["destinationPort"]}'], []
    return [status, "PASS" if complete else "REVIEW"], []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("native", "wasm"), default="wasm")
    args = parser.parse_args()
    cli = build(SimpleNamespace(target=args.target, release=True))
    with tempfile.TemporaryDirectory(prefix="fw-range-review-") as tmp:
        work = Path(tmp).resolve()
        review = reviewer(work, args.target)
        names = ["before.v4", "after.v4", "query.json"]
        for name, left, right, query, cli_code, gate in cases():
            for filename, data in zip(names, (left, right, query), strict=True):
                (work / filename).write_bytes(data)
            for mode in ("global", "local"):
                def run(command):
                    return subprocess.run(command, cwd=work, capture_output=True, timeout=60)

                ref = run([*cli, "compare-range", *names, "--partition", mode])
                actual = run([*review, *names, mode])
                lines = (actual.stdout.decode().splitlines(), actual.stderr.decode().splitlines())
                if (ref.returncode, actual.returncode) != (cli_code, gate) or lines != expected(name, ref):
                    raise ValueError(f"{name} {mode}: CLI {ref.returncode}, reviewer {actual.returncode}, {lines}")
            print(f"{name}: CLI {cli_code}, reviewer {gate} (global/local)")
    print(f"PASS {args.target} independent source consumer")


if __name__ == "__main__":
    main()
