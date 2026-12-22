"""Run M7 degradation benchmarks (JS library + Wasm CLI wall-clock) for d73a0ac vs checkout."""

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from check_equivalence import BASELINES, export_baseline
from preflight import BASELINE, HERE, OUTPUT, ROOT, build_probe, export_source

REVIEW_CASES = ("dual-axis-duplicate", "dual-axis-unique", "mixed-replay")
ORIGINAL_CASES = ("mixed-dport-sport", "wide-sport-same-dst", "alternating-prefix-dst",
                  "wide-overlap-cap", "budget-replay")


def resolve_commit(ref):
    return subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"],
        cwd=ROOT, text=True,
    ).strip()


def prepare_probe(source, revision):
    export_source(source, current=revision is None, commit=revision)
    # Hash copied implementation files separately from the harness. A checkout
    # can contain uncommitted changes, so its base commit is not its identity.
    digest = hashlib.sha256()
    for path in sorted(source.rglob("*.mbt")):
        if path.name not in ("axis.mbt", "probe.mbt"):
            digest.update(path.relative_to(source).as_posix().encode() + b"\0")
            digest.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    # M6 has no adaptive fields or replay branch.
    if revision == BASELINE:
        helpers = """///|
fn bench_axes(_i : RuleCandidateIndex) -> (Bool, Bool) { (false, false) }

///|
fn bench_replayed(_b : FlowEvalBudget) -> Bool { false }
"""
    else:
        helpers = """///|
fn bench_axes(i : RuleCandidateIndex) -> (Bool, Bool) { (i.axes.source_ports, i.axes.destination_ip) }

///|
fn bench_replayed(b : FlowEvalBudget) -> Bool { !b.adaptive }
"""
    (source / "fields.mbt").write_text(helpers, encoding="utf-8")
    shutil.copyfile(HERE / "degradation_probe.mbt", source / "degradation_probe.mbt")
    build_probe(source)
    return digest.hexdigest()


def run_js_suite(review=False, current_ref=None, sizes=(1000, 5000)):
    versions = {"m6": BASELINE}
    if review:
        versions["v0.1.0"] = BASELINES["v0.1.0"]
    versions["current"] = resolve_commit(current_ref) if current_ref else None
    cases = REVIEW_CASES if review else ORIGINAL_CASES
    config = {
        "versions": [], "workloads": [],
        "moon": subprocess.check_output(["moon", "version", "--all"], text=True).splitlines()[:2],
        "warmups": 3 if review else 1,
        "rounds": 9 if review else 3,
    }
    with tempfile.TemporaryDirectory(prefix="fwcheck-js-bench-") as tmp:
        work = Path(tmp)
        for label, revision in versions.items():
            digest = prepare_probe(work / label, revision)
            metadata = {"version": label, "sha": revision, "implementationSha256": digest,
                        "adaptive": revision != BASELINE}
            if revision is None:
                metadata["checkoutBasedOn"] = resolve_commit("HEAD")
            config["versions"].append(metadata)
        for kind in cases:
            for n in ((200, 500) if kind == "wide-overlap-cap" else sizes):
                payload = generate_cli_workload(kind, n)
                name = f"{kind}-{n}.v4"
                (work / name).write_bytes(payload)
                config["workloads"].append({"kind": kind, "n": n, "file": name})
        (work / "config.json").write_text(json.dumps(config), encoding="utf-8")
        shutil.copyfile(HERE / "degradation.mjs", work / "degradation.mjs")
        subprocess.run(["node", "degradation.mjs"], cwd=work, check=True)
        rows = [json.loads(line) for line in
                (work / "degradation.jsonl").read_text(encoding="utf-8").splitlines()]
    if len(rows) != len(versions) * len(config["workloads"]):
        raise SystemExit("Missing JS benchmark measurements")
    target = OUTPUT / "degradation"
    target.mkdir(parents=True, exist_ok=True)
    for tag in (("review",) if review else ("before", "current")):
        result = [json.dumps(r) for r in rows
                  if review or r["version"] == ("m6" if tag == "before" else tag)]
        (target / f"js-{tag}.jsonl").write_text("\n".join(result) + "\n", encoding="utf-8")
    print(f"PASS JS report equality, {len(rows)} measurements in {target}")


def generate_cli_workload(kind: str, n: int) -> bytes:
    """Use the same input bytes for JS and Native. For mixed-replay n excludes 15 fixed rules."""
    rules = ["*filter", ":INPUT DROP [0:0]"]
    if kind in ("budget-replay", "mixed-replay"):
        mixed = kind == "mixed-replay"
        if mixed and (n < 128 or n % 2):
            raise ValueError("mixed-replay requires two equal chains of at least 64 rules")
        rules.extend([":OUTPUT DROP [0:0]", ":A - [0:0]"])
        if mixed:
            rules.append(":B - [0:0]")
        rules.extend([
            "-A INPUT -s 0.0.0.0/1 -j ACCEPT",
            "-A INPUT -s 192.0.2.0/24 -j A",
            "-A INPUT -p tcp --dport 443 -j DROP",
        ])
        rules.extend(["-A A -j LOG"] * 12)
        # Only OUTPUT switches axes. Replaying the whole table also rescans B.
        for i in range(n // 2 if mixed else n):
            s = 1000 + 2 * i
            verdict = "DROP" if i % 2 else "ACCEPT"
            rules.append(f"-A OUTPUT -p tcp --sport {s}:{s + 1} --dport 443 -j {verdict}")
        for i in range(n // 2 if mixed else 0):
            src = "198.18.0.0/24" if i % 2 else "192.0.2.0/24"
            dst = f"10.1.{i // 256}.{i % 256}/32"
            rules.append(f"-A B -s {src} -d {dst} -p tcp --dport 443 -j ACCEPT")
        return ("\n".join(rules) + "\nCOMMIT\n").encode("utf-8")
    for i in range(n):
        if kind == "fixed-src":
            addr = f"10.1.{i // 256}.{i % 256}/32"
            rules.append(f"-A INPUT -s 192.0.2.0/24 -d {addr} -p tcp --dport 443 -j ACCEPT")
        elif kind == "sport-mix":
            s = 1000 + 2 * i
            verdict = "DROP" if i % 2 else "ACCEPT"
            rules.append(f"-A INPUT -p tcp --sport {s}:{s + 1} --dport 443 -j {verdict}")
        elif kind == "mixed-dport-sport":
            if i % 2 == 0:
                rules.append(f"-A INPUT -p tcp --dport {10000 + i} -j ACCEPT")
            else:
                s = 1000 + 2 * i
                rules.append(f"-A INPUT -p tcp --sport {s}:{s + 1} --dport 443 -j ACCEPT")
        elif kind == "alternating-prefix-dst":
            src = "198.18.0.0/24" if i % 2 else "192.0.2.0/24"
            dst = f"10.1.{i // 256}.{i % 256}/32"
            rules.append(f"-A INPUT -s {src} -d {dst} -p tcp --dport 443 -j ACCEPT")
        elif kind == "wide-overlap-cap":
            verdict = "DROP" if i % 2 else "ACCEPT"
            rules.append(f"-A INPUT -s 192.0.2.0/24 -p tcp --sport {1000+i}:{3000+i} --dport 443 -j {verdict}")
        elif kind == "wide-sport-same-dst":
            sport = "1:32766" if i % 2 == 0 else "32769:65534"
            rules.append(f"-A INPUT -s 192.0.2.0/24 -d 198.51.100.20/32 -p tcp --sport {sport} --dport 443 -j ACCEPT")
        elif kind in ("dual-axis-duplicate", "dual-axis-unique"):
            j = i % 2 if kind == "dual-axis-duplicate" else i
            dst = f"10.1.{j // 256}.{j % 256}/32"
            sport = "32769:65534" if i % 2 else "1:32766"
            rules.append(f"-A INPUT -s 192.0.2.0/24 -d {dst} -p tcp --sport {sport} --dport 443 -j ACCEPT")
        else:
            raise ValueError(kind)
    rules.append("COMMIT")
    return ("\n".join(rules) + "\n").encode("utf-8")


def build_wasm_cli(source: Path, current: bool) -> Path:
    if current:
        folder = ROOT
    else:
        export_baseline(source, BASELINE)
        folder = source
    result = subprocess.run(
        ["moon", "build", "cmd/main", "--target", "wasm", "--release", "--output-json"],
        cwd=folder, stdout=subprocess.PIPE, encoding="utf-8",
    )
    if result.returncode:
        raise SystemExit(result.stdout or "Wasm CLI build failed")
    artifact, = [
        folder / item["path"] for item in map(json.loads, result.stdout.splitlines())
        if item.get("$message_type") == "artifact" and item["package"].endswith("/cmd/main")
    ]
    return artifact


def run_wasm_cli_suite():
    out_dir = OUTPUT / "degradation"
    out_dir.mkdir(parents=True, exist_ok=True)
    workloads = [
        ("fixed-src", 5000),
        ("sport-mix", 5000),
        ("mixed-dport-sport", 5000),
        ("wide-sport-same-dst", 5000),
    ]
    results = []
    with tempfile.TemporaryDirectory(prefix="fwcheck-wasm-bench-") as tmp:
        before_wasm = build_wasm_cli(Path(tmp), current=False)
        after_wasm = build_wasm_cli(Path(tmp), current=True)
        for kind, n in workloads:
            payload = generate_cli_workload(kind, n)
            digests = {}
            for tag, wasm in [("before", before_wasm), ("current", after_wasm)]:
                cmd = ["moonrun", str(wasm), "--", "analyze", "-", "--format", "json"]
                # Warm up once
                warm = subprocess.run(cmd, input=payload, capture_output=True, check=True)
                digests[tag] = hashlib.sha256(warm.stdout).hexdigest()[:16]
                times = []
                for _ in range(3):
                    t0 = time.perf_counter()
                    proc = subprocess.run(cmd, input=payload, capture_output=True, check=True)
                    times.append(round((time.perf_counter() - t0) * 1000, 1))
                    assert hashlib.sha256(proc.stdout).hexdigest()[:16] == digests[tag]
                    assert proc.stderr == b""
                median = sorted(times)[1]
                row = {"backend": "wasm-cli-wall", "version": tag, "kind": kind, "n": n, "medianMs": median, "timesMs": times, "stdoutSha256_16": digests[tag]}
                print("wasm-cli", tag, kind, n, median, "ms", digests[tag])
                results.append(row)
            assert digests["before"] == digests["current"], f"Wasm CLI mismatch on {kind}/{n}"
    target = out_dir / "wasm-cli.jsonl"
    target.write_text("\n".join(json.dumps(r) for r in results) + "\n", encoding="utf-8")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-wasm", action="store_true")
    parser.add_argument("--review", action="store_true",
                        help="interleave M6, v0.1.0 and checkout measurements")
    parser.add_argument("--current-ref", help="Git commit to measure as the third review version")
    args = parser.parse_args()
    if args.current_ref and not args.review:
        parser.error("--current-ref requires --review")
    run_js_suite(args.review, args.current_ref)
    if not args.review and not args.skip_wasm:
        run_wasm_cli_suite()
        print("PASS Wasm CLI degradation report equality across all cases (d73a0ac vs checkout)")


if __name__ == "__main__":
    main()
