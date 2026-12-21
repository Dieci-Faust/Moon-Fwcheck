"""Run M7 degradation benchmarks (JS library + Wasm CLI wall-clock) for d73a0ac vs checkout."""

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from check_equivalence import export_baseline
from preflight import BASELINE, HERE, OUTPUT, ROOT, build_probe, export_source

EXTRA_PROBE = """
///|
#export_name("measureWithBudget")
pub fn bench_measure_budget(limit : Int32) -> String {
  let table = bench_tables[0]
  let (ds, b, _) = analyze_table_rules_with_budget(table, limit)
  "\\{ds.length()},\\{b.occlusion_candidate_visits},\\{b.occlusion_comparisons},\\{b.overlap_comparisons},\\{b.steps_used}"
}

///|
#export_name("measureReport")
pub fn bench_measure_report(limit : Int32) -> String {
  let table = bench_tables[0]
  let budget = if limit < 0 { default_table_step_budget(table) } else { limit }
  let (ds, _, _) = analyze_table_rules_with_budget(table, budget)
  render_report(ReportFormat::Json, diagnostics=ds)
}
"""


def run_js_suite(current: bool):
    out_dir = OUTPUT / "degradation"
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = "current" if current else "before"
    with tempfile.TemporaryDirectory(dir=out_dir) as tmp:
        source = Path(tmp)
        export_source(source, current=current)
        with (source / "probe.mbt").open("a", encoding="utf-8") as fh:
            fh.write(EXTRA_PROBE)
        build_probe(source)
        shutil.copyfile(HERE / "degradation.mjs", source / "degradation.mjs")
        cmd = ["node", str(source / "degradation.mjs")]
        if current:
            cmd.append("--current")
        subprocess.run(cmd, cwd=source, check=True)
        rows = []
        for line in (source / "degradation.jsonl").read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            digest = hashlib.sha256(row.pop("reportDigest").encode("utf-8")).hexdigest()[:16]
            row["reportSha256_16"] = digest
            rows.append(row)
        target = out_dir / f"js-{tag}.jsonl"
        target.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return rows


def generate_cli_workload(kind: str, n: int) -> bytes:
    rules = ["*filter", ":INPUT DROP [0:0]"]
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
        elif kind == "wide-sport-same-dst":
            sport = "1:32766" if i % 2 == 0 else "32769:65534"
            rules.append(f"-A INPUT -s 192.0.2.0/24 -d 198.51.100.20/32 -p tcp --sport {sport} --dport 443 -j ACCEPT")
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
    args = parser.parse_args()
    before = run_js_suite(current=False)
    current = run_js_suite(current=True)
    for b, c in zip(before, current, strict=True):
        assert b["kind"] == c["kind"] and b["n"] == c["n"] and b["budget"] == c["budget"]
        assert b["reportSha256_16"] == c["reportSha256_16"], f"Report mismatch on {b['kind']}/{b['n']}: {b} vs {c}"
        assert b["findings"] == c["findings"]
        assert b["steps"] == c["steps"]
    print("PASS JS degradation report equality across all cases (d73a0ac vs checkout)")
    if not args.skip_wasm:
        run_wasm_cli_suite()
        print("PASS Wasm CLI degradation report equality across all cases (d73a0ac vs checkout)")


if __name__ == "__main__":
    main()
