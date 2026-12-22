"""Benchmark either the pinned M6 baseline or the current library in isolation."""
import argparse
import io
import json
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUTPUT = ROOT / "_build" / "m7-run"
BASELINE = "d73a0acc2625b15c606409efc77947e7b31ac8d5"


def prepare_library(source, commit=None):
    """Copy the root library into an isolated JS project for a private probe."""
    required = {
        "moon.mod", "moon.pkg", "README.md",
        "internal/terminal/moon.pkg", "internal/terminal/control.mbt",
    }
    if commit is None:
        for path in ROOT.glob("*.mbt"):
            if not path.name.endswith("test.mbt"):
                required.add(path.name)
        for name in required:
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, source / name)
    else:
        archive = subprocess.check_output(
            ["git", "archive", "--format=tar", commit], cwd=ROOT
        )
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for item in tar:
                name = item.name
                library = "/" not in name and name.endswith(".mbt") and not name.endswith("test.mbt")
                if item.isfile() and (name in required or library):
                    target = source / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(tar.extractfile(item).read())

    with (source / "moon.pkg").open("a", encoding="utf8") as package:
        package.write('\npkgtype(kind: "foreign_library")\n')
        package.write('options(link: { "js": { "format": "esm" } })\n')


def export_source(source, current=False, *, commit=BASELINE):
    prepare_library(source, None if current else commit)
    adaptive = current or commit != BASELINE
    if adaptive:
        build_index = "new_rule_candidate_index(axes=new_flow_eval_budget(0).candidate_axes(chain.rules))"
    else:
        build_index = "new_rule_candidate_index()"
    shutil.copyfile(HERE / "probe.mbt", source / "probe.mbt")
    # Rebuild the index with the actual axes for this version, outside the timer.
    parameter = "chain" if adaptive else "_chain"
    (source / "axis.mbt").write_text(
        f"///|\nfn bench_index({parameter} : Chain) -> RuleCandidateIndex {{ {build_index} }}\n",
        encoding="utf-8",
    )


def build_probe(source):
    result = subprocess.run(
        ["moon", "build", "--target", "js", "--release", "--output-json"],
        cwd=source, stdout=subprocess.PIPE, encoding="utf-8",
    )
    if result.returncode:
        raise SystemExit(result.stdout or "JS probe build failed")
    artifact, = [
        Path(item["path"]) for item in map(json.loads, result.stdout.splitlines())
        if item.get("$message_type") == "artifact" and item["package"].endswith("/moon_fwcheck")
    ]
    shutil.copyfile(source / artifact, source / "probe.mjs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current", action="store_true", help="measure the current working tree")
    subset = parser.add_mutually_exclusive_group()
    subset.add_argument("--build-only", action="store_true", help="compile the JS probe without timing it")
    subset.add_argument("--trace-only", action="store_true", help="only measure packet traversal")
    subset.add_argument("--memory-only", action="store_true", help="sample peak RSS in fresh processes")
    args = parser.parse_args()
    suites = ["trace"] if args.trace_only else ["benchmark", "parse", "trace"]
    if args.memory_only:
        suites = ["memory"]
    output = OUTPUT / "current" if args.current else OUTPUT
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        source = Path(temp)
        export_source(source, args.current)
        build_probe(source)
        if args.build_only:
            print(f"PASS JS probe build ({'checkout' if args.current else BASELINE[:7]})")
            return
        for suite in suites:
            script = "benchmark.mjs" if suite == "memory" else suite + ".mjs"
            shutil.copyfile(HERE / script, source / script)
            cmd = ["node", str(source / script)]
            if suite == "memory":
                cmd.append("--memory")
            if args.current:
                cmd.append("--current")
            subprocess.run(cmd, cwd=source, check=True)
        for suite in suites:
            data = ("results" if suite == "benchmark" else suite) + ".jsonl"
            shutil.copyfile(source / data, output / data)
    print(f"Wrote measurements to {output}")


if __name__ == "__main__":
    main()
