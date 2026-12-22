"""Run targeted M6.5 mutations against the root Wasm tests in an isolated copy."""

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from check_equivalence import BASELINES, export_baseline
from preflight import HERE, ROOT


BEFORE_REVIEW = "2109fbe698275a9513cee9ee35e397a96354deee"
REVIEW_CASES = "3809f26a59cdef1acd43748ce4a3d4cc480c7387"
GROUPS = ("parser", "index", "budget", "flow")


def release_control(folder):
    """Run the same new tests on v0.1.0, adapting only private field names."""
    export_baseline(folder, BASELINES["v0.1.0"])
    for group in GROUPS:
        suffix = "test" if group == "parser" else "wbtest"
        source = ROOT / f"{group}_mutation_{suffix}.mbt"
        tests = source.read_text(encoding="utf-8")
        if group == "flow":
            for new, old in [
                ("exact.boxes", "acc_def"), ("possible.boxes", "acc_may"),
                ("possible.span", "acc_may_span"), ("exact.span", "acc_iface_span"),
                ("exact.reasons", "acc_iface_reasons"), ("unknown", "acc_unk"),
                ("overflow_explicit", "overflow_may_accept_explicit"),
                ("overflow_unknown", "overflow_may_accept_unk"),
            ]:
                tests = tests.replace(".accepted." + new, "." + old)
        (folder / source.name).write_text(tests, encoding="utf-8")
    subprocess.run(["moon", "test", ".", "--target", "wasm", "--deny-warn"],
                   cwd=folder, check=True, timeout=90)


def snapshot(folder, original):
    if original:
        export_baseline(folder, BEFORE_REVIEW)
        return
    for source in (ROOT / "moon.mod", ROOT / "moon.pkg", ROOT / "README.md", *ROOT.glob("*.mbt")):
        shutil.copyfile(source, folder / source.name)
    shutil.copytree(ROOT / "internal" / "terminal", folder / "internal" / "terminal")


def load_cases(group, original):
    path = HERE / f"mutations_{group}.json"
    if not original:
        return json.loads(path.read_text(encoding="utf-8"))
    # The current snippets follow the implementation. Replay the original
    # experiment with both the source and its exact replacement list pinned.
    ref = f"{REVIEW_CASES}:{path.relative_to(ROOT).as_posix()}"
    try:
        return json.loads(subprocess.check_output(
            ["git", "show", ref], cwd=ROOT, timeout=30,
        ))
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Cannot read historical mutation list {ref}: {exc}") from None


def mutations(folder, groups, original=False):
    seen = set()
    variants = set()
    for group in groups:
        cases = load_cases(group, original)
        if not cases:
            raise SystemExit(f"Empty mutation group: {group}")
        for case in cases:
            name = case["id"]
            source = case["file"]
            before, after = case["before"], case["after"]
            if name in seen or not name.startswith(group + "-"):
                raise SystemExit(f"Invalid or duplicate mutation id: {name}")
            seen.add(name)
            if not re.fullmatch(r"[a-z0-9_]+\.mbt", source) or source.endswith("test.mbt"):
                raise SystemExit(f"{name}: expected a root implementation file")
            path = folder / source
            clean = path.read_text(encoding="utf-8")
            if before == after or clean.count(before) != 1:
                raise SystemExit(f"{name}: expected one unique change in {source}")
            changed = clean.replace(before, after)
            if (source, changed) in variants:
                raise SystemExit(f"{name}: duplicate change in {source}")
            variants.add((source, changed))
            yield name, path, clean, changed


def classify(code, output, total):
    lines = output.splitlines()
    summaries = [line for line in lines if line.startswith("Total tests:")]
    if len(summaries) == 1 and (summary := re.fullmatch(
        r"Total tests: (\d+), passed: (\d+), failed: (\d+)\.", summaries[0]
    )):
        count, passed, failed = map(int, summary.groups())
        if count > 0 and count == passed + failed and total in (None, count):
            if code == 0 and not failed:
                return "pass", count, ""
            if code > 0 and failed:
                for line in lines:
                    if re.match(r"^\[[^]]+\] test \S+\.mbt:\d+ .* failed:", line):
                        return "killed", count, line[:200]
    # An invalid mutant, compiler failure or missing test is not a successful kill.
    return "error", 0, output[:900]


def test(folder, total=None):
    proc = subprocess.run(
        ["moon", "test", ".", "--target", "wasm"], cwd=folder,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90,
    )
    return classify(proc.returncode, proc.stdout.decode("utf-8", errors="replace"), total)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", choices=GROUPS, help="run only this group (default: all)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--original", action="store_true", help="use sources and tests at 2109fbe with cases at 3809f26")
    mode.add_argument("--release-control", action="store_true", help="run new tests on v0.1.0 without mutations")
    args = parser.parse_args()
    if args.release_control and args.group:
        parser.error("--release-control runs all groups")
    counts = Counter()
    with tempfile.TemporaryDirectory(prefix="fwcheck-mutations-") as tmp:
        folder = Path(tmp)
        if args.release_control:
            return release_control(folder)
        snapshot(folder, args.original)
        cases = list(mutations(folder, [args.group] if args.group else GROUPS, args.original))
        state, total, detail = test(folder)
        if state != "pass":
            raise SystemExit(f"Unmodified tests failed: {detail}")
        print(f"Baseline {'2109fbe' if args.original else 'checkout'}: {total} passed", flush=True)
        for name, path, clean, changed in cases:
            try:
                path.write_text(changed, encoding="utf-8")
                state, _, detail = test(folder, total)
            except subprocess.TimeoutExpired:
                raise SystemExit(f"error {name}: timed out, abandoning this copy") from None
            finally:
                path.write_text(clean, encoding="utf-8")
            result = "survived" if state == "pass" else state
            counts[result] += 1
            print(f"{result} {name} {detail}".rstrip(), flush=True)
        if test(folder, total)[0] != "pass":
            raise SystemExit("Restored tests failed")
    print(f"{counts.total()} mutations: {counts['killed']} killed, "
          f"{counts['survived']} survived, {counts['error']} errors")
    if counts["survived"] or counts["error"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
