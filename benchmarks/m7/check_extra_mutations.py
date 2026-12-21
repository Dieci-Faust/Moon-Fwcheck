"""Run extra targeted mutation groups (trace, topology, match, report) in an isolated copy."""

import argparse
import json
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from check_mutations import classify, snapshot, test
from preflight import HERE, ROOT

GROUPS = ("trace", "topology", "match", "report")


def load_mutations(folder, groups):
    seen = set()
    variants = set()
    for group in groups:
        cases = json.loads((HERE / f"mutations_{group}.json").read_text(encoding="utf-8"))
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
                raise SystemExit(
                    f"{name}: expected one unique change in {source} (found {clean.count(before)})"
                )
            changed = clean.replace(before, after)
            if (source, changed) in variants:
                raise SystemExit(f"{name}: duplicate change in {source}")
            variants.add((source, changed))
            yield name, path, clean, changed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", choices=GROUPS, help="run only this group (default: all)")
    args = parser.parse_args()
    counts = Counter()
    survivors = []
    errors = []
    with tempfile.TemporaryDirectory(prefix="fwcheck-extra-mut-") as tmp:
        folder = Path(tmp)
        snapshot(folder, original=False)
        cases = list(load_mutations(folder, [args.group] if args.group else GROUPS))
        state, total, detail = test(folder)
        if state != "pass":
            raise SystemExit(f"Clean baseline failed: {state} {detail}")
        print(f"Baseline: {total} root Wasm tests passed across {len(cases)} mutations")
        for name, path, clean, changed in cases:
            path.write_text(changed, encoding="utf-8")
            try:
                state, count, detail = test(folder, total)
            except subprocess.TimeoutExpired:
                state, detail = "error", "timeout"
            finally:
                path.write_text(clean, encoding="utf-8")
            counts[state] += 1
            if state == "killed":
                print(f"killed {name} {detail}")
            elif state == "pass":
                survivors.append(name)
                print(f"SURVIVED {name}")
            else:
                errors.append((name, detail))
                print(f"ERROR {name} {detail}")
    print(f"Summary: {counts['killed']} killed, {counts['pass']} survived, {counts['error']} errors")
    if survivors or errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
