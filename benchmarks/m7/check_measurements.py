"""Verify archived M7 library counters without running benchmarks or comparing timings."""

import argparse
import hashlib
import json
import re
from pathlib import Path

from check_equivalence import BASELINES
from degradation import REVIEW_CASES, generate_cli_workload
from native import COUNTERS, cases
from preflight import HERE

ARCHIVE = HERE / "measurements" / "review"


def load(folder):
    native = json.loads((folder / "native.json").read_text(encoding="utf-8"))
    with (folder / "js-review.jsonl").open(encoding="utf-8") as lines:
        return native, [json.loads(line) for line in lines]


def index(rows, backend):
    result = {}
    for row in rows:
        key = row["kind"], row["n"], row["version"]
        if row.get("mode", "library") != "library":
            raise ValueError(f"Invalid {backend} mode: {key}")
        if key in result:
            raise ValueError(f"Duplicate {backend} measurement: {key}")
        for name in COUNTERS:
            if type(row[name]) is not int or row[name] < 0:
                raise ValueError(f"Invalid {backend} {name}: {key}")
        result[key] = row
    return result


def verify(native, js):
    versions = native["versions"]
    if {k: sha for k, sha in versions.items() if k != "current"} != BASELINES:
        raise ValueError("Unexpected Native baseline revisions")
    if not re.fullmatch(r"[0-9a-f]{40}", versions["current"]):
        raise ValueError("Invalid Native commit map")
    # CLI rows have no private counters and may share an input with library rows.
    library = index((r for r in native["results"] if r["mode"] != "cli"), "Native")
    peers = index(js, "JS")
    groups = pairs = 0
    for kind, n in cases("library"):
        digest = hashlib.sha256(generate_cli_workload(kind, n)).hexdigest()
        budget = 151 if kind == "mixed-replay" else None
        # Only the replay workload must exhaust a fixed step budget.
        # For default budgets the first revision supplies the reference.
        steps = budget
        for label, sha in versions.items():
            key = kind, n, label
            row = library.pop(key, None)
            if row is None:
                raise ValueError(f"Missing Native measurement: {key}")
            if row["inputSha256"] != digest or row["budget"] != budget:
                raise ValueError(f"Native input or budget differs: {key}")
            if steps is None:
                steps = row["steps"]
            if steps != row["steps"]:
                raise ValueError(f"Native steps differ: {key}, expected {steps}, got {row['steps']}")
            if kind in REVIEW_CASES:
                peer = peers.pop(key, None)
                if peer is None:
                    raise ValueError(f"Missing JS measurement: {key}")
                if peer["sha"] != sha or peer["inputSha256"] != digest or peer["budget"] != budget:
                    raise ValueError(f"JS commit, input or budget differs: {key}")
                for name in COUNTERS:
                    if peer[name] != row[name]:
                        raise ValueError(f"{name} differs: {key}, JS={peer[name]}, Native={row[name]}")
                pairs += 1
        groups += 1
    if library or peers:
        raise ValueError(f"Unexpected measurements: Native={list(library)}, JS={list(peers)}")
    return groups, pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", nargs="?", type=Path, default=ARCHIVE,
                        help="directory containing native.json and js-review.jsonl")
    try:
        groups, pairs = verify(*load(parser.parse_args().folder))
    except (KeyError, OSError, TypeError, ValueError) as exc:
        raise SystemExit(f"Invalid M7 archive: {exc}") from None
    print(f"PASS {groups} Native step comparisons across versions, {pairs} JS/Native counter pairs")


if __name__ == "__main__":
    main()
