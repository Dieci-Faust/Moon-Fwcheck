"""M21.5 release builds against the pinned round 7 CLI, with balanced A/B slots."""

import argparse
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from m214 import run as paired

R7 = paired.GitBaseline(
    "M21.5",
    "7502020a718ad2aa67239d0321726203fa510e0e",
    "494611ed980c059e8d1c192c8851b5a9b65e3241864c21e1ec42636120ebfdc6",
    warmups=1, rounds=8,
)


def aggregate(groups):
    """Give each case/grid equal weight. Use full-precision pairs before CSV rounding."""
    buckets = defaultdict(list)
    for (name, target, _), sides in groups.items():
        size = "short" if name.startswith("edge-") else "large"
        buckets[f"{target}-{size}"].append(sides)
    result = {}
    for key, cells in sorted(buckets.items()):
        result[key] = {}
        for field, label in (("ns", "time"), ("peakBytes", "peak")):
            medians = []
            higher = 0
            for cell in cells:
                pairs = [b[field] / a[field] for a, b in zip(cell["baseline"], cell["candidate"], strict=True)]
                medians.append(median(pairs))
                higher += sum(p > 1 for p in pairs)
            result[key][label] = dict(ratio=median(medians), higher=sum(m > 1 for m in medians),
                                      total=len(medians), higherPairs=higher)
    return result


def main(argv=None, *, pinned=R7, description=__doc__):
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    actions = parser.add_subparsers(required=True, dest="action")
    prep = actions.add_parser("prepare", help="build a fresh Native/Wasm pair for each source tree")
    if isinstance(pinned, paired.LocalBaseline):
        prep.add_argument("--baseline", type=Path, required=True, help="root of the pinned local source tree")
    else:
        prep.set_defaults(baseline=pinned)
    prep.add_argument("--candidate", type=Path, required=True, help="root of the production candidate tree")
    measure = actions.add_parser("measure", help="one warmup and eight measured rounds per cell")
    measure.add_argument("--smoke", action="store_true", help="only three short cases, no performance claim")
    review = actions.add_parser("review", help="recheck the archive without launching any CLI")
    for action in (prep, measure, review):
        action.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    root = args.directory.resolve()
    if args.action == "prepare":
        info = paired.prepare(root, args, pinned=pinned)
        for side, build in info["builds"].items():
            print(side, build["sourceSHA256"], build["executables"])
        if info["builds"]["candidate"]["sourceSHA256"] == pinned.sha256:
            print("Identical sources. Only measure --smoke is allowed.")
        return
    if args.action == "measure":
        warmups, rounds = (0, 2) if args.smoke else (pinned.warmups, pinned.rounds)
        paired.capture(root, args.smoke, warmups, rounds, balanced=not args.smoke, pinned=pinned)
    summary = paired.finish(root, args.action == "review", pinned=pinned, aggregate=aggregate)
    for key, data in summary.get("groupMedians", {}).items():
        print(key, data)


if __name__ == "__main__":
    main()
