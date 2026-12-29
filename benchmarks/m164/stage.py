"""Make an isolated CLI with the current local partitioner as its default."""

import argparse
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ENTRY = Path("cmd/main/args.mbt")
DEFAULT = b'const DefaultRangePartition : String = "global"'


def stage(destination):
    # Copy only CLI sources and the offline checks. Works from a source archive
    # as well as a checkout, including local files not yet committed to Git.
    source = (ROOT / ENTRY).read_bytes()
    if source.count(DEFAULT) != 1:
        raise ValueError(f"expected exactly one partition default in {ENTRY}")
    files = [Path(name) for name in ("moon.mod", "README.md", "LICENSE")]
    for folder in (ROOT, ROOT / "cmd/main", *(ROOT / "internal").iterdir()):
        if (folder / "moon.pkg").is_file():
            files.append((folder / "moon.pkg").relative_to(ROOT))
            files.extend(p.relative_to(ROOT) for p in folder.glob("*.mbt"))
    files.extend(p.relative_to(ROOT) for p in (ROOT / "examples").rglob("*") if p.is_file())
    files.extend(p.relative_to(ROOT) for p in (ROOT / "scripts").glob("*.py"))
    files.extend(p.relative_to(ROOT) for p in (ROOT / "benchmarks/m164").glob("*.py"))
    files.extend(p.relative_to(ROOT) for p in (ROOT / "benchmarks/m164").glob("*.json"))

    destination.mkdir(parents=True)
    for path in files:
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, target)
    (destination / ENTRY).write_bytes(source.replace(DEFAULT, DEFAULT.replace(b'"global"', b'"local"')))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory (must not exist)")
    args = parser.parse_args()
    stage(args.destination)
    print(f"Local-default CLI source tree: {args.destination.resolve()}")
