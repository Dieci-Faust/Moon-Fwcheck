"""Recreate the round 8 CLI in a new directory from round 9 or v0.4.0."""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from m212 import stage
from m216.focus import R8

R9_SHA256 = "b7c5e79f3fcde8dd3d338835b2dc386c3bd0e464fab417f28fe2a87c6be4e058"
V040_SHA256 = "b98f8198c2f882856091267ee7c106240d2f4ceba1711cde568de891b7375d09"


def reconstruct(current, edits):
    result = current.copy()
    fingerprint = stage.fingerprint(result)
    if fingerprint == V040_SHA256:
        # Undo only this release's version bump before applying the round 9 edits.
        for name, anchor in (("moon.mod", b'version = "0.4.0"'),
                             ("moon_fwcheck.mbt", b'"moon-fwcheck 0.4.0"')):
            result[name] = result[name].replace(anchor, anchor.replace(b"0.4.0", b"0.3.9"), 1)
        fingerprint = stage.fingerprint(result)
    if len(result) != R8.file_count or fingerprint != R9_SHA256:
        raise ValueError("expected the final M21.6 CLI sources or v0.4.0")
    for name, replacements in edits.items():
        # Half-open line intervals in the LF-normalized round 9 file.
        # Applying from the bottom keeps the original offsets valid.
        lines = result[name].decode("utf-8").splitlines(keepends=True)
        limit = len(lines)
        for start, end, old in reversed(replacements):
            if not 0 <= start <= end <= limit:
                raise ValueError(f"bad replacement in {name}")
            lines[start:end] = [old]
            limit = start
        result[name] = "".join(lines).encode()
    if stage.fingerprint(result) != R8.sha256:
        raise ValueError("reconstructed sources do not match the round 8 baseline")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    files = reconstruct(stage.sources(HERE.parents[1]), json.loads((HERE / "r8.json").read_bytes()))
    args.directory.mkdir(parents=True)
    for name, data in files.items():
        path = args.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
    if stage.sources(args.directory) != files:
        raise ValueError("written round 8 sources changed")
    print(f"PASS {len(files)} round 8 CLI files {R8.sha256}")


if __name__ == "__main__":
    main()
