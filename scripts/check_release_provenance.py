"""Verify release artifact provenance from build.json and SHA256SUMS."""

import argparse
import hashlib
import json
import re
from pathlib import Path


ARTIFACTS = ("index.html", "main.wasm", "build.json")
EXPECTED_FILES = frozenset((*ARTIFACTS, "SHA256SUMS"))
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SUM_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9_.-]+)$")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_release_dir(folder, *, expected_commit=None, expected_version=None):
    folder = Path(folder)
    if not folder.is_dir():
        raise ValueError(f"release folder does not exist: {folder}")
    present = {p.name for p in folder.iterdir() if p.is_file()}
    if present != EXPECTED_FILES:
        missing = sorted(EXPECTED_FILES - present)
        extra = sorted(present - EXPECTED_FILES)
        raise ValueError(f"release files mismatch: missing={missing}, extra={extra}")
    try:
        meta = json.loads((folder / "build.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"invalid build.json: {exc}") from None
    if not isinstance(meta, dict):
        raise ValueError("build.json must be a JSON object")
    version, commit, toolchain = meta.get("version"), meta.get("commit"), meta.get("toolchain")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid build.json version: {version!r}")
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise ValueError(f"invalid build.json commit: {commit!r}")
    if not isinstance(toolchain, list) or not toolchain or not all(
        isinstance(item, str) and item for item in toolchain
    ):
        raise ValueError("invalid build.json toolchain")
    if expected_commit is not None and commit != expected_commit.lower():
        raise ValueError(f"release commit {commit} does not match expected {expected_commit}")
    if expected_version is not None and version != expected_version:
        raise ValueError(f"release version {version} does not match expected {expected_version}")
    try:
        lines = (folder / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"invalid SHA256SUMS: {exc}") from None
    sums = {}
    for line in lines:
        match = SUM_RE.fullmatch(line)
        if not match:
            raise ValueError(f"malformed SHA256SUMS line: {line!r}")
        digest, name = match.groups()
        if name not in ARTIFACTS:
            raise ValueError(f"unexpected artifact in SHA256SUMS: {name}")
        if name in sums:
            raise ValueError(f"duplicate artifact in SHA256SUMS: {name}")
        sums[name] = digest
    if set(sums) != set(ARTIFACTS):
        missing = sorted(set(ARTIFACTS) - set(sums))
        raise ValueError(f"SHA256SUMS is missing artifacts: {missing}")
    for name in ARTIFACTS:
        actual = sha256(folder / name)
        if actual != sums[name]:
            raise ValueError(f"digest mismatch for {name}: expected {sums[name]}, got {actual}")
    return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "folder",
        help="release directory containing index.html, main.wasm, build.json and SHA256SUMS",
    )
    parser.add_argument("--commit", help="required full 40-character source commit in build.json")
    parser.add_argument("--version", help="required x.y.z version in build.json")
    args = parser.parse_args()
    if args.commit is not None and not COMMIT_RE.fullmatch(args.commit.lower()):
        parser.error("--commit must be a full 40-character hexadecimal SHA")
    try:
        meta = verify_release_dir(
            args.folder, expected_commit=args.commit, expected_version=args.version
        )
    except ValueError as exc:
        raise SystemExit(f"FAIL release provenance: {exc}") from None
    print(
        f"PASS release provenance: version={meta['version']} "
        f"commit={meta['commit']} files={len(ARTIFACTS)}"
    )


if __name__ == "__main__":
    main()
