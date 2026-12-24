"""Build and smoke-test a local release from a committed revision without publishing it."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from zipfile import ZipFile
import sys

from check_release_provenance import verify_release_dir


ROOT = Path(__file__).resolve().parents[1]


def output(*command, cwd=ROOT):
    return subprocess.check_output(command, cwd=cwd, timeout=180)


def cli(args, cwd, expected=0):
    result = subprocess.run(
        ["moonrun", "main.wasm", "--", *args], cwd=cwd, capture_output=True, timeout=120
    )
    if result.returncode != expected:
        raise SystemExit(
            f"Release CLI {' '.join(args[:2])} expected exit {expected}, got {result.returncode}: "
            f"{result.stderr[:300]!r}"
        )
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", help="trusted local Git tag or commit")
    args = parser.parse_args()
    commit = output("git", "rev-parse", "--verify", "--end-of-options",
                    args.revision + "^{commit}").decode().strip()
    build = ROOT / "_build" / "release"
    build.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build) as temp:
        source = Path(temp) / "source"
        archive = output("git", "archive", "--format=zip", commit)
        with ZipFile(io.BytesIO(archive)) as tree:
            tree.extractall(source)
        manifest = (source / "moon.mod").read_text(encoding="utf8")
        version = re.search(r'^version\s*=\s*"(\d+\.\d+\.\d+)"', manifest, re.M)
        if not version:
            raise SystemExit("Expected a stable x.y.z version in moon.mod")
        tag = "v" + version[1]
        if args.revision.startswith("v") and args.revision != tag:
            raise SystemExit(f"Tag and moon.mod disagree (expected {tag})")

        # Only the archived sources contribute to the output. Ignore the checkout's
        # local HTML, build cache and any policies imported into a browser.
        subprocess.run([sys.executable, "scripts/build_web.py"], cwd=source, check=True)
        messages = output("moon", "build", "cmd/main", "--target", "wasm",
                          "--release", "--deny-warn", "--output-json", cwd=source)
        wasm, = [source / msg["path"] for msg in map(json.loads, messages.splitlines())
                 if msg.get("$message_type") == "artifact" and msg["package"].endswith("/cmd/main")]
        staging = Path(temp) / tag
        staging.mkdir()
        shutil.copyfile(source / "_build/web/index.html", staging / "index.html")
        shutil.copyfile(wasm, staging / "main.wasm")
        banner = output("moonrun", "main.wasm", "--", "--version", cwd=staging)
        if banner.decode("utf-8").splitlines() != [f"moon-fwcheck {version[1]}"]:
            raise SystemExit("Wasm CLI version and moon.mod disagree")
        report = json.loads(cli(
            ["trace", str(source / "examples/ai-order.v4"), "--src", "203.0.113.9",
             "--dst", "198.51.100.20", "--proto", "tcp", "--sport", "42000",
             "--dport", "6379", "--format", "json"],
            staging,
        ))
        trace, = report["traces"]
        if report["parseDiagnostics"] or trace["outcome"].get("verdict") != "ACCEPT" or trace["stopSpan"]["line"] != 6:
            raise SystemExit("Unexpected result for the Redis example")
        sarif = json.loads(cli(
            ["analyze", str(source / "examples/ai-order.v4"), "--format", "sarif", "--fail-on", "warning"],
            staging, expected=1,
        ))
        if sarif.get("version") != "2.1.0" or len(sarif.get("runs", [])) != 1:
            raise SystemExit("Unexpected SARIF report for the warning gate")
        compare = json.loads(cli(
            ["compare", str(source / "examples/ai-order.v4"), str(source / "examples/compare/after.v4"),
             str(source / "examples/compare/packets.json")],
            staging,
        ))
        if compare.get("summary") != {"verdictChanged": 2, "pathChanged": 1, "same": 1, "undecided": 0}:
            raise SystemExit("Unexpected comparison summary for the release build")
        verify = json.loads(cli(
            ["verify", str(source / "examples/compare/after.v4"), str(source / "examples/verify/requirements.json")],
            staging,
        ))
        if verify.get("summary") != {"satisfied": 4, "violated": 0, "undecided": 0}:
            raise SystemExit("Unexpected verification summary for the release build")
        metadata = {
            "version": version[1], "commit": commit,
            "toolchain": [line.split(")")[0] + ")" for line in
                          output("moon", "version", "--all", cwd=source).decode().splitlines()
                          if line.startswith(("moonc ", "moon ", "moonrun ")) and ")" in line],
        }
        (staging / "build.json").write_text(json.dumps(metadata, indent=2) + "\n",
                                           encoding="utf8", newline="\n")
        names = ["index.html", "main.wasm", "build.json"]
        checksums = "".join(f"{hashlib.sha256((staging / name).read_bytes()).hexdigest()}  {name}\n"
                            for name in names)
        (staging / "SHA256SUMS").write_text(checksums, encoding="ascii", newline="\n")
        verify_release_dir(staging, expected_commit=commit, expected_version=version[1])
        destination = build / tag
        if destination.exists():
            if (sorted(p.name for p in destination.iterdir()) != sorted(p.name for p in staging.iterdir())
                    or any((destination / p.name).read_bytes() != p.read_bytes() for p in staging.iterdir())):
                raise SystemExit(f"Refusing to replace different release files in {destination}")
            verify_release_dir(destination, expected_commit=commit, expected_version=version[1])
        else:
            # Moving a TemporaryDirectory child can preserve its private
            # Windows ACL. Copy so the release inherits the output folder ACL.
            shutil.copytree(staging, destination, copy_function=shutil.copyfile)
        print(f"PASS {tag} {commit} analyze/trace/compare/verify + provenance\n{checksums}Output: {destination}")


if __name__ == "__main__":
    main()
