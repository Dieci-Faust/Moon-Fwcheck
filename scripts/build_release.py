"""Build and smoke-test a local release from a committed revision without publishing it."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from check_m8b import invalid_constant, unique_object
from check_m8b_ranges import expect
from check_release_provenance import verify_release_dir


ROOT = Path(__file__).resolve().parents[1]
V010_COMMIT = "a91052c93dd3eb0881a28e608c5b683d1f0d1899"
UFW = ("examples/compare/ufw-before.v4", "examples/compare/ufw-after.v4", "examples/compare/ufw-related.json")


def output(*command, cwd=ROOT):
    return subprocess.check_output(command, cwd=cwd, timeout=180)


def configure_legacy_warnings(source, commit):
    # RC3 added a warning for three opaque structs in the original v0.1.0.
    # Both archived builds use --deny-warn. Older compilers reject the name.
    if commit != V010_COMMIT:
        return None
    warning = "pub_struct_all_private"
    if warning.encode() not in output("moonc", "build-package", "-warn-help", cwd=source).split():
        return None
    with (source / "moon.pkg").open("a", encoding="utf8", newline="\n") as package:
        package.write(f'\nwarnings = "-{warning}"\n')
    return f"-{warning}"


def check_m19(wasm, source, version):
    # Development builds after v0.3.7 still reported 0.3.7. A partial fixture
    # set must fail, and newer releases must not silently lose the whole check.
    if (version < (0, 3, 8) and not (source / "docs/m19.md").exists()
            and not any((source / path).exists() for path in UFW)):
        return False
    for path in (*UFW, "scripts/check_m12.py"):
        if not (source / path).is_file():
            raise SystemExit(f"Missing M19 release input in source archive: {path}")

    # Import in a fresh interpreter so cli_runner.ROOT and the default paths
    # bind to the archive. check_m12.main() would build a different executable.
    subprocess.run([sys.executable, "-I", "-c",
                    "import sys\n"
                    "sys.path.insert(0, 'scripts')\n"
                    "from check_m12 import check_ctstate\n"
                    "check_ctstate([['moonrun', sys.argv[1], '--']])",
                    wasm.resolve()], cwd=source, check=True, timeout=180)
    return True


def decode_smoke_report(data, reference=None):
    # A duplicate field can hide an earlier value. Python equality also treats
    # True, 1 and 1.0 as identical, even for line numbers in replay evidence.
    value = json.loads(data.decode("utf8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    if reference is not None:
        expect(value, reference)
    return value


def smoke_test(wasm, source, version):
    # Keep the example paths relative so we can verify the SARIF source URI.
    def report(*args, expected=0, reference=None):
        result = subprocess.run(["moonrun", wasm, "--", *args], cwd=source,
                                capture_output=True, timeout=120)
        if result.returncode != expected or result.stderr:
            raise SystemExit(f"Release CLI {args[:2]} expected exit {expected}, "
                             f"got {result.returncode}: {result.stderr[:300]!r}")
        return decode_smoke_report(result.stdout, reference)

    original = "examples/ai-order.v4"
    trace_report = report("trace", original, "--src", "203.0.113.9", "--dst", "198.51.100.20",
                          "--proto", "tcp", "--sport", "42000", "--dport", "6379", "--format", "json")
    trace, = trace_report["traces"]
    if (trace_report["parseDiagnostics"] or trace["outcome"].get("verdict") != "ACCEPT"
            or trace["stopSpan"]["line"] != 6):
        raise SystemExit("Unexpected result for the Redis example")
    sarif = report("analyze", original, "--format", "sarif", "--fail-on", "warning", expected=1)
    if sarif.get("version") != "2.1.0" or len(sarif.get("runs", [])) != 1:
        raise SystemExit("Unexpected SARIF report for the warning gate")
    findings = []
    for result in sarif["runs"][0]["results"]:
        location = result["locations"][0]["physicalLocation"]
        findings.append((result["ruleId"], location["artifactLocation"]["uri"], location["region"]["startLine"]))
    if sorted(findings) != [("FW001", original, 7), ("FW002", original, 8), ("FW007", original, 6)]:
        raise SystemExit(f"Unexpected SARIF locations: {findings}")

    if version == "0.1.0":  # The first release predates both batch commands.
        return "analyze/trace"
    after = "examples/compare/after.v4"
    compare = report("compare", original, after, "examples/compare/packets.json")
    if compare.get("summary") != {"verdictChanged": 2, "pathChanged": 1, "same": 1, "undecided": 0}:
        raise SystemExit("Unexpected comparison summary for the release build")
    for policy, code, violations in ((original, 4, [0, 2]), (after, 0, [])):
        verify = report("verify", policy, "examples/verify/requirements.json", expected=code)
        summary = dict(satisfied=4 - len(violations), violated=len(violations), undecided=0)
        checks = [(i, "violated" if i in violations else "satisfied") for i in range(4)]
        if (verify.get("summary") != summary
                or [(c["index"], c["status"]) for c in verify["checks"]] != checks):
            raise SystemExit(f"Unexpected verification results for {policy}")
    commands = "analyze/trace/compare/verify"
    release = tuple(map(int, version.split(".")))
    if release < (0, 3, 0):
        return commands

    ranges = report("verify", after, "examples/verify/ranges.json", "--mode", "ranges")
    if ranges.get("summary") != {"proven": 3, "violated": 0, "unknown": 0}:
        raise SystemExit("Unexpected verification results for the release ranges")
    for query, chain, line, steps in (("local", "INPUT", 8, 3), ("forward", "FORWARD", 9, 2)):
        path = report("trace-path", "examples/path/ingress.v4", f"examples/path/{query}.json")
        stop = path["stop"]
        if (path["verdict"], path["stepsUsed"], stop["stage"], stop["chain"], stop["span"]["line"]) != (
                "ACCEPT", steps, "filter", chain, line):
            raise SystemExit(f"Unexpected {query} first-packet trace")
        rewrite = path["nat"].get("rewrite")
        if query == "local":
            if rewrite is not None:
                raise SystemExit("Unexpected DNAT for local input")
        else:
            packet = path["filter"]["packet"]
            if (rewrite["span"]["line"], packet["destinationIp"], packet["destinationPort"]) != (
                    3, "198.51.100.20", 8080):
                raise SystemExit("Unexpected DNAT for forwarded input")
    commands += "/ranges/trace-path"
    if not check_m19(wasm, source, release):
        return commands

    # check_ctstate replays rules on stdin. Also exercise the documented file
    # names and default partition, preserving the same URIs on every platform.
    result = report("compare-range", *UFW, expected=4)
    report("compare-range", *UFW, "--partition", "global", expected=4, reference=result)
    left, right, _ = UFW
    if (result["leftUri"], result["rightUri"]) != (left, right):
        raise SystemExit("Unexpected UFW policy URIs")
    cell, = result["cells"]
    for side, name in (("left", left), ("right", right)):
        reference = dict(sourceUri=name, parseDiagnostics=[], diagnostics=[], traces=[cell[side]])
        report("trace", name, "--format", "json", "--family", "ipv4", "--table", "filter",
               "--chain", "INPUT", "--src", "192.0.2.10", "--dst", "198.51.100.20",
               "--proto", "tcp", "--sport", "42000", "--dport", "80", "--ctstate", "RELATED",
               "--max-steps", "10000", reference=reference)
    return commands + "/compare-range(ctstate)"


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
        warnings = configure_legacy_warnings(source, commit)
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
        tested = smoke_test(staging / "main.wasm", source, version[1])
        metadata = {
            "version": version[1], "commit": commit,
            "toolchain": [line.split(")")[0] + ")" for line in
                          output("moon", "version", "--all", cwd=source).decode().splitlines()
                          if line.startswith(("moonc ", "moon ", "moonrun ")) and ")" in line],
        }
        if warnings:
            metadata["rootPackageWarnings"] = warnings
        (staging / "build.json").write_text(json.dumps(metadata, indent=2) + "\n",
                                           encoding="utf8", newline="\n")
        names = ["index.html", "main.wasm", "build.json"]
        checksums = "".join(f"{hashlib.sha256((staging / name).read_bytes()).hexdigest()}  {name}\n"
                            for name in names)
        (staging / "SHA256SUMS").write_text(checksums, encoding="ascii", newline="\n")
        verify_release_dir(staging, expected_commit=commit, expected_version=version[1])
        # Several revisions can share a version. Reserve the tag directory for
        # explicit tag builds and keep development artifacts separate by SHA.
        destination = build / (tag if args.revision == tag else commit)
        if destination.exists():
            if (sorted(p.name for p in destination.iterdir()) != sorted(p.name for p in staging.iterdir())
                    or any((destination / p.name).read_bytes() != p.read_bytes() for p in staging.iterdir())):
                raise SystemExit(f"Refusing to replace different release files in {destination}")
        else:
            # Moving a TemporaryDirectory child can preserve its private
            # Windows ACL. Copy so the release inherits the output folder ACL.
            shutil.copytree(staging, destination, copy_function=shutil.copyfile)
        verify_release_dir(destination, expected_commit=commit, expected_version=version[1])
        print(f"PASS {tag} {commit} {tested} + provenance\n{checksums}Output: {destination}")


if __name__ == "__main__":
    main()
