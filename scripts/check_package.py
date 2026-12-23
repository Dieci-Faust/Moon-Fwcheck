"""Install the published Mooncakes module and run its README example as a consumer."""

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE = "Dieci-Faust/moon_fwcheck"


def module_version(folder):
    manifest = (folder / "moon.mod").read_text(encoding="utf-8")
    if not re.search(rf'^name\s*=\s*"{re.escape(MODULE)}"\s*$', manifest, re.MULTILINE):
        raise SystemExit(f"Expected module {MODULE} in moon.mod")
    version = re.search(r'^version\s*=\s*"([^"]+)"', manifest, re.MULTILINE)
    if not version:
        raise SystemExit("Missing version in moon.mod")
    return version[1]


def moon(folder, *args):
    try:
        result = subprocess.run(
            ["moon", *args], cwd=folder, capture_output=True, timeout=360
        )
    except FileNotFoundError:
        raise SystemExit("MoonBit CLI not found on PATH") from None
    except subprocess.TimeoutExpired:
        raise SystemExit(f"moon {args[0]} timed out") from None
    if result.returncode:
        # Avoid recording the temporary project, toolchain or home paths in logs.
        raise SystemExit(f"moon {' '.join(args)} failed (exit {result.returncode})")
    return result.stdout


def check_consumer(folder, version, no_update):
    # A workspace override could silently replace the requested registry module.
    if any((parent / "moon.work").exists() for parent in folder.parents):
        raise SystemExit("Choose a temporary directory outside any MoonBit workspace")
    (folder / "moon.mod").write_text(
        'name = "scratch/fwcheck_consumer"\nversion = "0.0.1"\n', encoding="utf-8"
    )
    flags = ["--no-update"] if no_update else []
    moon(folder, "add", *flags, f"{MODULE}@{version}")
    installed = folder / ".mooncakes" / MODULE
    if module_version(installed) != version:
        raise SystemExit(f"Resolved a different version than {MODULE}@{version}")
    check_readme(folder, installed)


def check_readme(folder, library):
    readme = (library / "README.md").read_text(encoding="utf-8")
    section = readme.partition("\n## 库调用示例\n")[2].partition("\n## ")[0]
    example = re.search(r"^```moonbit\n(.+?)^```$", section, re.MULTILINE | re.DOTALL)
    if not example:
        raise SystemExit("README has no MoonBit library example")
    (folder / "moon.pkg").write_text(
        f'import {{ "{MODULE}", }}\npkgtype(kind: "executable")\n', encoding="utf-8"
    )
    (folder / "main.mbt").write_text(
        "///|\nfn main {\nprintln(@moon_fwcheck.version())\n"
        + example[1] + "\nprintln(report)\n}\n", encoding="utf-8"
    )
    output = moon(folder, "run", ".", "--target", "wasm", "--release", "--frozen")
    banner, _, output = output.partition(b"\n")
    if banner.rstrip(b"\r") != f"moon-fwcheck {module_version(library)}".encode():
        raise SystemExit("Library version and moon.mod disagree")
    try:
        report = json.loads(output)
        run, = report["runs"]
        result, = run["results"]
        trace = result["properties"]
        actual = (
            report["version"], run["tool"]["driver"]["name"], result["ruleId"],
            trace["table"], trace["entryChain"],
            trace["packet"]["protocol"], trace["packet"]["destinationPort"],
            trace["outcome"]["kind"], trace["outcome"]["verdict"], trace["stopSpan"]["line"],
        )
    except (ValueError, KeyError, TypeError):
        raise SystemExit("Expected one SARIF run containing only the README trace") from None
    expected = ("2.1.0", "moon-fwcheck", "TRACE001", "filter", "INPUT", "tcp", 443, "ruleVerdict", "ACCEPT", 3)
    if actual != expected:
        raise SystemExit(f"Unexpected README trace: expected {expected!r}, got {actual!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", help="exact Mooncakes version (default: checkout moon.mod)")
    parser.add_argument("--no-update", action="store_true", help="skip refreshing the registry index")
    args = parser.parse_args()
    version = module_version(ROOT) if args.version is None else args.version
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
        parser.error("expected a version such as 0.2.0")
    try:
        with tempfile.TemporaryDirectory(prefix="fwcheck-consumer-") as tmp:
            check_consumer(Path(tmp).resolve(), version, args.no_update)
    except OSError as exc:
        raise SystemExit(f"Consumer project I/O failed ({exc.strerror})") from None
    print(f"PASS {MODULE}@{version} published README: Wasm SARIF 2.1.0 TRACE001 filter/INPUT ACCEPT L3")


if __name__ == "__main__":
    main()
