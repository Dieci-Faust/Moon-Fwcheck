"""Reproduce the M7 baseline without writing into the working source tree."""
import io
import json
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUTPUT = ROOT / "_build" / "m7-run"
BASELINE = "d73a0acc2625b15c606409efc77947e7b31ac8d5"


def export_source(source):
    archive = subprocess.check_output(
        ["git", "archive", "--format=tar", BASELINE], cwd=ROOT
    )
    required = {
        "moon.mod", "moon.pkg", "README.md",
        "internal/terminal/moon.pkg", "internal/terminal/control.mbt",
    }
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for item in tar:
            name = item.name
            library = "/" not in name and name.endswith(".mbt") and not name.endswith("test.mbt")
            if item.isfile() and (name in required or library):
                target = source / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tar.extractfile(item).read())

    with (source / "moon.pkg").open("a", encoding="utf8") as package:
        package.write('\npkgtype(kind: "foreign_library")\n')
        package.write('options(link: { "js": { "format": "esm" } })\n')
    shutil.copyfile(HERE / "probe.mbt", source / "probe.mbt")


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUTPUT) as temp:
        source = Path(temp)
        export_source(source)
        log = subprocess.check_output(
            ["moon", "build", "--target", "js", "--release", "--output-json"], cwd=source
        )
        artifact, = [
            Path(item["path"]) for item in map(json.loads, log.splitlines())
            if item.get("$message_type") == "artifact" and item["package"].endswith("/moon_fwcheck")
        ]
        shutil.copyfile(source / artifact, source / "probe.mjs")
        for script in ["benchmark.mjs", "parse.mjs"]:
            shutil.copyfile(HERE / script, source / script)
            subprocess.run(["node", str(source / script)], cwd=source, check=True)
        for data in ["results.jsonl", "parse.jsonl"]:
            shutil.copyfile(source / data, OUTPUT / data)
    print(f"Wrote measurements to {OUTPUT}")


if __name__ == "__main__":
    main()
