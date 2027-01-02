"""Build matched CLIs from one source snapshot. Never edit the checkout."""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))
from m212.stage import sources
from m164.run import fingerprint


def project(files):
    """Only the duplicate CLI's explicit local option selects the new sweep."""
    candidate = dict(files)
    entry = "cmd/main/main.mbt"
    hook = b"Local => query.compare_local_bytes("
    extension = "internal/verify/fragments.mbt"
    if extension in files or files[entry].count(hook) != 1:
        raise ValueError("expected the original local dispatch and no fragments overlay")
    candidate[entry] = files[entry].replace(hook, b"Local => query.compare_fragment_bytes(")
    candidate[extension] = (HERE / "fragments.mbt").read_bytes().replace(b"\r\n", b"\n")
    return candidate


def prepare(folder, files):
    folder.mkdir(parents=True)
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data)


def build(folder, target):
    raw = subprocess.check_output(
        ["moon", "build", "cmd/main", "--target", target, "--release",
         "--deny-warn", "--output-json"], cwd=folder, encoding="utf-8")
    path, = [folder / row["path"] for row in map(json.loads, raw.splitlines())
             if row.get("$message_type") == "artifact" and row["package"].endswith("/cmd/main")]
    path = path.resolve(strict=True)
    if not path.is_relative_to(folder.resolve()):
        raise ValueError(f"build outside isolated folder: {path}")
    return ["moonrun", str(path), "--"] if target == "wasm" else [str(path)]


def pair(output, targets):
    output.mkdir(parents=True)
    original = sources(ROOT)
    programs = {}
    for variant, files in [("baseline", original), ("candidate", project(original))]:
        folder = output / variant
        prepare(folder, files)
        programs[variant] = {t: build(folder, t) for t in targets}
        if fingerprint(sources(folder)) != fingerprint(files):
            raise ValueError(f"{variant} source drift during build")
    return programs
