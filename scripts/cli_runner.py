"""Build once and locate the offline CLI without assuming an output layout."""

import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def build(args):
    cmd = ["moon", "build", "--output-json", "--target", args.target, "cmd/main"]
    if args.release:
        cmd.append("--release")
    run = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, encoding="utf-8")
    if run.returncode:
        raise SystemExit(f"Build failed\n{run.stdout}")
    messages = (json.loads(line) for line in run.stdout.splitlines())
    paths = [
        item["path"] for item in messages
        if item.get("$message_type") == "artifact" and item["package"].endswith("/cmd/main")
    ]
    if len(paths) != 1:
        raise SystemExit(f"Expected one CLI artifact from moon build\n{run.stdout}")
    return ["moonrun", paths[0], "--"] if args.target == "wasm" else paths
