"""Cross-backend regression for the production adaptive partition."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build(target):
    raw = subprocess.check_output(
        ["moon", "build", "cmd/main", "--target", target, "--release",
         "--deny-warn", "--output-json"],
        cwd=ROOT, encoding="utf-8")
    path, = (item["path"] for item in map(json.loads, raw.splitlines())
             if item.get("$message_type") == "artifact"
             and item["package"].endswith("/cmd/main"))
    return ["moonrun", path, "--"] if target == "wasm" else [path]


def run(command, args):
    proc = subprocess.run([*command, *args], cwd=ROOT, capture_output=True, timeout=30)
    return proc.returncode, proc.stdout, proc.stderr


def main():
    wasm = build("wasm")
    native = build("native")
    query = {
        "src": "2001:db8::/125",
        "dst": "2001:db8:1::1",
        "proto": "tcp",
        "sport": 7,
        "dport": [0, 65535],
        "maxRegions": 128,
        "maxTotalSteps": 50000,
        "maxSteps": 100,
    }
    policy = ["*filter", ":INPUT DROP [0:0]"]
    policy += [f"-A INPUT ! -s 2001:db8::2 -p tcp --dport {i} -j ACCEPT" for i in range(1, 34)]
    policy.append("COMMIT")
    folder = ROOT / "_build" / "adaptive-cross"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "before.v6").write_text("\n".join(policy) + "\n", encoding="utf-8")
    (folder / "after.v6").write_text("\n".join(policy) + "\n", encoding="utf-8")
    (folder / "query.json").write_text(json.dumps(query), encoding="utf-8")
    args = ["compare-range", str(folder / "before.v6"), str(folder / "after.v6"),
            str(folder / "query.json"), "--family", "ipv6", "--partition", "adaptive"]
    reports = []
    for name, command in (("wasm", wasm), ("native", native)):
        code, stdout, stderr = run(command, args)
        if code != 0 or stderr:
            raise SystemExit(f"{name} adaptive comparison failed: {code} {stderr!r}")
        reports.append(stdout)
        print(f"PASS adaptive {name}: {len(stdout)} bytes")
    if reports[0] != reports[1]:
        raise SystemExit("adaptive Native and Wasm reports differ")
    print("PASS adaptive Native and Wasm reports match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
