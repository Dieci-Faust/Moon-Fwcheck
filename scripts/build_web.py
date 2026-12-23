"""Build a portable, offline, single-file workbench with the local MoonBit toolchain."""

import base64
import hashlib
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"

# Only these teaching fixtures may ship in a portable copy. Local exports
# elsewhere in the checkout must never be included by a directory scan.
CASES = [
    ("web/samples/ssh-shadow.v4", "SSH 规则遮蔽", 22, "eth0"),
    ("web/samples/leading-zero.v4", "IP 地址前导零", 22),
    ("web/samples/chain-loop.v4", "链路循环与孤立链", 22),
    ("web/samples/mysql.v4", "MySQL 全网暴露", 3306),
    ("examples/dual-stack.v6", "IPv6 缺少来源限制", 22),
    ("examples/dual-stack.v4", "IPv4 管理网段", 22),
    ("examples/ufw.v4", "UFW 多链返回", 22, "eth0"),
    ("examples/docker-bridges.v4", "Docker 跨桥隔离", 5432, "br-app", "br-db"),
    ("examples/docker-bridges.v4", "Docker 连接状态未知", 8080, "eth0", "br-app"),
    ("examples/ai-order.v4", "Redis 规则顺序错误", 6379),
]


def build_bridge() -> Path:
    result = subprocess.run(
        ["moon", "build", "cmd/web", "--target", "js", "--release",
         "--output-json", "--deny-warn"],
        cwd=ROOT, stdout=subprocess.PIPE, encoding="utf-8",
    )
    if result.returncode:
        raise SystemExit(result.stdout or "MoonBit JS build failed")
    messages = (json.loads(line) for line in result.stdout.splitlines())
    paths = [
        ROOT / item["path"] for item in messages
        if item.get("$message_type") == "artifact" and item["package"].endswith("/cmd/web")
    ]
    if len(paths) != 1:
        raise SystemExit(f"Expected one JS bridge artifact\n{result.stdout}")
    return paths[0]


def read(name):
    return (WEB / name).read_text(encoding="utf-8")


def main():
    bridge = build_bridge().read_text(encoding="utf-8")
    # Bind the generated ESM entry point inside a self-contained classic worker.
    bridge, n = re.subn(
        r"(?m)^export\s*\{\s*([\w$]+)(?:\s+as\s+run)?\s*\}\s*;?\s*$",
        r"const runBridge = \1;", bridge,
    )
    if n != 1:
        raise SystemExit("Unexpected MoonBit export. Expected one named export 'run'.")
    worker = bridge + "\n" + read("worker.js")
    samples = {}
    examples = []
    for filename, *parameters in CASES:
        file = ROOT / filename
        samples[file.name] = file.read_text(encoding="utf-8").rstrip()
        examples.append([file.name, *parameters])
    bundle = "\n".join([
        '"use strict";',
        "const workerSource = " + json.dumps(worker) + ";",
        "const samples = " + json.dumps(samples) + ";",
        "const examples = " + json.dumps(examples) + ";",
        read("graph.js"), read("ui.js"), read("editor.js"),
        read("results.js"), read("trace.js"), read("compare.js"), read("app.js"),
    ]).replace("</script", r"<\/script")
    digest = base64.b64encode(hashlib.sha256(bundle.encode()).digest()).decode()
    html = (read("index.template.html")
            .replace("__SCRIPT_HASH__", digest)
            .replace("/* STYLES */", read("style.css"))
            .replace("/* BUNDLE */", bundle))
    output = ROOT / "_build" / "web" / "index.html"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html, encoding="utf-8", newline="\n")
    print(f"Built {output} ({output.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
