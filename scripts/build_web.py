"""Build a portable, offline, single-file workbench with the local MoonBit toolchain."""

import base64
import hashlib
import json
import re
import subprocess
from io import BytesIO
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


def read_sample(path: Path) -> str:
    # Match cmd/web before normalizing anything. BytesIO splits on LF only,
    # so a bare CR stays visible and the first line includes any BOM.
    raw = path.read_bytes()
    if len(raw) > 256 * 1024:
        raise SystemExit(f"{path}: sample exceeds 256 KiB")
    for number, line in enumerate(BytesIO(raw), 1):
        if number > 2000:
            raise SystemExit(f"{path}: sample exceeds 2000 lines")
        body = line.removesuffix(b"\r\n").removesuffix(b"\n")
        if b"\r" in body:
            raise SystemExit(f"{path}:{number}: bare CR, use LF or CRLF")
        if b"\0" in body:
            raise SystemExit(f"{path}:{number}: unexpected NUL")
        if len(body) > 10238:
            raise SystemExit(f"{path}:{number}: line exceeds 10238 UTF-8 bytes")
    try:
        return raw.decode("utf-8").replace("\r\n", "\n").rstrip("\n")
    except UnicodeDecodeError as error:
        raise SystemExit(f"{path}: invalid UTF-8 at byte {error.start}") from None


def load_samples():
    samples, examples = {}, []
    for filename, *parameters in CASES:
        file = ROOT / filename
        samples[file.name] = read_sample(file)
        examples.append([file.name, *parameters])
    return samples, examples


def range_examples():
    # Only inputs ship in the page. The worker computes both reports locally.
    def example(name):
        return read_sample(ROOT / "examples" / name)

    return {
        "ssh": dict(left=example("compare/after.v4"), right=example("range-demo/candidate.v4"),
                    query=example("range-demo/ssh.json"), packets=example("compare/packets.json")),
        "ports": dict(left=example("compare/eth-prefix.v4"), right=example("compare/exclusions.v4"),
                      queries={str(n): example(f"range-demo/ports-{n}.json") for n in (12, 13, 41)}),
    }


def build_worker():
    bridge = build_bridge().read_text(encoding="utf-8")
    # Bind the generated ESM entry point inside a self-contained classic worker.
    bridge, n = re.subn(
        r"(?m)^export\s*\{\s*([\w$]+)(?:\s+as\s+run)?\s*\}\s*;?\s*$",
        r"const runBridge = \1;", bridge,
    )
    if n != 1:
        raise SystemExit("Unexpected MoonBit export. Expected one named export 'run'.")
    return bridge + "\n" + read("worker.js")


def render_html(worker, samples, examples, results_js):
    """The mutation runner changes only results.js in this same bundle."""
    bundle = "\n".join([
        '"use strict";',
        "const workerSource = " + json.dumps(worker) + ";",
        "const samples = " + json.dumps(samples) + ";",
        "const examples = " + json.dumps(examples) + ";",
        "const rangeExamples = " + json.dumps(range_examples()) + ";",
        read("graph.js"), read("ui.js"), read("editor.js"),
        results_js, read("trace.js"), read("compare.js"), read("review.js"), read("range.js"), read("app.js"),
    ]).replace("</script", r"<\/script")
    digest = base64.b64encode(hashlib.sha256(bundle.encode()).digest()).decode()
    return (read("index.template.html")
            .replace("__SCRIPT_HASH__", digest)
            .replace("/* STYLES */", read("style.css"))
            .replace("/* BUNDLE */", bundle))


def main():
    samples, examples = load_samples()
    html = render_html(build_worker(), samples, examples, read("results.js"))
    output = ROOT / "_build" / "web" / "index.html"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html, encoding="utf-8", newline="\n")
    print(f"Built {output} ({output.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
