"""Mutate web/results.js in memory and verify scripts/test_web.cjs kills every mutant."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "web"
sys.path.insert(0, str(ROOT / "scripts"))
from build_web import CASES, build_bridge  # noqa: E402
import re  # noqa: E402

MUTATIONS = [
    (
        "web-ignore-code",
        'if (d.code !== "FW008" || d.severity !== "info") return null;',
        'if (d.severity !== "info") return null;',
    ),
    (
        "web-ignore-dup-table",
        "tableCounts.get(d.table) !== 1 ||",
        "false ||",
    ),
    (
        "web-ignore-incomplete-table",
        "incompleteTables.has(d.table)",
        "false",
    ),
    (
        "web-ignore-chain-in-key",
        '[d.table, d.chain, "gated-accept", cidr, [...new Set(parts)].sort()]',
        '[d.table, "gated-accept", cidr, [...new Set(parts)].sort()]',
    ),
    (
        "web-ignore-service-in-key",
        '[d.table, d.chain, "gated-accept", cidr, [...new Set(parts)].sort()]',
        '[d.table, d.chain, "gated-accept", cidr]',
    ),
    (
        "web-ignore-service-regex",
        "if (!parts.length || !parts.every(s => SERVICE_TOKEN_RE.test(s))) return null;",
        "if (!parts.length) return null;",
    ),
    (
        "web-drop-related-line",
        'if (d.relatedLine != null) heading.append(el("span", "关联 L" + d.relatedLine, "finding-rel"));',
        "/* mutated: drop relatedLine */",
    ),
    (
        "web-collapse-raw-total",
        'badge.append(icon(severity), el("b", items.length), label);',
        'badge.append(icon(severity), el("b", severity === "info" && items.length > 1 ? 1 : items.length), label);',
    ),
    (
        "web-open-by-default",
        'const wrapper = el("details", undefined, "finding-group");',
        'const wrapper = el("details", undefined, "finding-group"); wrapper.open = true;',
    ),
    (
        "web-drop-group-count",
        'heading.append(el("b", "FW008"), titles.FW008, el("span", group.items.length + " 条", "group-count"));',
        'heading.append(el("b", "FW008"), titles.FW008);',
    ),
]


def render_html(worker, samples, examples, results_js):
    read = lambda name: (WEB / name).read_text(encoding="utf-8")
    bundle = "\n".join([
        '"use strict";',
        "const workerSource = " + json.dumps(worker) + ";",
        "const samples = " + json.dumps(samples) + ";",
        "const examples = " + json.dumps(examples) + ";",
        read("graph.js"), read("ui.js"), read("editor.js"),
        results_js, read("trace.js"), read("app.js"),
    ]).replace("</script", r"<\/script")
    digest = base64.b64encode(hashlib.sha256(bundle.encode()).digest()).decode()
    return (
        read("index.template.html")
        .replace("__SCRIPT_HASH__", digest)
        .replace("/* STYLES */", read("style.css"))
        .replace("/* BUNDLE */", bundle)
    )


def main():
    bridge = build_bridge().read_text(encoding="utf-8")
    bridge, n = re.subn(
        r"(?m)^export\s*\{\s*([\w$]+)(?:\s+as\s+run)?\s*\}\s*;?\s*$",
        r"const runBridge = \1;", bridge,
    )
    assert n == 1
    worker = bridge + "\n" + (WEB / "worker.js").read_text(encoding="utf-8")
    samples, examples = {}, []
    for filename, *parameters in CASES:
        file = ROOT / filename
        samples[file.name] = file.read_text(encoding="utf-8").rstrip()
        examples.append([file.name, *parameters])
    clean_results = (WEB / "results.js").read_text(encoding="utf-8")
    env = dict(os.environ)
    env.setdefault("NODE_PATH", str(Path(os.environ.get("TEMP", "")) / "fwcheck-pw" / "node_modules"))
    env.setdefault("CHROME_PATH", r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    killed = survived = 0
    with tempfile.TemporaryDirectory(prefix="fwcheck-web-mut-") as tmp:
        page = Path(tmp) / "index.html"
        for name, before, after in MUTATIONS:
            assert clean_results.count(before) == 1, f"{name}: expected unique match"
            page.write_text(render_html(worker, samples, examples, clean_results.replace(before, after)),
                            encoding="utf-8", newline="\n")
            proc = subprocess.run(["node", "scripts/test_web.cjs", str(page)],
                                  cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=90)
            if proc.returncode != 0:
                killed += 1
                msg = proc.stdout.decode("utf-8", errors="replace").splitlines()
                line = next((l for l in msg if "AssertionError" in l or "Error" in l), msg[-1] if msg else "")
                print(f"killed {name}: {line[:160]}")
            else:
                survived += 1
                print(f"SURVIVED {name}")
    print(f"Web mutation summary: {killed} killed, {survived} survived")
    if survived:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
