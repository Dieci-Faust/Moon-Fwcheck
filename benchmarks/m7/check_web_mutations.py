"""Mutate web/results.js in memory and verify scripts/test_web.cjs kills every mutant.

An unmodified page built the same way must pass first. A mutant then counts as
killed only when its own grouping assertion fails. A missing dependency, a
browser that cannot start, another assertion or a timeout is an error.
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "web"
sys.path.insert(0, str(ROOT / "scripts"))
from build_web import CASES, build_bridge  # noqa: E402

BROWSER_TEST = ROOT / "scripts" / "test_web.cjs"
POSITIVE = "// Positive case: Docker dual-bridge"
CHAINS = "// Negative case 1: different chains"
SERVICES = "// Negative case 2: different service set"
INCOMPLETE = "// Negative case 3: incomplete table"
# Case 4 also reports incomplete tables, which hides the table count.
DUPLICATES = "// Also test duplicate table names without any incomplete-table notice"
NOTICES = "// Negative case 5: budget notice"

# Each case ends with its witness: a section comment in test_web.cjs and the
# first assertion with this exact text below it.
MUTATIONS = [
    (
        "web-ignore-code",
        'if (d.code !== "FW008" || d.severity !== "info") return null;',
        'if (d.severity !== "info") return null;',
        NOTICES,
        'assert.equal(await page.locator(".group-count").textContent(), "2 条");',
    ),
    (
        "web-ignore-dup-table",
        "tableCounts.get(d.table) !== 1 ||",
        "false ||",
        DUPLICATES,
        'assert.equal(await page.locator(".finding-group").count(), 0);',
    ),
    (
        "web-ignore-incomplete-table",
        "incompleteTables.has(d.table)",
        "false",
        INCOMPLETE,
        'assert.equal(await page.locator(".finding-group").count(), 0);',
    ),
    (
        "web-ignore-chain-in-key",
        '[d.table, d.chain, "gated-accept", cidr, [...new Set(parts)].sort()]',
        '[d.table, "gated-accept", cidr, [...new Set(parts)].sort()]',
        CHAINS,
        'assert.equal(await page.locator(".finding-group").count(), 2);',
    ),
    (
        "web-ignore-service-in-key",
        '[d.table, d.chain, "gated-accept", cidr, [...new Set(parts)].sort()]',
        '[d.table, d.chain, "gated-accept", cidr]',
        SERVICES,
        'assert.equal(await page.locator(".group-count").textContent(), "2 条");',
    ),
    (
        "web-ignore-service-regex",
        "if (!parts.length || !parts.every(s => SERVICE_TOKEN_RE.test(s))) return null;",
        "if (!parts.length) return null;",
        NOTICES,
        'assert.equal(await page.locator(".finding-group").count(), 1);',
    ),
    (
        "web-drop-related-line",
        'if (d.relatedLine != null) heading.append(el("span", "关联 L" + d.relatedLine, "finding-rel"));',
        "/* mutated: drop relatedLine */",
        NOTICES,
        'assert.match(await page.locator(".finding.child").first().textContent(), /关联 L5/);',
    ),
    (
        "web-collapse-raw-total",
        'badge.append(icon(severity), el("b", items.length), label);',
        'badge.append(icon(severity), el("b", severity === "info" && items.length > 1 ? 1 : items.length), label);',
        POSITIVE,
        'assert.equal(await text("#totals"), "2提示");',
    ),
    (
        "web-open-by-default",
        'const wrapper = el("details", undefined, "finding-group");',
        'const wrapper = el("details", undefined, "finding-group"); wrapper.open = true;',
        POSITIVE,
        'assert.equal(await page.locator(".finding-group").evaluate(el => el.open), false);',
    ),
    (
        "web-drop-group-count",
        'heading.append(el("b", "FW008"), titles.FW008, el("span", group.items.length + " 条", "group-count"));',
        'heading.append(el("b", "FW008"), titles.FW008);',
        POSITIVE,
        'assert.match(summary, /2 条/);',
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
        results_js, read("trace.js"), read("compare.js"), read("app.js"),
    ]).replace("</script", r"<\/script")
    digest = base64.b64encode(hashlib.sha256(bundle.encode()).digest()).decode()
    return (
        read("index.template.html")
        .replace("__SCRIPT_HASH__", digest)
        .replace("/* STYLES */", read("style.css"))
        .replace("/* BUNDLE */", bundle)
    )


def witness_line(source, section, statement):
    """Return the 1-based line of the assertion that must reject a mutant."""
    lines = [line.strip() for line in source.splitlines()]
    starts = [i for i, line in enumerate(lines) if line.startswith(section)]
    if len(starts) != 1:
        raise SystemExit(f"Expected one section in {BROWSER_TEST.name}: {section}")
    for i in range(starts[0] + 1, len(lines)):
        if lines[i] == statement:
            return i + 1
        if lines[i].startswith(("// Positive case", "// Negative case")):
            break
    raise SystemExit(f"Missing assertion below {section!r}: {statement}")


def classify(code, output, expected_line=None):
    """Judge one browser run. Only the expected assertion is a kill."""
    lines = output.splitlines()
    failures = [i for i, line in enumerate(lines) if line.startswith("AssertionError [ERR_ASSERTION]")]
    if code == 0 and not failures and all(
        any(line.startswith(done) for line in lines)
        for done in ("PASS FW008 grouping", "PASS offline Chromium", "PASS static project subpath")
    ):
        return "pass", ""
    if code == 1 and len(failures) == 1:
        # The first stack frame is the assertion itself. Later frames are callers.
        frame = next((line for line in lines[failures[0]:] if re.match(r"\s+at ", line)), "")
        found = re.search(r"[\\/]test_web\.cjs:(\d+):\d+\)?$", frame)
        if found and expected_line is not None and int(found[1]) == expected_line:
            return "killed", f"test_web.cjs:{expected_line}"
        if found:
            wanted = f", expected line {expected_line}" if expected_line is not None else ""
            return "error", f"assertion failed at test_web.cjs:{found[1]}{wanted}"
    return "error", f"exit {code}: " + output.strip()[:900]


def test(page, env, expected_line=None):
    try:
        proc = subprocess.run(
            ["node", str(BROWSER_TEST), str(page)], cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90,
        )
    except subprocess.TimeoutExpired:
        return "error", "timed out"
    except OSError as exc:
        return "error", f"cannot start Node.js: {exc}"
    return classify(proc.returncode, proc.stdout.decode("utf-8", errors="replace"), expected_line)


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
    if os.name == "nt":
        env.setdefault("NODE_PATH", str(Path(os.environ.get("TEMP", "")) / "fwcheck-pw" / "node_modules"))
        env.setdefault("CHROME_PATH", r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    # Reject a stale list before spending time in the browser.
    test_source = BROWSER_TEST.read_text(encoding="utf-8")
    cases = []
    for name, before, after, section, statement in MUTATIONS:
        if before == after or clean_results.count(before) != 1:
            raise SystemExit(f"{name}: expected one unique change in web/results.js")
        cases.append((name, clean_results.replace(before, after),
                      witness_line(test_source, section, statement)))
    counts = Counter()
    with tempfile.TemporaryDirectory(prefix="fwcheck-web-mut-") as tmp:
        page = Path(tmp) / "index.html"

        def write(results_js):
            page.write_text(render_html(worker, samples, examples, results_js),
                            encoding="utf-8", newline="\n")

        write(clean_results)
        state, detail = test(page, env)
        if state != "pass":
            raise SystemExit(f"Unmodified workbench failed: {detail}")
        print("Baseline workbench: passed", flush=True)
        for name, changed, expected_line in cases:
            write(changed)
            state, detail = test(page, env, expected_line)
            result = "survived" if state == "pass" else state
            counts[result] += 1
            print(f"{result} {name} {detail}".rstrip(), flush=True)
    print(f"{counts.total()} web mutations: {counts['killed']} killed, "
          f"{counts['survived']} survived, {counts['error']} errors")
    if counts["survived"] or counts["error"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
