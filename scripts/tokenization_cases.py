"""Shared tokenization regression table for compare, verify, trace-path and bridge checks."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples" / "tokenization-cases.json"


def fixture():
    table = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if table["policyTemplate"].count("{argument}") != 1:
        raise ValueError("tokenization template needs exactly one {argument} placeholder")
    if table["lineEndings"] != ["\n", "\r\n"]:
        raise ValueError("tokenization cases require LF and CRLF")
    names = [case["name"] for case in table["cases"]]
    if not names or len(set(names)) != len(names):
        raise ValueError("expected nonempty tokenization cases with unique names")
    return table


def render(table, case, ending):
    policy = table["policyTemplate"].replace("{argument}", case["argument"])
    return policy.replace("\n", ending) if ending != "\n" else policy


def eol_name(ending):
    return {"\n": "LF", "\r\n": "CRLF"}[ending]


def check_trace(trace, case, *, line_offset=0):
    outcome, stop = trace["outcome"], trace["stopSpan"]
    expected = (case["outcome"], case["verdict"], case["stopLine"] + line_offset, case["stopColumn"])
    actual = (outcome["kind"], outcome.get("verdict"), stop["line"], stop["column"])
    if actual != expected:
        raise ValueError(f"{case['name']}: expected {expected!r}, got {actual!r}")
