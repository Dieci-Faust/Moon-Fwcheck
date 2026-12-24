"""Shared tokenization regression table for compare, verify, trace-path and bridge checks."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples" / "tokenization-cases.json"


def fixture():
    table = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if table["policyTemplate"].count("{argument}") != 1:
        raise ValueError("tokenization template needs exactly one {argument} placeholder")
    if not table["cases"] or not table["lineEndings"]:
        raise ValueError("tokenization fixture is empty")
    return table


def render(table, case, ending):
    policy = table["policyTemplate"].replace("{argument}", case["argument"])
    return policy.replace("\n", ending) if ending != "\n" else policy


def eol_name(ending):
    return {"\n": "LF", "\r\n": "CRLF"}[ending]
