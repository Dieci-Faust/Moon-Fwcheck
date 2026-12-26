"""Checks for the filter-only counter snapshots used by both loopback probes."""

import hashlib
import re
from pathlib import Path


def parser_digest():
    return hashlib.sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def require_success(result, label):
    rc = result.get("exit") if isinstance(result, dict) else None
    if type(rc) is not int or rc != 0:
        raise ValueError(f"{label}: expected exit 0, got {rc!r}")


def check_reads(record):
    """Empty stdout is meaningful only after the save command succeeded."""
    reads = record.get("reads")
    for field in ("preRules", "before", "after"):
        result = reads.get(field) if isinstance(reads, dict) else None
        label = f"{record['id']}.reads.{field}"
        require_success(result, label)
        if not isinstance(result.get("stderr"), str):
            raise ValueError(f"{label}: missing stderr")


def parse_save(text, *, pre=False):
    """Parse one iptables-save -c filter table, never an uncounted source file."""
    if pre and text == "":
        return {}, []
    lines = [s for raw in text.splitlines() if (s := raw.strip()) and not s.startswith("#")]
    if not lines or lines[0] != "*filter" or lines[-1] != "COMMIT":
        raise ValueError("expected a complete *filter table ending in COMMIT")
    policies, rules = {}, []
    for line in lines[1:-1]:
        policy = re.fullmatch(r":(\S+) (ACCEPT|DROP|-) \[(\d+):(\d+)\]", line)
        if policy:
            chain, action, packets, size = policy.groups()
            if rules or chain in policies:
                raise ValueError(f"unexpected chain declaration: {line}")
            policies[chain] = (action, int(packets), int(size))
            continue
        rule = re.fullmatch(r"\[(\d+):(\d+)\] -A (\S+) (.+)", line)
        if not rule or rule[3] not in policies:
            raise ValueError(f"invalid counted rule: {line}")
        rules.append((rule[3], int(rule[1]), int(rule[2]), rule[4]))
    if not {"INPUT", "FORWARD", "OUTPUT"} <= policies.keys():
        raise ValueError("missing filter chain declaration")
    return policies, rules


def check_policies(policies, source, label):
    expected = dict(re.findall(r"^:(\S+) (\S+) ", source, re.MULTILINE))
    if {chain: row[0] for chain, row in policies.items()} != expected:
        raise ValueError(f"{label}: chain policies differ from source")
    for chain, (_, packets, size) in policies.items():
        if chain != "INPUT" and (packets or size):
            raise ValueError(f"{label}: unexpected {chain} policy counter")
