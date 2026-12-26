#!/usr/bin/env python3
"""Verify the external baseline: real-kernel example verdicts vs Moon-Fwcheck.

1. Recomputes every recorded kernel verdict, matched-rule set and stop line from
   the raw before/after ``iptables-save -c`` tables in kernel.json, checks the
   recorded isolation preconditions, guard tuple and rule text, and validates
   the recorded ``iptables-restore --test`` results.
2. Runs the built Moon-Fwcheck CLI on the same example queries and checks that
   its verdict, outcome kind and stop line agree with the kernel record.
3. Runs ``analyze`` on every example file and compares parse acceptance with
   the recorded ``iptables-restore --test`` result.

Offline recomputation shows the records are internally consistent; the kernel
origin of the raw tables is backed by probe_examples.py and the recorded
unprivileged namespace preconditions, not by an external signature.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from cli_runner import build  # noqa: E402

MANIFEST = HERE / "manifest.json"
KERNEL = HERE / "kernel.json"
PROBE = HERE / "probe_examples.py"
WORKER = ROOT / "benchmarks/m10/probe/probe.py"
LINUX_EINPROGRESS = 115  # errno.EINPROGRESS on the Linux probe host


def expect(actual, wanted, message):
    if actual != wanted:
        raise ValueError(f"{message}: {actual!r} != {wanted!r}")


def sha256_lf(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def parse_save(text):
    policies, rules = {}, []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("*") or line == "COMMIT":
            continue
        if line.startswith(":"):
            m = re.match(r":(\S+) (\S+) \[(\d+):(\d+)\]", line)
            if m:
                policies[m.group(1)] = (m.group(2), int(m.group(3)), int(m.group(4)))
            continue
        m = re.match(r"\[(\d+):(\d+)\] -A (\S+) (.*)$", line)
        if m:
            rules.append((m.group(3), int(m.group(1)), int(m.group(2)), m.group(4)))
            continue
        m = re.match(r"-A (\S+) (.*)$", line)
        if m:
            rules.append((m.group(1), 0, 0, m.group(2)))
    return policies, rules


def parse_source(rules_text):
    chains, input_policy_line = {}, None
    for idx, raw in enumerate(rules_text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(":INPUT "):
            input_policy_line = idx
        m = re.match(r"\[(\d+):(\d+)\] -A (\S+) (.*)$", line)
        if m:
            chain, rest = m.group(3), m.group(4)
        else:
            m = re.match(r"-A (\S+) (.*)$", line)
            if not m:
                continue
            chain, rest = m.group(1), m.group(2)
        chains.setdefault(chain, []).append((idx, rest))
    return chains, input_policy_line


def input_policy_action(rules_text):
    for raw in rules_text.splitlines():
        line = raw.strip()
        if line.startswith(":INPUT "):
            m = re.fullmatch(r":INPUT (ACCEPT|DROP) \[\d+:\d+\]", line)
            if not m:
                raise ValueError(f"unexpected INPUT policy line: {line!r}")
            return m.group(1)
    raise ValueError("no INPUT policy line")


def target_of(rest):
    m = re.search(r"(?:^| )-[jg] (\S+)$", rest)
    return m.group(1) if m else None


def comparable_tokens(rest):
    tokens = rest.split()
    out, i = [], 0
    while i < len(tokens):
        if tokens[i] == "-m" and i + 1 < len(tokens) and tokens[i + 1] in ("tcp", "udp"):
            i += 2
            continue
        out.append(tokens[i])
        i += 1
    return out


def token_after(tokens, name):
    for i, token in enumerate(tokens[:-1]):
        if token == name:
            return tokens[i + 1]
    return None


def parse_guard(tokens, label):
    expect("!" in tokens, False, f"{label}: negated guard token")
    if len(tokens) % 2:
        raise ValueError(f"{label}: malformed guard token count")
    opts = {}
    for i in range(0, len(tokens), 2):
        key, value = tokens[i], tokens[i + 1]
        if not key.startswith("-") or key in opts:
            raise ValueError(f"{label}: malformed or duplicate guard token {key!r}")
        opts[key] = value
    expect(set(opts), {"-s", "-d", "-o", "-p", "-m", "--sport", "--dport", "-j"},
           f"{label}: guard options")
    return opts


def chain_rules(rules):
    out = {}
    for chain, pkts, byts, rest in rules:
        out.setdefault(chain, []).append((pkts, byts, rest))
    return out


def derive_terminal(rules_text, stop_line):
    lines = rules_text.split("\n")
    expect(1 <= stop_line <= len(lines), True, f"stop line range {stop_line}")
    text = lines[stop_line - 1].strip()
    m = re.fullmatch(r":INPUT (ACCEPT|DROP) \[\d+:\d+\]", text)
    if m:
        return "defaultPolicy", m.group(1)
    if text.startswith("-A ") and text.endswith(" -j ACCEPT"):
        return "ruleVerdict", "ACCEPT"
    if text.startswith("-A ") and text.endswith(" -j DROP"):
        return "ruleVerdict", "DROP"
    if text.startswith("-A ") and text.endswith(" -j REJECT"):
        return "ruleVerdict", "REJECT"
    raise ValueError(f"no terminal verdict on line {stop_line}: {text!r}")


def validate_query(rec, item, rules_text, env):
    """Recompute one query's verdict from raw tables and check all claims."""
    label = item["id"]
    expect(rec["id"], label, "query id")
    expect(rec["rules"], item["rules"], f"{label}.rules")
    expect(rec["af"], item["af"], f"{label}.af")
    expect(rec["rulesSha256LF"], sha256_lf(rules_text.encode()), f"{label}.rulesSha256LF")
    packet = rec["packet"]
    expected_packet = {k: item[k] for k in ("src", "dst", "proto", "sport", "dport")}
    expect(packet, expected_packet, f"{label}.packet")

    expect(rec["ok"], True, f"{label}.ok")
    expect(rec["hostUid"], env["host"]["uid"], f"{label}.hostUid")
    expect(rec["hostUid"] != 0, True, f"{label}: host uid must be unprivileged")
    expect(rec["workerEuid"], 0, f"{label}.workerEuid")
    expect(rec["netnsDiffers"], True, f"{label}.netnsDiffers")
    expect(rec["netnsInode"] != env["host"]["netnsInode"], True,
           f"{label}: network namespace inode equals host")
    names = []
    for line in rec["linksBefore"].splitlines():
        m = re.match(r"\d+:\s+([^:@\s]+)[@:]", line)
        if m:
            names.append(m.group(1))
    expect(names, ["lo"], f"{label}.linksBefore")
    expect(rec["interfacesBefore"], ["lo"], f"{label}.interfacesBefore")
    expect(rec["loUp"]["exit"], 0, f"{label}.loUp")
    pre_pol, pre_rules = parse_save(rec["preRules"])
    expect(len(pre_rules), 0, f"{label}: pre-existing rules")
    expect(all(v[0] == "ACCEPT" for v in pre_pol.values()), True, f"{label}: pre policies")
    expect(rec["preRulesClean"], True, f"{label}.preRulesClean")
    route_lines = [ln for ln in rec["preRoutes"].splitlines() if ln.strip()]
    expect(len(route_lines) > 0, True, f"{label}: missing routes")
    expect(all(" dev lo " in ln and "default" not in ln for ln in route_lines), True,
           f"{label}: pre-existing non-loopback route")
    expect(rec["preRoutesLoopbackOnly"], True, f"{label}.preRoutesLoopbackOnly")
    expect(rec["routeIsLo"], True, f"{label}.routeIsLo")
    expect(rec["routeGet"]["exit"], 0, f"{label}.routeGet")
    expect(" dev lo " in (" " + rec["routeGet"]["stdout"] + " "), True, f"{label}: route get")
    expect({a["addr"] for a in rec["addrAdd"]}, {item["src"], item["dst"]}, f"{label}.addrAdd")
    expect(all(a["exit"] == 0 for a in rec["addrAdd"]), True, f"{label}: addr add")
    expect(item["src"] in rec["addrShow"] and item["dst"] in rec["addrShow"], True,
           f"{label}: configured addresses missing from addrShow")
    expect(rec["restoreTest"]["exit"], 0, f"{label}.restoreTest")
    expect(rec["restore"]["exit"], 0, f"{label}.restore")
    expect(rec["ruleMapOk"], True, f"{label}.ruleMapOk")
    expect(rec["ruleMapProblems"], [], f"{label}.ruleMapProblems")
    expect(rec["problems"], [], f"{label}.problems")
    expect(rec["send"].get("bind"), "ok", f"{label}.send.bind")
    if item["proto"] == "udp":
        expect(rec["send"].get("bytes"), 9, f"{label}.send.bytes")
    else:
        expect(rec["send"].get("connect_ex"), LINUX_EINPROGRESS, f"{label}.send.connect_ex")

    src_chains, input_policy_line = parse_source(rules_text)
    expect("OUTPUT" not in src_chains, True, f"{label}: example must not touch OUTPUT")
    expect(rec["inputPolicyLine"], input_policy_line, f"{label}.inputPolicyLine")
    policy_action = input_policy_action(rules_text)
    pol_b, rules_b = parse_save(rec["before"])
    pol_a, rules_a = parse_save(rec["after"])
    expect(all(pk == 0 and by == 0 for _, pk, by, _ in rules_b), True,
           f"{label}: nonzero rule counter before packet")
    expect(all(v[1] == 0 and v[2] == 0 for v in pol_b.values()), True,
           f"{label}: nonzero policy counter before packet")
    cb, ca = chain_rules(rules_b), chain_rules(rules_a)

    mapping = {}
    for chain, entries in src_chains.items():
        got = cb.get(chain, [])
        expect(len(got), len(entries), f"{label}: chain {chain} rule count")
        for idx, ((line_no, src_rest), (_, _, loaded_rest)) in enumerate(zip(entries, got)):
            expect(comparable_tokens(loaded_rest), comparable_tokens(src_rest),
                   f"{label}: chain {chain}[{idx}] line {line_no} loaded text")
            mapping[(chain, idx)] = (line_no, target_of(loaded_rest))
    for chain in cb:
        if chain != "OUTPUT":
            expect(chain in src_chains, True, f"{label}: unexpected chain {chain}")
    for chain in ca:
        expect(chain in cb, True, f"{label}: new chain after packet {chain}")
    for chain, entries in cb.items():
        entries_a = ca.get(chain, [])
        expect(len(entries_a), len(entries), f"{label}: chain {chain} changed size")
        for idx, ((_, _, rest), (_, _, rest_a)) in enumerate(zip(entries, entries_a)):
            expect(rest_a, rest, f"{label}: {chain}[{idx}] rule text changed")

    out_before = cb.get("OUTPUT", [])
    expect(len(out_before), 2, f"{label}: OUTPUT guard rule count")
    guard = parse_guard(out_before[0][2].split(), label)
    expect(guard["-o"], "lo", f"{label}: OUTPUT guard -o")
    expect(guard["-p"], item["proto"], f"{label}: OUTPUT guard -p")
    expect(guard["-m"], item["proto"], f"{label}: OUTPUT guard -m")
    expect(guard["--sport"], str(item["sport"]), f"{label}: OUTPUT guard --sport")
    expect(guard["--dport"], str(item["dport"]), f"{label}: OUTPUT guard --dport")
    for opt, key in (("-s", "src"), ("-d", "dst")):
        try:
            iface = ipaddress.ip_interface(guard[opt])
        except ValueError:
            iface = None
        plen = 128 if ":" in item[key] else 32
        expect(iface is not None and iface.ip == ipaddress.ip_address(item[key])
               and iface.network.prefixlen == plen, True, f"{label}: OUTPUT guard {opt}")
    expect(guard["-j"], "ACCEPT", f"{label}: OUTPUT guard target")
    expect(out_before[1][2], "-j DROP", f"{label}: OUTPUT guard terminator")

    problems, matched, terminal = [], [], []
    output_accept_delta = None
    for chain, entries in cb.items():
        entries_a = ca[chain]
        for idx, ((pk_b, _, _), (pk_a, _, _)) in enumerate(zip(entries, entries_a)):
            delta = pk_a - pk_b
            if delta not in (0, 1):
                problems.append(f"{chain}[{idx}] delta {delta}")
                continue
            if chain == "OUTPUT":
                if idx == 0:
                    output_accept_delta = delta
                continue
            if delta == 1:
                line_no, target = mapping[(chain, idx)]
                matched.append(line_no)
                if target in ("ACCEPT", "DROP", "REJECT"):
                    terminal.append([line_no, target, chain, idx])
    expect(problems, [], f"{label}: recomputed counter problems")
    expect(rec["matchedLines"], sorted(matched), f"{label}.matchedLines")
    expect(rec["terminalHits"], terminal, f"{label}.terminalHits")
    expect(pol_b["INPUT"][0], policy_action, f"{label}: before INPUT policy")
    expect(pol_a["INPUT"][0], policy_action, f"{label}: after INPUT policy")
    policy_delta = pol_a["INPUT"][1] - pol_b["INPUT"][1]
    expect(rec["inputPolicyDelta"], policy_delta, f"{label}.inputPolicyDelta")
    expect(rec["outputAcceptDelta"], 1, f"{label}.outputAcceptDelta")
    expect(output_accept_delta, 1, f"{label}: recomputed output accept delta")

    if len(terminal) == 1 and policy_delta == 0:
        reason, verdict, stop_line = "ruleVerdict", terminal[0][1], terminal[0][0]
    elif len(terminal) == 0 and policy_delta == 1:
        reason, verdict, stop_line = "defaultPolicy", policy_action, input_policy_line
    else:
        raise ValueError(f"{label}: no unique terminal event")
    expect((rec["reason"], rec["verdict"], rec["stopLine"]), (reason, verdict, stop_line),
           f"{label}: recorded terminal")
    line_reason, line_verdict = derive_terminal(rules_text, stop_line)
    expect((line_reason, line_verdict), (reason, verdict), f"{label}: stop line text")
    return {"verdict": verdict, "stopLine": stop_line, "reason": reason,
            "matchedLines": rec["matchedLines"]}


def validate_static(kernel):
    manifest_bytes = MANIFEST.read_bytes()
    manifest = json.loads(manifest_bytes)
    env = kernel["environment"]
    expect(kernel["scope"], "repository-examples-loopback-01", "kernel scope")
    expect(env["scope"], "repository-examples-loopback-01", "environment scope")
    expect(env["manifest"]["sha256LF"], sha256_lf(manifest_bytes), "manifest digest")
    expect(env["probe"]["sha256LF"], sha256_lf(PROBE.read_bytes()), "probe digest")
    expect(env["worker"]["sha256LF"], sha256_lf(WORKER.read_bytes()), "worker digest")
    expect(env["host"]["uid"] != 0, True, "probe ran unprivileged")
    expect(len(kernel["queries"]), len(manifest["queries"]), "query count")
    expect([q["id"] for q in kernel["queries"]], [q["id"] for q in manifest["queries"]],
           "query order")
    results = {}
    rules_cache = {}
    for rec, item in zip(kernel["queries"], manifest["queries"]):
        rules_path = ROOT / item["rules"]
        rules_text = rules_cache.setdefault(item["rules"], rules_path.read_text(encoding="utf-8"))
        expect(sha256_lf(rules_path.read_bytes()), rec["rulesSha256LF"],
               f"{item['id']}: current example file digest")
        results[item["id"]] = validate_query(rec, item, rules_text, env)

    expect(len(kernel["acceptance"]), len(manifest["acceptance"]), "acceptance count")
    for entry, item in zip(kernel["acceptance"], manifest["acceptance"]):
        expect((entry["path"], entry["af"]), (item["path"], item["af"]), "acceptance identity")
        path = ROOT / item["path"]
        expect(entry["sha256LF"], sha256_lf(path.read_bytes()), f"{item['path']}: acceptance digest")
        expect(entry["restoreTest"]["exit"], 0, f"{item['path']}: restore --test")
    return manifest, results


def run_cli(command, args):
    proc = subprocess.run([*command, *args], cwd=ROOT, capture_output=True, timeout=60)
    if proc.returncode != 0:
        raise ValueError(f"{args}: CLI exit {proc.returncode}: {proc.stderr.decode()[:300]}")
    return json.loads(proc.stdout.decode("utf-8"))


def compare_with_model(command, manifest, kernel, kernel_results):
    matched = 0
    for rec, item in zip(kernel["queries"], manifest["queries"]):
        family = "ipv6" if item["af"] == 6 else "ipv4"
        report = run_cli(command, [
            "trace", item["rules"], "--family", family, "--chain", "INPUT",
            "--in-iface", "lo", "--src", item["src"], "--dst", item["dst"],
            "--proto", item["proto"], "--sport", str(item["sport"]),
            "--dport", str(item["dport"]), "--format", "json",
        ])
        expect(len(report["traces"]), 1, f"{item['id']}: trace count")
        trace = report["traces"][0]
        observed = kernel_results[item["id"]]
        got = {
            "verdict": trace["outcome"].get("verdict"),
            "stopLine": trace["stopSpan"]["line"],
            "reason": trace["outcome"]["kind"],
        }
        expect(got, {key: observed[key] for key in got}, f"{item['id']}: model vs kernel")
        matched += 1

    accepted = 0
    for entry in kernel["acceptance"]:
        family = "ipv6" if entry["af"] == 6 else "ipv4"
        proc = subprocess.run(
            [*command, "analyze", entry["path"], "--family", family, "--format", "json"],
            cwd=ROOT, capture_output=True, timeout=60,
        )
        expect(proc.returncode, 0, f"{entry['path']}: analyze exit")
        report = json.loads(proc.stdout.decode("utf-8"))
        model_ok = len(report["parseDiagnostics"]) == 0
        restore_ok = entry["restoreTest"]["exit"] == 0
        expect(model_ok, restore_ok, f"{entry['path']}: parse acceptance vs restore --test")
        accepted += 1
    return matched, accepted


def self_test(kernel):
    """Damaged copies must be rejected by validate_query."""
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    env = kernel["environment"]
    record = kernel["queries"][0]
    item = manifest["queries"][0]
    rules_text = (ROOT / item["rules"]).read_text(encoding="utf-8")

    def reject(mutate, field):
        damaged = json.loads(json.dumps(record))
        mutate(damaged)
        try:
            validate_query(damaged, item, rules_text, env)
        except ValueError as exc:
            if field not in str(exc):
                raise
        else:
            raise ValueError(f"damaged baseline record accepted ({field})")

    def flip_verdict(rec):
        rec["verdict"] = "DROP" if rec["verdict"] == "ACCEPT" else "ACCEPT"

    def shift_stop(rec):
        rec["stopLine"] = rec["stopLine"] + 1

    def inflate_counter(rec):
        rec["after"] = re.sub(r"\[1:(\d+)\] -A INPUT ", r"[2:\1] -A INPUT ", rec["after"], count=1)

    def claim_lo(rec):
        rec["routeIsLo"] = False

    def widen_guard(rec):
        for field in ("before", "after"):
            rec[field] = re.sub(
                r"(-A OUTPUT )-s \S+ ", r"\g<1>-s 0.0.0.0/0 ", rec[field], count=1)

    def alter_rule_text(rec):
        rec["after"] = rec["after"].replace("--dports 22,443,6379", "--dports 22,443", 1)

    def claim_root(rec):
        rec["hostUid"] = 0

    def same_netns(rec):
        rec["netnsInode"] = env["host"]["netnsInode"]

    def wrong_addr(rec):
        rec["addrAdd"][0]["addr"] = "0.0.0.0"

    def bad_rule_map(rec):
        rec["ruleMapOk"] = False

    def zero_output_delta(rec):
        rec["outputAcceptDelta"] = 0

    def nonzero_before(rec):
        rec["before"] = rec["before"].replace("[0:0] -A INPUT", "[5:100] -A INPUT", 1)

    def negate_guard(rec):
        for field in ("before", "after"):
            rec[field] = rec[field].replace("-A OUTPUT -s ", "-A OUTPUT ! -s ", 1)

    def wrong_prefix(rec):
        for field in ("before", "after"):
            rec[field] = re.sub(r"(-A OUTPUT -s \S+)/32 ", r"\1/24 ", rec[field], count=1)

    reject(flip_verdict, "recorded terminal")
    reject(shift_stop, "recorded terminal")
    reject(inflate_counter, "counter problems")
    reject(claim_lo, "routeIsLo")
    reject(widen_guard, "OUTPUT guard")
    reject(alter_rule_text, "rule text changed")
    reject(claim_root, "hostUid")
    reject(same_netns, "network namespace inode equals host")
    reject(wrong_addr, "addrAdd")
    reject(bad_rule_map, "ruleMapOk")
    reject(zero_output_delta, "outputAcceptDelta")
    reject(nonzero_before, "nonzero rule counter before packet")
    reject(negate_guard, "negated guard token")
    reject(wrong_prefix, "OUTPUT guard -s")
    print("PASS rejected altered verdicts, stop lines, counters, route checks, guards, "
          "rule text, host uid, netns inode, addresses, rule map, output delta, "
          "negated guards and wrong guard prefix")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--skip-model", action="store_true", help="only validate kernel.json")
    args = ap.parse_args()
    kernel = json.loads(KERNEL.read_text(encoding="utf-8"))
    manifest, results = validate_static(kernel)
    if not args.skip_model:
        command = build(SimpleNamespace(target="wasm", release=True))
        matched, accepted = compare_with_model(command, manifest, kernel, results)
        print("PASS", json.dumps({"queries": matched, "files": accepted}, sort_keys=True))
    else:
        print("PASS", json.dumps({"queries": len(results)}, sort_keys=True))
    self_test(kernel)


if __name__ == "__main__":
    main()
