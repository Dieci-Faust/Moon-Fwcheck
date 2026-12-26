#!/usr/bin/env python3
"""Offline verification of the committed M10.2 loopback kernel probe records.

Recomputes every claimed verdict, stop line and matched-rule set from the raw
before/after ``iptables-save -c`` tables for both the 8 calibrations and the
240 queries in round1.jsonl and round2.jsonl.  It also checks the recorded
isolation preconditions (unprivileged host uid, distinct network namespace,
only loopback, no pre-existing rules/routes, addresses and route on lo), checks
that the rule text and OUTPUT guard are unchanged and match the exact tuple,
compares both rounds, and compares the results with the frozen
observations.json stop lines.

This program needs no privileges and does not touch any firewall.  It is also
run by scripts/check_m10.py.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PILOT = REPO / "benchmarks/m10/pilot.json"
OBSERVATIONS = REPO / "benchmarks/m10/observations.json"
ENVIRONMENT = HERE / "environment.json"
PROBE = HERE / "probe.py"
LINUX_EINPROGRESS = 115  # errno.EINPROGRESS on the Linux probe host


def expect(actual, wanted, message):
    if actual != wanted:
        raise ValueError(f"{message}: {actual!r} != {wanted!r}")


def sha256_lf(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def parse_save(text):
    policies = {}
    rules = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("*"):
            continue
        if line == "COMMIT":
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
    chains = {}
    input_policy_line = None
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
    out = []
    i = 0
    while i < len(tokens):
        if tokens[i] == "-m" and i + 1 < len(tokens) and tokens[i + 1] in ("tcp", "udp"):
            i += 2
            continue
        out.append(tokens[i])
        i += 1
    return out


def chain_rules(rules):
    out = {}
    for chain, pkts, byts, rest in rules:
        out.setdefault(chain, []).append((pkts, byts, rest))
    return out


def token_after(tokens, name):
    for i, token in enumerate(tokens[:-1]):
        if token == name:
            return tokens[i + 1]
    return None


def parse_guard(tokens, label):
    """Parse the OUTPUT guard by option pairs, rejecting negation and extras."""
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


def calibration_specs():
    """Matches probe.calibrations() in order; the worker never receives the verdict."""
    specs = []
    for af in (4, 6):
        for proto in ("tcp", "udp"):
            for verdict in ("ACCEPT", "DROP"):
                if af == 4:
                    src, dst = "192.0.2.1", "198.51.100.1"
                else:
                    src, dst = "2001:db8:1::1", "2001:db8:2::1"
                dport = 12530 if verdict == "ACCEPT" else 12531
                rules = (
                    "*filter\n"
                    ":INPUT DROP [0:0]\n"
                    ":FORWARD DROP [0:0]\n"
                    ":OUTPUT ACCEPT [0:0]\n"
                    f"-A INPUT -p {proto} -m {proto} --dport 12530 -j ACCEPT\n"
                    f"-A INPUT -p {proto} -m {proto} --dport 12531 -j DROP\n"
                    "COMMIT\n"
                )
                specs.append({
                    "id": f"calibration-{len(specs) + 1:02d}",
                    "af": af, "proto": proto, "verdict": verdict,
                    "expectedStopLine": 5 if verdict == "ACCEPT" else 6,
                    "packet": {"src": src, "dst": dst, "proto": proto,
                               "sport": 32501, "dport": dport},
                    "rules": rules,
                })
    return specs


def derive_terminal(rules_text, stop_line):
    """Derive the expected verdict from a source stop line (same rule as pilot.mbtx)."""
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


def check_isolation(rec, env, packet, label):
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
    expect(len(route_lines) > 0, True, f"{label}: missing recorded routes")
    expect(all(" dev lo " in ln and "default" not in ln for ln in route_lines), True,
           f"{label}: pre-existing non-loopback route")
    expect(rec["preRoutesLoopbackOnly"], True, f"{label}.preRoutesLoopbackOnly")
    expect(rec["routeIsLo"], True, f"{label}.routeIsLo")
    expect(rec["routeGet"]["exit"], 0, f"{label}.routeGet")
    expect(" dev lo " in (" " + rec["routeGet"]["stdout"] + " "), True,
           f"{label}: destination route")
    expect({a["addr"] for a in rec["addrAdd"]}, {packet["src"], packet["dst"]},
           f"{label}.addrAdd")
    expect(all(a["exit"] == 0 for a in rec["addrAdd"]), True, f"{label}: addr add")
    expect(packet["src"] in rec["addrShow"] and packet["dst"] in rec["addrShow"], True,
           f"{label}: configured addresses missing from addrShow")
    expect(rec["restoreTest"]["exit"], 0, f"{label}.restoreTest")
    expect(rec["restore"]["exit"], 0, f"{label}.restore")
    expect(rec["ruleMapOk"], True, f"{label}.ruleMapOk")
    expect(rec["ruleMapProblems"], [], f"{label}.ruleMapProblems")
    send = rec["send"]
    expect(send.get("bind"), "ok", f"{label}.send.bind")
    if packet["proto"] == "udp":
        expect(send.get("bytes"), 9, f"{label}.send.bytes")
    else:
        expect(send.get("connect_ex"), LINUX_EINPROGRESS, f"{label}.send.connect_ex")


def recompute(rec, rules, packet, label):
    """Rebuild all verdict claims from the raw tables and check every invariant."""
    src_chains, input_policy_line = parse_source(rules)
    expect("OUTPUT" not in src_chains, True, f"{label}: rules must not touch OUTPUT")
    expect(rec["inputPolicyLine"], input_policy_line, f"{label}.inputPolicyLine")
    policy_action = input_policy_action(rules)

    pol_before, rules_before = parse_save(rec["before"])
    pol_after, rules_after = parse_save(rec["after"])
    expect(all(pk == 0 and by == 0 for _, pk, by, _ in rules_before), True,
           f"{label}: nonzero rule counter before packet")
    expect(all(v[1] == 0 and v[2] == 0 for v in pol_before.values()), True,
           f"{label}: nonzero policy counter before packet")
    cb, ca = chain_rules(rules_before), chain_rules(rules_after)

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

    # The loaded tables must keep identical rule text before and after the packet.
    for chain, entries in cb.items():
        entries_a = ca.get(chain, [])
        expect(len(entries_a), len(entries), f"{label}: chain {chain} changed size")
        for idx, ((_, _, rest), (_, _, rest_a)) in enumerate(zip(entries, entries_a)):
            expect(rest_a, rest, f"{label}: {chain}[{idx}] rule text changed")

    # The OUTPUT guard must match the exact tuple and drop everything else.
    out_before = cb.get("OUTPUT", [])
    expect(len(out_before), 2, f"{label}: OUTPUT guard rule count")
    guard = parse_guard(out_before[0][2].split(), label)
    expect(guard["-o"], "lo", f"{label}: OUTPUT guard -o")
    expect(guard["-p"], packet["proto"], f"{label}: OUTPUT guard -p")
    expect(guard["-m"], packet["proto"], f"{label}: OUTPUT guard -m")
    expect(guard["--sport"], str(packet["sport"]), f"{label}: OUTPUT guard --sport")
    expect(guard["--dport"], str(packet["dport"]), f"{label}: OUTPUT guard --dport")
    for opt, key in (("-s", "src"), ("-d", "dst")):
        try:
            iface = ipaddress.ip_interface(guard[opt])
        except ValueError:
            iface = None
        plen = 128 if ":" in packet[key] else 32
        expect(iface is not None and iface.ip == ipaddress.ip_address(packet[key])
               and iface.network.prefixlen == plen, True, f"{label}: OUTPUT guard {opt}")
    expect(guard["-j"], "ACCEPT", f"{label}: OUTPUT guard target")
    expect(out_before[1][2], "-j DROP", f"{label}: OUTPUT guard terminator")

    # Recompute deltas, matched lines and the unique terminal event.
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
    expect(rec["problems"], [], f"{label}.problems")
    expect(rec["matchedLines"], sorted(matched), f"{label}.matchedLines")
    expect(rec["terminalHits"], terminal, f"{label}.terminalHits")
    expect(pol_before["INPUT"][0], policy_action, f"{label}: before INPUT policy")
    expect(pol_after["INPUT"][0], policy_action, f"{label}: after INPUT policy")
    policy_delta = pol_after["INPUT"][1] - pol_before["INPUT"][1]
    expect(rec["inputPolicyDelta"], policy_delta, f"{label}.inputPolicyDelta")
    expect(rec["outputAcceptDelta"], 1, f"{label}.outputAcceptDelta")
    expect(output_accept_delta, 1, f"{label}: recomputed output accept delta")

    if len(terminal) == 1 and policy_delta == 0:
        reason, verdict, stop_line = "ruleVerdict", terminal[0][1], terminal[0][0]
    elif len(terminal) == 0 and policy_delta == 1:
        reason, verdict, stop_line = "defaultPolicy", policy_action, input_policy_line
    else:
        raise ValueError(f"{label}: no unique terminal event")
    expect(rec["reason"], reason, f"{label}.reason")
    expect(rec["verdict"], verdict, f"{label}.verdict")
    expect(rec["stopLine"], stop_line, f"{label}.stopLine")
    expect(derive_terminal(rules, stop_line), (reason, verdict),
           f"{label}: stop line does not carry the claimed verdict")
    return {
        "verdict": verdict,
        "stopLine": stop_line,
        "reason": reason,
        "matchedLines": rec["matchedLines"],
        "terminalHits": rec["terminalHits"],
        "inputPolicyDelta": policy_delta,
        "outputAcceptDelta": output_accept_delta,
    }


def check_round(records, rows, observed, env):
    """Validate one round; returns dict id -> normalized observation."""
    expected_ids = []
    for row in rows:
        for idx in range(len(row["cases"])):
            expected_ids.append(f"{row['family']}-v{row['af']}-{idx:02d}")
    calibrations = [r for r in records if r.get("kind") == "calibration"]
    queries = [r for r in records if r.get("kind") == "query"]
    expect(len(records), len(queries) + len(calibrations), "record kinds")
    expect(len(calibrations), 8, "calibration count")
    expect(len(queries), 240, "query count")
    expect([r["id"] for r in queries], expected_ids, "query order and ids")

    specs = calibration_specs()
    expect([r["id"] for r in calibrations], [s["id"] for s in specs],
           "calibration order and ids")
    for rec, spec in zip(calibrations, specs):
        label = spec["id"]
        expect((rec["af"], rec["proto"]), (spec["af"], spec["proto"]), f"{label}: identity")
        expect(rec["expectedVerdict"], spec["verdict"], f"{label}.expectedVerdict")
        expect(rec["expectedStopLine"], spec["expectedStopLine"], f"{label}.expectedStopLine")
        expect(rec["calibrationOk"], True, f"{label}.calibrationOk")
        check_isolation(rec, env, spec["packet"], label)
        normalized = recompute(rec, spec["rules"], spec["packet"], label)
        expect(normalized["verdict"], spec["verdict"], f"{label}.verdict")
        expect(normalized["stopLine"], spec["expectedStopLine"], f"{label}.stopLine")
        expect(normalized["reason"], "ruleVerdict", f"{label}.reason")

    results = {}
    iter_queries = iter(queries)
    for row in rows:
        for idx in range(len(row["cases"])):
            rec = next(iter_queries)
            label = f"{row['family']}-v{row['af']}-{idx:02d}"
            expect(rec["id"], label, "record id")
            expect((rec["family"], rec["af"], rec["case"]), (row["family"], row["af"], idx),
                   f"{label}: identity")
            packet = rec["packet"]
            src, dst, proto, sport, dport = row["cases"][idx][:5]
            expect((packet["src"], packet["dst"], packet["proto"], packet["sport"],
                    packet["dport"]), (src, dst, proto, sport, dport),
                   f"{label}: packet tuple")
            expect(rec["rulesSha256LF"], row["sha256LF"], f"{label}.rulesSha256LF")
            check_isolation(rec, env, packet, label)
            normalized = recompute(rec, row["rules"], packet, label)
            stop_list = observed[f"{row['family']}-v{row['af']}"]
            expect(normalized["stopLine"], stop_list[idx], f"{label}: observations stop line")
            expect(derive_terminal(row["rules"], stop_list[idx]), (normalized["reason"],
                                                                   normalized["verdict"]),
                   f"{label}: observations verdict")
            results[label] = normalized
    expect(len(results), 240, "unique query observations")
    return results


def summarize(results, rows):
    primary_accept = primary_drop = pair_accept = pair_drop = 0
    for row in rows:
        family = row["family"]
        number = int(family.rsplit("p", 1)[1])
        primary_af = 4 if number % 2 == 1 else 6
        for idx in range(len(row["cases"])):
            rid = f"{family}-v{row['af']}-{idx:02d}"
            v = results[rid]["verdict"]
            if row["af"] == primary_af:
                if v == "ACCEPT":
                    primary_accept += 1
                else:
                    primary_drop += 1
            else:
                if v == "ACCEPT":
                    pair_accept += 1
                else:
                    pair_drop += 1
    expect((primary_accept, primary_drop), (49, 71), "primary group counts")
    expect((pair_accept, pair_drop), (49, 71), "pair group counts")
    return {
        "queries": len(results),
        "accepted": primary_accept + pair_accept,
        "dropped": primary_drop + pair_drop,
        "primary": {"ACCEPT": primary_accept, "DROP": primary_drop},
        "pair": {"ACCEPT": pair_accept, "DROP": pair_drop},
    }


def verify():
    pilot_bytes = PILOT.read_bytes()
    pilot = json.loads(pilot_bytes)
    obs = json.loads(OBSERVATIONS.read_text(encoding="utf-8"))
    expect(obs["sha256"]["pilot.json"], sha256_lf(pilot_bytes), "frozen pilot digest")
    expect(obs["scope"], "synthetic-loopback-01", "observation scope")
    for row in pilot:
        expect(sha256_lf(row["rules"].encode()), row["sha256LF"],
               f"{row['family']}-v{row['af']} rules digest")
    env = json.loads(ENVIRONMENT.read_text(encoding="utf-8"))
    expect(env["scope"], "synthetic-loopback-01", "environment scope")
    expect(env["pilot"]["sha256LF"], sha256_lf(pilot_bytes), "environment pilot digest")
    expect(env["probe"]["sha256LF"], sha256_lf(PROBE.read_bytes()), "environment probe digest")
    expect(env["host"]["uid"] != 0, True, "probe ran as an unprivileged user")
    expect(len(env["rounds"]), 2, "two recorded rounds")
    expect([item["file"] for item in env["rounds"]], ["round1.jsonl", "round2.jsonl"],
           "round file names")
    expect(len({item["sha256LF"] for item in env["rounds"]}), 2,
           "round digests must differ")
    expect(bool(env["linux"].get("kernel")) and bool(env["linux"].get("os")), True,
           "environment kernel/os")
    expect(all(bool(env["tools"].get(name)) for name in ("iptables", "ip6tables", "nft")),
           True, "environment tools")
    expect(bool(env.get("python")), True, "environment python")
    expect(bool(env.get("isolation")), True, "environment isolation")

    rounds = []
    for item in env["rounds"]:
        expect((item["records"], item["queries"], item["calibrations"]), (248, 240, 8),
               f"{item['file']} counts")
        path = HERE / item["file"]
        data = path.read_bytes()
        expect(sha256_lf(data), item["sha256LF"], f"{item['file']} digest")
        records = [json.loads(line) for line in data.decode("utf-8").splitlines() if line]
        expect(len(records), item["records"], f"{item['file']} record count")
        results = check_round(records, pilot, obs["stopLines"], env)
        rounds.append(results)

    first, second = rounds
    expect(sorted(first), sorted(second), "round ids")
    for rid in first:
        a, b = first[rid], second[rid]
        expect(a, b, f"{rid}: round1/round2 differ")
        key, case_text = rid.rsplit("-", 1)
        expect(b["stopLine"], obs["stopLines"][key][int(case_text)], f"{rid}: observations")
    summary = summarize(first, pilot)
    print("PASS", json.dumps(summary, sort_keys=True))


def self_test():
    """Confirm that damaged copies of a real round are rejected."""
    pilot = json.loads(PILOT.read_text(encoding="utf-8"))
    obs = json.loads(OBSERVATIONS.read_text(encoding="utf-8"))
    env = json.loads(ENVIRONMENT.read_text(encoding="utf-8"))
    path = HERE / env["rounds"][0]["file"]
    original = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]

    def expect_reject(mutate, field):
        damaged = json.loads(json.dumps(original))
        mutate(damaged)
        try:
            check_round(damaged, pilot, obs["stopLines"], env)
        except ValueError as exc:
            if field not in str(exc):
                raise
        else:
            raise ValueError(f"damaged probe record accepted ({field})")

    def queries(recs):
        return [r for r in recs if r["kind"] == "query"]

    def swap_verdicts(recs):
        qs = queries(recs)
        i = next(i for i, r in enumerate(qs) if r["verdict"] == "ACCEPT")
        j = next(i for i, r in enumerate(qs) if r["verdict"] == "DROP")
        qs[i]["verdict"], qs[j]["verdict"] = qs[j]["verdict"], qs[i]["verdict"]

    def swap_records(recs):
        qs = queries(recs)
        i0, i1 = recs.index(qs[0]), recs.index(qs[1])
        recs[i0], recs[i1] = recs[i1], recs[i0]

    def alter_counter(recs):
        q = next(r for r in queries(recs) if re.search(r"\[1:\d+\] -A INPUT ", r["after"]))
        q["after"] = re.sub(r"\[1:(\d+)\] -A INPUT ", r"[2:\1] -A INPUT ", q["after"], count=1)

    def alter_stop(recs):
        q = queries(recs)[0]
        q["stopLine"] = 2 if q["stopLine"] != 2 else 5

    def drop_record(recs):
        recs.pop()

    def claim_not_lo(recs):
        queries(recs)[0]["routeIsLo"] = False

    def tamper_calibration(recs):
        recs[0]["stopLine"] = 6 if recs[0]["stopLine"] == 5 else 5

    def widen_guard(recs):
        q = queries(recs)[0]
        for field in ("before", "after"):
            q[field] = re.sub(
                r"(-A OUTPUT )-s \S+ ", r"\g<1>-s 0.0.0.0/0 ", q[field], count=1
            )

    def alter_rule_text(recs):
        q = queries(recs)[0]
        q["after"] = q["after"].replace("--dport 12530", "--dport 12531", 1)

    def nonzero_before(recs):
        q = queries(recs)[0]
        q["before"] = q["before"].replace("[0:0] -A INPUT", "[7:2000] -A INPUT", 1)

    def negate_guard(recs):
        q = queries(recs)[0]
        for field in ("before", "after"):
            q[field] = q[field].replace("-A OUTPUT -s ", "-A OUTPUT ! -s ", 1)

    def wrong_prefix(recs):
        q = queries(recs)[0]
        for field in ("before", "after"):
            q[field] = re.sub(r"(-A OUTPUT -s \S+)/32 ", r"\1/24 ", q[field], count=1)

    expect_reject(swap_verdicts, "verdict")
    expect_reject(swap_records, "query order")
    expect_reject(alter_counter, "recomputed counter problems")
    expect_reject(alter_stop, "stopLine")
    expect_reject(drop_record, "query count")
    expect_reject(claim_not_lo, "routeIsLo")
    expect_reject(tamper_calibration, "stopLine")
    expect_reject(widen_guard, "OUTPUT guard")
    expect_reject(alter_rule_text, "rule text changed")
    expect_reject(nonzero_before, "nonzero rule counter before packet")
    expect_reject(negate_guard, "negated guard token")
    expect_reject(wrong_prefix, "OUTPUT guard -s")
    print("PASS rejected swapped verdicts, reordered records, altered counters, stop lines, "
          "missing records, failed route checks, tampered calibrations, widened guards, "
          "rewritten rules, nonzero before counters, negated guards and wrong guard prefix")


if __name__ == "__main__":
    verify()
    self_test()
