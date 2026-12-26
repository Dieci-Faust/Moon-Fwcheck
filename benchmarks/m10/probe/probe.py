#!/usr/bin/env python3
"""M10.2 dual-stack loopback kernel probe (unprivileged WSL2/Linux).

For every pilot configuration and query this program starts a fresh
user+network namespace with ``unshare -Urn`` as the *unprivileged* caller,
brings up loopback, verifies that the namespace differs from its parent and
contains only loopback, configures the query addresses on ``lo``, runs
``iptables-restore --test`` and then ``iptables-restore``, reads the rule
counters, sends exactly one TCP SYN or UDP datagram, and reads the counters
again.  It writes one JSON record per query with the raw counter tables before
and after the packet.

The probe never receives the handwritten expected verdict from pilot.json:
only the five-tuple and the ruleset are passed to the worker.  The recorded
evidence is checked offline by ``verify_probe.py``.

Usage (inside WSL2/Linux, as a non-root user):

    python3 benchmarks/m10/probe/probe.py --out benchmarks/m10/probe

Nothing here touches the host firewall: every command runs inside a private
network namespace that is torn down when the worker exits.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PILOT = REPO / "benchmarks/m10/pilot.json"
UNSHARE = shutil.which("unshare") or "/usr/bin/unshare"
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = dict(os.environ)
ENV["PATH"] = PATH


def sha256_lf(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def run(args, text_in=None):
    p = subprocess.run(args, input=text_in, capture_output=True, text=True, env=ENV)
    return p.returncode, p.stdout, p.stderr


def parse_save(text):
    """Parse ``iptables-save -c`` text into policies and ordered rules.

    Returns (policies, rules) where policies maps chain -> (policy, packets,
    bytes) and rules is a list of (chain, packets, bytes, rest).
    """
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
    """Return chain -> [(1-based line number, rule text)], and INPUT line."""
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


def target_of(rest):
    m = re.search(r"(?:^| )-[jg] (\S+)$", rest)
    return m.group(1) if m else None


def comparable_tokens(rest):
    """iptables-save spells out ``-m tcp``/``-m udp`` that restore accepts implicitly."""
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


def worker():
    """Runs inside a fresh user+network namespace; reads one spec on stdin."""
    spec = json.load(sys.stdin)
    out = {"id": spec.get("id"), "kind": spec.get("kind", "query")}
    try:
        af = spec["af"]
        family = socket.AF_INET if af == 4 else socket.AF_INET6
        ipt = "iptables" if af == 4 else "ip6tables"
        ipt_save = ipt + "-save"
        ipt_restore = ipt + "-restore"
        ipbin = "ip"
        ipfam = ["-4"] if af == 4 else ["-6"]

        out["hostUid"] = spec.get("hostUid")
        out["workerEuid"] = os.geteuid()
        out["netnsInode"] = os.stat("/proc/self/ns/net").st_ino
        out["netnsDiffers"] = out["netnsInode"] != spec.get("hostNetns")
        if not out["netnsDiffers"]:
            raise RuntimeError("network namespace equals parent")

        rc, so, se = run([ipbin, "-o", "link", "show"])
        out["linksBefore"] = so
        out["interfacesBefore"] = [
            ln.split(": ")[1].split("@")[0]
            for ln in so.splitlines()
            if ": " in ln
        ]
        if out["interfacesBefore"] != ["lo"]:
            raise RuntimeError("unexpected interfaces: " + repr(out["interfacesBefore"]))

        rc, so, se = run([ipbin, "link", "set", "lo", "up"])
        out["loUp"] = {"exit": rc, "stderr": se.strip()}
        if rc != 0:
            raise RuntimeError("lo up failed: " + se)

        rc, pre_rules, se = run([ipt_save, "-c"])
        out["preRules"] = pre_rules
        pre_policies, pre_loaded = parse_save(pre_rules)
        out["preRulesClean"] = (
            len(pre_loaded) == 0
            and all(v[0] == "ACCEPT" for v in pre_policies.values())
        )
        if not out["preRulesClean"]:
            raise RuntimeError("pre-existing rules present")

        rc, pre_routes, se = run([ipbin] + ipfam + ["route", "show", "table", "all"])
        out["preRoutes"] = pre_routes
        route_lines = [ln for ln in pre_routes.splitlines() if ln.strip()]
        out["preRoutesLoopbackOnly"] = bool(route_lines) and all(
            " dev lo " in ln and "default" not in ln for ln in route_lines
        )
        if not out["preRoutesLoopbackOnly"]:
            raise RuntimeError("pre-existing non-loopback route")

        added = []
        for a in dict.fromkeys([spec["src"], spec["dst"]]):
            plen = 32 if af == 4 else 128
            rc, so, se = run(
                [ipbin] + ipfam + ["addr", "add", f"{a}/{plen}", "dev", "lo"]
            )
            added.append({"addr": a, "exit": rc, "stderr": se.strip()})
        out["addrAdd"] = added
        if any(a["exit"] != 0 for a in added):
            raise RuntimeError("address add failed: " + repr(added))
        rc, so, se = run([ipbin] + ipfam + ["-o", "addr", "show", "dev", "lo"])
        out["addrShow"] = so
        rc, so, se = run([ipbin] + ipfam + ["route", "get", spec["dst"]])
        out["routeGet"] = {"exit": rc, "stdout": so.strip(), "stderr": se.strip()}
        out["routeIsLo"] = rc == 0 and " dev lo " in (" " + so + " ")
        if not out["routeIsLo"]:
            raise RuntimeError("destination route is not lo: " + so.strip())

        rules_text = spec["rules"]
        rc, so, se = run([ipt_restore, "--test"], text_in=rules_text)
        out["restoreTest"] = {"exit": rc, "stdout": so, "stderr": se.strip()}
        if rc != 0:
            raise RuntimeError("restore --test failed: " + se)
        rc, so, se = run([ipt_restore], text_in=rules_text)
        out["restore"] = {"exit": rc, "stdout": so, "stderr": se.strip()}
        if rc != 0:
            raise RuntimeError("restore failed: " + se)

        src_chains, input_policy_line = parse_source(rules_text)
        out["inputPolicyLine"] = input_policy_line

        # An OUTPUT guard leaves only the exact query tuple; loopback replies
        # (RST / ICMP port unreachable) are dropped before they can reach INPUT.
        proto = spec["proto"]
        guard = [
            ipt, "-A", "OUTPUT", "-o", "lo", "-p", proto, "-m", proto,
            "-s", spec["src"], "--sport", str(spec["sport"]),
            "-d", spec["dst"], "--dport", str(spec["dport"]), "-j", "ACCEPT",
        ]
        rc, so, se = run(guard)
        if rc != 0:
            raise RuntimeError("output guard accept failed: " + se)
        rc, so, se = run([ipt, "-A", "OUTPUT", "-j", "DROP"])
        if rc != 0:
            raise RuntimeError("output guard drop failed: " + se)

        rc, before, se = run([ipt_save, "-c"])
        out["before"] = before
        pol_before, rules_before = parse_save(before)

        before_chains = {}
        for chain, pkts, byts, rest in rules_before:
            before_chains.setdefault(chain, []).append(rest)
        mapping = {}
        mismatches = []
        for chain, entries in src_chains.items():
            if chain == "OUTPUT":
                continue  # the guard was appended to OUTPUT
            got = before_chains.get(chain, [])
            if len(got) != len(entries):
                mismatches.append(f"chain {chain}: source {len(entries)} loaded {len(got)}")
                continue
            for idx, ((line_no, src_rest), loaded_rest) in enumerate(zip(entries, got)):
                if comparable_tokens(src_rest) != comparable_tokens(loaded_rest):
                    mismatches.append(
                        f"{chain}[{idx}] line {line_no}: {src_rest!r} != {loaded_rest!r}"
                    )
                mapping[(chain, idx)] = (line_no, target_of(loaded_rest))
        for chain in before_chains:
            if chain != "OUTPUT" and chain not in src_chains:
                mismatches.append(f"unexpected loaded chain {chain}")
        out["ruleMapOk"] = not mismatches
        out["ruleMapProblems"] = mismatches[:8]

        # Send exactly one packet.
        src, dst = spec["src"], spec["dst"]
        sport, dport = spec["sport"], spec["dport"]
        if af == 4:
            src_addr, dst_addr = (src, sport), (dst, dport)
        else:
            src_addr, dst_addr = (src, sport, 0, 0), (dst, dport, 0, 0)
        send = {}
        if proto == "udp":
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.settimeout(0.5)
            try:
                s.bind(src_addr)
                send["bind"] = "ok"
            except OSError as e:
                send["bind"] = f"err {e.errno} {e}"
            try:
                send["bytes"] = s.sendto(b"m10-probe", dst_addr)
            except OSError as e:
                send["send"] = f"err {e.errno} {e}"
            time.sleep(0.05)
        else:
            s = socket.socket(family, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                s.bind(src_addr)
                send["bind"] = "ok"
            except OSError as e:
                send["bind"] = f"err {e.errno} {e}"
            try:
                rc2 = s.connect_ex(dst_addr)
                send["connect_ex"] = rc2
                send["connect_ex_name"] = errno.errorcode.get(rc2, str(rc2))
            except OSError as e:
                send["connect"] = f"err {e.errno} {e}"
            time.sleep(0.05)
        out["send"] = send
        if send.get("bind") != "ok":
            raise RuntimeError("bind failed: " + repr(send))
        if proto == "udp" and send.get("bytes") != 9:
            raise RuntimeError("udp send failed: " + repr(send))
        if proto == "tcp" and send.get("connect_ex") != errno.EINPROGRESS:
            raise RuntimeError("tcp connect failed: " + repr(send))
        rc, after, se = run([ipt_save, "-c"])
        out["after"] = after
        try:
            s.close()
        except Exception:
            pass

        pol_after, rules_after = parse_save(after)
        after_chains = {}
        for chain, pkts, byts, rest in rules_after:
            after_chains.setdefault(chain, []).append((pkts, byts, rest))
        before_chain_pairs = {}
        for chain, pkts, byts, rest in rules_before:
            before_chain_pairs.setdefault(chain, []).append((pkts, byts, rest))

        problems = []
        matched = []
        terminal = []
        output_accept_delta = None
        for chain, entries in before_chain_pairs.items():
            entries_a = after_chains.get(chain, [])
            if len(entries_a) != len(entries):
                problems.append(f"chain {chain} count changed")
                continue
            for idx, ((pk_b, _, rest), (pk_a, _, rest_a)) in enumerate(zip(entries, entries_a)):
                if rest_a != rest:
                    problems.append(f"{chain}[{idx}] rule text changed")
                    continue
                d = pk_a - pk_b
                if d not in (0, 1):
                    problems.append(f"{chain}[{idx}] delta {d}")
                    continue
                if chain == "OUTPUT":
                    if idx == 0:
                        output_accept_delta = d
                    continue
                if d == 1:
                    line_no, target = mapping.get((chain, idx), (None, None))
                    if line_no is None:
                        problems.append(f"{chain}[{idx}] no source mapping")
                    else:
                        matched.append(line_no)
                    if target in ("ACCEPT", "DROP", "REJECT"):
                        terminal.append([line_no, target, chain, idx])
        pol_delta = (
            pol_after.get("INPUT", ("?", 0, 0))[1] - pol_before.get("INPUT", ("?", 0, 0))[1]
        )
        out["matchedLines"] = sorted(matched)
        out["terminalHits"] = terminal
        out["inputPolicyDelta"] = pol_delta
        out["outputAcceptDelta"] = output_accept_delta
        out["problems"] = problems

        if not problems and len(terminal) == 1 and pol_delta == 0:
            out["stopLine"] = terminal[0][0]
            out["verdict"] = terminal[0][1]
            out["reason"] = "ruleVerdict"
        elif not problems and len(terminal) == 0 and pol_delta == 1:
            out["stopLine"] = input_policy_line
            out["verdict"] = pol_after["INPUT"][0]
            out["reason"] = "defaultPolicy"
        else:
            out["stopLine"] = None
            out["verdict"] = None
            out["reason"] = "insufficient"
        out["ok"] = out["stopLine"] is not None and not mismatches
    except Exception as e:  # recorded, never inferred from a timeout
        out["error"] = repr(e)
        out["ok"] = False
    json.dump(out, sys.stdout, sort_keys=True)


def run_worker(spec):
    cmd = [UNSHARE, "-Urn", "--", sys.executable, os.path.abspath(__file__), "--worker"]
    try:
        p = subprocess.run(
            cmd, input=json.dumps(spec), capture_output=True, text=True, timeout=60, env=ENV
        )
    except subprocess.TimeoutExpired:
        return {"id": spec["id"], "kind": spec.get("kind", "query"), "ok": False,
                "error": "worker timeout"}
    if p.returncode != 0 or not p.stdout.strip():
        return {"id": spec["id"], "kind": spec.get("kind", "query"), "ok": False,
                "error": f"worker rc={p.returncode}", "stderr": p.stderr[-2000:]}
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {"id": spec["id"], "kind": spec.get("kind", "query"), "ok": False,
                "error": "worker produced invalid JSON", "stdout": p.stdout[-2000:]}


def calibrations():
    """Two families, two protocols and two verdicts: eight independent controls."""
    items = []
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
                items.append({
                    "kind": "calibration",
                    "id": f"calibration-{len(items) + 1:02d}",
                    "af": af, "proto": proto, "verdict": verdict,
                    "expectedStopLine": 5 if verdict == "ACCEPT" else 6,
                    "src": src, "dst": dst, "sport": 32501, "dport": dport,
                    "rules": rules,
                })
    return items


def environment_info(host_uid, host_netns, round_files, pilot_path):
    os_release = ""
    try:
        os_release = Path("/etc/os-release").read_text(encoding="utf-8")
    except OSError:
        pass
    pretty = ""
    for line in os_release.splitlines():
        if line.startswith("PRETTY_NAME="):
            pretty = line.split("=", 1)[1].strip().strip('"')
    tools = {}
    for name, args in [
        ("iptables", ["iptables", "--version"]),
        ("ip6tables", ["ip6tables", "--version"]),
        ("nft", ["nft", "--version"]),
    ]:
        rc, so, se = run(args)
        tools[name] = (so or se).strip()
    try:
        pilot_display = str(pilot_path.resolve().relative_to(REPO))
    except ValueError:
        pilot_display = str(pilot_path)
    return {
        "scope": "synthetic-loopback-01",
        "pilot": {
            "path": pilot_display,
            "sha256LF": sha256_lf(pilot_path.read_bytes()),
        },
        "probe": {
            "path": "benchmarks/m10/probe/probe.py",
            "sha256LF": sha256_lf(Path(__file__).read_bytes()),
        },
        "host": {"uid": host_uid, "netnsInode": host_netns},
        "linux": {
            "kernel": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "os": pretty,
        },
        "python": platform.python_version(),
        "tools": tools,
        "isolation": "one fresh unshare -Urn user and network namespace per query",
        "rounds": round_files,
    }


def main():
    if "--worker" in sys.argv:
        worker()
        return
    import argparse

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(HERE), help="directory for round files")
    ap.add_argument("--pilot", default=str(PILOT))
    ap.add_argument("--rounds", type=int, default=2)
    args = ap.parse_args()

    if not sys.platform.startswith("linux"):
        raise SystemExit("probe.py must run inside WSL2 or Linux")
    host_uid = os.geteuid()
    if host_uid == 0:
        raise SystemExit("refusing to run as root: the probe must be unprivileged")
    host_netns = os.stat("/proc/self/ns/net").st_ino

    pilot_path = Path(args.pilot).resolve()
    rows = json.loads(pilot_path.read_text(encoding="utf-8"))
    if len(rows) != 20 or any(len(r["cases"]) != 12 for r in rows):
        raise SystemExit("unexpected pilot shape")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    cal = calibrations()
    round_files = []
    any_failed = False

    for round_no in range(1, args.rounds + 1):
        records = []
        print(f"round {round_no}: calibrations", flush=True)
        for item in cal:
            spec = {k: item[k] for k in ("kind", "id", "af", "proto", "src", "dst", "sport", "dport", "rules")}
            spec["hostUid"] = host_uid
            spec["hostNetns"] = host_netns
            res = run_worker(spec)
            rec = {
                "kind": "calibration", "id": item["id"], "af": item["af"],
                "proto": item["proto"], "expectedVerdict": item["verdict"],
                "expectedStopLine": item["expectedStopLine"],
            }
            rec.update(res)
            rec["calibrationOk"] = (
                res.get("ok") is True
                and res.get("verdict") == item["verdict"]
                and res.get("stopLine") == item["expectedStopLine"]
            )
            if not rec["calibrationOk"]:
                any_failed = True
            records.append(rec)

        total = sum(len(r["cases"]) for r in rows)
        done = 0
        for row in rows:
            family, af = row["family"], row["af"]
            for idx, case in enumerate(row["cases"]):
                src, dst, proto, sport, dport = case[:5]  # no handwritten label
                rec_id = f"{family}-v{af}-{idx:02d}"
                spec = {
                    "kind": "query", "id": rec_id, "af": af,
                    "rules": row["rules"], "src": src, "dst": dst,
                    "proto": proto, "sport": sport, "dport": dport,
                    "hostUid": host_uid, "hostNetns": host_netns,
                }
                res = run_worker(spec)
                rec = {
                    "kind": "query", "id": rec_id, "family": family, "af": af,
                    "case": idx,
                    "packet": {"src": src, "dst": dst, "proto": proto,
                               "sport": sport, "dport": dport},
                    "rulesSha256LF": row["sha256LF"],
                }
                rec.update(res)
                if rec.get("ok") is not True:
                    any_failed = True
                records.append(rec)
                done += 1
                if done % 40 == 0:
                    print(f"round {round_no}: {done}/{total}", flush=True)

        path = out_dir / f"round{round_no}.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as f:
            for rec in records:
                f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        round_files.append({
            "file": path.name,
            "records": len(records),
            "queries": total,
            "calibrations": len(cal),
            "sha256LF": sha256_lf(path.read_bytes()),
        })
        print(f"round {round_no}: wrote {path.name}", flush=True)

    env = environment_info(host_uid, host_netns, round_files, pilot_path)
    (out_dir / "environment.json").write_text(
        json.dumps(env, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(env, indent=2, sort_keys=True))
    if any_failed:
        raise SystemExit("one or more probe records failed")


if __name__ == "__main__":
    main()
