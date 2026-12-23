"""Check trace-path against a hand-written ingress model and single-table replays."""

import argparse
import json
import subprocess
import tempfile
from itertools import product
from pathlib import Path
from types import SimpleNamespace

from check_m8b import REPORT_LIMIT, invalid_constant, run, unique_object
from check_m8b_ranges import expect
from cli_runner import ROOT, build


EXAMPLES = ROOT / "examples" / "path"
RULES = (EXAMPLES / "ingress.v4").read_text(encoding="utf-8")
PUBLIC, APP = "198.51.100.9", "198.51.100.20"
TARGET = f"--to-destination {APP}:8080"
PACKET = dict(src="203.0.113.9", sport=42000, dst=PUBLIC, dport=443, proto="tcp", inIface="eth0")
ROUTE = dict(kind="forward", dst=APP, outIface="br-app")
REQUEST = dict(firstPacketOfNewConnection=True, packet=PACKET, route=ROUTE, maxSteps=10)


def packet(p):
    return dict(sourceIp=p["src"], destinationIp=p["dst"], protocol=p["proto"],
                sourcePort=p["sport"], destinationPort=p["dport"],
                inIface=p.get("inIface"), outIface=p.get("outIface"))


def step(chain, line, kind, **event):
    length = len(chain) + 1 if kind == "endOfChain" else 2
    return dict(chain=chain, span=dict(line=line, column=1, length=length), event=dict(kind=kind, **event))


def model(port, kind, iface):
    """Evaluate the ten-line example without using any CLI results, even for routing."""
    before = PACKET | dict(dport=port, inIface=iface)
    mapped = (iface, before["proto"], before["dst"], port) == ("eth0", "tcp", PUBLIC, 443)
    after = before | dict(dst=APP, dport=8080) if mapped else before
    local = kind == "local"
    route = dict(kind=kind, dst=after["dst"])
    if not local:
        route["outIface"] = "br-app"
    query = REQUEST | dict(packet=before, route=route)
    chain = "INPUT" if local else "FORWARD"
    routing = dict(dst=after["dst"], route=route, entryChain=chain)

    # Preserve the original single-table evidence. Only the path interpreter
    # can account for the otherwise unmodeled target option.
    jump = dict(kind="jump", target="DNAT")
    entry = "PREROUTING"
    if mapped:
        reasons = [dict(kind="unmodeledMatch", conditions=["--to-destination"])]
        steps = [step(entry, 3, "uncertain", action=jump, reasons=reasons)]
        outcome = dict(kind="uncertainMatch", message="match is uncertain")
        rewrite = dict(chain=entry, span=steps[0]["span"], before=packet(before), after=packet(after))
    else:
        steps = [step(entry, 3, "skipped", action=jump), step(entry, 2, "endOfChain")]
        outcome = dict(kind="defaultPolicy", message="default policy ACCEPT", verdict="ACCEPT")
        rewrite = None
    remaining = query["maxSteps"] - len(steps)
    nat = dict(table="nat", tableIndex=0, entryChain=entry, packet=packet(before), steps=steps,
               outcome=outcome, stopChain=entry, stopSpan=steps[-1]["span"], stepsRemaining=remaining,
               result="dnat" if mapped else "unchanged", outputPacket=packet(after), rewrite=rewrite)

    received = after if local else after | dict(outIface=route["outIface"])
    address = (received["dst"], received["dport"])
    allowed = received["inIface"] == "eth0" and received["proto"] == "tcp"
    if local:
        allowed = allowed and address == (PUBLIC, 22)
    else:
        allowed = allowed and address == (APP, 8080) and received["outIface"] == "br-app"
    steps = [step(chain, 8 if local else 9, "matched" if allowed else "skipped", action=dict(kind="accept"))]
    if allowed:
        outcome = dict(kind="ruleVerdict", message="ACCEPT", verdict="ACCEPT")
    else:
        steps.append(step(chain, 6 if local else 7, "endOfChain"))
        outcome = dict(kind="defaultPolicy", message="default policy DROP", verdict="DROP")
    remaining -= len(steps)
    filtering = dict(table="filter", tableIndex=1, entryChain=chain, packet=packet(received), steps=steps,
                     outcome=outcome, stopChain=chain, stopSpan=steps[-1]["span"], stepsRemaining=remaining)
    stop = dict(stage="filter", reason=outcome["kind"], chain=chain, span=filtering["stopSpan"])
    return dict(query=query, nat=nat, routing=routing, filter=filtering, stop=stop, verdict=outcome["verdict"],
                stepsRemaining=remaining, stepsUsed=query["maxSteps"] - remaining)


def single(command, rules, table, chain, p, budget, code):
    flags = {"inIface": "in-iface", "outIface": "out-iface"}
    args = ["trace", "-", "--format", "json", "--table", table, "--chain", chain, "--max-steps", str(budget)]
    args.extend(f"--{flags.get(k, k)}={v}" for k, v in p.items())
    trace, = run(command, args, rules.encode(), code)["traces"]
    return trace


def invoke(command, folder, args, data, status):
    proc = subprocess.run([*command, "trace-path", *args], input=data, cwd=folder, capture_output=True, timeout=30)
    if proc.returncode != status or proc.stderr:
        raise ValueError(f"{args}: expected exit {status}, got {proc.returncode}, "
                         f"stdout={proc.stdout[:200]!r}, stderr={proc.stderr[:300]!r}")
    raw = proc.stdout
    if (not raw.startswith(b"{") or not raw.endswith(b"}\n") or b"\r" in raw or b"\n" in raw[:-1]
            or len(raw) > REPORT_LIMIT):
        raise ValueError("expected a single JSON object with one LF, at most 16 MiB")
    return raw


def check_packets(report, label):
    """Check the evidence even when a missing or stale route ends the path."""
    query, nat = report["query"], report["nat"]
    if nat is None:
        return
    before = packet(query["packet"])
    expect(nat["packet"], before, f"{label}.nat.packet")
    after = nat["outputPacket"]
    if nat["result"] == "dnat":
        last = nat["steps"][-1]
        expect((nat["stopChain"], nat["stopSpan"]), (last["chain"], last["span"]), f"{label}.nat.stop")
        expect(nat["rewrite"], dict(chain=last["chain"], span=last["span"], before=before, after=after),
               f"{label}.nat.rewrite")
        expect(after, before | dict(destinationIp=after["destinationIp"], destinationPort=after["destinationPort"]),
               f"{label}.nat.outputPacket")
    else:
        expect(nat["rewrite"], None, label)
        expect(after, before if nat["result"] == "unchanged" else None, label)
    if after is None:
        expect((report["routing"], report["filter"]), (None, None), label)
        return
    route = query.get("route")
    dst = after["destinationIp"]
    entry = None
    if route and route["dst"] == dst:
        entry = "INPUT" if route["kind"] == "local" else "FORWARD"
    expect(report["routing"], dict(dst=dst, route=route, entryChain=entry), f"{label}.routing")
    if entry is None:
        expect(report["filter"], None, label)
    else:
        expect(report["filter"]["entryChain"], entry, label)
        expect(report["filter"]["packet"], after | dict(outIface=route.get("outIface")), label)


class Check:
    def __init__(self, commands, folder):
        self.commands = commands
        self.folder = folder
        self.count = self.replays = 0
        self.analysis = {}

    def case(self, label, query, code, *, rules=RULES, example=None, data=None, ignored=()):
        if example:
            # Exercise the actual saved files (including checkout-specific CRLF).
            args, data = ["-", str(EXAMPLES / example)], (EXAMPLES / "ingress.v4").read_bytes()
            source = "stdin.iptables"
            expect(json.loads((EXAMPLES / example).read_bytes()), query, label)
        else:
            source = "ingress.v4"
            (self.folder / source).write_bytes(rules.encode())
            args = [source, "-"]
            if data is None:
                data = json.dumps(query).encode()
        outputs = [invoke(cmd, self.folder, args, data, code) for cmd in self.commands]
        if any(raw != outputs[0] for raw in outputs[1:]):
            raise ValueError(f"{label}: Native and Wasm reports differ")
        report = json.loads(outputs[0].decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
        expect(set(report), {"sourceUri", "family", "parseDiagnostics", "diagnostics", "ignoredTables", "query", "stepsUsed",
                             "stepsRemaining", "nat", "routing", "filter", "verdict", "stop"}, label)
        expect((report["sourceUri"], report["family"], report["query"]), (source, "ipv4", query), label)
        expect(report["ignoredTables"], [dict(table=t, tableIndex=i) for i, t in ignored], label)
        check_packets(report, label)
        # analyze rejects files without any chains. Only trace-path can
        # describe the missing entry point in this otherwise valid table.
        if rules == "*nat\nCOMMIT\n":
            self.analysis[rules] = dict(parseDiagnostics=[], diagnostics=[])
        elif rules not in self.analysis:
            self.analysis[rules] = run(self.commands[0], ["analyze", "-", "--format", "json"],
                                       rules.encode(), 2 if code == 2 else 0)
        for key in ("parseDiagnostics", "diagnostics"):
            expect(report[key], self.analysis[rules][key], f"{label}.{key}")

        # Re-enter through the CLI with the emitted query, including zero remaining steps.
        encoded = json.dumps(report["query"], sort_keys=True, separators=(",", ":")).encode()
        if example:
            (self.folder / "replay.json").write_bytes(encoded)
            replay_args, replay_data = ["-", "replay.json"], data
        else:
            replay_args, replay_data = [source, "-", "--format", "json"], encoded
        for cmd in self.commands:
            if invoke(cmd, self.folder, replay_args, replay_data, code) != outputs[0]:
                raise ValueError(f"{label}: {cmd[0]} query replay changed the report")
        remaining = query["maxSteps"]
        for name in ("nat", "filter"):
            stage = report[name]
            if stage is None:
                continue
            # Even zero-event traces can explain a missing entry or COMMIT.
            # The old CLI does not enforce the path-specific admission checks.
            if (name == "filter" and remaining > 0 and stage["tableIndex"] is not None
                    and stage["outcome"]["kind"] not in ("implicitTable", "missingSeparator")):
                p = stage["packet"]
                req = dict(src=p["sourceIp"], sport=p["sourcePort"], dst=p["destinationIp"],
                           dport=p["destinationPort"], proto=p["protocol"])
                req.update({k: p[k] for k in ("inIface", "outIface") if p[k] is not None})
                for cmd in self.commands:
                    trace = single(cmd, rules, name, stage["entryChain"], req, remaining, code)
                    expect(stage, trace | dict(tableIndex=stage["tableIndex"], stepsRemaining=stage["stepsRemaining"]),
                           f"{label}.filter replay {cmd[0]}")
                self.replays += 1
            remaining -= len(stage["steps"])
            if remaining < 0:
                raise ValueError(f"{label}.{name}: exceeded the shared budget")
            expect(stage["stepsRemaining"], remaining, f"{label}.{name}.stepsRemaining")
        expect((report["stepsUsed"], report["stepsRemaining"]), (query["maxSteps"] - remaining, remaining), label)
        self.count += 1
        return report


def check_matrix(check):
    allowed = []
    for port, kind, iface in product((22, 443), ("local", "forward"), ("eth0", "eth1")):
        label = f"{port}/{kind}/{iface}"
        expected = model(port, kind, iface)
        report = check.case(label, expected["query"], 0)
        expect({k: report[k] for k in expected}, expected, label)
        if report["verdict"] == "ACCEPT":
            allowed.append(label)
    expect(allowed, ["22/local/eth0", "443/forward/eth0"])
    print("PASS ingress model: 8 complete paths, 2 ACCEPT and 6 DROP")


def check_limits(check):
    for port, kind, budget, line in ((22, "local", 3, 8), (443, "forward", 2, 9)):
        query = model(port, kind, "eth0")["query"] | dict(maxSteps=budget)
        exact = check.case(kind, query, 0, example=kind + ".json")
        short = check.case(kind + " short", query | dict(maxSteps=budget - 1), 3)
        expect((exact["verdict"], exact["stepsUsed"], exact["stop"]["span"]["line"]), ("ACCEPT", budget, line))
        expect(short["stop"], exact["stop"] | dict(reason="stepLimit"))
        expect((short["verdict"], short["filter"]["steps"], short["stepsUsed"]), (None, [], budget - 1))

    # Using a local route after DNAT skips line 8. The chain end is another step.
    local = REQUEST | dict(route=dict(kind="local", dst=APP))
    for budget, verdict, reason in ((3, "DROP", "defaultPolicy"), (2, None, "stepLimit")):
        report = check.case(f"local DNAT {budget}", local | dict(maxSteps=budget), 0 if verdict else 3)
        expect((report["verdict"], report["stepsUsed"], report["stop"]["reason"], report["stop"]["span"]["line"]),
               (verdict, budget, reason, 6))
    print("PASS budget: exact steps and one short at entry and chain end")


def check_returns(check):
    # Jump resumes at line 5 after RETURN. Goto takes the entry policy
    # instead, so CHECK sees the original address and falls through.
    rules = """*nat
:PREROUTING ACCEPT
:SUB -
-A PREROUTING -j SUB
-A PREROUTING -p tcp -j DNAT --to-destination 198.51.100.20:8080
-A SUB -p udp -j DROP
-A SUB -j RETURN
COMMIT
*filter
:FORWARD DROP
:CHECK -
-A FORWARD -j CHECK
-A FORWARD -j REJECT
-A CHECK -d 198.51.100.20 -p tcp --dport 8080 -j ACCEPT
COMMIT
"""
    for call, nat, filtering, dst, verdict in (
        ("-j SUB", [4, 6, 7, 5], [12, 14], APP, "ACCEPT"),
        ("-g SUB", [4, 6, 7], [12, 14, 11, 13], PUBLIC, "REJECT"),
    ):
        path = nat + filtering
        for budget in range(1, len(path) + 2):
            label = f"{call} budget {budget}"
            query = REQUEST | dict(route=ROUTE | dict(dst=dst), maxSteps=budget)
            done = budget >= len(path)
            report = check.case(label, query, 0 if done else 3, rules=rules.replace("-j SUB", call))
            trace = report["nat"]["steps"] + (report["filter"] or {}).get("steps", [])
            expect([step["span"]["line"] for step in trace], path[:budget], label)
            if done:
                check_stop(report, "filter", "ruleVerdict", path[-1], verdict)
            else:
                check_stop(report, "nat" if budget < len(nat) else "filter", "stepLimit", path[budget])
    print("PASS jump and goto: every budget up to one beyond the final verdict")


def check_separators(check):
    rule = RULES.splitlines()[2]
    joined = rule.replace("tcp --dport 443", '"tcp"--dport 22')
    child = ':SUB -\n-A FORWARD -j SUB\n[7:42] -I SUB 1 -m comment --comment "x"-j ACCEPT'
    for label, rules, stage, chain, line, column, prefix in (
        ("joined before DNAT", RULES.replace(rule, joined + "\n" + rule), "nat", "PREROUTING", 3, 1, []),
        ("joined negate", RULES.replace(rule, "-A PREROUTING !-s 203.0.113.9 -j DROP"),
         "nat", "PREROUTING", 3, 1, []),
        ("joined filter", RULES.replace("--dport 8080", '--dport "8080"').replace('"8080" -j', '"8080"-j'),
         "filter", "FORWARD", 9, 1, []),
        ("joined child", RULES.replace(RULES.splitlines()[8], child), "filter", "SUB", 11, 8, [10]),
    ):
        report = check.case(label, REQUEST, 3, rules=rules)
        check_stop(report, stage, "missingSeparator", line)
        expect(report["stop"], dict(stage=stage, reason="missingSeparator", chain=chain,
                                    span=dict(line=line, column=column, length=2)), label)
        expect(report[stage]["outcome"], dict(kind="missingSeparator"), label)
        expect([s["span"]["line"] for s in report[stage]["steps"]], prefix, label)
    print("PASS separators: skipped selectors, matched rules and trusted subchain prefix")


def check_stop(report, stage, reason, line=None, verdict=None):
    stop = report["stop"]
    expect((stop["stage"], stop["reason"], (stop["span"] or {}).get("line"), report["verdict"]),
           (stage, reason, line, verdict))
    entered = dict(entry=0, nat=1, routing=2, filter=3)
    for i, name in enumerate(("nat", "routing", "filter")):
        expect(report[name] is not None, i < entered[stage], name)
    if stage in ("entry", "routing"):
        expect((stop["span"], stop["chain"]), (None, None))
    else:
        expect((stop["span"], stop["chain"]), (report[stage]["stopSpan"], report[stage]["stopChain"]))
    if stage == "nat":
        nat = report["nat"]
        expect((nat["result"], nat["rewrite"], nat["outputPacket"]), ("drop" if verdict else "unknown", None, None))


def check_targets(check):
    # Four indistinguishable original traces. Suppress routing so an incorrect
    # rewrite is observable even if a later route check would reject the packet.
    no_route = {k: v for k, v in REQUEST.items() if k != "route"}
    old = model(443, "forward", "eth0")["nat"]
    extra = {"tableIndex", "stepsRemaining", "rewrite", "result", "outputPacket"}
    expected = {k: v for k, v in old.items() if k not in extra}
    for option, dest in ((TARGET, (APP, 8080)), ("--to-destination 198.51.100.21:8081", ("198.51.100.21", 8081)),
                         ("--to-destination", None), (f"{TARGET} {TARGET}", None)):
        rules = RULES.replace(TARGET, option)
        for cmd in check.commands:
            expect(single(cmd, rules, "nat", "PREROUTING", PACKET, 10, 3), expected, option)
        report = check.case(option, no_route, 3, rules=rules)
        expect({k: v for k, v in report["nat"].items() if k not in extra}, expected, option)
        expect(report["nat"]["tableIndex"], 0, option)
        if dest is None:
            check_stop(report, "nat", "unsupportedDnat", 3)
        else:
            check_stop(report, "routing", "missingRoute")
            expect(report["nat"]["outputPacket"], packet(PACKET | dict(dst=dest[0], dport=dest[1])))
            expect(report["routing"], dict(dst=dest[0], route=None, entryChain=None))

    # A partial rewrite must fail the old single-table FORWARD check.
    for changes in ({}, dict(dst=APP), dict(dport=8080)):
        p = PACKET | changes | dict(outIface="br-app")
        for cmd in check.commands:
            trace = single(cmd, RULES, "filter", "FORWARD", p, 9, 0)
            expect((trace["outcome"]["kind"], trace["outcome"]["verdict"], trace["stopSpan"]["line"]),
                   ("defaultPolicy", "DROP", 7))
            expect(trace["steps"], [step("FORWARD", 9, "skipped", action=dict(kind="accept")),
                                    step("FORWARD", 7, "endOfChain")])
    print("PASS compatibility: 4 single-table DNAT traces, 3 incorrect FORWARD packets")


def check_rewrites(check):
    rule = RULES.splitlines()[2]
    other = rule.replace(f"{APP}:8080", "198.51.100.21:8081")
    child = ":SUB -\n-A PREROUTING -j SUB\n" + other + "\n" + rule.replace("PREROUTING", "SUB")
    inserted = other + "\n[7:42] " + rule.replace("-A PREROUTING", "-I PREROUTING 1")
    nat, filt = RULES.split("*filter")
    for label, rules, proto, port, lines, index, column in (
        ("address only", RULES.replace(":8080", ""), "tcp", 443, [3], 0, 1),
        ("UDP", RULES.replace("tcp", "udp"), "udp", 8080, [3], 0, 1),
        ("first rewrite", RULES.replace(rule, rule + "\n" + other), "tcp", 8080, [3], 0, 1),
        ("child terminates NAT", RULES.replace(rule, child), "tcp", 8080, [4, 6], 0, 1),
        ("counter and insert", RULES.replace(rule, inserted), "tcp", 8080, [4], 0, 8),
        ("filter first", "*filter" + filt + nat, "tcp", 8080, [9], 1, 1),
    ):
        before = PACKET | dict(proto=proto)
        report = check.case(label, REQUEST | dict(packet=before), 0, rules=rules)
        n, f = report["nat"], report["filter"]
        expect((n["tableIndex"], f["tableIndex"]), (index, 1 - index), label)
        expect([s["span"]["line"] for s in n["steps"]], lines, label)
        after = before | dict(dst=APP, dport=port)
        expect(n["result"], "dnat", label)
        expect(n["outputPacket"], packet(after), label)
        span = dict(line=lines[-1], column=column, length=2)
        expect(n["steps"][-1]["span"], span, label)
        expect(n["rewrite"], dict(chain="SUB" if len(lines) > 1 else "PREROUTING",
                                  span=span, before=packet(before), after=packet(after)), label)
        expect(f["packet"], packet(after | dict(outIface="br-app")), label)
        expect(report["verdict"], "DROP" if port == 443 else "ACCEPT", label)
    print("PASS rewrites: address only, UDP, overlap, subchain, insert and reversed tables")


def check_stops(check):
    missing = {k: v for k, v in REQUEST.items() if k != "firstPacketOfNewConnection"}
    check_stop(check.case("missing flag", missing, 3), "entry", "missingFirstPacket")
    check_stop(check.case("non-first", missing | dict(firstPacketOfNewConnection=False), 3),
               "entry", "unsupportedConnection")
    stale = REQUEST | dict(route=ROUTE | dict(dst=PUBLIC), maxSteps=1)
    report = check.case("stale route", stale, 3)
    check_stop(report, "routing", "routeDestinationMismatch")
    expect(report["nat"], model(443, "forward", "eth0")["nat"] | dict(stepsRemaining=0), "stale route evidence")
    expect(report["routing"], dict(dst=APP, entryChain=None, route=stale["route"]))
    expect(report["stepsRemaining"], 0)
    no_out = REQUEST | dict(route=dict(kind="forward", dst=APP))
    report = check.case("unspecified output", no_out, 3)
    check_stop(report, "filter", "uncertainMatch", 9)
    expect(report["filter"]["steps"][0]["event"]["reasons"], [dict(kind="missingOutputInterface")])
    different = no_out | dict(packet=PACKET | dict(inIface="eth1"), route=dict(kind="forward", dst=PUBLIC))
    check_stop(check.case("known mismatch", different, 0), "filter", "defaultPolicy", 7, "DROP")
    no_in = REQUEST | dict(packet={k: v for k, v in PACKET.items() if k != "inIface"})
    check_stop(check.case("unspecified input", no_in, 3), "nat", "uncertainMatch", 3)
    wildcard = RULES.replace("-i eth0", "-i +").replace("-o br-app", "-o +")
    check_stop(check.case("empty prefix", no_in | dict(route=no_out["route"]), 0, rules=wildcard),
               "filter", "ruleVerdict", 9, "ACCEPT")

    action = "-j DNAT " + TARGET
    comment = RULES.replace(action, f'-m comment --comment "{action}" -j ACCEPT')
    report = check.case("comment", REQUEST | dict(route=ROUTE | dict(dst=PUBLIC)), 0, rules=comment)
    check_stop(report, "filter", "defaultPolicy", 7, "DROP")
    expect((report["nat"]["result"], report["nat"]["rewrite"]), ("unchanged", None))
    collision = RULES.replace("-A PREROUTING", ":DNAT -\n-A DNAT -j DROP\n-A PREROUTING")
    report = check.case("chain name", REQUEST, 3, rules=collision.replace(action, "-j DNAT"))
    check_stop(report, "nat", "unsupportedNatAction", 4)
    expect((report["nat"]["stopChain"], report["nat"]["outcome"]["verdict"]), ("DNAT", "DROP"))
    default_drop = "*nat\n:PREROUTING DROP\nCOMMIT\n"
    check_stop(check.case("nat policy", REQUEST, 0, rules=default_drop), "nat", "defaultPolicy", 2, "DROP")
    check_stop(check.case("filter reject", REQUEST, 0, rules=RULES.replace("8080 -j ACCEPT", "8080 -j REJECT")),
               "filter", "ruleVerdict", 9, "REJECT")
    for label, rules, reason, line in (
        ("name collision", collision, "uncertainMatch", 5),
        ("goto", RULES.replace("-j DNAT", "-g DNAT"), "uncertainMatch", 3),
        ("bare target", RULES.replace(action, "-j DNAT"), "unsupportedDnat", 3),
        ("reject in NAT", RULES.replace(action, "-j REJECT"), "unsupportedNatAction", 3),
        ("drop in NAT", RULES.replace(action, "-j DROP"), "unsupportedNatAction", 3),
        ("port range", RULES.replace(":8080", ":8080-8081"), "unsupportedDnat", 3),
        ("ambiguous selector", RULES.replace("-p tcp --dport", "-p udp -p tcp --dport"), "uncertainMatch", 3),
        ("state", RULES.replace("-j DNAT", "-m conntrack --ctstate NEW -j DNAT"), "uncertainMatch", 3),
        ("loop", RULES.replace("-A PREROUTING", ":A -\n-A A -j A\n-A PREROUTING -j A\n-A PREROUTING"), "loop", 4),
    ):
        check_stop(check.case(label, REQUEST, 3, rules=rules), "nat", reason, line)
    print("PASS stops: prerequisites, route, interfaces, target ambiguity, state and loop")


def check_lexing(check):
    local = REQUEST | dict(route=dict(kind="local", dst=PUBLIC))
    prefix = "*nat\n:PREROUTING ACCEPT\nCOMMIT\n*filter\n:INPUT ACCEPT\n:FORWARD DROP\n-A INPUT "
    for label, arg, verdict in (
        ("vertical tab", "-m comment --comment ok\v-s\v10.0.0.1", "DROP"),
        ("form feed", "-m comment --comment ok\f-s\f10.0.0.1", "DROP"),
        ("tab", "-m comment --comment ok\t-s\t10.0.0.1", "ACCEPT"),
        ("space", "-m comment --comment ok -s 10.0.0.1", "ACCEPT"),
        ("quoted escape", r'-i "et\h0"', "DROP"),
        ("quoted backslash", r'-i "et\\h0"', "ACCEPT"),
        ("unquoted backslash", r'-i et\h0', "ACCEPT"),
    ):
        report = check.case(label, local, 0, rules=prefix + arg + " -j DROP\nCOMMIT\n")
        if verdict == "DROP":
            check_stop(report, "filter", "ruleVerdict", 7, verdict)
        else:
            check_stop(report, "filter", "defaultPolicy", 5, verdict)
    shared = prefix.removesuffix("-A INPUT ") + ":A -\n-A INPUT -j A\n-A A -o eth1 -j DROP\n-A A -j ACCEPT\nCOMMIT\n"
    check_stop(check.case("local output in shared chain", local, 3, rules=shared),
               "filter", "uncertainMatch", 9)
    print("PASS lexical boundaries, quoted escapes and local output uncertainty")


def check_tables(check):
    nat, filt = RULES.split("*filter")
    for label, rules, code, stage, reason, line, index in (
        ("missing nat", "*filter" + filt, 3, "nat", "missingTable", None, None),
        ("declared empty nat", "*nat\nCOMMIT\n", 3, "nat", "missingEntryChain", 1, 0),
        ("missing filter", nat, 3, "filter", "missingTable", None, None),
        ("duplicate nat", nat + RULES, 2, "nat", "duplicateTable", None, None),
        ("duplicate filter", RULES + "*filter" + filt, 2, "filter", "duplicateTable", None, None),
        ("bare filter", nat + filt.lstrip(), 3, "filter", "implicitTable", 5, 1),
        ("missing entry", nat + "*filter\n:INPUT ACCEPT\nCOMMIT\n", 3, "filter", "missingEntryChain", 5, 1),
        ("missing COMMIT", RULES.removesuffix("COMMIT\n"), 2, "filter", "missingCommit", 5, 1),
        ("bad filter rule", RULES.replace("--dport 8080", "--dport BAD"), 2, "filter", "parseErrors", 5, 1),
        ("bad rule", RULES.replace("--dport 443", "--dport BAD"), 2, "nat", "parseErrors", 1, 0),
    ):
        report = check.case(label, REQUEST, code, rules=rules)
        check_stop(report, stage, reason, line)
        expect((report[stage]["tableIndex"], report[stage]["steps"]), (index, []), label)
        if reason == "implicitTable":
            # Single-table trace deliberately accepts a bare fragment.
            received = PACKET | dict(dst=APP, dport=8080, outIface="br-app")
            for cmd in check.commands:
                legacy = single(cmd, rules, "filter", "FORWARD", received, report["nat"]["stepsRemaining"], 0)
                expect((legacy["outcome"]["verdict"], legacy["stopSpan"]["line"]), ("ACCEPT", 8))
    other = "*raw\n:PREROUTING ACCEPT\n-A PREROUTING -p tcp --dport BAD -j ACCEPT\nCOMMIT\n"
    report = check.case("unselected parse error", REQUEST, 2, rules=other + RULES, ignored=[(0, "raw")])
    check_stop(report, "filter", "ruleVerdict", 13, "ACCEPT")
    expect((report["nat"]["tableIndex"], report["filter"]["tableIndex"]), (1, 2))
    before = "*raw\n:PREROUTING ACCEPT\n-A PREROUTING -p tcp --dport 443 -j DROP\nCOMMIT\n"
    after = "*mangle\n:FORWARD DROP\nCOMMIT\n*security\n:FORWARD DROP\nCOMMIT\n"
    report = check.case("out-of-scope tables", REQUEST, 0, rules=before + RULES + after,
                        ignored=[(0, "raw"), (3, "mangle"), (4, "security")])
    check_stop(report, "filter", "ruleVerdict", 13, "ACCEPT")
    print("PASS table selection and whole-file diagnostics")


def check_input(check):
    # Exercise a BOM, an alias, a missing limit and the exact raw query size.
    valid = dict(firstPacketOfNewConnection=True, packet=PACKET | dict(proto="6"), route=ROUTE)
    encoded = json.dumps(valid).encode()
    padded = (b"\xef\xbb\xbf" + encoded).ljust(1024 * 1024)
    report = check.case("1 MiB query", REQUEST | dict(maxSteps=10000), 0, data=padded)
    check_stop(report, "filter", "ruleVerdict", 9, "ACCEPT")
    (check.folder / "query.json").write_bytes(encoded)
    for cmd in check.commands:
        for invalid in (padded + b" ", b"\xff", b"[]", encoded.replace(b'"src"', b'"src": "192.0.2.1", "src"'),
                        json.dumps(valid | dict(route=None)).encode(),
                        json.dumps(valid | dict(maxSteps=1.0)).encode(),
                        json.dumps(valid | dict(packet=PACKET | dict(outIface="br-app"))).encode(),
                        json.dumps(valid | dict(route=ROUTE | dict(kind="local"))).encode()):
            run(cmd, ["trace-path", "ingress.v4", "-"], invalid, 2, cwd=check.folder, error=True)
        for prefix in (b"", b"#\r", b"#\0", b"#\xff", b"#" + b"x" * 10238 + b"\n"):
            data = prefix + RULES.encode() if prefix else b""
            run(cmd, ["trace-path", "-", "query.json"], data, 2, cwd=check.folder, error=True)
        for args in (["-", "-"], ["ingress.v4", "-", "--format", "sarif"], ["ingress.v4", "-", "--fail-on", "info"]):
            run(cmd, ["trace-path", *args], encoded, 2, cwd=check.folder, error=True)
    print("PASS input: normalized replay, 1 MiB query, rejected policy bytes and malformed arguments")


def check_output_size(check):
    # Repeat a jump between long UTF-8 chain names to exercise the actual byte
    # limit with a small policy. One more ASCII byte in sourceUri must fail.
    a, b = "测" * 125 + "a", "试" * 125 + "b"
    rules = ("*nat\n:PREROUTING ACCEPT\nCOMMIT\n*filter\n:FORWARD DROP\n"
             + f":{a} -\n:{b} -\n"
             + f"-A FORWARD -j {a}\n" * 100
             + "-A FORWARD -j LOG\n" * 258
             + f"-A {a} -j {b}\n" * 125
             + "COMMIT\n")
    name = "x" * 28
    for filename in (name, name + "x"):
        (check.folder / filename).write_bytes(rules.encode())
    data = json.dumps(REQUEST | dict(route=ROUTE | dict(dst=PUBLIC), maxSteps=100000)).encode()
    first = None
    for cmd in check.commands:
        raw = invoke(cmd, check.folder, [name, "-"], data, 0)
        expect(len(raw), REPORT_LIMIT, "UTF-8 bytes including LF")
        if first is not None and raw != first:
            raise ValueError("Native and Wasm 16 MiB reports differ")
        first = raw
        report = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
        expect((report["stepsUsed"], report["stepsRemaining"], report["verdict"]), (25460, 74540, "DROP"))
        expect((len(report["nat"]["steps"]), len(report["filter"]["steps"])), (1, 25459))
        del report
        error = run(cmd, ["trace-path", name + "x", "-"], data, 2, cwd=check.folder, error=True)
        expect(b"path report too large" in error, True)
    print("PASS output: 16 MiB including LF, one extra byte rejected without partial output")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    commands = [build(args)]
    if args.target == "native":
        commands.append(build(SimpleNamespace(target="wasm", release=args.release)))
    with tempfile.TemporaryDirectory() as folder:
        check = Check(commands, Path(folder))
        check_matrix(check)
        check_limits(check)
        check_returns(check)
        check_separators(check)
        check_targets(check)
        check_rewrites(check)
        check_stops(check)
        check_lexing(check)
        check_tables(check)
        check_input(check)
        check_output_size(check)
    targets = "Native and Wasm" if args.target == "native" else "Wasm"
    print(f"PASS {targets}: {check.count} trace-path reports and query replays, {check.replays} filter replays per backend")
    if args.target == "native":
        print(f"PASS Native vs Wasm: {check.count + 1} identical reports and exit codes including the byte limit")


if __name__ == "__main__":
    main()
