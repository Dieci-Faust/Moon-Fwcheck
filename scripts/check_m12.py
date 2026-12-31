"""Check compare-range reports, byte-for-byte backend agreement and failed writes."""

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from math import prod
from pathlib import Path
from struct import unpack
from types import SimpleNamespace
from urllib.parse import quote

from check_m8b import REPORT_LIMIT, invalid_constant, replay, run, unique_object
from check_m8b_ranges import expect, require_trace
from cli_runner import ROOT, build


LEFT, RIGHT, RANGE = "examples/ai-order.v4", "examples/compare/after.v4", "examples/compare/range.json"
QUERY = dict(src="203.0.113.9/24", dst="198.51.100.20", proto="tcp", sport=42000, dport=[22, 443])
DOMAIN = dict(src=["203.0.113.0", "203.0.113.255"], dst=[QUERY["dst"]] * 2, sport=[42000] * 2, dport=[22, 443])
LIMITS = dict(maxSteps=10000, maxRegions=256, maxTotalSteps=50000)
PROTOCOLS = {"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp"}
UNSUPPORTED = {"table", "chain", "interface", "state", "unmodeled", "negation", "protocol", "action"}
NO_TABLE = {"size", "encoding", "input", "missingFilter"}
INVALID = NO_TABLE | {"incomplete", "nameTooLong", "invalidName", "missingSeparator", "implicitFilter",
                      "missingInput", "missingChain", "missingDefault", "selection"} | {f"PARSE00{i}" for i in range(1, 7)}
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")
SKIPPED = ({"kind": "skipped", "action": {"kind": "accept"}}, {"kind": "skipped", "action": {"kind": "drop"}})


def fields(obj, keys, path):
    if not isinstance(obj, dict) or obj.keys() != keys:
        raise ValueError(f"{path}: expected fields {sorted(keys)}")


def check_span(span, path):
    fields(span, {"line", "column", "length"}, path)
    if any(type(n) is not int or n < 1 for n in span.values()):
        raise ValueError(f"{path}: expected positive integer coordinates")


def check_diagnostics(items, uris, *, invalid):
    if not isinstance(items, list) or not items:
        raise ValueError("missing diagnostics")
    right_seen = False
    for i, d in enumerate(items):
        path = f"diagnostics[{i}]"
        fields(d, {"side", "sourceUri", "tableIndex", "span", "code", "message"}, path)
        side, code, index = d["side"], d["code"], d["tableIndex"]
        if side not in ("left", "right") or (right_seen and side == "left"):
            raise ValueError(f"{path}: invalid side or order")
        right_seen = side == "right"
        if not isinstance(d["sourceUri"], str) or not d["sourceUri"]:
            raise ValueError(f"{path}: missing policy URI")
        if uris is not None:
            expect(d["sourceUri"], uris[0 if side == "left" else 1], path)
        if not isinstance(code, str) or code not in (INVALID if invalid else UNSUPPORTED):
            raise ValueError(f"{path}: unexpected diagnostic code")
        if not isinstance(d["message"], str) or not d["message"] or CONTROL.search(d["message"]):
            raise ValueError(f"{path}: invalid diagnostic message")
        # Parse errors may occur before a table has been identified.
        if code in NO_TABLE or (code.startswith("PARSE") and index is None):
            expect(index, None, path)
        elif type(index) is not int or index < 0:
            raise ValueError(f"{path}: invalid table index")
        if code in NO_TABLE or code in ("missingInput", "missingChain"):
            expect(d["span"], None, path)
        else:
            check_span(d["span"], path)


def ip_text(address):
    # MoonBit writes all eight IPv6 groups without leading zeros or compression.
    if isinstance(address, IPv6Address):
        return ":".join(f"{group:x}" for group in unpack("!8H", address.packed))
    return str(address)


def bounds(region, family):
    fields(region, {"src", "dst", "sport", "dport"}, "region")
    address = IPv6Address if family == "ipv6" else IPv4Address
    result = []
    for key in ("src", "dst", "sport", "dport"):
        if not isinstance(region[key], list) or len(region[key]) != 2:
            raise ValueError(f"expected two {key} endpoints")
        start, end = region[key]
        if key in ("src", "dst"):
            lo, hi = int(address(start)), int(address(end))
            expect([start, end], [ip_text(address(lo)), ip_text(address(hi))])
        else:
            lo, hi = start, end
            if type(lo) is not int or type(hi) is not int:
                raise ValueError(f"expected integer {key} endpoints")
        if lo > hi:
            raise ValueError(f"reversed {key} endpoints")
        result.append((lo, hi))
    return result


def check_cell_count(cells, max_regions):
    # At most one suffix rectangle per axis. With zero slots the whole domain remains.
    max_cells = max_regions + 4 if max_regions else 1
    if not isinstance(cells, list) or not 1 <= len(cells) <= max_cells:
        raise ValueError("invalid number of comparison cells")


def check_order(previous, box, outer, path):
    """Advance the innermost unfinished axis without changing any outer interval."""
    for k in reversed(range(len(outer))):
        low, high = outer[k]
        if previous is not None and previous[k][1] < high:
            if box[:k] != previous[:k] or box[k][0] != previous[k][1] + 1:
                raise ValueError(f"{path}: invalid successor on axis {k}")
            return
        if box[k][0] != low:
            raise ValueError(f"{path}: expected lower bound on axis {k}")
    if previous is not None:
        raise ValueError(f"{path}: repeated comparison domain")


def check_trace(cell, index, side, packet):
    path = f"cells[{index}].{side}"
    trace = require_trace(cell[side], path)
    fields(trace, {"table", "entryChain", "packet", "outcome", "stopChain", "stopSpan", "steps"}, path)
    expect(trace["packet"], packet)
    expect(cell[side + "Steps"], len(trace["steps"]), f"cells[{index}].{side}Steps")
    expect(bool(trace["steps"]), True)
    for j, step in enumerate(trace["steps"]):
        at = f"{path}.steps[{j}]"
        fields(step, {"chain", "span", "event"}, at)
        expect(step["chain"], trace["entryChain"], at)
        check_span(step["span"], at)
        if j + 1 < len(trace["steps"]) and step["event"] not in SKIPPED:
            raise ValueError(f"{at}: expected a skipped rule")
    last = trace["steps"][-1]
    expect((trace["table"], trace["stopChain"]), ("filter", trace["entryChain"]))
    expect(trace["stopSpan"], last["span"])
    fields(trace["outcome"], {"kind", "message", "verdict"}, path + ".outcome")
    action = trace["outcome"]["verdict"]
    expect(action in ("ACCEPT", "DROP"), True)
    if trace["outcome"]["kind"] == "ruleVerdict":
        expect(trace["outcome"]["message"], action)
        expect(last["event"], dict(kind="matched", action=dict(kind=action.lower())))
    else:
        expect(trace["outcome"]["kind"], "defaultPolicy")
        expect(trace["outcome"]["message"], "default policy " + action)
        expect(last["event"], dict(kind="endOfChain"))
    return action


def check_stop(cell, remaining, limit, path):
    """A stopped side consumes all its allowance. Only an unstarted side has no span."""
    reason = cell["reason"]
    left, right = cell["leftSteps"], cell["rightSteps"]
    if reason["side"] == "left":
        expect(right, 0, path)
        used = left
    else:
        expect(reason["side"], "right", path)
        if not 0 < left <= remaining:
            raise ValueError(f"{path}: right cannot start before a completed left trace")
        remaining -= left
        used = right
    expect(reason["kind"], "stepBudget" if remaining < limit else "stepLimit", path)
    expect(used, min(remaining, limit), path)
    if used:
        check_span(reason["span"], path)
    else:
        expect(reason["span"], None, path)


def check_evidence(report, query, code, *, family="ipv4", uris=None, trace_check=check_trace):
    """Check the cover by volume and disjointness, without expanding the packet domain."""
    if code == 2:
        fields(report, {"diagnostics"}, "input error")
        check_diagnostics(report["diagnostics"], uris, invalid=True)
        return None
    fields(report, {"model", "leftUri", "rightUri", "region", "budget", "cells",
                    "verdict", "firstDifference", "diagnostics"}, "report")
    sources = report["leftUri"], report["rightUri"]
    if uris is not None:
        expect(sources, uris)
    if not all(isinstance(uri, str) and uri for uri in sources):
        raise ValueError("missing policy URI")
    if not isinstance(query["proto"], str) or query["proto"].lower() not in PROTOCOLS:
        raise ValueError("expected a TCP or UDP query string")
    proto = PROTOCOLS[query["proto"].lower()]
    model = dict(family=family, proto=proto, table="filter", chain=query.get("chain", "INPUT"))
    if "ctstate" in query and query["ctstate"] not in ("NEW", "ESTABLISHED", "RELATED"):
        raise ValueError("invalid ctstate")
    for key in ("inIface", "outIface", "ctstate"):
        if key in query:
            model[key] = query[key]
    expect(report["model"], model)
    domain = {}
    network_type = IPv6Network if family == "ipv6" else IPv4Network
    for key in ("src", "dst"):
        network = network_type(query[key], strict=False)
        domain[key] = [ip_text(network.network_address), ip_text(network.broadcast_address)]
    for key in ("sport", "dport"):
        domain[key] = query[key] if isinstance(query[key], list) else [query[key]] * 2
    expect(report["region"], domain)
    outer = bounds(domain, family)
    limits = {key: query.get(key, value) for key, value in LIMITS.items()}
    max_regions = limits["maxRegions"]
    check_cell_count(report["cells"], max_regions)
    boxes = []
    spent = assigned = 0
    first = None
    unknown = False
    unsupported = False
    for i, cell in enumerate(report["cells"]):
        path = f"cells[{i}]"
        fields(cell, {"region", "leftSteps", "rightSteps", "left", "right", "reason"}, path)
        box = bounds(cell["region"], family)
        if any(a < lo or b > hi for (a, b), (lo, hi) in zip(box, outer, strict=True)):
            raise ValueError(f"cell {i} outside request")
        if any(all(a <= d and c <= b for (a, b), (c, d) in zip(box, prev, strict=True)) for prev in boxes):
            raise ValueError(f"cell {i} overlaps an earlier cell")
        check_order(boxes[-1] if boxes else None, box, outer, path)
        boxes.append(box)
        remaining = limits["maxTotalSteps"] - spent
        for side in ("left", "right"):
            steps = cell[side + "Steps"]
            if type(steps) is not int or not 0 <= steps <= limits["maxSteps"]:
                raise ValueError(f"cell {i} invalid {side} step count")
            spent += steps
        if spent > limits["maxTotalSteps"]:
            raise ValueError(f"{path}: shared budget exceeded")
        if cell["reason"] is not None:
            unknown = True
            expect((cell["left"], cell["right"]), (None, None))
            reason = cell["reason"]
            fields(reason, {"kind", "side", "span"}, path + ".reason")
            if reason["kind"] in ("regionLimit", "unsupported"):
                expect((cell["leftSteps"], cell["rightSteps"]), (0, 0))
                expect((reason["side"], reason["span"]), (None, None))
                if reason["kind"] == "unsupported":
                    expect(len(report["cells"]), 1)
                    unsupported = True
                else:
                    expect(assigned, max_regions, path)
            else:
                check_stop(cell, remaining, limits["maxSteps"], path)
                assigned += 1
            continue
        assigned += 1
        src, dst, sport, dport = (cell["region"][k][0] for k in ("src", "dst", "sport", "dport"))
        packet = dict(sourceIp=src, destinationIp=dst, sourcePort=sport, destinationPort=dport,
                      protocol=proto, inIface=query.get("inIface"), outIface=query.get("outIface"))
        if "ctstate" in query:
            packet["ctstate"] = query["ctstate"]
        left = trace_check(cell, i, "left", packet)
        right = trace_check(cell, i, "right", packet)
        for side in ("left", "right"):
            expect(cell[side]["entryChain"], model["chain"], f"{path}.{side}.entryChain")
        if first is None and left != right:
            first = i

    def volume(box):
        return prod(b - a + 1 for a, b in box)

    expect(sum(map(volume, boxes)), volume(outer))
    if unsupported:
        check_diagnostics(report["diagnostics"], sources, invalid=False)
    else:
        expect(report["diagnostics"], [])
    expect(report["budget"], limits | dict(stepsUsed=spent, regionsUsed=assigned))
    expect(assigned <= max_regions, True)
    expect(report["firstDifference"], first)
    expected = (3, "UNKNOWN") if unknown else (0, "EQUIVALENT")
    if first is not None:
        expected = (4, "DIFFERENT")
    expect((code, report["verdict"]), expected)
    return first


def source_uri(name):
    if name == "-":
        return "stdin.iptables"
    path = str(name)
    if os.name == "nt":
        path = path.replace("\\", "/")
        if path.startswith("//"):
            return "file:" + quote(path)
        if path[1:3] == ":/":
            return "file:///" + path[:2] + quote(path[2:])
    return ("file://" if path.startswith("//") else "") + quote(path)


def compare_output(commands, args, code, data, cwd, *, error=False):
    first = None
    for command in commands:
        proc = subprocess.run([*command, "compare-range", *args], cwd=cwd, input=data,
                              capture_output=True, timeout=60)
        if proc.returncode != code or bool(proc.stderr) != error or (error and proc.stdout):
            raise ValueError(f"{args}: expected {code}, got {proc.returncode}, "
                             f"stdout={proc.stdout[:200]!r}, stderr={proc.stderr[:300]!r}")
        if first is not None and proc.stdout != first:
            raise ValueError(f"{args}: Native and Wasm stdout differ")
        first = proc.stdout
    return proc.stderr if error else first


def invoke(commands, args, code, data=b"", *, cwd=ROOT, error=False, size=None, trace_check=check_trace,
           family="ipv4", compact=False):
    flags = [] if family == "ipv4" else ["--family", family]
    first = compare_output(commands, [*flags, *args], code, data, cwd, error=error)
    if error:
        return first
    if size is not None:
        expect(len(first), size, "stdout bytes including LF")
    if (len(first) > REPORT_LIMIT or not first.startswith(b"{") or not first.endswith(b"}\n")
            or b"\r" in first or b"\n" in first[:-1]):
        raise ValueError(f"{args}: expected one compact JSON report with a final LF within 16 MiB")
    report = json.loads(first.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)

    def original(name):
        return data if name == "-" else (cwd / name).read_bytes()

    names = args[1:] if args[0] == "--" else args
    query = None if code == 2 else json.loads(original(names[2]))
    index = check_evidence(report, query, code, family=family, uris=tuple(map(source_uri, names[:2])),
                           trace_check=trace_check)
    if compact:
        encoded = compare_output(commands, [*flags, *args, "--format", "compact-json"], code, data, cwd)
        # The independent expander imports check_evidence. Run its real CLI out of process.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "compact").write_bytes(encoded)
            (folder / "full").write_bytes(first)
            subprocess.run([sys.executable, ROOT / "benchmarks/compact/expand.py", "compact", "expanded",
                            "--expect", "full"], cwd=folder, check=True, timeout=60)
            expect((folder / "expanded").read_bytes(), first, "expanded stdout")
    samples = []
    if index is not None:
        samples = [report["cells"][index]]
    elif code in (0, 3):
        # Replay the first and last complete cells once, even around unknown gaps.
        complete = [cell for cell in report["cells"] if cell["reason"] is None]
        samples = complete if len(complete) <= 2 else [complete[0], complete[-1]]
    for cell in samples:
        request = {key: cell["region"][key][0] for key in ("src", "dst", "sport", "dport")}
        request.update({k: v for k, v in report["model"].items() if k != "family"})
        request["maxSteps"] = report["budget"]["maxSteps"]
        # Equal source URIs need not mean equal bytes (stdin and a file named stdin.iptables).
        for side, name in zip(("left", "right"), names[:2], strict=True):
            rules = original(name)
            for command in commands:
                replay(command, rules, report["model"]["family"], request, cell[side], 0)
    return report


def reject_changes(report, query, code, changes, *, family="ipv4"):
    """Each change replaces one value in an otherwise accepted report."""
    check_evidence(report, query, code, family=family)
    for *path, key, value in changes:
        bad = deepcopy(report)
        target = bad
        for part in path:
            target = target[part]
        target[key] = value
        try:
            check_evidence(bad, query, code, family=family)
        except ValueError:
            continue
        raise ValueError(f"accepted corrupted field {[*path, key]}")


def check_reports(commands):
    expect(json.loads((ROOT / RANGE).read_bytes()), QUERY)
    full = invoke(commands, [LEFT, RIGHT, RANGE], 4)
    expect(set(full), {"model", "leftUri", "rightUri", "region", "budget", "cells",
                       "verdict", "firstDifference", "diagnostics"})
    expect((full["leftUri"], full["rightUri"], full["region"]), (LEFT, RIGHT, DOMAIN))
    expect((full["verdict"], full["firstDifference"], full["diagnostics"]), ("DIFFERENT", 0, []))
    expect(full["budget"], LIMITS | dict(stepsUsed=15, regionsUsed=3))
    expect([c["region"] for c in full["cells"]], [DOMAIN | dict(dport=p) for p in ([22, 22], [23, 442], [443, 443])])
    first = full["cells"][0]
    expect((first["leftSteps"], first["rightSteps"], first["reason"]), (1, 4, None))
    for side, verdict, line in [("left", "ACCEPT", 6), ("right", "DROP", 3)]:
        trace = first[side]
        expect((trace["outcome"]["verdict"], trace["stopSpan"]["line"]), (verdict, line))

    for side, path, inputs in [("left", LEFT, ["-", RIGHT, RANGE]), ("right", RIGHT, [LEFT, "-", RANGE])]:
        report = invoke(commands, inputs, 4, (ROOT / path).read_bytes())
        expect(report, full | {side + "Uri": "stdin.iptables"})
    padded = (b"\xef\xbb\xbf" + json.dumps(QUERY).encode()).ljust(1024 * 1024)
    expect(invoke(commands, [LEFT, RIGHT, "-", "--format", "json"], 4, padded), full)
    same = invoke(commands, [LEFT, LEFT, RANGE], 0)
    expect((same["verdict"], same["firstDifference"], same["budget"]),
           ("EQUIVALENT", None, LIMITS | dict(stepsUsed=12, regionsUsed=3)))
    expect([c["region"] for c in same["cells"]], [c["region"] for c in full["cells"]])
    for cell, original in zip(same["cells"], full["cells"], strict=True):
        expect((cell["left"], cell["right"], cell["reason"]), (original["left"], original["left"], None))

    # Adding port 21 puts the same witness at index 1, with the two sides reversed.
    wider = QUERY | dict(dport=[21, 443])
    other = invoke(commands, [RIGHT, LEFT, "-"], 4, json.dumps(wider).encode())
    expect((other["firstDifference"], other["budget"]["stepsUsed"]), (1, 23))
    # Port 21 skips all three rules on both sides before the chain default.
    skipped = [dict(chain="INPUT", span=dict(line=line, column=1, length=2),
                    event=dict(kind="skipped", action=dict(kind=action)))
               for line, action in [(6, "accept"), (7, "drop"), (8, "accept")]]
    default = dict(chain="INPUT", span=dict(line=3, column=1, length=6), event=dict(kind="endOfChain"))
    expect(other["cells"][0]["region"], DOMAIN | dict(dport=[21, 21]))
    for side in ("left", "right"):
        expect(other["cells"][0][side]["steps"], [*skipped, default])
        expect(other["cells"][0][side]["outcome"]["verdict"], "DROP")
    expect(other["cells"][1], first | dict(left=first["right"], right=first["left"], leftSteps=4, rightSteps=1))
    reject_changes(other, wider, 4, [
        ("cells", 0, "left", "steps", 0, "event", "kind", "matched"),
        ("cells", 0, "left", "steps", 0, "chain", "OTHER"),
        ("cells", 1, "right", "stopSpan", "line", 1),
        ("diagnostics", [{"code": "action"}]),
        ("extra", 1),
        ("cells", 0, "extra", 1),
    ])
    reject_changes(same, QUERY, 0, [
        ("cells", 1, "right", "steps", 0, "event", "kind", "matched"),
    ])

    # The middle cell is decisive even when neither neighbour has a complete trace.
    mixed = QUERY | dict(maxSteps=2, dport=[6378, 6380])
    for a, b in [(LEFT, RIGHT), (RIGHT, LEFT)]:
        report = invoke(commands, [a, b, "-"], 4, json.dumps(mixed).encode())
        expect((report["leftUri"], report["rightUri"], report["diagnostics"]), (a, b, []))
        expect((report["verdict"], report["firstDifference"], report["budget"]["stepsUsed"]), ("DIFFERENT", 1, 7))
        before, witness, after = report["cells"]
        stop = dict(kind="stepLimit", side="left", span=dict(line=8, column=1, length=2))
        for cell, port in [(before, 6378), (after, 6380)]:
            expect(cell, dict(region=DOMAIN | dict(dport=[port, port]), leftSteps=2, rightSteps=0,
                              left=None, right=None, reason=stop))
        expect(witness["region"], DOMAIN | dict(dport=[6379, 6379]))
        reject_changes(report, mixed, 4, [
            ("cells", 1, "region", "dport", [6378, 6378]),
            ("budget", "maxSteps", 1),
            ("cells", 1, "leftSteps", 0),
            ("cells", 1, "rightSteps", 0),
            ("firstDifference", 0),
            ("cells", 0, "reason", "side", "right"),
            ("cells", 2, "rightSteps", 1),
        ])

    # The initial difference needs the right-side chain default after three skips.
    def stopped(lo, hi, kind, side=None, left=0, right=0, span=None):
        return dict(region=DOMAIN | dict(dport=[lo, hi]), leftSteps=left, rightSteps=right,
                    left=None, right=None, reason=dict(kind=kind, side=side, span=span))

    exhausted = [stopped(lo, hi, "stepBudget", "left") for lo, hi in [(23, 442), (443, 443)]]
    pos = dict(line=3, column=1, length=6)
    line7 = dict(line=7, column=1, length=2)
    for change, code, used, assigned, expected in [
        (dict(maxTotalSteps=4), 3, 4, 3, [stopped(22, 22, "stepBudget", "right", 1, 3, pos), *exhausted]),
        (dict(maxTotalSteps=4, maxSteps=3), 3, 4, 3, [stopped(22, 22, "stepLimit", "right", 1, 3, pos), *exhausted]),
        (dict(maxTotalSteps=5), 4, 5, 3, [first, *exhausted]),
        (dict(maxSteps=1), 3, 5, 3, [stopped(22, 22, "stepLimit", "right", 1, 1, line7),
                                    stopped(23, 442, "stepLimit", "left", 1, 0, line7), full["cells"][2]]),
        (dict(maxRegions=1), 4, 5, 1, [first, stopped(23, 443, "regionLimit")]),
        (dict(maxRegions=0, maxTotalSteps=0), 3, 0, 0, [stopped(22, 443, "regionLimit")]),
    ]:
        report = invoke(commands, [LEFT, RIGHT, "-"], code, json.dumps(QUERY | change).encode())
        expect(report["budget"], LIMITS | change | dict(stepsUsed=used, regionsUsed=assigned))
        expect((report["verdict"], report["firstDifference"]), ("DIFFERENT", 0) if code == 4 else ("UNKNOWN", None))
        expect(report["cells"], expected)
        cell = report["cells"][0]
        if used == 4:
            reject_changes(report, QUERY | change, code, [
                ("cells", 0, cell | dict(leftSteps=0, rightSteps=4)),
                ("cells", 0, "reason", "side", "left"),
                ("cells", 1, "reason", "side", "right"),
                ("cells", 1, "reason", "span", pos),
            ])
        if assigned == 0:
            split = [cell | dict(region=DOMAIN | dict(dport=[lo, hi]))
                     for lo, hi in [(22, 22), (23, 23), (24, 24), (25, 25), (26, 443)]]
            two = [split[0], cell | dict(region=DOMAIN | dict(dport=[23, 443]))]
            reject_changes(report, QUERY | change, code, [("cells", two), ("cells", split)])

    # Both tilings are ordered by lower corner, disjoint and cover the same volume.
    # An unfinished dport axis forbids widening sport in the second cell.
    def tile(sports, dports):
        item = stopped(*dports, "stepBudget", "left")
        item["region"]["sport"] = sports
        return item

    query = QUERY | dict(sport=[0, 3], maxTotalSteps=0)
    first = tile([0, 1], [22, 22])
    ordered = [first, tile([0, 1], [23, 443]), tile([2, 3], [22, 443])]
    widened = [first, tile([0, 3], [23, 443]), tile([2, 3], [22, 22])]
    valid = full | dict(region=DOMAIN | dict(sport=[0, 3]), cells=ordered, verdict="UNKNOWN",
                        firstDifference=None, budget=LIMITS | dict(maxTotalSteps=0, stepsUsed=0, regionsUsed=3))
    reject_changes(valid, query, 3, [("cells", widened)])
    print("PASS range evidence, trace replays, stdin, exact budgets and all three verdicts")


def span(line):
    # Fixtures using a default span here stop at :INPUT on line 2. Rule directives start in column 1.
    return dict(line=line, column=1, length=6 if line == 2 else 2)


def step(chain, line, action=None, *, hit=True, target=None):
    event = dict(kind="endOfChain")
    if action:
        event = dict(kind="matched" if hit else "skipped", action=dict(kind=action))
        if target:
            event["action"]["target"] = target
    return dict(chain=chain, span=span(line), event=event)


def expect_path(cell, index, side, packet, steps, stop, line, outcome):
    expected = dict(table="filter", entryChain=steps[0]["chain"], packet=packet, steps=steps,
                    stopChain=stop, stopSpan=span(line), outcome=outcome)
    expect(cell[side], expected, f"cells[{index}].{side}")
    expect(cell[side + "Steps"], len(steps))
    return outcome["verdict"]


def check_user_chains(commands, folder):
    # Only Y introduces cuts. RETURN and fall-through both resume INPUT:6
    # after Jump, but use INPUT's default immediately after Goto.
    rules = (b"*filter\n:INPUT DROP\n:X -\n:Y -\n-A INPUT -j X\n-A INPUT -j ACCEPT\n"
             b"-A X -g Y\n-A Y -p tcp --dport 100 -j ACCEPT\n-A Y -p tcp --dport 101 -j RETURN\nCOMMIT\n")
    (folder / "jump").write_bytes(rules)
    (folder / "goto").write_bytes(rules.replace(b"-j X", b"-g X"))
    (folder / "cycle").write_bytes(rules.replace(b"COMMIT", b"-A Y -p tcp --dport 200 -j X\nCOMMIT"))
    query = QUERY | dict(src="192.0.2.10", dport=[100, 102])

    def compare(left, right, code, **limits):
        def check_path(cell, index, side, packet):
            edge = left if side == "left" else right
            port = 100 + index
            expect(cell["region"]["dport"], [port, port])
            steps = [step("INPUT", 5, edge, target="X"), step("X", 7, "goto", target="Y"),
                     step("Y", 8, "accept", hit=port == 100)]
            stop, line = "Y", 8
            outcome = dict(kind="ruleVerdict", verdict="ACCEPT", message="ACCEPT")
            if port != 100:
                steps.append(step("Y", 9, "return", hit=port == 101))
                if port == 102:
                    steps.append(step("Y", 4))
                if edge == "jump":
                    steps.append(step("INPUT", 6, "accept"))
                    stop, line = "INPUT", 6
                else:
                    stop, line = "INPUT", 2
                    outcome = dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP")
            return expect_path(cell, index, side, packet, steps, stop, line, outcome)

        return invoke(commands, [left, right, "-"], code, json.dumps(query | limits).encode(),
                      cwd=folder, trace_check=check_path)

    for left, right in [("jump", "goto"), ("goto", "jump")]:
        report = compare(left, right, 4)
        expect((report["firstDifference"], report["budget"]["stepsUsed"]), (1, 26))
    expect(compare("jump", "jump", 0)["budget"]["stepsUsed"], 28)
    short = compare("jump", "goto", 3, maxSteps=4)
    expect(short["cells"][0]["reason"], None)
    for cell, line in zip(short["cells"][1:], [6, 4], strict=True):
        expect(cell["reason"], dict(kind="stepLimit", side="left", span=span(line)))
    for fuel, code in [(14, 3), (15, 4)]:
        report = compare("jump", "goto", code, maxTotalSteps=fuel)
        first, witness, last = report["cells"]
        expect(report["budget"]["stepsUsed"], fuel)
        expect((witness["leftSteps"], witness["rightSteps"]), (5, fuel - 11))
        expect(witness["reason"], dict(kind="stepBudget", side="right", span=span(9)) if fuel == 14 else None)
        expect(last["reason"], dict(kind="stepBudget", side="left", span=None))
        expect(first["reason"], None)
    prefix, rest = compare("jump", "goto", 3, maxRegions=1)["cells"]
    expect(prefix["reason"], None)
    expect(rest["region"]["dport"], [101, 102])
    expect(rest["reason"], dict(kind="regionLimit", side=None, span=None))
    # The cycle lies outside the query but must still leave the whole domain unknown.
    cycle = compare("jump", "cycle", 3)
    cell, = cycle["cells"]
    expect(cell["reason"], dict(kind="unsupported", side=None, span=None))
    diag, = cycle["diagnostics"]
    expect((diag["side"], diag["code"], diag["span"]), ("right", "chain", span(10)))
    print("PASS user chains, jump/goto returns, swapped witnesses, pending steps and static cycle")


def check_interfaces(commands):
    left, right, path = ("examples/compare/" + p for p in ("eth0.v4", "eth-prefix.v4", "eth1.json"))
    query = json.loads((ROOT / path).read_bytes())
    expect(query, QUERY | dict(src="192.0.2.1", dport=[21, 23], inIface="eth1"))
    full = invoke(commands, [left, right, path], 4)
    expect((full["firstDifference"], full["budget"]["stepsUsed"]), (1, 11))
    expect([c["region"]["dport"] for c in full["cells"]], [[21, 21], [22, 22], [23, 23]])
    for side, verdict, line in [("left", "DROP", 2), ("right", "ACCEPT", 3)]:
        trace = full["cells"][1][side]
        expect((trace["outcome"]["verdict"], trace["stopSpan"]["line"]), (verdict, line))
    reject_changes(full, query, 4, [
        ("model", "inIface", "eth0"),
        ("cells", 1, "left", "packet", "inIface", None),
        ("cells", 1, "right", "packet", "inIface", "eth0"),
    ])

    def compare(code, **changes):
        return invoke(commands, [left, right, "-"], code, json.dumps(query | changes).encode())

    for name, verdicts, steps in [("eth0", ["DROP", "ACCEPT", "DROP"], 10), ("lo", ["DROP"], 4)]:
        result = compare(0, inIface=name)
        expect(result["budget"]["stepsUsed"], steps)
        for side in ("left", "right"):
            expect([c[side]["outcome"]["verdict"] for c in result["cells"]], verdicts)
    for fuel, code in [(6, 3), (7, 4)]:
        result = compare(code, maxTotalSteps=fuel)
        expect((result["firstDifference"], result["budget"]["stepsUsed"]), (1 if fuel == 7 else None, fuel))
        expect(result["cells"][2]["reason"], dict(kind="stepBudget", side="left", span=None))
    expect(compare(3, maxRegions=0)["cells"][0]["reason"]["kind"], "regionLimit")
    missing = dict(query)
    del missing["inIface"]
    unknown = invoke(commands, [left, right, "-"], 3, json.dumps(missing).encode())
    expect([(d["side"], d["code"], d["span"]["line"]) for d in unknown["diagnostics"]],
           [("left", "interface", 3), ("right", "interface", 3)])
    for name in [None, "", "eth 1", "x" * 129]:
        data = json.dumps(query | dict(inIface=name)).encode()
        for cmd in commands:
            error = invoke([cmd], ["absent", "absent", "-"], 2, data, error=True)
            expect(b"inIface" in error, True)
    print("PASS fixed inbound interface, exact and prefix matches, evidence, replay and missing names")


def check_entries(commands, folder):
    left, right, path = ("examples/compare/" + p for p in ("forward-before.v6", "forward-after.v6", "forward.json"))
    query = dict(chain="FORWARD", src="2001:db8:1::10", dst="2001:db8:2::53", proto="udp", sport=42000,
                 dport=[52, 54], inIface="lan0", outIface="wan0", maxSteps=2)
    expect(json.loads((ROOT / path).read_bytes()), query)
    report = invoke(commands, [left, right, path], 4, family="ipv6")
    expect(invoke(commands, [left, right, path, "--partition", "local"], 4, family="ipv6"), report)
    expect((report["firstDifference"], report["budget"]["stepsUsed"]), (1, 11))
    expect([c["region"]["dport"] for c in report["cells"]], [[52, 52], [53, 53], [54, 54]])
    for side, verdict, line, count in [("left", "ACCEPT", 7, 1), ("right", "DROP", 4, 2)]:
        trace = report["cells"][1][side]
        expect((trace["outcome"]["verdict"], trace["stopSpan"]["line"], len(trace["steps"])), (verdict, line, count))
    reject_changes(report, query, 4, [
        ("model", "chain", "INPUT"),
        ("model", "outIface", "wan1"),
        ("cells", 1, "right", "entryChain", "OUTPUT"),
        ("cells", 1, "left", "packet", "outIface", None),
    ], family="ipv6")

    def compare(request, code):
        return invoke(commands, [left, right, "-"], code, json.dumps(request).encode(), family="ipv6")

    for change, kind, side, used in [(dict(maxRegions=1), "regionLimit", None, 4),
                                     (dict(maxSteps=1), "stepLimit", "right", 4),
                                     (dict(maxTotalSteps=6), "stepBudget", "right", 6)]:
        short = compare(query | change, 3)
        reason = short["cells"][1]["reason"]
        expect((reason["kind"], reason["side"], short["budget"]["stepsUsed"]), (kind, side, used))
    first = compare(query | dict(maxTotalSteps=7), 4)
    expect(first["cells"][:2], report["cells"][:2])
    missing = dict(query)
    del missing["outIface"]
    unknown = compare(missing, 3)
    expect([(d["side"], d["code"], d["span"]["line"]) for d in unknown["diagnostics"]],
           [("left", "interface", 7), ("right", "interface", 7)])
    # The changed FORWARD rule must not require lan0 in either of the other entry chains.
    default = {k: v for k, v in query.items() if k not in ("chain", "inIface", "outIface")}
    expect(compare(default, 0), compare(default | dict(chain="INPUT"), 0))
    output = compare(default | dict(chain="OUTPUT", outIface="wan0"), 0)
    expect(output["cells"][1]["left"]["outcome"]["verdict"], "ACCEPT")

    # OUTPUT can be the only built-in chain. The left side returns to OUTPUT, the right stops inside X.
    rules = (b"*filter\n:OUTPUT DROP\n:X -\n-A OUTPUT -o wan+ -j X\n-A OUTPUT -j DROP\n"
             b"-A X -o wan0 -p tcp --dport 80 -j ACCEPT\n-A X -j RETURN\nCOMMIT\n")
    (folder / "old-out").write_bytes(rules)
    (folder / "new-out").write_bytes(rules.replace(b"wan0", b"wan1"))
    data = json.dumps(QUERY | dict(chain="OUTPUT", outIface="wan1", dport=80, maxSteps=4)).encode()

    def output_path(cell, index, side, packet):
        steps = [step("OUTPUT", 4, "jump", target="X"), step("X", 6, "accept", hit=side == "right")]
        stop, line, verdict = "X", 6, "ACCEPT"
        if side == "left":
            steps.extend([step("X", 7, "return"), step("OUTPUT", 5, "drop")])
            stop, line, verdict = "OUTPUT", 5, "DROP"
        outcome = dict(kind="ruleVerdict", verdict=verdict, message=verdict)
        return expect_path(cell, index, side, packet, steps, stop, line, outcome)

    out = invoke(commands, ["old-out", "new-out", "-"], 4, data, cwd=folder, trace_check=output_path)
    expect((out["firstDifference"], out["budget"]["stepsUsed"]), (0, 6))
    for rule, code, position in [(b"", "missingChain", None), (b"-A OUTPUT -j DROP\n", "PARSE003", span(3))]:
        (folder / "no-out").write_bytes(b"*filter\n:INPUT DROP\n" + rule + b"COMMIT\n")
        diag, = invoke(commands, ["old-out", "no-out", "-"], 2, data, cwd=folder)["diagnostics"]
        expect((diag["side"], diag["code"], diag["span"]), ("right", code, position))
    invoke(commands, [LEFT, RIGHT, RANGE, "--chain", "INPUT"], 2, error=True)
    for edit, field in [(dict(chain="OTHER"), b"chain"), (dict(outIface="wan0"), b"outIface"),
                        (dict(chain="OUTPUT", inIface="lan0"), b"inIface"),
                        (dict(chain="FORWARD", outIface="bad name"), b"outIface")]:
        for cmd in commands:
            error = invoke([cmd], ["absent", "absent", "-"], 2, json.dumps(QUERY | edit).encode(), error=True)
            expect(field in error, True)
    print("PASS built-in entries, IPv6 forwarding, two interfaces, budgets and selected-chain replays")


def check_ufw_substitution(commands, args):
    """A consistent state replacement needs an independent original to detect it."""
    full = compare_output(commands, args, 4, b"", ROOT)
    compact = compare_output(commands, [*args, "--format", "compact-json"], 4, b"", ROOT)
    old, new = b'"ctstate":"RELATED"', b'"ctstate":"NEW"'
    # One model and two representative packets. Keep all original steps.
    expect((compact.count(old), full.count(old)), (3, 3))
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "compact").write_bytes(compact.replace(old, new))
        (folder / "full").write_bytes(full)
        decoder = [sys.executable, ROOT / "benchmarks/compact/expand.py", "compact"]
        subprocess.run([*decoder, "unchecked"], cwd=folder, check=True, timeout=60)
        expect((folder / "unchecked").read_bytes(), full.replace(old, new))
        proc = subprocess.run([*decoder, "checked", "--expect", "full"], cwd=folder,
                              capture_output=True, timeout=60)
        expect((proc.returncode, proc.stdout, b"trusted full report" in proc.stderr), (2, b"", True))
        expect((folder / "checked").exists(), False)


def check_ctstate(commands):
    left, right, path = ("examples/compare/" + p for p in ("ufw-before.v4", "ufw-after.v4", "ufw-related.json"))
    query = QUERY | dict(src="192.0.2.10", dport=[80, 81])
    related = json.loads((ROOT / path).read_bytes())
    expect(related, query | dict(ctstate="RELATED"))
    child = "ufw-before-input"

    def check_path(cell, index, side, packet):
        state = packet["ctstate"]
        hit = state == "ESTABLISHED" or (state == "RELATED" and side == "left")
        steps = [step("INPUT", 4, "jump", target=child), step(child, 5, "accept", hit=hit)]
        if hit:
            outcome = dict(kind="ruleVerdict", verdict="ACCEPT", message="ACCEPT")
            return expect_path(cell, index, side, packet, steps, child, 5, outcome)
        tail = step(child, 3)
        tail["span"]["length"] = len(":" + child)
        steps.extend([tail, step("INPUT", 2)])
        outcome = dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP")
        return expect_path(cell, index, side, packet, steps, "INPUT", 2, outcome)

    for state, code, spent in [("NEW", 0, 8), ("ESTABLISHED", 0, 4), ("RELATED", 4, 6)]:
        data = json.dumps(query | dict(ctstate=state)).encode()
        for partition in ("global", "local"):
            args = [left, right, path if state == "RELATED" else "-", "--partition", partition]
            report = invoke(commands, args, code, data, trace_check=check_path, compact=True)
            expect((len(report["cells"]), report["budget"]["stepsUsed"]), (1, spent))

    # After five steps the right side has returned from the child but still owes the INPUT default.
    pending = dict(kind="stepBudget", side="right", span=span(2))
    unassigned = dict(kind="regionLimit", side=None, span=None)
    for change, code, costs, reason in [
        (dict(maxTotalSteps=5), 3, (2, 3), pending),
        (dict(maxTotalSteps=6), 4, (2, 4), None),
        (dict(maxRegions=0), 3, (0, 0), unassigned),
    ]:
        data = json.dumps(related | change).encode()
        for partition in ("global", "local"):
            args = [left, right, "-", "--partition", partition]
            report = invoke(commands, args, code, data, trace_check=check_path, compact=True)
            cell, = report["cells"]
            expect((cell["leftSteps"], cell["rightSteps"]), costs)
            expect(cell["reason"], reason)
            expect(report["firstDifference"], 0 if code == 4 else None)

    check_ufw_substitution(commands, [left, right, path])
    missing = invoke(commands, [left, right, "-"], 3, json.dumps(query).encode(), compact=True)
    expect([(d["side"], d["code"], d["span"]["line"]) for d in missing["diagnostics"]],
           [("left", "state", 5), ("right", "state", 5)])
    for state in (None, "INVALID", "new", ["NEW"], "NEW,RELATED"):
        data = json.dumps(query | dict(ctstate=state)).encode()
        for cmd in commands:
            error = invoke([cmd], ["absent", "absent", "-"], 2, data, error=True)
            expect(b"ctstate" in error, True)
    rules = (ROOT / left).read_bytes()
    for extra in (b",INVALID", b" -m time --weekdays Mon"):
        unknown = invoke(commands, ["-", right, path], 3, rules.replace(b",RELATED", b",RELATED" + extra))
        diag, = unknown["diagnostics"]
        expect((diag["side"], diag["span"]["line"], unknown["budget"]["stepsUsed"]), ("left", 5, 0))
    print("PASS fixed ctstate, both partitions, compact expansion, UFW budgets and replays, unsupported conditions")


def check_subnets(commands, folder):
    # A subnet strictly inside the domain needs both its start and the
    # successor of its end. A host-only split would miss the middle cell.
    (folder / "empty.v4").write_bytes(b"*filter\n:INPUT DROP\nCOMMIT\n")
    for axis, flag, prefix in [("src", "-s", "192.0.2."), ("dst", "-d", "198.51.100.")]:
        rule = f"-A INPUT {flag} {prefix}64/26 -j ACCEPT"
        (folder / "subnet.v4").write_bytes(f"*filter\n:INPUT DROP\n{rule}\nCOMMIT\n".encode())
        query = QUERY | dict(src="192.0.2.10", dport=22) | {axis: prefix + "0/24"}
        report = invoke(commands, ["empty.v4", "subnet.v4", "-"], 4, json.dumps(query).encode(), cwd=folder)
        expect((report["firstDifference"], report["budget"]["stepsUsed"]), (1, 8))
        expect([cell["region"][axis] for cell in report["cells"]],
               [[prefix + a, prefix + b] for a, b in [("0", "63"), ("64", "127"), ("128", "255")]])
        for i, cell in enumerate(report["cells"]):
            expect((cell["leftSteps"], cell["rightSteps"]), (1, 1 if i == 1 else 2))
            expect(cell["left"]["outcome"]["verdict"], "DROP")
            expect(cell["right"]["outcome"]["verdict"], "ACCEPT" if i == 1 else "DROP")
    print("PASS interior /26 on each IPv4 axis in a /24")


def check_exclusions(commands, folder):
    report = invoke(commands, ["examples/compare/eth-prefix.v4", "examples/compare/exclusions.v4",
                               "examples/compare/exclusions.json"], 4)
    expect((report["firstDifference"], report["budget"]["stepsUsed"], len(report["cells"])), (3, 41, 12))
    changes = []
    for i, cell in enumerate(report["cells"]):
        left, right = (cell[side]["outcome"]["verdict"] for side in ("left", "right"))
        if left != right:
            changes.append((i, cell["region"]["src"], cell["region"]["dport"], left, right))
    expect(changes, [
        (3, ["192.0.2.0", "192.0.2.1"], [24, 24], "DROP", "ACCEPT"),
        (5, ["192.0.2.2", "192.0.2.3"], [22, 22], "ACCEPT", "DROP"),
        (11, ["192.0.2.4", "192.0.2.7"], [24, 24], "DROP", "ACCEPT"),
    ])

    # Each axis starts outside the excluded set and alternates at the listed boundaries.
    (folder / "allow").write_bytes(b"*filter\n:INPUT ACCEPT\nCOMMIT\n")
    ports = [[0, 0], [1, 1], [2, 2], [3, 4], [5, 65534], [65535, 65535]]
    cases = []
    for axis, flag, prefix in [("src", "-s", "192.0.2."), ("dst", "-d", "198.51.100.")]:
        bands = [[prefix + a, prefix + b] for a, b in [("0", "1"), ("2", "3"), ("4", "7")]]
        cases.append((axis, "", f"{flag} {prefix}2/31", prefix + "0/29", bands))
    for axis in ("sport", "dport"):
        cases.append((axis, "-p tcp -m multiport ", f"--{axis}s 1,3:4,65535", [0, 65535], ports))

    for axis, module, selector, domain, bands in cases:
        query = QUERY | dict(src="192.0.2.1", dport=22) | {axis: domain}
        negative = f"*filter\n:INPUT DROP\n-A INPUT {module}! {selector} -j ACCEPT\nCOMMIT\n"
        positive = f"*filter\n:INPUT ACCEPT\n-A INPUT {module}{selector} -j DROP\nCOMMIT\n"
        (folder / "exclude").write_bytes(negative.encode())
        (folder / "explicit").write_bytes(positive.encode())
        data = json.dumps(query).encode()
        full = invoke(commands, ["allow", "exclude", "-"], 4, data, cwd=folder)
        expect(full["firstDifference"], 1)
        expect([c["region"][axis] for c in full["cells"]], bands)
        for i, cell in enumerate(full["cells"]):
            expect((cell["left"]["outcome"]["verdict"], cell["leftSteps"]), ("ACCEPT", 1))
            trace = cell["right"]
            expect((trace["outcome"]["verdict"], trace["stopSpan"]["line"], cell["rightSteps"]),
                   ("DROP", 2, 2) if i % 2 else ("ACCEPT", 3, 1))
        # Inverting the action and default on a positive selector gives the same decisions.
        same = invoke(commands, ["explicit", "exclude", "-"], 0, data, cwd=folder)
        expect(same["budget"]["stepsUsed"], 3 * len(bands))
        expect([c["right"] for c in same["cells"]], [c["right"] for c in full["cells"]])

        if axis == "dport":
            # Port 0 costs two steps. Port 1 needs the right default after a skip.
            for fuel, code in [(4, 3), (5, 4)]:
                data = json.dumps(query | dict(maxTotalSteps=fuel)).encode()
                result = invoke(commands, ["allow", "exclude", "-"], code, data, cwd=folder)
                expect((result["firstDifference"], result["budget"]["stepsUsed"]), (1 if fuel == 5 else None, fuel))
                expect([c["region"][axis] for c in result["cells"]], bands)
                pending = dict(kind="stepBudget", side="right", span=dict(line=2, column=1, length=6))
                expect(result["cells"][1]["reason"], pending if fuel == 4 else None)
                for cell in result["cells"][2:]:
                    expect(cell["reason"], dict(kind="stepBudget", side="left", span=None))
    print("PASS source and destination exclusions, sparse ports, complementary rules and 4/5-step witnesses")


def check_protocols(commands, folder):
    base = "examples/compare/dns-"
    for proto, code, steps, index in [("tcp", 0, 14, None), ("udp", 4, 33, 4)]:
        path = base + proto + ".json"
        expect(json.loads((ROOT / path).read_bytes()), QUERY | dict(src="192.0.2.0/30", proto=proto, dport=[52, 54]))
        report = invoke(commands, [base + "before.v4", base + "after.v4", path], code)
        expect((report["firstDifference"], report["budget"]["stepsUsed"]), (index, steps))
        expect([c["left"]["outcome"]["verdict"] for c in report["cells"]],
               ["DROP", "ACCEPT", "DROP"] + (["DROP"] * 3 if proto == "udp" else []))
        expect([c["right"]["outcome"]["verdict"] for c in report["cells"]],
               ["DROP", "ACCEPT", "DROP"] * (2 if proto == "udp" else 1))
        if proto == "udp":
            diff = report["cells"][index]
            expect(diff["region"]["src"], ["192.0.2.2", "192.0.2.3"])
            expect(diff["region"]["dport"], [53, 53])
            expect([diff[side]["stopSpan"]["line"] for side in ("left", "right")], [2, 4])

    # Port 51 only splits TCP. Both TCP rules still cost a step on UDP.
    prefix = (b"*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 51 -j ACCEPT\n"
              b"-A INPUT -p 6 --dport 53 -j ACCEPT\n")
    (folder / "old-dns").write_bytes(prefix + b"-A INPUT -p udp --dport 53 -j DROP\nCOMMIT\n")
    (folder / "new-dns").write_bytes(prefix + b"-A INPUT -p 17 -m udp --dport 53 -j ACCEPT\nCOMMIT\n")
    query = QUERY | dict(src="192.0.2.1", dport=[50, 54], proto="udp")

    def compare(code, **changes):
        data = json.dumps(query | changes).encode()
        return invoke(commands, ["old-dns", "new-dns", "-"], code, data, cwd=folder)

    tcp = compare(0, proto="TcP")
    expect(compare(0, proto="6"), tcp)
    expect(tcp["budget"]["stepsUsed"], 30)
    expect([c["region"]["dport"] for c in tcp["cells"]], [[i, i] for i in range(50, 55)])
    for side in ("left", "right"):
        expect([c[side]["outcome"]["verdict"] for c in tcp["cells"]], ["DROP", "ACCEPT", "DROP", "ACCEPT", "DROP"])

    udp = compare(4)
    for alias in ("UdP", "17"):
        expect(compare(4, proto=alias), udp)
    expect((udp["firstDifference"], udp["budget"]["stepsUsed"]), (1, 22))
    expect([c["region"]["dport"] for c in udp["cells"]], [[50, 52], [53, 53], [54, 54]])
    for side, action in [("left", "DROP"), ("right", "ACCEPT")]:
        expect([c[side]["outcome"]["verdict"] for c in udp["cells"]], ["DROP", action, "DROP"])
        steps = udp["cells"][1][side]["steps"]
        expect([(s["span"]["line"], s["event"]["kind"]) for s in steps],
               [(3, "skipped"), (4, "skipped"), (5, "matched")])
    reject_changes(udp, query, 4, [
        ("model", "proto", "tcp"),
        ("cells", 1, "left", "packet", "protocol", "tcp"),
        ("cells", 1, "right", "packet", "protocol", "tcp"),
    ])

    # The first cell costs eight steps. Both port-53 decisions need three more each.
    short = compare(3, maxTotalSteps=13)
    pending = dict(kind="stepBudget", side="right", span=dict(line=5, column=1, length=2))
    expect((short["budget"]["stepsUsed"], short["cells"][1]["reason"]), (13, pending))
    exact = compare(4, maxTotalSteps=14)
    expect((exact["budget"]["stepsUsed"], exact["cells"][1]), (14, udp["cells"][1]))
    expect(exact["cells"][2]["reason"], dict(kind="stepBudget", side="left", span=None))
    limited = compare(4, maxSteps=3)
    expect((limited["firstDifference"], limited["budget"]["stepsUsed"]), (1, 12))
    for i in (0, 2):
        expect(limited["cells"][i]["reason"],
               dict(kind="stepLimit", side="left", span=dict(line=2, column=1, length=6)))
    rest = compare(3, maxRegions=1)["cells"][1]
    expect((rest["region"]["dport"], rest["reason"]["kind"]), ([53, 54], "regionLimit"))

    # Preflight must still diagnose unreachable rules, including unmodeled TCP on a UDP query.
    (folder / "unsupported").write_bytes(
        b"*filter\n:INPUT DROP\n-A INPUT -j ACCEPT\n-A INPUT -p icmp -j DROP\n"
        b"-A INPUT ! -p udp -j DROP\n-A INPUT -p tcp --syn -j DROP\nCOMMIT\n")
    unknown = invoke(commands, ["old-dns", "unsupported", "-"], 3, json.dumps(query).encode(), cwd=folder)
    expect([(d["side"], d["code"], d["span"]["line"]) for d in unknown["diagnostics"]],
           [("right", "protocol", 4), ("right", "negation", 5), ("right", "unmodeled", 6)])
    print("PASS mixed TCP/UDP port 53, aliases, skipped steps, 13/14-step witnesses and unsupported rules")


def check_ipv6(commands, folder):
    (folder / "empty.v6").write_bytes(b"*filter\n:INPUT DROP\nCOMMIT\n")
    base = dict(src="2001:db8::/126", dst="2001:db8:2::20", proto="tcp", sport=42000, dport=22)

    def compare(query, code, *, trace_check=check_trace):
        return invoke(commands, ["empty.v6", "rules.v6", "-"], code, json.dumps(query).encode(),
                      cwd=folder, family="ipv6", trace_check=trace_check)

    halves = [["2001:db8:0:0:0:0:0:0", "2001:db8:0:0:ffff:ffff:ffff:ffff"],
              ["2001:db8:0:1:0:0:0:0", "2001:db8:0:1:ffff:ffff:ffff:ffff"]]
    # The published SSH example changes only port 22 on the second /64.
    path = "examples/compare/ssh-ipv6.json"
    expect(json.loads((ROOT / path).read_bytes()), base | dict(src="2001:db8::/63", dport=[22, 443]))
    report = invoke(commands, ["examples/dual-stack.v6", "examples/compare/ssh-limited.v6", path], 4, family="ipv6")
    expect((len(report["cells"]), report["budget"]["stepsUsed"], report["firstDifference"]), (6, 26, 3))
    denied = ("DROP", 3)
    ports = [([22, 22], ("ACCEPT", 6)), ([23, 442], denied), ([443, 443], ("ACCEPT", 7))]
    for i, cell in enumerate(report["cells"]):
        band, left = ports[i % 3]
        expect(cell["region"]["src"], halves[i // 3])
        expect(cell["region"]["dport"], band)
        for side, stop in [("left", left), ("right", denied if i == 3 else left)]:
            trace = cell[side]
            expect((trace["outcome"]["verdict"], trace["stopSpan"]["line"]), stop, f"cells[{i}].{side}")

    # Each axis crosses a 64-bit carry in TCP. UDP differs only at the largest address.
    top = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    last = [["0:0:0:0:0:0:0:0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"], [top, top]]
    for axis, flag in [("src", "-s"), ("dst", "-d")]:
        for proto, port, network, allowed, bands, first in [
            ("tcp", 22, "2001:db8::/63", "2001:db8::/64", halves, 0),
            ("udp", 53, "::/0", top + "/128", last, 1),
        ]:
            rule = f"-A INPUT {flag} {allowed} -p {proto} --dport {port} -j ACCEPT"
            (folder / "rules.v6").write_bytes(f"*filter\n:INPUT DROP\n{rule}\nCOMMIT\n".encode())
            query = base | dict(src=base["dst"], proto=proto, dport=port, maxSteps=2,
                                maxRegions=2, maxTotalSteps=5) | {axis: network}
            report = compare(query, 4)
            cells = report["cells"]
            expect((report["firstDifference"], report["budget"]["stepsUsed"]), (first, 5))
            expect([c["region"][axis] for c in cells], bands)
            for i, cell in enumerate(cells):
                expect((cell["left"]["outcome"]["verdict"], cell["left"]["stopSpan"]["line"]), ("DROP", 2))
                expect((cell["right"]["outcome"]["verdict"], cell["right"]["stopSpan"]["line"]),
                       ("ACCEPT", 3) if i == first else ("DROP", 2))
            if proto == "udp":
                # A gap in the high word is invisible to a low-word-only volume check.
                reject_changes(report, query, 4, [
                    ("model", "family", "ipv4"),
                    ("cells", 0, "region", axis, 1, "efff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"),
                    ("cells", 0, "region", axis, 1, last[0][1].upper()),
                    ("cells", 1, "region", axis, 1, "255.255.255.255"),
                ], family="ipv6")
                for change, used, kind, side in [(dict(maxTotalSteps=4), 4, "stepBudget", "right"),
                                                 (dict(maxRegions=1), 3, "regionLimit", None)]:
                    short = compare(query | change, 3)
                    prefix, pending = short["cells"]
                    expect((prefix, pending["region"]), (cells[0], cells[1]["region"]))
                    expect(short["budget"]["stepsUsed"], used)
                    expect(pending["reason"], dict(kind=kind, side=side, span=None))

    # The first three cells cost 3 steps each, then 5 each for the last host.
    (folder / "rules.v6").write_bytes(
        b"*filter\n:INPUT DROP\n:SUB -\n-A INPUT -i eth+ -j SUB\n-A INPUT -j ACCEPT\n"
        b"-A SUB ! -s 2001:db8::3/128 -j DROP\n-A SUB -p tcp -m multiport ! --dports 22,24 -j RETURN\n"
        b"-A SUB -j DROP\nCOMMIT\n")

    def check_path(cell, index, side, packet):
        if side == "left":
            return check_trace(cell, index, side, packet)
        final_host = packet["sourceIp"] == "2001:db8:0:0:0:0:0:3"
        stop, line, verdict = "SUB", 6, "DROP"
        steps = [step("INPUT", 4, "jump", target="SUB"), step("SUB", 6, "drop", hit=not final_host)]
        if final_host:
            allow = packet["destinationPort"] == 23
            stop, line, verdict = ("INPUT", 5, "ACCEPT") if allow else ("SUB", 8, "DROP")
            steps.append(step("SUB", 7, "return", hit=allow))
            steps.append(step(stop, line, verdict.lower()))
        outcome = dict(kind="ruleVerdict", verdict=verdict, message=verdict)
        return expect_path(cell, index, side, packet, steps, stop, line, outcome)

    hosts = [["2001:db8:0:0:0:0:0:0", "2001:db8:0:0:0:0:0:2"], ["2001:db8:0:0:0:0:0:3"] * 2]
    for fuel, code in [(24, 4), (18, 3), (19, 4)]:
        query = base | dict(dport=[22, 24], inIface="eth1", maxSteps=4, maxTotalSteps=fuel)
        report = compare(query, code, trace_check=check_path)
        expect((report["budget"]["stepsUsed"], report["firstDifference"]), (fuel, 4 if code == 4 else None))
        cells = report["cells"]
        expect([(c["region"]["src"], c["region"]["dport"]) for c in cells],
               [(host, [port, port]) for host in hosts for port in (22, 23, 24)])
        expect(cells[4]["reason"], dict(kind="stepBudget", side="right", span=span(5)) if fuel == 18 else None)
        expect(cells[5]["reason"], dict(kind="stepBudget", side="left", span=None) if fuel < 24 else None)

    mapped = base | dict(src="::ffff:192.0.2.1/127", dst="::1", proto="17", dport=53)
    (folder / "rules.v6").write_bytes(
        b"*filter\n:INPUT DROP\n-A INPUT -i eth+ -s ::ffff:c000:201 -p udp --dport 53 -j ACCEPT\nCOMMIT\n")
    query = mapped | dict(inIface="eth0")
    report = compare(query, 4)
    expect((report["firstDifference"], report["budget"]["stepsUsed"]), (1, 5))
    expect(report["cells"][1]["region"]["src"], ["0:0:0:0:0:ffff:c000:201"] * 2)
    expect(report["cells"][1]["right"]["outcome"]["verdict"], "ACCEPT")
    reject_changes(report, query, 4, [
        ("cells", 0, "region", "src", 1, "::ffff:c000:200"),
        ("cells", 1, "left", "packet", "sourceIp", "0:0:0:0:0:ffff:c000:200"),
    ], family="ipv6")
    same = compare(mapped | dict(inIface="lo"), 0)
    expect((same["budget"]["stepsUsed"], same["cells"][0]["right"]["outcome"]["verdict"]), (3, "DROP"))
    unknown = compare(mapped, 3)
    expect([(d["side"], d["code"], d["span"]["line"]) for d in unknown["diagnostics"]], [("right", "interface", 3)])
    expect(compare(mapped | dict(inIface="eth0", maxRegions=0), 3)["cells"][0]["reason"]["kind"], "regionLimit")

    # Malformed queries fail before opening either file. Foreign selectors retain side and span.
    for family, edit, message in [
        ("ipv4", {}, b"expected IPv4"), ("ipv6", dict(src="192.0.2.1"), b"expected IPv6"),
        ("ipv6", dict(dst="192.0.2.2"), b"expected IPv6"), ("ipv6", dict(dst="::1/129"), b"expected IPv6"),
        ("ipv6", dict(family="ipv6"), b"unexpected range field"),
    ]:
        for command in commands:
            error = invoke([command], ["missing-left", "missing-right", "-"], 2, json.dumps(mapped | edit).encode(),
                           cwd=folder, family=family, error=True)
            expect(message in error, True)
    (folder / "foreign").write_bytes(b"*filter\n:INPUT DROP\n-A INPUT -s 192.0.2.9 -j ACCEPT\nCOMMIT\n")
    data = json.dumps(mapped | dict(maxRegions=0, maxTotalSteps=0)).encode()
    for side, args in [("left", ["foreign", "empty.v6", "-"]), ("right", ["empty.v6", "foreign", "-"])]:
        diag, = invoke(commands, args, 2, data, cwd=folder, family="ipv6")["diagnostics"]
        expect((diag["side"], diag["tableIndex"], diag["code"], diag["span"]),
               (side, 0, "PARSE005", dict(line=3, column=13, length=9)))
    print("PASS IPv6 SSH, /64 carries, maximum address, 18/19-step returns, mapped UDP, interfaces and diagnostics")


def check_inserted_ports(commands, folder):
    # The initial DROP is displaced by a counter-prefixed insert on a BOM/CRLF file.
    (folder / "-ports.v4").write_bytes(
        b"\xef\xbb\xbf*filter\r\n:INPUT DROP [0:0]\r\n-A INPUT -j DROP\r\n"
        b"[0:0] -I INPUT 1 -p tcp -m multiport --sports 10,12 -j ACCEPT\r\nCOMMIT\r\n")
    (folder / "all.v4").write_bytes(b"*filter\n:INPUT ACCEPT\nCOMMIT\n")
    query = QUERY | dict(src="192.0.2.10", sport=[10, 12], dport=22)
    (folder / "ports.json").write_bytes(json.dumps(query).encode())
    report = invoke(commands, ["--", "-ports.v4", "all.v4", "ports.json"], 4, cwd=folder)
    expect((report["firstDifference"], report["budget"]["stepsUsed"]), (1, 7))
    before, middle, after = report["cells"]
    for cell, port in [(before, 10), (middle, 11), (after, 12)]:
        expect(cell["region"]["sport"], [port, port])
        expect(cell["left"]["outcome"]["verdict"], "DROP" if port == 11 else "ACCEPT")
        expect(cell["right"]["outcome"]["verdict"], "ACCEPT")
        expect(cell["left"]["steps"][0]["span"], dict(line=4, column=7, length=2))
    expect(middle["left"]["stopSpan"], dict(line=3, column=1, length=2))
    print("PASS discrete source ports, BOM, CRLF, counters, insertion and leading dash")


def check_long_replay(commands, folder):
    left = b"*filter\n:INPUT ACCEPT\n" + b"-A INPUT -p tcp --dport 80 -j ACCEPT\n" * 10000 + b"COMMIT\n"
    (folder / "stdin.iptables").write_bytes(b"*filter\n:INPUT DROP\nCOMMIT\n")
    query = QUERY | dict(src="192.0.2.10", dport=65535, maxSteps=10001, maxTotalSteps=10002)
    (folder / "long.json").write_bytes(json.dumps(query).encode())
    report = invoke(commands, ["-", "stdin.iptables", "long.json"], 4, left, cwd=folder)
    expect((report["leftUri"], report["rightUri"]), ("stdin.iptables", "stdin.iptables"))
    cell, = report["cells"]
    expect((cell["leftSteps"], cell["rightSteps"]), (10001, 1))
    expect([cell[s]["outcome"]["verdict"] for s in ("left", "right")], ["ACCEPT", "DROP"])
    # Omitting --max-steps stops just before the default that proved the difference.
    for command in commands:
        args = ["trace", "-", "--format", "json", "--family", "ipv4"]
        args.extend(f"--{key}={query[key]}" for key in ("src", "dst", "proto", "sport", "dport"))
        trace, = run(command, args, left, 3)["traces"]
        expect((trace["outcome"]["kind"], len(trace["steps"])), ("stepLimit", 10000))
    print("PASS identical URIs, 10001-step replay and default-limit negative control")


def check_full_domain(commands, folder, *, local_grid=False):
    # Exactly one packet differs among 2**96. Each active axis has three intervals.
    (folder / "deny").write_bytes(b"*filter\n:INPUT DROP\nCOMMIT\n")
    (folder / "allow-one").write_bytes(
        b"*filter\n:INPUT DROP\n-A INPUT -s 128.0.0.0 -d 127.255.255.255 "
        b"-p tcp --sport 1 --dport 65534 -j ACCEPT\nCOMMIT\n")
    query = dict(src="0.0.0.0/0", dst="0.0.0.0/0", sport=[0, 65535], dport=[0, 65535], proto="tcp")
    point = dict(src=["128.0.0.0"] * 2, dst=["127.255.255.255"] * 2, sport=[1, 1], dport=[65534, 65534])
    # The global grid has 3**4 cells. Locally only the middle branch
    # descends each time, giving four misses before and after the hit.
    # A miss costs 1+2 and the singleton costs 1+1. Check both sides
    # of the threshold and retain the original three budgets on both.
    if local_grid:
        index, size, full = 4, 9, 26
        budgets = [(13, 4), (14, 5), (26, 9), (121, 9), (122, 9), (242, 9)]
    else:
        index, size, full = 40, 81, 242
        budgets = [(121, 40), (122, 41), (242, 81)]
    for total, complete in budgets:
        data = json.dumps(query | dict(maxTotalSteps=total)).encode()
        report = invoke(commands, ["deny", "allow-one", "-"], 3 if complete == index else 4, data, cwd=folder)
        expect((report["budget"]["stepsUsed"], len(report["cells"])), (min(total, full), size))
        center = report["cells"][index]
        expect(center["region"], point)
        expect(report["firstDifference"], None if complete == index else index)
        for i, cell in enumerate(report["cells"]):
            if i < complete:
                expect(cell["reason"], None)
                expect(cell["left"]["outcome"]["verdict"], "DROP")
                expect(cell["right"]["outcome"]["verdict"], "ACCEPT" if i == index else "DROP")
            else:
                side = "right" if i == index else "left"
                expect(cell["reason"], dict(kind="stepBudget", side=side, span=None))
                expect((cell["leftSteps"], cell["rightSteps"]), (1 if i == index else 0, 0))
    print(f"PASS full IPv4 and port domain, single differing packet at steps {3*index+1}/{3*index+2}")


def check_default_budget(commands, folder):
    # Each odd port is accepted and each even port reaches the default.
    # The left side takes 24,932 steps. The extra skip on the right is
    # reached by 128 even ports and the final 8 odd ports, giving 50,000.
    prefix = b"*filter\n:INPUT DROP\n"
    skip = b"-A INPUT -p tcp --dport 443 -j ACCEPT\n"
    ports = list(range(1, 256, 2))
    groups = [
        b"-A INPUT -p tcp -m multiport --dports "
        + ",".join(map(str, ports[i:i + 15])).encode() + b" -j ACCEPT\n"
        for i in range(0, len(ports), 15)
    ]
    common = prefix + skip * 90 + b"".join(groups[:-1])
    for name, extra in [("left.v4", b""), ("right.v4", skip)]:
        (folder / name).write_bytes(common + extra + groups[-1] + b"COMMIT\n")
    query = QUERY | dict(src="192.0.2.10", dport=[0, 255])
    for limits, used, reason in [
        ({}, 50000, None),
        (dict(maxTotalSteps=49999), 49999, "stepBudget"),
        (dict(maxRegions=255), 49801, "regionLimit"),
    ]:
        data = json.dumps(query | limits).encode()
        report = invoke(commands, ["left.v4", "right.v4", "-"], 3 if reason else 0, data, cwd=folder)
        expect((report["verdict"], report["firstDifference"]), ("UNKNOWN" if reason else "EQUIVALENT", None))
        budget = LIMITS | limits
        expect(report["budget"], budget | dict(stepsUsed=used, regionsUsed=budget["maxRegions"]))
        cells = report["cells"]
        expect(len(cells), 256)
        for port, cell in enumerate(cells):
            expect(cell["region"]["dport"], [port, port])
            if port == 255 and reason:
                if reason == "stepBudget":
                    expect((cell["leftSteps"], cell["rightSteps"]), (99, 99))
                    expect(cell["reason"], dict(kind=reason, side="right", span=dict(line=102, column=1, length=2)))
                else:
                    expect(cell["reason"], dict(kind=reason, side=None, span=None))
            else:
                expect(cell["reason"], None)
                left = 91 + port // 30 if port % 2 else 100
                right = left + int(port % 2 == 0 or port >= 241)
                expect((cell["leftSteps"], cell["rightSteps"]), (left, right))
                for side in ("left", "right"):
                    expect(cell[side]["outcome"]["verdict"], "ACCEPT" if port % 2 else "DROP")
    print("PASS 256 regions at 50000 steps, one step short and one region short")


def check_errors(commands, folder):
    good = json.dumps(QUERY).encode()
    unsupported = b"*filter\n:INPUT DROP\n-A INPUT -j REJECT\nCOMMIT\n"
    (folder / "a b").write_bytes(unsupported)
    args = ["a b", "a b", "-"]
    report = invoke(commands, args, 3, good, cwd=folder)
    expect((report["verdict"], report["firstDifference"]), ("UNKNOWN", None))
    expect(report["budget"], LIMITS | dict(stepsUsed=0, regionsUsed=0))
    expect(report["cells"], [dict(region=DOMAIN, leftSteps=0, rightSteps=0, left=None, right=None,
                                  reason=dict(kind="unsupported", side=None, span=None))])
    expect([(d["side"], d["sourceUri"], d["tableIndex"], d["code"], d["span"]) for d in report["diagnostics"]],
           [(s, "a%20b", 0, "action", dict(line=3, column=1, length=2)) for s in ("left", "right")])
    reject_changes(report, QUERY, 3, [
        ("diagnostics", 0, {k: v for k, v in report["diagnostics"][0].items() if k != "message"}),
        ("diagnostics", 1, "span", None),
        ("diagnostics", []),
    ])
    (folder / "bad").write_bytes(b"\xff")
    (folder / "over").write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    for other, extra in [("a b", []), ("over", [("right", "size")])]:
        report = invoke(commands, ["bad", other, "-"], 2, good, cwd=folder)
        expect(set(report), {"diagnostics"})
        expect([(d["side"], d["code"]) for d in report["diagnostics"]], [("left", "encoding"), *extra])
    for data in [b"[]", b'{"sport":1,' + good[1:], good.replace(b"42000", b"42e3"),
                 good.ljust(1024 * 1024 + 1)]:
        invoke(commands, args, 2, data, cwd=folder, error=True)
    for proto in ("icmp", "all", 6, 17):
        invoke(commands, args, 2, json.dumps(QUERY | dict(proto=proto)).encode(), cwd=folder, error=True)
    invoke(commands, ["-", "-", RANGE], 2, error=True)
    invoke(commands, [LEFT, RIGHT, RANGE, "--format", "text"], 2, error=True)
    invoke(commands, ["missing", "a b", "-"], 2, good, error=True, cwd=folder)
    for command in commands:
        msg = invoke([command], ["missing-left", "missing-right", "-"], 2, b"[]", error=True, cwd=folder)
        expect(b"range object" in msg, True)
    print("PASS input diagnostics, unsupported rules, invalid requests and I/O errors")


def check_messages(commands, folder):
    (folder / "ok").write_bytes(b"*filter\n:INPUT DROP\nCOMMIT\n")
    for text, code, visible, line, column, length in [
        ("*bad\u202etable\nCOMMIT\n", "PARSE002", r"bad\u{202e}table", 1, 1, 10),
        ("*filter\n:INPUT DROP\n-A INPUT -s bad\u2028addr -j ACCEPT\nCOMMIT\n",
         "PARSE005", r"bad\u{2028}addr", 3, 13, 8),
        ("*filter\n:INPUT DROP\n-A INPUT -p tcp --dport \u009b31m22 -j ACCEPT\nCOMMIT\n",
         "PARSE006", r"\u{9b}31m22", 3, 25, 6),
        ("*filter\n:INPUT DROP\n-A INPUT !-s 192.0.2.10 -j DROP\nCOMMIT\n",
         "missingSeparator", "expected whitespace", 3, 10, 1),
    ]:
        (folder / "bad").write_bytes(text.encode())
        report = invoke(commands, ["ok", "bad", "-"], 2, json.dumps(QUERY).encode(), cwd=folder)
        item, = report["diagnostics"]
        expect((item["side"], item["tableIndex"], item["code"], item["span"]),
               ("right", 0, code, dict(line=line, column=column, length=length)))
        expect(visible in item["message"], True)
    print("PASS visible parser diagnostics with original spans and joined negation")


def check_report_limit(commands, folder):
    # Adjust invalid token widths without changing the number of digits in
    # span.length. The two escaped URIs keep both policies well under 4 MiB.
    names = ["#" * 146 + suffix for suffix in "ab"]
    args = [*names, "-"]
    data = json.dumps(QUERY).encode()
    count = 9600

    def write_inputs(extra):
        width, rest = divmod(extra, 2 * count)
        if not 0 <= width < 899:
            raise ValueError("cannot tune diagnostic length within a three-digit span")
        prefix = b"-A INPUT -p tcp --dport " + b"x" * (100 + width)
        for i, name in enumerate(names):
            longer = max(0, min(count, rest - i * count))
            rules = (prefix + b"x -j ACCEPT\n") * longer + (prefix + b" -j ACCEPT\n") * (count - longer)
            (folder / name).write_bytes(b"*filter\n:INPUT DROP\n" + rules + b"COMMIT\n")

    write_inputs(0)
    sample = invoke(commands, args, 2, data, cwd=folder)
    gap = REPORT_LIMIT - len(json.dumps(sample, separators=(",", ":")).encode()) - 1
    del sample
    write_inputs(gap)
    exact = invoke(commands, args, 2, data, cwd=folder, size=REPORT_LIMIT)
    expect(len(exact["diagnostics"]), 2 * count)
    write_inputs(gap + 1)
    for command in commands:
        detail = invoke([command], args, 2, data, cwd=folder, error=True)
        expect(b"comparison report too large" in detail, True)
    print("PASS policy errors at exactly 16 MiB including LF, one byte over has empty stdout")


def check_output(commands, folder):
    # Both sides repeat the escaped source URI in each diagnostic.
    name = "#" * 150
    (folder / name).write_bytes(b"*filter\n:INPUT DROP\n" + b"-A INPUT -j REJECT\n" * 19000 + b"COMMIT\n")
    for command in commands:
        detail = invoke([command], [name, name, "-"], 2, json.dumps(QUERY).encode(), cwd=folder, error=True)
        expect(b"comparison report too large" in detail, True)
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as sink:
            proc = subprocess.run([*command, "compare-range", LEFT, LEFT, RANGE], stdout=sink,
                                  stderr=subprocess.PIPE, cwd=ROOT, timeout=30)
        if os.name == "posix" and proc.returncode == -signal.SIGPIPE:
            continue
        expect(proc.returncode, 2)
        expect(b"I/O failure" in proc.stderr, True)
    print("PASS report over 16 MiB rejected without stdout, broken pipe fails")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--local-grid", action="store_true", help="expect the staged CLI with local partitioning")
    args = parser.parse_args()
    commands = [build(args)]
    if args.target == "native":
        commands.append(build(SimpleNamespace(target="wasm", release=args.release)))
    check_reports(commands)
    check_interfaces(commands)
    # The isolated M16.4 CLI copy omits the compact decoder. The main
    # checkout exercises both partition modes explicitly for M19.
    if not args.local_grid:
        check_ctstate(commands)
    with tempfile.TemporaryDirectory() as folder:
        check_entries(commands, Path(folder))
        check_user_chains(commands, Path(folder))
        check_subnets(commands, Path(folder))
        check_exclusions(commands, Path(folder))
        check_protocols(commands, Path(folder))
        check_ipv6(commands, Path(folder))
        check_inserted_ports(commands, Path(folder))
        check_full_domain(commands, Path(folder), local_grid=args.local_grid)
        check_long_replay(commands, Path(folder))
        check_default_budget(commands, Path(folder))
        check_errors(commands, Path(folder))
        check_messages(commands, Path(folder))
        check_report_limit(commands, Path(folder))
        check_output(commands, Path(folder))
    print("PASS compare-range", "Native vs Wasm stdout bytes and exit codes" if len(commands) == 2 else "Wasm")


if __name__ == "__main__":
    main()
