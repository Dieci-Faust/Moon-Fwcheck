"""Expand #25 references and check internal consistency, without evaluating policies.

Only verify() / --expect tests byte equality with an independently trusted report.
"""

import argparse
import json
import os
import sys
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from check_m12 import bounds, check_evidence, check_span
from check_m8b_ranges import expect


FORMAT = "fwcheck-range-steps-v1"
SIDES = ("left", "right")
REPORT_LIMIT = 16 * 1024 * 1024
# Offline safety bound. The long-path +1 witness expands beyond the CLI limit.
EXPANDED_LIMIT = 64 * 1024 * 1024


def encode(obj, *, sort_keys=False):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
                      sort_keys=sort_keys).encode("utf-8")


def fields(obj, keys):
    if not isinstance(obj, dict) or tuple(obj) != keys:
        raise ValueError(f"expected fields in order: {keys}")


def check_step(step):
    fields(step, ("chain", "span", "event"))
    if not isinstance(step["chain"], str) or not step["chain"]:
        raise ValueError("missing step chain")
    check_span(step["span"], "step.span")
    event = step["event"]
    if event == {"kind": "endOfChain"}:
        return
    fields(event, ("kind", "action"))
    action = event["action"]
    if event["kind"] not in ("skipped", "matched") or not isinstance(action, dict):
        raise ValueError("invalid step event")
    if action.get("kind") in ("jump", "goto"):
        fields(action, ("kind", "target"))
        if not isinstance(action["target"], str) or not action["target"]:
            raise ValueError("missing jump target")
    else:
        fields(action, ("kind",))
        if action["kind"] not in ("accept", "drop", "return"):
            raise ValueError("invalid comparison action")


def check_path(cell, index, side, packet):
    """Validate observable stops, including a default reached by RETURN or goto."""
    trace = cell[side]
    path = f"cells[{index}].{side}"
    expect(trace["table"], "filter", path)
    # The evidence checker compares values independently of CLI key order.
    keys = ("sourceIp", "destinationIp", "protocol", "sourcePort", "destinationPort", "inIface", "outIface")
    if "ctstate" in packet:
        keys += ("ctstate",)
    fields(trace["packet"], keys)
    expect(trace["packet"], packet, path)
    check_span(trace["stopSpan"], path)
    steps = trace["steps"]
    expect(steps[0]["chain"], trace["entryChain"], path)
    outcome = trace["outcome"]
    fields(outcome, ("kind", "message", "verdict"))
    verdict = outcome["verdict"]
    if verdict not in ("ACCEPT", "DROP"):
        raise ValueError(f"{path}: invalid terminal action")
    last = steps[-1]
    for step in steps[:-1]:
        event = step["event"]
        if event["kind"] == "matched" and event["action"]["kind"] in ("accept", "drop"):
            raise ValueError(f"{path}: steps after a terminal action")
    if outcome["kind"] == "ruleVerdict":
        expect(outcome["message"], verdict, path)
        expect(last["event"], dict(kind="matched", action=dict(kind=verdict.lower())), path)
        expect((trace["stopChain"], trace["stopSpan"]), (last["chain"], last["span"]), path)
    else:
        expect(outcome["kind"], "defaultPolicy", path)
        expect(outcome["message"], "default policy " + verdict, path)
        expect(trace["stopChain"], trace["entryChain"], path)
        if last["event"]["kind"] == "endOfChain":
            if last["chain"] == trace["entryChain"]:
                expect(trace["stopSpan"], last["span"], path)
        else:
            expect(last["event"], dict(kind="matched", action=dict(kind="return")), path)
    return verdict


def check_report(report):
    # Derive the declared query for the existing M12 geometry, budget and
    # verdict checks. It is not a trusted copy of the original request.
    model = report["model"]
    if not isinstance(model, dict) or model.get("family") not in ("ipv4", "ipv6") or \
            model.get("proto") not in ("tcp", "udp") or model.get("chain") not in ("INPUT", "OUTPUT", "FORWARD"):
        raise ValueError("invalid comparison model")
    optional = tuple(key for key in ("inIface", "outIface", "ctstate") if key in model)
    fields(model, ("family", "proto", "table", "chain") + optional)
    family = model["family"]
    query = dict(proto=model["proto"], chain=model["chain"])
    if "ctstate" in model:
        query["ctstate"] = model["ctstate"]
    for key, forbidden in (("inIface", "OUTPUT"), ("outIface", "INPUT")):
        if key in model:
            if model["chain"] == forbidden or not isinstance(model[key], str) or not model[key]:
                raise ValueError(f"invalid {key}")
            query[key] = model[key]
    src, dst, sport, dport = bounds(report["region"], family)
    network = IPv6Network if family == "ipv6" else IPv4Network
    bits = 128 if family == "ipv6" else 32
    for key, (lo, hi) in (("src", src), ("dst", dst)):
        # check_evidence compares both endpoints, rejecting non-CIDR domains.
        query[key] = network((lo, bits - (hi - lo).bit_length()))
    for key, pair in (("sport", sport), ("dport", dport)):
        if not 0 <= pair[0] <= pair[1] <= 65535:
            raise ValueError("port outside 0..65535")
        query[key] = list(pair)
    for key in ("maxRegions", "maxTotalSteps", "maxSteps"):
        query[key] = report["budget"][key]
    code = {"UNKNOWN": 3, "DIFFERENT": 4, "EQUIVALENT": 0}
    if not isinstance(report["verdict"], str) or report["verdict"] not in code:
        raise ValueError("invalid verdict")
    check_evidence(report, query, code[report["verdict"]], family=family, trace_check=check_path)


def expand(raw: bytes) -> bytes:
    """Restore a v1 CLI report including LF. Validate the encoding, without evaluating any rules."""
    if len(raw) > REPORT_LIMIT:
        raise ValueError("compact report exceeds 16 MiB")
    try:
        report = json.loads(raw.decode("utf-8"))
        # CLI spelling and insertion order preserve the original UTF-8 bytes.
        # Round-tripping the input also rejects duplicate keys and extra lines.
        if encode(report) + b"\n" != raw:
            raise ValueError("expected canonical CLI JSON with one final LF")
    except RecursionError as exc:
        raise ValueError("excessive JSON nesting") from exc
    fields(report, ("format", "verdict", "firstDifference", "model", "leftUri", "rightUri",
                    "region", "budget", "cells", "diagnostics", "stepTables"))
    if report.pop("format") != FORMAT:
        raise ValueError("unknown compact format")
    tables = report.pop("stepTables")
    fields(tables, SIDES)
    budget, cells = report["budget"], report["cells"]
    fields(budget, ("maxSteps", "maxRegions", "maxTotalSteps", "stepsUsed", "regionsUsed"))
    regions, limit = budget["maxRegions"], budget["maxTotalSteps"]
    if type(regions) is not int or not 0 <= regions <= 256 or type(limit) is not int or not 0 <= limit <= 50000:
        raise ValueError("invalid comparison budget")
    per_side = budget["maxSteps"]
    if type(per_side) is not int or not 1 <= per_side <= 100000:
        raise ValueError("invalid per-side step limit")
    # At most one unassigned suffix per axis, or the whole domain with zero slots.
    if not isinstance(cells, list) or not 1 <= len(cells) <= (regions + 4 if regions else 1):
        raise ValueError("invalid cell count")
    for cell in cells:
        fields(cell, ("region", "leftSteps", "rightSteps", "left", "right", "reason"))
        reason = cell["reason"]
        if reason is not None:
            fields(reason, ("kind", "side", "span"))

    charged = extra = 0
    pending = []
    for tag, side in enumerate(SIDES):
        table = tables[side]
        if not isinstance(table, list) or len(table) > limit:
            raise ValueError(f"invalid {side} table")
        for step in table:
            check_step(step)
        encoded = [encode(step, sort_keys=True) for step in table]
        if len(set(encoded)) != len(table):
            raise ValueError(f"duplicate {side} step")
        seen = 0
        for cell in cells:
            cost, trace = cell[side + "Steps"], cell[side]
            if type(cost) is not int or not 0 <= cost <= min(per_side, limit - charged):
                raise ValueError("invalid step charge")
            charged += cost
            # Interrupted cells retain their charges but carry no paths.
            if cell["reason"] is not None:
                if trace is not None:
                    raise ValueError("unexpected trace in unknown cell")
                continue
            fields(trace, ("table", "entryChain", "packet", "outcome", "stopChain", "stopSpan", "stepRefs"))
            refs = trace.pop("stepRefs")
            if not isinstance(refs, list) or not refs or len(refs) != cost:
                raise ValueError(f"invalid {side} path length")
            trace["steps"] = []
            pending.append((trace, table, refs))
            extra += len(refs) - 1  # commas inside the empty array
            for ref in refs:
                if type(ref) is not int or ref < 0 or ref % 2 != tag:
                    raise ValueError(f"invalid or cross-side {side} step reference")
                index = ref // 2
                if index >= len(table) or index > seen:
                    raise ValueError(f"missing or out-of-order {side} step")
                if index == seen:
                    seen += 1
                extra += len(encoded[index])
        if seen != len(table):
            raise ValueError(f"unused {side} steps")

    if type(budget["stepsUsed"]) is not int or budget["stepsUsed"] != charged:
        raise ValueError("inconsistent step charges")
    # Bound the exact size before materializing repeated strings.
    if len(encode(report)) + extra + 1 > EXPANDED_LIMIT:
        raise ValueError("expanded document exceeds offline decoder limit")
    for trace, table, refs in pending:
        trace["steps"] = [table[ref // 2] for ref in refs]
    check_report(report)
    return encode(report) + b"\n"


def verify(raw: bytes, expected: bytes) -> bytes:
    """Compare even valid-looking reorders, altered paths and metadata against original stdout."""
    restored = expand(raw)
    if restored != expected:
        raise ValueError("expanded report differs from the trusted full report")
    return restored


def read_bounded(path, limit):
    # On Windows a large read(n) can reserve n bytes even for a tiny file.
    # Query the open file and check for truncation or growth while reading.
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > limit:
            raise ValueError(f"{path}: input exceeds {limit} bytes")
        data = stream.read(size + 1)
        if len(data) != size:
            raise ValueError(f"{path}: size changed while reading")
        return data


def main():
    parser = argparse.ArgumentParser(description="Expand a compact range report without running the policies.")
    parser.add_argument("source", type=Path, help="original compact-json stdout, including final LF")
    parser.add_argument("output", type=Path, help="new file for the expanded JSON")
    parser.add_argument("--expect", type=Path, help="require a byte match against this trusted full report")
    args = parser.parse_args()
    try:
        raw = read_bounded(args.source, REPORT_LIMIT)
        if args.expect is None:
            result = expand(raw)
        else:
            result = verify(raw, read_bounded(args.expect, EXPANDED_LIMIT))
        with args.output.open("xb") as output:
            output.write(result)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
