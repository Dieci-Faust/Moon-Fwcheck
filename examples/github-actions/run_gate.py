"""Collect two independent CLI results. Only the reviewed MoonBit CLI evaluates rules."""

import argparse
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import json
from math import prod
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
POLICY = "examples/compare/after.v4"
BATCHES = {"packets": "examples/verify/requirements.json", "ranges": "examples/verify/ranges.json"}
PROTOCOLS = {
    "1": "icmp", "6": "tcp", "17": "udp", "igmp": "2", "ipencap": "4", "dccp": "33",
    "gre": "47", "esp": "50", "ah": "51", "ospf": "89", "vrrp": "112", "sctp": "132", "udplite": "136",
}


def output(cwd, *cmd):
    return subprocess.check_output(cmd, cwd=cwd, timeout=120)


def revision(repo):
    return output(repo, "git", "rev-parse", "HEAD").decode().strip()


def read_blob(repo, commit, path, limit):
    # Read Git objects directly. Never check out or execute the candidate tree.
    line = output(repo, "git", "--literal-pathspecs", "ls-tree", "-z", commit, "--", path)
    meta, _, name = line.partition(b"\t")
    entry = meta.split()
    if (name != path.encode() + b"\0" or len(entry) != 3
            or entry[0] not in (b"100644", b"100755") or entry[1] != b"blob"):
        raise ValueError(f"expected a regular file at {commit}:{path}")
    oid = entry[2].decode()
    if int(output(repo, "git", "cat-file", "-s", oid)) > limit:
        raise ValueError(f"{path} exceeds {limit} bytes")
    return output(repo, "git", "cat-file", "blob", oid)


def build(tool):
    log = output(tool, "moon", "build", "cmd/main", "--target", "wasm", "--release", "--output-json")
    paths = []
    for msg in map(json.loads, log.splitlines()):
        if not isinstance(msg, dict):
            raise ValueError("invalid build message")
        if msg.get("$message_type") == "artifact":
            if not isinstance(msg.get("package"), str) or not isinstance(msg.get("path"), str):
                raise ValueError("incomplete build artifact")
            if msg["package"].endswith("/cmd/main"):
                paths.append(tool / msg["path"])
    if len(paths) != 1 or paths[0].suffix != ".wasm":
        raise ValueError("expected one Wasm CLI artifact")
    return paths[0]


def unique_fields(pairs):
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError("duplicate report field")
    return obj


def reject_number(token):
    raise ValueError("expected integer JSON numbers")


def request_box(request):
    def ip(key):
        net = IPv4Network(request[key], strict=False)
        return int(net.network_address), int(net.broadcast_address)

    def port(key):
        value = request.get(key, 0)
        return tuple(value) if isinstance(value, list) else (value, value)

    return ip("src"), ip("dst"), port("sport"), port("dport")


def region_box(part, request, domain):
    box = []
    for key, (low, high) in zip(("src", "dst", "sport", "dport"), domain):
        pair = part[key]
        if key not in request and pair is None:
            box.append((0, 0))
            continue
        if key not in request or not isinstance(pair, list) or len(pair) != 2:
            raise ValueError("invalid interval")
        if key in ("src", "dst"):
            if not all(isinstance(v, str) for v in pair):
                raise ValueError("expected address strings")
            pair = [int(IPv4Address(v)) for v in pair]
        if not all(type(v) is int for v in pair) or not low <= pair[0] <= pair[1] <= high:
            raise ValueError("region outside requirement")
        box.append(tuple(pair))
    return box


def valid_span(span):
    return all(type(span[k]) is int and span[k] > 0 for k in ("line", "column", "length"))


def check_trace(trace, actual, context, box, limit, table_index):
    src, dst, sport, dport = (lo for lo, _ in box)
    packet = trace["packet"]
    expected = dict(sourceIp=str(IPv4Address(src)), destinationIp=str(IPv4Address(dst)),
                    protocol=context["proto"], sourcePort=sport, destinationPort=dport,
                    inIface=context["inIface"], outIface=context["outIface"])
    if (packet != expected or type(packet["sourcePort"]) is not int or type(packet["destinationPort"]) is not int
            or trace["table"] != "filter" or trace["entryChain"] != context["chain"]):
        raise ValueError("trace belongs to another query")
    steps, outcome = trace["steps"], trace["outcome"]
    kind = outcome["kind"]
    stop = trace["stopSpan"]
    if (not isinstance(kind, str) or not kind or (kind == "missingTable") != (table_index is None)
            or not isinstance(trace["stopChain"], str) or not trace["stopChain"]
            or (stop is None) != (table_index is None) or (stop is not None and not valid_span(stop))
            or (kind in ("ruleVerdict", "defaultPolicy")) != (actual is not None)
            or outcome.get("verdict") != actual or not isinstance(steps, list) or len(steps) > limit
            or (steps and steps[0]["chain"] != context["chain"])):
        raise ValueError("inconsistent trace")
    for step in steps:
        span, event = step["span"], step["event"]
        if (not isinstance(step["chain"], str) or not step["chain"]
                or not valid_span(span)
                or event["kind"] not in ("skipped", "matched", "uncertain", "endOfChain")
                or (event["kind"] != "endOfChain" and not isinstance(event["action"]["kind"], str))):
            raise ValueError("invalid trace step")


def check_evidence(item, mode, request, table_index):
    # Check the serialized evidence without evaluating firewall rules.
    proto = request["proto"].lower()
    context = dict(chain=request.get("chain", "INPUT"), proto=PROTOCOLS.get(proto, proto),
                   inIface=request.get("inIface"), outIface=request.get("outIface"))
    limit = request.get("maxSteps", 10000)
    if (type(item["maxSteps"]) is not int or item["maxSteps"] != limit
            or (mode == "ranges" and item["context"] != context)):
        raise ValueError("wrong context or step limit")
    domain = request_box(request)
    parts = [item] if mode == "packets" else item["regions"]
    # Up to 256 traced cells and four unvisited tail rectangles.
    if not isinstance(parts, list) or not 1 <= len(parts) <= 260:
        raise ValueError("missing regions")
    statuses, boxes = [], []
    tails = steps = 0
    for part in parts:
        box = domain if mode == "packets" else region_box(part, request, domain)
        boxes.append(box)
        trace, actual, status = part["trace"], part["actual"], part["status"]
        statuses.append(status)
        if trace is None:
            if (mode != "ranges" or status != "undecided" or actual is not None
                    or part["reason"] not in ("regionLimit", "stepBudget")):
                raise ValueError("missing trace")
            tails += part["reason"] == "regionLimit"
            continue
        check_trace(trace, actual, context, box, limit, table_index)
        steps += len(trace["steps"])
        if actual is None and status == "undecided":
            continue
        allowed = ("DROP", "REJECT") if item["expect"] == "NO_ACCEPT" else (item["expect"],)
        if (actual not in ("ACCEPT", "DROP", "REJECT") or not trace["steps"]
                or status != ("satisfied" if actual in allowed else "violated")):
            raise ValueError("missing or inconsistent verdict")
    if mode == "ranges":
        if tails > 4 or len(parts) - tails > 256:
            raise ValueError("region budget exceeded")
        # Contained, disjoint closed intervals must account for the whole requested volume.
        def volume(box):
            return prod(hi - lo + 1 for lo, hi in box)
        if sum(map(volume, boxes)) != volume(domain):
            raise ValueError("wrong total region size")
        for i, box in enumerate(boxes):
            if any(all(a <= d and c <= b for (a, b), (c, d) in zip(box, other)) for other in boxes[:i]):
                raise ValueError("overlapping regions")
        witness = item["counterexample"]
        if "violated" in statuses:
            if type(witness) is not int or witness != statuses.index("violated") or item["status"] != "VIOLATED":
                raise ValueError("missing or inconsistent counterexample")
        elif witness is not None or item["status"] != ("UNKNOWN" if "undecided" in statuses else "PROVEN"):
            raise ValueError("inconsistent range status")
    return steps


def check_report(raw, mode, requirements, code, fail_on="error"):
    report = json.loads(raw.decode(), object_pairs_hook=unique_fields,
                        parse_constant=reject_number, parse_float=reject_number)
    checks = report["checks"]
    table_index = report["tableIndex"]
    requests = json.loads(requirements.decode("utf-8-sig"))
    if (report["sourceUri"] != "candidate.v4" or report["family"] != "ipv4"
            or (table_index is not None and (type(table_index) is not int or table_index < 0))
            or not isinstance(report["parseDiagnostics"], list) or not isinstance(report["diagnostics"], list)
            or not isinstance(checks, list) or not 1 <= len(checks) <= (256 if mode == "packets" else 16)
            or len(checks) != len(requests)):
        raise ValueError("wrong policy or batch size")
    labels = ("satisfied", "violated", "undecided") if mode == "packets" else ("PROVEN", "VIOLATED", "UNKNOWN")
    counts = {label.lower(): 0 for label in labels}
    steps = 0
    for index, (item, request) in enumerate(zip(checks, requests)):
        if (type(item["index"]) is not int or item["index"] != index
                or item["expect"] != request["expect"] or item["status"] not in labels):
            raise ValueError("wrong requirement or mode")
        steps += check_evidence(item, mode, request, table_index)
        counts[item["status"].lower()] += 1
    if steps > 50000:
        raise ValueError("step budget exceeded")
    if report["summary"] != counts or any(type(n) is not int for n in report["summary"].values()):
        raise ValueError("inconsistent summary")
    reasons = {2: report["parseDiagnostics"], 4: counts["violated"], 3: counts[labels[2].lower()],
               1: any(d["severity"] in ("error", fail_on) for d in report["diagnostics"])}
    if code != next((n for n, present in reasons.items() if present), 0):
        raise ValueError("exit contradicts the report")
    return table_index


def run_batch(wasm, work, out, mode, requirements, fail_on="error"):
    (work / mode).write_bytes(requirements)
    command = ["moonrun", str(wasm), "--", "verify", "candidate.v4", mode,
               "--mode", mode, "--fail-on", fail_on]
    result = {"requirementsSha256": sha256(requirements).hexdigest(), "exit": None, "state": "incomplete"}
    stdout = out / f"{mode}.stdout"
    try:
        with stdout.open("wb") as log, (out / f"{mode}.stderr").open("wb") as errors:
            result["exit"] = code = subprocess.run(command, cwd=work, stdout=log, stderr=errors,
                                                   timeout=60).returncode
        if code == 2 and not stdout.stat().st_size and (out / f"{mode}.stderr").stat().st_size:
            result["state"] = "input-error"
        elif code in (0, 1, 2, 3, 4):
            if (out / f"{mode}.stderr").stat().st_size:
                raise ValueError("unexpected stderr")
            raw = stdout.read_bytes()
            result["tableIndex"] = check_report(raw, mode, requirements, code, fail_on)
            result["reportSha256"] = sha256(raw).hexdigest()
            stdout.rename(out / f"{mode}.json")
            result["state"] = ("passed", "static-threshold", "parse-error", "undecided", "violation")[code]
    except subprocess.TimeoutExpired:
        result["reason"] = "timeout"
    except (ValueError, TypeError, KeyError, RecursionError):
        result["reason"] = "invalid report"
    except OSError:
        result["reason"] = "I/O failure"
    print(f"{mode}: exit={result['exit']} state={result['state']}")
    return result


def verify(candidate, tool, out, manifest, expected_wasm):
    if (not re.fullmatch("[0-9a-f]{40}", candidate)
            or output(ROOT, "git", "cat-file", "-t", candidate).strip() != b"commit"):
        raise ValueError("expected a full commit SHA")
    trusted = revision(ROOT)
    manifest.update(trustedCommit=trusted, toolCommit=revision(tool),
                    toolchain=output(tool, "moon", "version", "--all").decode().splitlines())
    rules = read_blob(ROOT, candidate, manifest["candidatePath"], 4 << 20)
    manifest["policySha256"] = sha256(rules).hexdigest()
    wasm = build(tool)
    manifest["wasmSha256"] = sha256(wasm.read_bytes()).hexdigest()
    if expected_wasm is not None and manifest["wasmSha256"] != expected_wasm:
        raise ValueError("Wasm digest differs from the reviewed build")
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        (work / "candidate.v4").write_bytes(rules)
        for mode, path in BATCHES.items():
            try:
                requirements = read_blob(ROOT, trusted, path, 1 << 20)
                batch = run_batch(wasm, work, out, mode, requirements, manifest["failOn"])
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                batch = {"exit": None, "state": "incomplete", "reason": str(error)}
            manifest["batches"][mode] = batch
    indices = {b["tableIndex"] for b in manifest["batches"].values() if "tableIndex" in b}
    if len(indices) > 1 or any(i is not None and i > rules.count(b"\n") for i in indices):
        raise ValueError("inconsistent filter table index")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", help="full commit SHA in the receiving repository")
    parser.add_argument("--tool", required=True, type=Path, help="reviewed Moon-Fwcheck checkout")
    parser.add_argument("--out", required=True, type=Path, help="new directory for this run")
    parser.add_argument("--policy", default=POLICY, help="literal Git path of the candidate rules")
    parser.add_argument("--fail-on", choices=("error", "warning"), default="error")
    parser.add_argument("--expected-wasm", help="reviewed release Wasm SHA-256 for the pinned SDK")
    args = parser.parse_args()
    args.out.mkdir()
    manifest = {"candidateCommit": args.candidate, "candidatePath": args.policy,
                "failOn": args.fail_on, "batches": {}}
    try:
        verify(args.candidate, args.tool.resolve(), args.out, manifest, args.expected_wasm)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        manifest["reason"] = str(error)
        print("Verification incomplete:", error)
    batches = manifest["batches"]
    states = {batch["state"] for batch in batches.values()}
    if "reason" in manifest or batches.keys() != BATCHES.keys() or "incomplete" in states:
        state = "incomplete"
    else:
        state = "passed" if states == {"passed"} else "blocked"
    manifest.update(overallState=state, exit=int(state != "passed"))
    (args.out / "gate.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
