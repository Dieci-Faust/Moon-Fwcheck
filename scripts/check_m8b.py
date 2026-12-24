"""Check concrete packets and policy ranges against independent outcomes and trace replays."""

import argparse
import json
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from check_m8b_ranges import cases as range_cases, check_fields, check_regions, expect, require_trace
from cli_runner import ROOT, build
from tokenization_cases import fixture, render


EXAMPLES = ROOT / "examples"
MINIMAL = "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j REJECT\nCOMMIT\n"
SSH = dict(src="203.0.113.9", dst="198.51.100.20", sport=42000, dport=22, proto="tcp", expect="DROP")
REPORT_LIMIT = 16 * 1024 * 1024


def unique_object(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate key in JSON output")
    return obj


def invalid_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def decode_report(data):
    if not data.startswith(b"{") or not data.endswith(b"}\n") or b"\r" in data or b"\n" in data[:-1]:
        raise ValueError("expected a single JSON object followed by exactly one LF")
    if len(data) > REPORT_LIMIT:
        raise ValueError("verification report exceeds 16 MiB including final LF")
    report = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    expect(set(report), {"sourceUri", "family", "tableIndex", "parseDiagnostics", "diagnostics", "summary", "checks"})
    return report


def run_checked(command, args, data, statuses, *, cwd, error=False, size=None):
    proc = subprocess.run([*command, *args], input=data, cwd=cwd, capture_output=True, timeout=30)
    if proc.returncode not in statuses or bool(proc.stderr) != error or (error and proc.stdout):
        raise ValueError(f"{args}: expected exit in {statuses}, got {proc.returncode}, "
                         f"stdout={proc.stdout[:200]!r}, stderr={proc.stderr[:300]!r}")
    if size is not None:
        expect(len(proc.stdout), size, "stdout bytes")
    if error:
        return proc.returncode, proc.stderr
    report = decode_report(proc.stdout) if args[0] == "verify" else json.loads(proc.stdout)
    return proc.returncode, report


def run(command, args, data, status, *, cwd=ROOT, error=False, size=None):
    return run_checked(command, args, data, (status,), cwd=cwd, error=error, size=size)[1]


def replay(command, rules, family, request, trace, status):
    flags = {"inIface": "in-iface", "outIface": "out-iface", "maxSteps": "max-steps"}
    args = ["trace", "-", "--format", "json", "--family", family]
    for key, value in request.items():
        if key != "expect":
            args.append(f"--{flags.get(key, key)}={value}")
    expect([trace], run(command, args, rules, status)["traces"])


def check_metadata(label, command, reports, rules, status, name, family, index):
    report = reports[0]
    for other in reports[1:]:
        expect(other, report, f"{label} Native vs Wasm")
    expect((report["sourceUri"], report["family"], report["tableIndex"]), (name, family, index), label)
    # Selecting one table must preserve the complete file's diagnostics in their original order.
    analysis = run(command, ["analyze", "-", "--format", "json", "--family", family],
                   rules, 2 if status == 2 else 0)
    for key in ("parseDiagnostics", "diagnostics"):
        expect(report[key], analysis[key], f"{label}.{key}")
    return report


def check_reports(commands, folder):
    count = 0

    def case(label, policy, requests, outcomes, status, *flags, family="ipv4", index=0,
             example=False, padded=False, duplicate=False, assumptions=None):
        nonlocal count
        rules = policy.encode()
        name = "policy." + family[-2:]
        if example:
            # Exercise the actual example file as well as the stdin policy path.
            name = "stdin.iptables"
            args = ["verify", "-", str(EXAMPLES / "verify/requirements.json")]
            data = rules
        else:
            (folder / name).write_bytes(rules)
            args = ["verify", name, "-"]
            data = json.dumps(requests).encode()
            if padded:
                data = (b"\xef\xbb\xbf" + data).ljust(1024 * 1024)
        if family == "ipv6":
            args.extend(["--family", family])
        args.extend(flags)
        reports = [run(cmd, args, data, status, cwd=folder) for cmd in commands]
        report = check_metadata(label, commands[0], reports, rules, status, name, family, index)
        counts = Counter()
        for i, (req, expected, check) in enumerate(zip(requests, outcomes, report["checks"], strict=True)):
            check_fields(check, {"index", "expect", "maxSteps", "status", "actual", "trace"},
                         assumptions[i] if assumptions else [])
            kind, actual, line = expected
            wanted = req["expect"]
            if actual is None:
                result = "undecided"
            elif wanted == actual or (wanted == "NO_ACCEPT" and actual in ("DROP", "REJECT")):
                result = "satisfied"
            else:
                result = "violated"
            counts[result] += 1
            expect((check["index"], check["expect"], check["maxSteps"]), (i, wanted, req.get("maxSteps", 10000)))
            expect((check["status"], check["actual"]), (result, actual))
            trace = require_trace(check["trace"], f"checks[{i}].trace")
            expect((trace["outcome"]["kind"], trace["outcome"].get("verdict")), (kind, actual))
            expect((trace["stopSpan"] or {}).get("line"), line)
            if kind == "incompletePolicy":
                expect(trace["outcome"]["reason"], "missingCommit")
            if kind == "uncertainMatch":
                expect(trace["steps"][-1]["event"]["reasons"],
                       [dict(kind="unmodeledMatch", conditions=["conntrack", "--ctstate"])])
            # Single-packet trace selects by name only and cannot reach a second filter table.
            if not duplicate:
                replay(commands[0], rules, family, req, trace, 2 if status == 2 else 3 if actual is None else 0)
        expect(report["summary"], {key: counts[key] for key in ("satisfied", "violated", "undecided")})
        count += 1
        print(f"PASS {label}: checks={len(requests)}, exit={status}")

    reject = ("ruleVerdict", "REJECT", 3)
    deny = ("defaultPolicy", "DROP", 2)
    case("same packet, different expectations", MINIMAL,
         [SSH | dict(expect="NO_ACCEPT", maxSteps=100000), SSH | dict(maxSteps=100000)],
         [reject, reject], 4)
    case("maximum UTF-8 line, CRLF", "#" + "测" * 3412 + "x\r\n" + MINIMAL,
         [SSH | dict(expect="REJECT")], [("ruleVerdict", "REJECT", 4)], 0)
    case("bare policies and interface assumptions",
         "-A INPUT -p tcp --dport 23 -j DROP\n-A OUTPUT -p tcp --dport 23 -j DROP",
         [SSH | dict(outIface="eth+"), SSH | dict(chain="OUTPUT", inIface="+"), SSH | dict(dport=23)],
         [("defaultPolicy", "ACCEPT", 1), ("defaultPolicy", "ACCEPT", 2), ("ruleVerdict", "DROP", 1)], 4,
         assumptions=[["implicitDefaultAccept", "inputWithOutputInterface", "literalInterfacePlus"],
                      ["implicitDefaultAccept", "outputWithInputInterface", "literalInterfacePlus"], []])
    case("default policy, BOM and 1 MiB", MINIMAL,
         [SSH | dict(dport=23, expect="NO_ACCEPT"), SSH | dict(dport=23), SSH | dict(expect="REJECT")],
         [deny, deny, reject], 0, padded=True)

    packets = json.loads((EXAMPLES / "compare/packets.json").read_bytes())
    requests = [p | dict(expect=e) for p, e in zip(packets, ["DROP", "ACCEPT", "DROP", "ACCEPT"], strict=True)]
    expect(json.loads((EXAMPLES / "verify/requirements.json").read_bytes()), requests)
    a = (EXAMPLES / "ai-order.v4").read_text(encoding="utf-8")
    b = a.replace("22,443,6379", "22,443")
    c = (EXAMPLES / "compare/after.v4").read_text(encoding="utf-8")
    allow = ("ruleVerdict", "ACCEPT", 6)
    block = ("ruleVerdict", "DROP", 7)
    case("A", a, requests, [allow] * 4, 4, "--fail-on", "error", example=True)
    case("B", b, requests, [block, allow, allow, allow], 4, example=True)
    case("C", c, requests, [block, allow, ("defaultPolicy", "DROP", 3), ("ruleVerdict", "ACCEPT", 8)],
         0, example=True)
    case("static threshold only", a, [requests[1]], [allow], 1, "--fail-on", "error")
    docker = (EXAMPLES / "docker-bridges.v4").read_text(encoding="utf-8")
    forward = SSH | dict(chain="FORWARD", inIface="eth0", outIface="br-app", dport=8080, expect="NO_ACCEPT")
    case("unknown state before threshold", docker, [forward], [("uncertainMatch", None, 12)],
         3, "--fail-on", "info")
    v6 = dict(src="2001:db8::1", dst="2001:db8::2", proto="ipv6-icmp", expect="DROP")
    case("violation before unknown", "-A INPUT -j LOG\n-A INPUT -j REJECT",
         [v6 | dict(maxSteps=1), v6], [("stepLimit", None, 2), ("ruleVerdict", "REJECT", 2)],
         4, family="ipv6")
    case("missing filter", "*nat\n:INPUT DROP\nCOMMIT", [SSH], [("missingTable", None, None)], 3, index=None)
    bad = "*nat\n:INPUT DROP\n-A INPUT -p tcp --dport BAD -j DROP\nCOMMIT\n"
    case("parse error before violation", bad + MINIMAL, [SSH], [("ruleVerdict", "REJECT", 7)],
         2, "--table-index", "1", index=1)
    case("second filter", MINIMAL + "*filter\n:INPUT DROP\n", [SSH], [("incompletePolicy", None, 5)],
         2, "--table-index", "1", index=1, duplicate=True)
    return count


def check_errors(commands, folder):
    (folder / "policy.v4").write_bytes(MINIMAL.encode())
    (folder / "tables.v4").write_bytes(("*nat\n:INPUT DROP\nCOMMIT\n" + MINIMAL).encode())
    valid = json.dumps([SSH]).encode()
    duplicate = valid.replace(b"{", b'{"expect":"NO_ACCEPT",')
    for command in commands:
        for data in (b"[]", b"{}", json.dumps([SSH] * 257).encode(), valid.ljust(1024 * 1024 + 1)):
            run(command, ["verify", "policy.v4", "-"], data, 2, cwd=folder, error=True)
        run(command, ["verify", "policy.v4", "-", "--table-index", "1"], valid, 2, cwd=folder, error=True)
        run(command, ["verify", "-", "-"], b"", 2, cwd=folder, error=True)
        for index in ("0", "2"):  # nat or out of bounds. Neither may fall back to filter.
            run(command, ["verify", "tables.v4", "-", "--mode", "ranges", "--table-index", index],
                json.dumps([SSH]).encode(), 2, cwd=folder, error=True)
        for mode in ("packets", "ranges"):
            args = ["verify", "policy.v4", "-", "--mode", mode]
            detail = run(command, args, duplicate, 2, cwd=folder, error=True)
            expect(b"duplicate keys" in detail, True)
            for invalid in [dict(SSH, expect="ALLOW"), dict(SSH, expect=None), dict(SSH, chan="INPUT"),
                            dict(SSH, dport="22"), {k: v for k, v in SSH.items() if k != "expect"}]:
                detail = run(command, args, json.dumps([SSH, invalid]).encode(), 2, cwd=folder, error=True)
                expect(b"requirements[1]" in detail, True)
            for key in ("src", "dst", "proto", "chain", "inIface", "outIface", "maxSteps"):
                invalid = SSH | {key: 100001 if key == "maxSteps" else None}
                detail = run(command, args, json.dumps([SSH, invalid]).encode(), 2, cwd=folder, error=True)
                reason = "must be in 1..100000" if key == "maxSteps" else "cannot be null"
                if mode == "ranges" and key in ("src", "dst"):
                    reason = "must be an IP address or CIDR"
                expect(detail.splitlines(), [f"moon-fwcheck: requirements[1]: {key} {reason}".encode()])
    print("PASS invalid requests: indexed errors, duplicate keys, limits, table selection and stdin")


def check_input(commands, folder):
    (folder / "request.json").write_bytes(json.dumps([SSH]).encode())
    cases = [
        (b"*filter\n:INPUT ACCEPT\n#hidden\r-A INPUT -j DROP\nCOMMIT\n", b"bare CR"),
        (b"#" + b"x" * 10238 + b"\n" + MINIMAL.encode(), b"10238 UTF-8 bytes"),
        (("#" + "测" * 3412 + "xx-A INPUT -j ACCEPT\n" + MINIMAL).encode(), b"10238 UTF-8 bytes"),
    ]
    for command in commands:
        for mode in ("packets", "ranges"):
            for rules, reason in cases:
                detail = run(command, ["verify", "-", "request.json", "--mode", mode],
                             rules, 2, cwd=folder, error=True)
                expect(reason in detail, True)
        for arg in ("policy.v4", "--wrong"):
            detail = run(command, ["verify", arg], b"", 2, cwd=folder, error=True)
            expect(detail.startswith(b"moon-fwcheck: error:"), True)
            expect(b"Usage: moon-fwcheck verify [options] <FILE> <REQUIREMENTS>" in detail.splitlines(), True)
            expect(b"\\u{a}" in detail, False)
        for control in ("\n", "\r", "\x1b", "\u200b"):
            detail = run(command, ["verify", "path" + control + "suffix", "-"], b"", 2, cwd=folder, error=True)
            expect(detail.splitlines(), [b"moon-fwcheck: control characters in arguments are not supported"])
    print("PASS input: bare CR, UTF-8 line length, multiline usage and control characters")


def write_limit_policy(folder):
    # Ports 0..249 each cost 200 steps. Port 250 stops at the first rule.
    # Singleton cuts on the odd ports split the range into 250 or 251 cells.
    rules = ("*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 250 -j DROP\n"
             + "-A INPUT -j LOG\n" * 73
             + "".join(f"-A INPUT -p tcp --dport {p} -j LOG\n" for p in range(1, 250, 2))
             + "-A INPUT -j DROP\nCOMMIT\n")
    (folder / "limits.v4").write_bytes(rules.encode())


def limit_trace(port):
    """Expected path through limits.v4, including the odd-port LOG selectors."""
    def step(line, action, matched):
        return dict(chain="INPUT", span=dict(line=line, column=1, length=2),
                    event=dict(kind="matched" if matched else "skipped", action=dict(kind=action)))

    steps = [step(3, "drop", port == 250)]
    if port != 250:
        steps.extend(step(line, "log", True) for line in range(4, 77))
        steps.extend(step(line, "log", port == selector) for line, selector in enumerate(range(1, 250, 2), 77))
        steps.append(step(202, "drop", True))
    packet = dict(sourceIp=SSH["src"], destinationIp=SSH["dst"], protocol="tcp",
                  sourcePort=SSH["sport"], destinationPort=port, inIface=None, outIface=None)
    return dict(table="filter", entryChain="INPUT", packet=packet, steps=steps,
                outcome=dict(kind="ruleVerdict", message="DROP", verdict="DROP"),
                stopChain="INPUT", stopSpan=steps[-1]["span"])


def check_budget(check, end, completed, *, index=0, start=0, wanted="DROP"):
    ports = range(start, end + 1)
    violated = completed > 0 and wanted != "DROP"
    status = "VIOLATED" if violated else "PROVEN" if completed == len(ports) else "UNKNOWN"
    metadata = dict(index=index, expect=wanted, maxSteps=10000, status=status,
                    context=dict(chain="INPUT", proto="tcp", inIface=None, outIface=None),
                    counterexample=0 if violated else None)
    if not isinstance(check, dict) or not isinstance(check.get("regions"), list):
        raise ValueError(f"checks[{index}]: expected an object with a regions array")
    expect({k: v for k, v in check.items() if k != "regions"}, metadata, f"checks[{index}]")
    regions = check["regions"]
    expect(len(regions), len(ports), f"checks[{index}].regions.length")
    for i, (port, region) in enumerate(zip(ports, regions)):
        bounds = {field: [SSH[field]] * 2 for field in ("src", "dst", "sport")}
        bounds["dport"] = [port, port]
        if i < completed:
            result = dict(status="violated" if violated else "satisfied", actual="DROP", trace=limit_trace(port))
        else:
            result = dict(status="undecided", actual=None, trace=None, reason="stepBudget")
        expect(region, bounds | result, f"checks[{index}].regions[{i}]")


def check_range_limit(command, folder, end):
    # Both outcomes need a well-formed report, including in the mutation test.
    args = ["verify", "limits.v4", "-", "--mode", "ranges"]
    data = json.dumps([SSH | dict(dport=[0, end])]).encode()
    code, report = run_checked(command, args, data, (0, 3), cwd=folder)
    if not isinstance(report["checks"], list) or len(report["checks"]) != 1:
        raise ValueError("expected a single range check")
    check, = report["checks"]
    expect((report["sourceUri"], report["family"], report["tableIndex"]), ("limits.v4", "ipv4", 0))
    expect((report["parseDiagnostics"], report["diagnostics"]), ([], []))
    expect(report["summary"], dict(proven=int(code == 0), violated=0, unknown=int(code == 3)))
    completed = end + 1 if code == 0 else end
    check_budget(check, end, completed)
    return completed


def check_budget_order(command, folder):
    args = ["verify", "limits.v4", "-", "--mode", "ranges"]
    full = SSH | dict(dport=[0, 249])
    violation = SSH | dict(dport=250, expect="ACCEPT")
    # With 49,999 steps left, the last probe stops after 199 steps. This is
    # stepBudget with no trace, distinct from the caller's own maxSteps.
    report = run(command, args, json.dumps([violation, full]).encode(), 4, cwd=folder)
    short, long = report["checks"]
    expect(report["summary"], dict(proven=0, violated=1, unknown=1))
    check_budget(short, 250, 1, start=250, wanted="ACCEPT")
    check_budget(long, 249, 249, index=1)
    del report, long
    report = run(command, args, json.dumps([full, violation]).encode(), 3, cwd=folder)
    long, short = report["checks"]
    expect(report["summary"], dict(proven=1, violated=0, unknown=1))
    check_budget(long, 249, 250)
    check_budget(short, 250, 0, index=1, start=250, wanted="ACCEPT")


def check_output_size(commands, folder):
    # A multibyte chain repeated in 50,000 steps brings the report close to
    # 16 MiB. The final interface name adjusts its encoded size byte by byte.
    chain = "测" * 75 + "x"
    rules = (f"*filter\n:INPUT DROP\n:{chain} -\n-A INPUT -j {chain}\n"
             + f"-A {chain} -j LOG\n" * 198 + f"-A {chain} -j DROP\nCOMMIT\n")
    (folder / "large.v4").write_bytes(rules.encode())
    args = ["verify", "large.v4", "-"]
    packets = [SSH | dict(inIface="测" * 47 + "x")] * 249
    for command in commands:
        batch = packets + [SSH | dict(inIface="a" * 57)]
        report = run(command, args, json.dumps(batch).encode(), 0, cwd=folder, size=REPORT_LIMIT)
        expect(report["summary"], dict(satisfied=250, violated=0, undecided=0))
        expect(len(report["checks"]), 250)
        del report
        batch[-1]["inIface"] += "a"
        detail = run(command, args, json.dumps(batch).encode(), 2, cwd=folder, error=True)
        expect(b"verification report too large" in detail, True)
    print("PASS output: 16 MiB including LF accepted, one byte over rejected without partial stdout")


def check_limits(commands, folder):
    write_limit_policy(folder)
    args = ["verify", "limits.v4", "-"]
    short = SSH | dict(dport=250)

    for command in commands:
        full = run(command, args, json.dumps([short] * 256).encode(), 0, cwd=folder)
        expect([c["index"] for c in full["checks"]], list(range(256)))
        expect(full["summary"]["satisfied"], 256)

        batch = [SSH] * 250
        at_limit = run(command, args, json.dumps(batch).encode(), 0, cwd=folder)
        expected = limit_trace(SSH["dport"])
        expect(len(at_limit["checks"]), 250)
        for i, check in enumerate(at_limit["checks"]):
            expect(check["trace"], expected, f"checks[{i}].trace")
        del at_limit
        error = run(command, args, json.dumps(batch + [short]).encode(), 2, cwd=folder, error=True)
        expect(b"50000" in error, True)

        expect(check_range_limit(command, folder, 249), 250)
        expect(check_range_limit(command, folder, 250), 250)
        check_budget_order(command, folder)
    print("PASS limits: 256 packets, 50,000/50,001 steps in both modes and shared range budget order")


def check_ranges(commands, folder):
    count = 0

    def case(label, policy, requests, model, status, index=None, assumptions=None):
        family = "ipv6" if ":" in requests[0]["src"] else "ipv4"
        rules = policy.encode()
        name = "policy." + family[-2:]
        (folder / name).write_bytes(rules)
        args = ["verify", name, "-", "--mode", "ranges", "--family", family]
        if index is not None:
            args.extend(["--table-index", str(index)])
        reports = [run(cmd, args, json.dumps(requests).encode(), status, cwd=folder) for cmd in commands]
        report = check_metadata(label, commands[0], reports, rules, status, name, family, index or 0)
        if index is not None:
            expect([d["span"]["line"] for d in report["parseDiagnostics"]], [3])
            expect({d["table"] for d in report["diagnostics"]}, {"nat", "filter"})
        replays = check_regions(report, requests, model, assumptions)
        for probe, trace, code in replays:
            replay(commands[0], rules, family, probe, trace, 2 if status == 2 else code)
        print(f"PASS ranges {label}: checks={len(requests)}, replays={len(replays)}, exit={status}")

    for params in range_cases():
        case(*params)
        count += 1
    return count


def check_tokenization(commands, folder):
    table = fixture()
    count = 0
    for ending in table["lineEndings"]:
        for case in table["cases"]:
            name = "tokenization.v4"
            (folder / name).write_bytes(render(table, case, ending).encode())
            request = dict(table["packet"], expect=case["verdict"])
            args = ["verify", name, "-"]
            reports = [run(cmd, args, json.dumps([request]).encode(), 0, cwd=folder) for cmd in commands]
            report = reports[0]
            for other in reports[1:]:
                expect(other, report, f"tokenization {case['name']} Native vs Wasm")
            check, = report["checks"]
            expect((check["status"], check["actual"]), ("satisfied", case["verdict"]))
            trace = require_trace(check["trace"], f"tokenization {case['name']} trace")
            expect(trace["outcome"]["kind"], case["outcome"])
            expect(trace["outcome"]["verdict"], case["verdict"])
            expect((trace["stopSpan"]["line"], trace["stopSpan"]["column"]),
                   (case["stopLine"], case["stopColumn"]))
            count += 1
    print(f"PASS tokenization verify: {count} LF/CRLF cases")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("wasm", "native"), default="wasm")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    commands = [build(args)]
    if args.target == "native":
        commands.append(build(SimpleNamespace(target="wasm", release=args.release)))
    with tempfile.TemporaryDirectory() as folder:
        count = check_reports(commands, Path(folder))
        check_tokenization(commands, Path(folder))
        check_input(commands, Path(folder))
        check_errors(commands, Path(folder))
        check_limits(commands, Path(folder))
        count += check_ranges(commands, Path(folder))
        check_output_size(commands, Path(folder))
    print(f"PASS {args.target} verify: {count} reports")
    if args.target == "native":
        print(f"PASS Native vs Wasm: {count} reports and exit codes")


if __name__ == "__main__":
    main()
