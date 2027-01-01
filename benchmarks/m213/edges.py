"""Small M21.3 lexer and admission controls, including malformed policies on both sides."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
from m21.workloads import Case, policy
from check_m12 import check_evidence, check_trace, expect_path, span, step
from check_m8b_ranges import expect


def cases():
    query = dict(src="192.0.2.10", dst="198.51.100.20", proto="tcp", sport=42000, dport=80)

    def fixture(name, left, right, **changes):
        return Case("edge-" + name, max(left.count(b"-A "), right.count(b"-A ")),
                    left, right, query | changes, "edge")

    # A real, spaced Bang and a quoted '!-s' on the same line. Neither
    # adjacent closing quote requires a separator before the next option.
    quoted = policy([r'-A INPUT ! -s 192.0.2.10 -p "tcp"--dport 80 -m comment --comment "☽ \"!-s\""-j ACCEPT'])
    yield fixture("quoted", b"\xef\xbb\xbf" + quoted.replace(b"\n", b"\r\n"),
                  policy(["-A INPUT -s 192.0.2.11 -j ACCEPT"]), src="192.0.2.10/31")
    yield fixture("ipv6", policy(["-A INPUT -p tcp -j ACCEPT"]),
                  policy(["-A INPUT -s 2001:db8::1 -j ACCEPT"]), src="2001:db8::/127", dst="2001:db8::2")

    # Keep the M19 policies themselves, with one fixed relative URI per side.
    pair = [(ROOT / "examples/compare" / f"ufw-{s}.v4").read_bytes().replace(b"\r\n", b"\n")
            for s in ("before", "after")]
    for state in ("NEW", "ESTABLISHED"):
        yield fixture("ufw-" + state.lower(), *pair, dport=[80, 81], ctstate=state)
    for fuel, name in ((6, "related"), (5, "limited")):
        yield fixture("ufw-" + name, *pair, dport=[80, 81], ctstate="RELATED", maxTotalSteps=fuel)
    yield fixture("ufw-missing", *pair, dport=[80, 81])

    yield fixture("invalid-header", b":INPUT DROP\nCOMMIT\n", b"*filter\n:INPUT -\nCOMMIT\n")
    yield fixture("invalid-chain", policy([]), policy(["-A OUTPUT -j DROP"]), chain="OUTPUT")
    yield fixture("invalid-symbol", policy([], (":" + "🌙" * 129 + " -",)),
                  policy([]) + "*raw\n:bad\u202ename -\nCOMMIT\n".encode())
    raw = b"*raw\n:OUTPUT ACCEPT\nCOMMIT\n"
    yield fixture("invalid-separator", raw + policy(["-A INPUT -s bad\u2028addr -j ACCEPT"]),
                  raw + policy(["[0:0] -A INPUT !-s 192.0.2.10 -j DROP"]))
    yield fixture("invalid-lexer", b'*filter\n:INPUT DROP\nCOMMIT "unfinished\nbad\nCOMMIT\nbad\n',
                  raw + b'*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 65536 -j DROP\n"broken\nCOMMIT\n')


URIS = ("before.v4", "after.v4")


def _issue(side, owner, code, message, location):
    at = None
    if location:
        line, column, length = location
        at = dict(line=line, column=column, length=length)
    return dict(side=side, sourceUri=URIS[0 if side == "left" else 1], tableIndex=owner,
                span=at, code=code, message=message)


# Character spans, not byte lengths. On the left a malformed COMMIT does not
# close filter, but the valid one does. On the right the lexer reports line 7
# before the parser reports line 6. Do not sort or omit the second policy.
DIAGNOSTICS = {
    "edge-invalid-header": [
        _issue("left", 0, "implicitFilter", "expected an explicit *filter header", (1, 1, 6)),
        _issue("right", 0, "PARSE003",
               "chain ':INPUT' requires ACCEPT or DROP for a built-in hook and '-' for a user-defined chain",
               (2, 8, 1)),
    ],
    "edge-invalid-chain": [
        _issue("left", 0, "missingChain", "missing OUTPUT declaration", None),
        _issue("right", 0, "PARSE003", "missing default policy declaration for chain 'OUTPUT' in table '*filter'",
               (3, 1, 2)),
    ],
    "edge-invalid-symbol": [
        _issue("left", 0, "nameTooLong", "name exceeds 128 characters", (3, 1, 130)),
        _issue("right", 1, "invalidName", "control character or whitespace in name", (5, 1, 9)),
    ],
    "edge-invalid-separator": [
        _issue("left", 1, "PARSE005", r"invalid IPv4 source CIDR 'bad\u{2028}addr'", (6, 13, 8)),
        _issue("right", 1, "missingSeparator", "expected whitespace after '!'", (6, 16, 1)),
    ],
    "edge-invalid-lexer": [
        _issue("left", 0, "PARSE001", "unterminated quoted string", (3, 8, 11)),
        _issue("left", 0, "PARSE002", "unexpected directive at start of line", (4, 1, 3)),
        _issue("left", None, "PARSE002", "unexpected directive at start of line", (6, 1, 3)),
        _issue("right", 1, "PARSE001", "unterminated quoted string", (7, 1, 7)),
        _issue("right", 1, "PARSE006", "invalid destination port range '65536'", (6, 25, 5)),
    ],
    "edge-ufw-missing": [
        _issue(side, 0, "state", "supply ctstate for conntrack state conditions", (5, 1, 2))
        for side in ("left", "right")
    ],
}

# Exit code and both sides' charges in traversal order. Both UFW ports take
# the same path because the rules only test state, never transport ports.
RESULTS = {
    "edge-quoted": (0, [(2, 2), (1, 1)]),
    "edge-ipv6": (4, [(1, 2), (1, 1)]),
    "edge-ufw-new": (0, [(4, 4)]),
    "edge-ufw-established": (0, [(2, 2)]),
    "edge-ufw-related": (4, [(2, 4)]),
    "edge-ufw-limited": (3, [(2, 3)]),
    "edge-ufw-missing": (3, [(0, 0)]),
}


def check(case, part, report, code):
    if part not in ("global", "local"):
        raise ValueError(f"invalid partition {part!r}")
    name = case.name
    expect(report["diagnostics"], DIAGNOSTICS.get(name, []))
    if name.startswith("edge-invalid-"):
        expect(code, 2)
        check_evidence(report, case.query, code, uris=URIS)
        return
    expected, costs = RESULTS[name]
    expect(code, expected)
    expect([(c["leftSteps"], c["rightSteps"]) for c in report["cells"]], costs)
    reasons = {
        "edge-ufw-missing": dict(kind="unsupported", side=None, span=None),
        "edge-ufw-limited": dict(kind="stepBudget", side="right", span=span(2)),
    }
    for cell in report["cells"]:
        expect(cell["reason"], reasons.get(name))

    def path(cell, index, side, packet):
        if name.startswith("edge-ufw-"):
            child, line = "ufw-before-input", 5
            hit = name == "edge-ufw-established" or (name == "edge-ufw-related" and side == "left")
            steps = [step("INPUT", 4, "jump", target=child), step(child, line, "accept", hit=hit)]
            if not hit:
                tail = step(child, 3)
                tail["span"]["length"] = len(":" + child)
                steps.append(tail)
        else:
            check_trace(cell, index, side, packet)
            # Each /31 or /127 is split into two singleton sources. Only
            # IPv6 left accepts the low address; every rule accepts the high.
            child, line = "INPUT", 3
            hit = index == 1 or (name == "edge-ipv6" and side == "left")
            steps = [step(child, line, "accept", hit=hit)]
        if hit:
            outcome = dict(kind="ruleVerdict", verdict="ACCEPT", message="ACCEPT")
            return expect_path(cell, index, side, packet, steps, child, line, outcome)
        steps.append(step("INPUT", 2))
        outcome = dict(kind="defaultPolicy", verdict="DROP", message="default policy DROP")
        return expect_path(cell, index, side, packet, steps, "INPUT", 2, outcome)

    family = "ipv6" if name == "edge-ipv6" else "ipv4"
    check_evidence(report, case.query, code, family=family, uris=URIS, trace_check=path)
