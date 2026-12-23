"""Small independent packet models for M8b range verification."""

import json
from collections import Counter
from ipaddress import ip_address, ip_network
from itertools import product

from cli_runner import ROOT


EXAMPLES = ROOT / "examples"
TCP = dict(src="203.0.113.9", dst="198.51.100.20", sport=42000, proto="tcp", expect="DROP")
DENY = ("defaultPolicy", "DROP", 2)
PROTOCOLS = {
    "1": "icmp", "6": "tcp", "17": "udp", "58": "icmpv6", "ipv6-icmp": "icmpv6",
    "igmp": "2", "ipencap": "4", "dccp": "33", "gre": "47", "esp": "50",
    "ah": "51", "ospf": "89", "vrrp": "112", "sctp": "132", "udplite": "136",
}


def expect(value, expected, path="$"):
    """Compare nested reports strictly. JSON booleans must never stand in for 0 or 1."""
    if type(value) is not type(expected):
        raise ValueError(f"{path}: expected {type(expected).__name__}, got {type(value).__name__}")
    if isinstance(value, dict):
        expect(value.keys(), expected.keys(), path)
        for key in expected:
            expect(value[key], expected[key], f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        expect(len(value), len(expected), f"{path}.length")
        for i, (a, b) in enumerate(zip(value, expected)):
            expect(a, b, f"{path}[{i}]")
    elif value != expected:
        raise ValueError(f"{path}: expected {expected!r}, got {value!r}")


def require_trace(value, path):
    if not isinstance(value, dict) or not isinstance(value.get("steps"), list):
        raise ValueError(f"{path}: expected a trace object with a steps array")
    return value


def check_fields(check, fields, assumptions):
    if assumptions:
        fields = fields | {"assumptions"}
        expect(check.get("assumptions"), assumptions)
    expect(set(check), fields)


def policy_a(src, dst, sport, dport):
    if dport in (22, 443, 6379):
        return "ruleVerdict", "ACCEPT", 6
    return "defaultPolicy", "DROP", 3


def policy_c(src, dst, sport, dport):
    if dport == 443:
        return "ruleVerdict", "ACCEPT", 6
    if dport == 6379:
        return "ruleVerdict", "DROP", 7
    if src in ip_network("192.0.2.0/24") and dport == 22:
        return "ruleVerdict", "ACCEPT", 8
    return "defaultPolicy", "DROP", 3


def cases():
    """Each oracle covers only the fixed inputs of its case, including both endpoints."""
    rules = "*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 23 -j ACCEPT\nCOMMIT\n"

    def endpoint(src, dst, sport, dport):
        return ("ruleVerdict", "ACCEPT", 3) if dport == 23 else DENY

    yield "right endpoint", rules, [TCP | dict(dport=[22, 23], maxSteps=100000)], endpoint, 4

    # The negated protocol matches TCP. Forgetting the negation loses the .9 cut.
    negated = "*filter\n:INPUT DROP\n-A INPUT ! -p udp -s 203.0.113.9 -j ACCEPT\nCOMMIT\n"
    pair = TCP | dict(src="203.0.113.8/31", dport=22)

    def not_udp(src, dst, sport, dport):
        return ("ruleVerdict", "ACCEPT", 3) if src == ip_address("203.0.113.9") else DENY

    yield "negated protocol", negated, [pair], not_udp, 4
    yield "excluded protocol", negated, [pair | dict(proto="udp")], lambda *_: DENY, 0

    # RETURN after Goto resumes at the default policy, skipping line 5.
    goto = ("*filter\n:INPUT DROP\n:SUB -\n-A INPUT -g SUB\n-A INPUT -j ACCEPT\n"
            "-A SUB -p tcp --dport 23 -j ACCEPT\n-A SUB -j RETURN\nCOMMIT\n")

    def sub(src, dst, sport, dport):
        return ("ruleVerdict", "ACCEPT", 6) if dport == 23 else DENY

    yield "Goto and RETURN", goto, [TCP | dict(dport=[22, 23])], sub, 4

    def bare(src, dst, sport, dport):
        return ("ruleVerdict", "DROP", 1) if dport == 23 else ("defaultPolicy", "ACCEPT", 1)

    yield "implicit policy and interface assumptions", "-A INPUT -p tcp --dport 23 -j DROP", [
        TCP | dict(dport=[22, 23], outIface="eth+"), TCP | dict(dport=23)
    ], bare, 4, None, [["implicitDefaultAccept", "inputWithOutputInterface", "literalInterfacePlus"], []]
    yield "explicit output policy", "*filter\n:OUTPUT ACCEPT\nCOMMIT\n", [
        TCP | dict(chain="OUTPUT", dport=22, inIface="+")
    ], lambda *_: ("defaultPolicy", "ACCEPT", 2), 4, None, [["outputWithInputInterface", "literalInterfacePlus"]]

    chains = "*filter\n:INPUT DROP\n:FORWARD ACCEPT\nCOMMIT\n"
    forward = TCP | dict(chain="FORWARD", proto="6", dport=22, inIface="-eth0", outIface="-wan0")
    yield "FORWARD and interfaces", chains, [forward], lambda *_: ("defaultPolicy", "ACCEPT", 3), 4

    # The unselected nat table has both a parse error and a shadowed rule.
    nat = ("*nat\n:INPUT DROP\n-A INPUT -p tcp --dport BAD -j DROP\n"
           "-A INPUT -j DROP\n-A INPUT -j ACCEPT\nCOMMIT\n")
    yield "selected filter", nat + chains, [TCP | dict(dport=22)], lambda *_: ("defaultPolicy", "DROP", 8), 2, 1

    admin, outside = "192.0.2.0/30", "203.0.113.8/30"
    requests = [TCP | dict(src=admin, dport=22, expect="ACCEPT"), TCP | dict(src=admin, dport=23),
                TCP | dict(src=outside, dport=[22, 23])]
    expect(json.loads((EXAMPLES / "verify/ranges.json").read_bytes()), requests)
    # Intent is independent of the rule order. Include network and broadcast addresses.
    for label, file, model, status in [("A", "ai-order.v4", policy_a, 4),
                                       ("C", "compare/after.v4", policy_c, 0)]:
        failures = []
        for request in requests:
            for point in product(*domain(request)):
                src, _, _, port = point
                wanted = "ACCEPT" if src in ip_network(admin) and port == 22 else "DROP"
                expect(request["expect"], wanted)
                if model(*point)[1] != wanted:
                    failures.append((src, port))
        expect(failures, [(src, 22) for src in ip_network(outside)] if label == "A" else [])
        yield label, (EXAMPLES / file).read_text(encoding="utf-8"), requests, model, status

    rules = ("*filter\n:INPUT DROP\n:SUB -\n-A INPUT -j SUB\n"
             "-A SUB ! -s 2001:db8::/127 -d 2001:db8:1::3 -p tcp --sport 65535 --dport 1 -j REJECT\n"
             "-A SUB -j RETURN\nCOMMIT\n")
    v6 = TCP | dict(src="2001:db8::/126", dst="2001:db8:1::/126", sport=[65534, 65535], dport=[0, 1],
                    inIface="eth0", outIface="br-app", maxSteps=8)

    def user_chain(src, dst, sport, dport):
        if (src not in ip_network("2001:db8::/127") and dst == ip_address("2001:db8:1::3")
                and sport == 65535 and dport == 1):
            return "ruleVerdict", "REJECT", 5
        return DENY

    yield "IPv6 four axes and RETURN", rules, [v6, v6 | dict(expect="NO_ACCEPT")], user_chain, 4, None, [
        ["inputWithOutputInterface"], ["inputWithOutputInterface"]
    ]
    halves = "*filter\n:INPUT DROP\n-A INPUT -s 2001:db8::/64 -j ACCEPT\nCOMMIT\n"

    def half(src, dst, sport, dport):
        return ("ruleVerdict", "ACCEPT", 3) if src in ip_network("2001:db8::/64") else DENY

    yield "IPv6 carry and borrow", halves, [
        dict(src="2001:db8::/63", dst="2001:db8:1::1", proto="icmpv6", expect="DROP")
    ], half, 4
    high = dict(src="ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127", dst="2001:db8::2",
                proto="ipv6-icmp", expect="DROP")
    yield "IPv6 maximum without ports", "*filter\n:INPUT DROP\nCOMMIT\n", [
        high, high | dict(proto="58"), high | dict(proto="GRE")
    ], lambda *_: DENY, 0

    rules = ("*filter\n:INPUT DROP\n-A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT\n"
             "-A INPUT -p tcp --dport 23 -j ACCEPT\nCOMMIT\n")

    def state(src, dst, sport, dport):
        return ("uncertainMatch", None, 3) if dport == 22 else ("ruleVerdict", "ACCEPT", 4)

    yield "unknown and violation", rules, [TCP | dict(dport=22), TCP | dict(dport=[22, 23])], state, 4

    # Four interval axes with 8 x 8 x 4 x 4 singleton cells. Exactly two source addresses fit.
    rules = "*filter\n:INPUT DROP\n"
    for n in (0, 2, 4, 6):
        rules += (f"-A INPUT -s 203.0.113.{n} -d 198.51.100.{n} -p tcp "
                  f"--sport {n % 4} --dport {n % 4} -j DROP\n")
    req = TCP | dict(src="203.0.113.0/29", dst="198.51.100.0/29", sport=[0, 3], dport=[0, 3])

    def limited(src, dst, sport, dport):
        if src > ip_address("203.0.113.1"):
            return "regionLimit", None, None
        if src == ip_address("203.0.113.0") and dst == ip_address("198.51.100.0") and sport == dport == 0:
            return "ruleVerdict", "DROP", 3
        return DENY

    yield "remaining rectangles", rules + "COMMIT\n", [req], limited, 3


def domain(request):
    def ports(key):
        port = request.get(key, 0)
        return range(port[0], port[1] + 1) if isinstance(port, list) else [port]

    src = ip_network(request["src"])
    if src.version == 6 and src.prefixlen == 63:
        # Check all four endpoints, plus exact interval equality in check_regions.
        src = [ip for half in src.subnets() for ip in (half.network_address, half.broadcast_address)]
    return src, ip_network(request["dst"]), ports("sport"), ports("dport")


def report_ip(value):
    # ip_address also accepts integers, but the wire format requires strings.
    if not isinstance(value, str):
        raise ValueError(f"expected IP address string, got {value!r}")
    return ip_address(value)


def members(region, request, axes):
    """Reject reversed or out-of-domain endpoints before expanding a reported rectangle."""
    intervals = []
    for key, values in zip(("src", "dst", "sport", "dport"), axes, strict=True):
        if key in ("src", "dst"):
            lo, hi = map(report_ip, region[key])
        elif key in request:
            lo, hi = region[key]
            if type(lo) is not int or type(hi) is not int:
                raise ValueError(f"non-integer {key} interval {lo!r}..{hi!r}")
        else:
            expect(region[key], None)
            lo = hi = 0
        if lo not in values or hi not in values or lo > hi:
            raise ValueError(f"invalid {key} interval {lo}..{hi}")
        intervals.append([v for v in values if lo <= v <= hi])
    return list(product(*intervals))


def check_regions(report, requests, model, assumptions=None):
    """Check every point and replay all violations plus distinct outcomes per request."""
    counts = Counter()
    replays = []
    for i, (check, req) in enumerate(zip(report["checks"], requests, strict=True)):
        check_fields(check, {"index", "expect", "maxSteps", "status", "counterexample", "context", "regions"},
                     assumptions[i] if assumptions else [])
        expect((check["index"], check["expect"], check["maxSteps"]),
               (i, req["expect"], req.get("maxSteps", 10000)))
        proto = req["proto"].lower()
        proto = PROTOCOLS.get(proto, proto)
        expect(check["context"], dict(proto=proto, chain=req.get("chain", "INPUT"),
                                      inIface=req.get("inIface"), outIface=req.get("outIface")))
        axes = domain(req)
        if isinstance(axes[0], list):
            expect([list(map(report_ip, r["src"])) for r in check["regions"]], [axes[0][:2], axes[0][2:]])
        remaining = set(product(*axes))
        first = None
        unknown = False
        seen = set()
        for j, region in enumerate(check["regions"]):
            points = members(region, req, axes)
            if not remaining.issuperset(points):
                raise ValueError(f"overlap in checks[{i}].regions[{j}]")
            remaining.difference_update(points)
            keys = {"src", "dst", "sport", "dport", "status", "actual", "trace"}
            if "reason" in region:
                expect(set(region), keys | {"reason"})
                expect(region["trace"], None)
                trace = None
                observed = region["reason"], None, None
            else:
                expect(set(region), keys)
                trace = require_trace(region["trace"], f"checks[{i}].regions[{j}].trace")
                packet = trace["packet"]
                expect((trace["table"], trace["entryChain"], packet["protocol"],
                        packet["inIface"], packet["outIface"]),
                       ("filter", req.get("chain", "INPUT"), proto, req.get("inIface"), req.get("outIface")))
                expect((report_ip(packet["sourceIp"]), report_ip(packet["destinationIp"]),
                        packet["sourcePort"], packet["destinationPort"]), points[0])
                observed = trace["outcome"]["kind"], trace["outcome"].get("verdict"), trace["stopSpan"]["line"]
                if observed[0] == "uncertainMatch":
                    expect(trace["steps"][-1]["event"]["reasons"],
                           [dict(kind="unmodeledMatch", conditions=["conntrack", "--ctstate"])])
            for point in points:
                expect(observed, model(*point))
            actual = observed[1]
            expect(region["actual"], actual)
            if actual is None:
                expected = "undecided"
                unknown = True
            elif actual == req["expect"] or (req["expect"] == "NO_ACCEPT" and actual in ("DROP", "REJECT")):
                expected = "satisfied"
            else:
                expected = "violated"
                if first is None:
                    first = j
            expect(region["status"], expected)
            # Avoid spawning a process for each of 256 equivalent default-policy traces.
            if trace is not None and (expected == "violated" or observed not in seen):
                seen.add(observed)
                src, dst, sport, dport = points[0]
                probe = req | dict(src=str(src), dst=str(dst))
                if "sport" in req:
                    probe.update(sport=sport, dport=dport)
                replays.append((probe, trace, 3 if actual is None else 0))
        expect(len(remaining), 0)
        verdict = "VIOLATED" if first is not None else "UNKNOWN" if unknown else "PROVEN"
        expect(check["status"], verdict)
        expect(check["counterexample"], first)
        counts[verdict.lower()] += 1
    expect(report["summary"], {k: counts[k] for k in ("proven", "violated", "unknown")})
    return replays
