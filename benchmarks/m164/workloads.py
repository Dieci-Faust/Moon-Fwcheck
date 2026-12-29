"""Fixed compare-range inputs. Segment counts describe the M16.3 grid before allocation."""

import json
from dataclasses import dataclass
from ipaddress import ip_network


@dataclass(frozen=True)
class Case:
    name: str
    left: bytes
    right: bytes
    query: dict
    segments: tuple[int, int, int, int]
    child: bool = False

    @property
    def family(self):
        return "ipv6" if ":" in self.query["src"] else "ipv4"

    def files(self):
        query = json.dumps(self.query, separators=(",", ":"), sort_keys=True).encode()
        return {"left": self.left, "right": self.right, "range.json": query}


def policy(lines):
    return "\n".join(["*filter", ":INPUT DROP", *lines, "COMMIT", ""]).encode()


def grid(name, axes=4, *, rules=2, change=None, ipv6=False, child=False, **limits):
    # Keep four equal-width domains. Introduce predicates from dport outwards.
    # Points 1, 4, 7, ... are interior, non-adjacent singletons on each active axis.
    width = 4 * rules
    base = ("2001:db8:1::", "2001:db8:2::") if ipv6 else ("192.0.2.0", "198.51.100.0")
    prefix = (128 if ipv6 else 32) - (width.bit_length() - 1)
    src, dst = [ip_network(f"{address}/{prefix}") for address in base]
    proto = "udp" if ipv6 else "tcp"
    query = dict(src=str(src), dst=str(dst), proto=proto, sport=[0, width - 1], dport=[0, width - 1])
    if child:
        query["inIface"] = "eth1"
    query.update(limits)

    def make(drop):
        rows = [":X -", "-A INPUT -i eth+ -g X"] if child else []
        for j in range(rules):
            i = 3 * j + 1
            fields = [f"-A {'X' if child else 'INPUT'}"]
            if axes == 4:
                fields.append(f"-s {src[i]}")
            if axes >= 3:
                fields.append(f"-d {dst[i]}")
            fields.append(f"-p {proto}")
            if axes >= 2:
                fields.append(f"--sport {i}")
            fields.append(f"--dport {i} -j {'DROP' if j == drop else 'ACCEPT'}")
            rows.append(" ".join(fields))
        return policy(rows)

    counts = (1,) * (4 - axes) + (2 * rules + 1,) * axes
    if child and query["inIface"] == "lo":
        counts = (1, 1, 1, 1)
    return Case(name, make(None), make(change), query, counts, child)


def cases():
    for axes in range(1, 5):
        yield grid(f"axis-{axes}", axes)
    yield grid("early", change=0)
    yield grid("late", change=1)
    for slots in (156, 157):
        yield grid(f"early-slots-{slots}", change=0, maxRegions=slots)
    for fuel in (937, 938):
        yield grid(f"early-fuel-{fuel}", change=0, maxTotalSteps=fuel)
    yield grid("slots-255", maxRegions=255)
    yield grid("slots-0", maxRegions=0)
    yield grid("fuel-0", maxTotalSteps=0)
    yield grid("per-side-1", maxSteps=1)
    yield grid("v6-goto", ipv6=True, child=True, change=0)
    yield grid("v6-miss", ipv6=True, child=True, change=0, inIface="lo")
    for n in (8, 32, 128):
        yield grid(f"v6-scale-{n}", rules=n, ipv6=True)

    # With alternating actions, every adjacent port genuinely requires a boundary.
    odd = list(range(1, 256, 2))
    rules = policy(["-A INPUT -p tcp -m multiport --dports " +
                    ",".join(map(str, odd[i:i + 15])) + " -j ACCEPT" for i in range(0, len(odd), 15)])
    common = dict(src="192.0.2.1", dst="198.51.100.1", proto="tcp", sport=0)
    for count in (255, 256, 257):
        yield Case(f"alternating-{count}", rules, rules, common | dict(dport=[0, count - 1]),
                   (1, 1, 1, count))

    # M16.3's zero-budget input. The first 12,000 ports are singletons,
    # then 12000..65534 and the highest port. No rules change between runs.
    many = policy([f"-A INPUT -p tcp -m multiport ! --dports {2*i+1},65535 -j ACCEPT" for i in range(6000)])
    for name, key in (("many-slots-0", "maxRegions"), ("many-fuel-0", "maxTotalSteps")):
        yield Case(name, many, many, common | {"dport": [0, 65535], key: 0}, (1, 1, 1, 12002))
