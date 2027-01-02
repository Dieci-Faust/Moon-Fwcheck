"""Check one M25 before.v4 / after.v4 comparison from four files, offline.

Python 3.10+, standard library only. No imports from the producer. See docs/m25.md
for the accepted grammar, grid, budgets and trust boundary.
"""

import argparse
import json
import re
import sys
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from itertools import product
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path, limit):
    require(path.is_file(), "expected a regular input file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f"input exceeds {limit} bytes")
    return data.decode("utf-8").replace("\r\n", "\n")


def unique_object(pairs):
    obj = dict(pairs)
    require(len(pairs) == len(obj), "duplicate JSON key")
    return obj


def unsigned(text):
    require(re.fullmatch(r"0|[1-9][0-9]{0,5}", text), "invalid unsigned integer")
    return int(text)


def document(path, limit):
    raw = read(path, limit)
    require("\r" not in raw, "isolated CR")
    obj = json.loads(raw, object_pairs_hook=unique_object, parse_int=unsigned,
                     parse_float=unsigned, parse_constant=unsigned)
    require(type(obj) is dict, "expected a JSON object")
    return obj


def expect(actual, expected, at):
    """Closed schema, including nulls and unwritten fields. True != 1 here."""
    require(type(actual) is type(expected), f"{at}: wrong type")
    if isinstance(expected, dict):
        require(actual.keys() == expected.keys(), f"{at}: missing or extra field")
        for key, value in expected.items():
            expect(actual[key], value, f"{at}.{key}")
    elif isinstance(expected, list):
        require(len(actual) == len(expected), f"{at}: wrong length")
        for i, value in enumerate(expected):
            expect(actual[i], value, f"{at}[{i}]")
    else:
        require(actual == expected, f"{at}: expected {expected!r}")


def number(value, low, high, name):
    require(type(value) is int and low <= value <= high, f"invalid {name}")
    return value


def network(text, ipv6=False):
    require(type(text) is str, "expected an address or CIDR")
    family = IPv6Network if ipv6 else IPv4Network
    net = family(text, strict=True)
    canonical = str(net) if "/" in text else str(net.network_address)
    require(text == canonical, "noncanonical address or CIDR")
    return net


def addr_text(addr):
    if isinstance(addr, IPv6Address):
        value = int(addr)
        groups = [(value >> shift) & 0xFFFF for shift in range(112, -1, -16)]
        return ":".join(format(group, "x") for group in groups)
    return str(addr)


IFACE = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}"
NAME = r"[A-Za-z][A-Za-z0-9_.-]{0,27}"
RESERVED = {"INPUT", "FORWARD", "OUTPUT", "ACCEPT", "DROP", "RETURN", "REJECT", "LOG", "QUEUE"}
ACTIONS = {"ACCEPT", "DROP", "RETURN"}
STATES = {"NEW", "ESTABLISHED", "RELATED"}
RULE = re.compile(
    rf"-A (?P<chain>{NAME})(?: -i (?P<iface>{IFACE}\+?))?"
    r"(?:(?P<ns> !)? -s (?P<src>[0-9A-Fa-f:.]+(?:/[0-9]+)?))?"
    r"(?: -p (?P<proto>tcp|udp)(?: -m (?P<mod>tcp|udp))?"
    r"(?:(?P<nd> !)? --dport (?P<lo>[0-9]+)(?::(?P<hi>[0-9]+))?"
    r"| -m multiport(?P<nm> !)? --dports (?P<many>[0-9,]+))?)?"
    r"(?: -m conntrack --ctstate (?P<states>[A-Za-z,]+))?"
    rf" (?P<jump>-j|-g) (?P<action>{NAME})"
)


@dataclass(frozen=True)
class Rule:
    line: int
    proto: str | None
    iface: str | None
    src: IPv4Network | IPv6Network
    negate_src: bool
    ports: range | frozenset[int]
    negate_ports: bool
    states: frozenset[str] | None
    action: str
    goto: bool

    def fixed_match(self, q):
        if self.proto is not None and self.proto != q.proto:
            return False
        if self.states is not None and q.ctstate not in self.states:
            return False
        if self.iface is None:
            return True
        if self.iface.endswith("+"):
            return q.iface is not None and q.iface.startswith(self.iface[:-1])
        return q.iface == self.iface

    def source(self, addr):
        return (addr in self.src) != self.negate_src

    def port(self, port):
        return (port in self.ports) != self.negate_ports

    def exact(self):
        return (self.iface is None and self.states is None
                and not self.negate_src and not self.negate_ports)

    def includes(self, other):
        if (self.proto and self.proto != other.proto) or not other.src.subnet_of(self.src):
            return False
        if isinstance(self.ports, range) and isinstance(other.ports, range):
            return other.ports[0] in self.ports and other.ports[-1] in self.ports
        # At least one set has at most 15 points. A sparse set can have holes.
        return len(other.ports) <= len(self.ports) and all(p in self.ports for p in other.ports)


@dataclass(frozen=True)
class Chain:
    line: int
    rules: list[Rule]


@dataclass(frozen=True)
class Policy:
    default: str
    chains: dict[str, Chain]


def parse_rule(line, index, chains, ipv6=False):
    match = RULE.fullmatch(line)
    require(match, f"unsupported syntax on rule line {index}")
    name, action = match["chain"], match["action"]
    require(name in chains, f"undeclared chain on line {index}")
    if match["mod"] is not None:
        require(match["mod"] == match["proto"], f"protocol module mismatch on line {index}")
    if action == "RETURN":
        require(name not in {"INPUT", "FORWARD", "OUTPUT"},
                f"RETURN outside user chain on line {index}")
        require(match["jump"] == "-j", f"RETURN must use -j on line {index}")
    elif action not in ACTIONS:
        require(action != name and action in chains and action not in {"INPUT", "FORWARD", "OUTPUT"},
                f"expected a jump to a declared user chain on line {index}")
    ports = range(65536)
    if match["lo"] is not None:
        lo = number(unsigned(match["lo"]), 0, 65535, "port")
        hi = lo if match["hi"] is None else number(unsigned(match["hi"]), lo, 65535, "port")
        ports = range(lo, hi + 1)
    elif match["many"] is not None:
        parts = match["many"].split(",")
        require(len(parts) <= 15, f"too many ports on line {index}")
        ports = frozenset(number(unsigned(p), 0, 65535, "port") for p in parts)
        require(len(ports) == len(parts), f"duplicate port on line {index}")
    states = None
    if match["states"] is not None:
        states = frozenset(match["states"].upper().split(","))
        require(states <= STATES, f"invalid or unsupported state list on line {index}")
    default_src = "::/0" if ipv6 else "0.0.0.0/0"
    rule = Rule(index, match["proto"], match["iface"],
                network(match["src"] or default_src, ipv6=ipv6),
                bool(match["ns"]), ports, bool(match["nd"] or match["nm"]), states, action,
                match["jump"] == "-g")
    chains[name].rules.append(rule)


def policy(path, ipv6=False):
    raw = read(path, 64 * 1024).removesuffix("\n").split("\n")
    # Check original fields before normalising a possibly repetitive state list.
    require(all(len(line.encode("utf-8")) <= 10238 for line in raw),
            "policy line exceeds 10238 UTF-8 bytes")
    lines = [(i, line) for i, line in enumerate(raw, 1) if line and not line.startswith("#")]
    require(len(lines) >= 3 and lines[0][1] == "*filter" and lines[-1][1] == "COMMIT",
            "expected one filter table")
    chains = {}
    defaults = {}
    count = 0
    started_rules = False
    for i, line in lines[1:-1]:
        if line.startswith(":"):
            builtin = re.fullmatch(r":(INPUT|FORWARD|OUTPUT) (ACCEPT|DROP)(?: \[0:0\])?", line)
            user = re.fullmatch(rf":({NAME}) -(?: \[0:0\])?", line)
            require(not started_rules, f"invalid or misplaced chain declaration on line {i}")
            if builtin:
                require(builtin[1] not in chains, f"duplicate chain declaration on line {i}")
                chains[builtin[1]] = Chain(i, [])
                defaults[builtin[1]] = builtin[2]
            else:
                require(user and user[1] not in RESERVED and user[1] not in chains,
                        f"invalid or misplaced user chain declaration on line {i}")
                users = sum(1 for name in chains if name not in {"INPUT", "FORWARD", "OUTPUT"})
                require(users < 32, "more than 32 user chains")
                chains[user[1]] = Chain(i, [])
        else:
            started_rules = True
            count += 1
            require(count <= 32, "more than 32 rules")
            parse_rule(line, i, chains, ipv6=ipv6)
    require("INPUT" in defaults, "expected INPUT declaration")
    parsed = Policy(defaults["INPUT"], chains)
    pending = ["INPUT"]
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for rule in parsed.chains[name].rules:
            if rule.action not in ACTIONS and rule.action != "RETURN":
                require(rule.action not in seen or rule.action in pending,
                        "cyclic user chain calls are outside this checker")
                pending.append(rule.action)
    # A back edge is a call into the current DFS stack. Recheck with colors.
    color = {name: 0 for name in parsed.chains}
    def visit(name):
        color[name] = 1
        for rule in parsed.chains[name].rules:
            target = rule.action
            if target in ACTIONS or target == "RETURN" or target not in parsed.chains:
                continue
            require(color[target] != 1, "cyclic user chain calls are outside this checker")
            if color[target] == 0:
                visit(target)
        color[name] = 2
    visit("INPUT")
    return parsed


@dataclass(frozen=True)
class Query:
    src: IPv4Network | IPv6Network
    dst: str
    sport: int
    ports: range
    iface: str | None
    ctstate: str | None
    max_steps: int
    total: int
    regions: int
    proto: str
    family: str

    def region(self, sources, ports):
        return dict(src=[addr_text(sources[0]), addr_text(sources[1])],
                    dst=[addr_text(IPv6Address(self.dst) if self.family == "ipv6" else IPv4Address(self.dst))] * 2,
                    sport=[self.sport, self.sport], dport=list(ports))


def query(path, ipv6=False):
    data = document(path, 16 * 1024)
    required = {"src", "dst", "sport", "dport", "proto"}
    optional = {"inIface", "ctstate", "chain", "maxSteps", "maxTotalSteps", "maxRegions"}
    require(required <= data.keys() <= required | optional, "missing or unsupported query field")
    require(data["proto"] in {"tcp", "udp"} and data.get("chain", "INPUT") == "INPUT",
            "expected tcp or udp and INPUT")
    iface = data.get("inIface")
    if "inIface" in data:
        require(type(iface) is str and re.fullmatch(IFACE, iface), "invalid inIface")
    state = data.get("ctstate")
    if "ctstate" in data:
        require(type(state) is str and state in STATES, "invalid ctstate")
    src, dst = network(data["src"], ipv6=ipv6), data["dst"]
    address = IPv6Address if ipv6 else IPv4Address
    require(type(dst) is str and str(address(dst)) == dst, "expected a fixed destination")
    dport = data["dport"]
    if type(dport) is int:
        dport = [dport, dport]
    require(type(dport) is list and len(dport) == 2, "expected a dport pair")
    lo, hi = (number(p, 0, 65535, "dport") for p in dport)
    require(lo <= hi and src.num_addresses * (hi - lo + 1) <= 4096, "invalid or oversized domain")
    return Query(src, dst, number(data["sport"], 0, 65535, "sport"), range(lo, hi + 1), iface, state,
                 number(data.get("maxSteps", 10000), 1, 100000, "maxSteps"),
                 number(data.get("maxTotalSteps", 50000), 0, 50000, "maxTotalSteps"),
                 number(data.get("maxRegions", 256), 0, 256, "maxRegions"),
                 data["proto"], "ipv6" if ipv6 else "ipv4")


def missing_states(q, sides):
    """Static calls include jumps after a verdict and ignore all packet filters."""
    for policy, side, uri in zip(sides, ("left", "right"), ("before.v4", "after.v4"), strict=True):
        reachable = {"INPUT"}
        pending = ["INPUT"]
        while pending:
            name = pending.pop()
            for rule in policy.chains[name].rules:
                if rule.action not in ACTIONS and rule.action not in reachable:
                    reachable.add(rule.action)
                    pending.append(rule.action)
        # Report order follows chain declarations, then each chain's rule order.
        for name, chain in policy.chains.items():
            if name not in reachable:
                continue
            for rule in chain.rules:
                require(q.iface is not None or rule.iface is None,
                        f"{side} line {rule.line}: missing inIface outside M25 scope")
                if rule.states is not None and q.ctstate is None:
                    yield dict(side=side, sourceUri=uri, tableIndex=0, span=span(name, rule.line, rule.action),
                               code="state", message="supply ctstate for conntrack state conditions")


def selectors(q, side):
    """Collect cuts on finite sets of query coordinates, separately from execution."""
    root = frozenset(q.src), frozenset(q.ports)
    calls = {}

    def scan(name, domain):
        addresses, ports = domain
        prior = None
        for rule in side.chains[name].rules:
            if not rule.fixed_match(q):
                continue
            sources = frozenset(ip for ip in addresses if rule.source(ip))
            hits = frozenset(p for p in ports if rule.port(p))
            if not sources or not hits:
                continue
            # Exact containment is tested before clipping and includes protocol.
            if rule.exact() and prior and prior.includes(rule):
                continue
            whole = sources == addresses and hits == ports
            if not whole:
                # A child's *positive* port selector is clipped to the incoming
                # set, even for a negated test. A constant port axis adds no cut.
                cuts = ports - hits if rule.negate_ports else hits
                if hits == ports:
                    cuts = frozenset()
                yield sources, cuts
            if rule.action in ACTIONS:
                if whole:
                    break
                if rule.exact():
                    prior = rule
                continue

            # A jump may return, so it neither shadows nor ends this scan.
            # Negated source calls retain the parent bound, even at one edge.
            incoming = addresses if rule.negate_src else sources
            domains = calls.setdefault(rule.action, [])
            if not any(incoming <= src and hits <= dst for src, dst in domains):
                # The third distinct uncovered call adds a full-query scan.
                # Keep the earlier cuts. The root contains every later call.
                domains.append(root if len(domains) == 2 else (incoming, hits))

    yield from scan("INPUT", root)
    seen = {"INPUT"}
    progressed = True
    while progressed:
        progressed = False
        for name, domains in list(calls.items()):
            if name in seen:
                continue
            seen.add(name)
            progressed = True
            for domain in domains:
                yield from scan(name, domain)


def runs(values, masks):
    """Maximal consecutive points with the same predicate truth vector."""
    start = 0
    for i in range(1, len(values)):
        if any((values[i] in mask) != (values[i - 1] in mask) for mask in masks):
            yield values[start], values[i - 1]
            start = i
    yield values[start], values[-1]


def rows(q, sides, partition):
    """Derive both axes from the texts, never from the submitted rectangles."""
    masks = [pair for side in sides for pair in selectors(q, side)]
    # Test for a hole *inside the call domain*, which need not reach either
    # end of the query. One such live source set forces both sides global.
    local = partition == "local" and all(
        int(max(src)) - int(min(src)) + 1 == len(src) for src, _ in masks
    )
    # At most three scans per rule. Source boundaries come from the 64
    # original rules, so 192 * (1 + 129) selector visits fit in 65,536.
    for band in runs(list(q.src), [s for s, _ in masks]):
        active = [ports for src, ports in masks if not local or band[0] in src]
        for ports in runs(q.ports, active):
            yield band, ports


def grid(q, sides, partition):
    if not q.regions:
        yield (q.src.network_address, q.src.broadcast_address), (q.ports[0], q.ports[-1]), False
        return
    for i, (s, p) in enumerate(rows(q, sides, partition)):
        if i == q.regions:
            # The unallocated suffix is at most two rectangles in this profile.
            yield s, (p[0], q.ports[-1]), False
            if s[1] < q.src.broadcast_address:
                yield (s[1] + 1, q.src.broadcast_address), (q.ports[0], q.ports[-1]), False
            return
        yield s, p, True


def span(chain, line, action):
    return dict(line=line, column=1, length=2 if action else 1 + len(chain))


@dataclass(frozen=True)
class Step:
    chain: str
    line: int
    action: str | None
    matched: bool
    goto: bool = False

    def evidence(self):
        if self.action is None:
            event = dict(kind="endOfChain")
        else:
            if self.action in ACTIONS:
                action = dict(kind=self.action.lower())
            else:
                action = dict(kind="goto" if self.goto else "jump", target=self.action)
            event = dict(kind="matched" if self.matched else "skipped", action=action)
        return dict(chain=self.chain, span=span(self.chain, self.line, self.action), event=event)


@dataclass(frozen=True)
class Run:
    steps: tuple[Step, ...]
    verdict: str | None
    reason: str | None = None
    pending: dict | None = None

    @property
    def cost(self):
        return len(self.steps)


def walk(q, policy, addr, port, remaining):
    """Execute only the affordable prefix, including nested jumps and goto."""
    if not remaining:
        return Run((), None, "stepBudget")
    steps = []
    frames = [["INPUT", 0]]
    limit = min(remaining, q.max_steps)
    while True:
        name, cursor = frames[-1]
        chain = policy.chains[name]
        rule = chain.rules[cursor] if cursor < len(chain.rules) else None
        line = rule.line if rule else chain.line
        action = rule.action if rule else None
        if len(steps) == limit:
            kind = "stepLimit" if limit == q.max_steps else "stepBudget"
            return Run(tuple(steps), None, kind, span(name, line, action))
        if rule:
            frames[-1][1] = cursor + 1
            hit = rule.fixed_match(q) and rule.source(addr) and rule.port(port)
            steps.append(Step(name, line, action, hit, bool(rule.goto)))
            if not hit:
                continue
        else:
            steps.append(Step(name, line, None, False))
            if name == "INPUT":
                return Run(tuple(steps), policy.default)
        if action in ("ACCEPT", "DROP"):
            return Run(tuple(steps), action)
        if action is None or action == "RETURN":
            frames.pop()
            if not frames:
                return Run(tuple(steps), policy.default)
        elif rule.goto:
            frames[-1] = [action, 0]
        else:
            frames.append([action, 0])


def trace(run, packet):
    last = run.steps[-1]
    if last.action is None:
        outcome = dict(kind="defaultPolicy", message=f"default policy {run.verdict}")
    else:
        outcome = dict(kind="ruleVerdict", message=run.verdict)
    return dict(table="filter", entryChain="INPUT", packet=packet,
                steps=[step.evidence() for step in run.steps], outcome=dict(outcome, verdict=run.verdict),
                stopChain=last.chain, stopSpan=span(last.chain, last.line, last.action))


def replay(q, sides, point, remaining, assigned):
    if not assigned:
        return None, None
    left = walk(q, sides[0], *point, remaining)
    if left.reason:
        return left, None
    return left, walk(q, sides[1], *point, remaining - left.cost)


def evidence(q, point, runs):
    a, b = runs
    result = dict(leftSteps=a.cost if a else 0, rightSteps=b.cost if b else 0,
                  left=None, right=None, reason=None)
    if a is None:
        result["reason"] = dict(kind="regionLimit", side=None, span=None)
        return result, "unknown"
    if a.reason or b.reason:
        name, stop = ("left", a) if a.reason else ("right", b)
        result["reason"] = dict(kind=stop.reason, side=name, span=stop.pending)
        return result, "unknown"
    packet = dict(sourceIp=addr_text(point[0]), destinationIp=addr_text(
                      IPv6Address(q.dst) if q.family == "ipv6" else IPv4Address(q.dst)), protocol=q.proto,
                  sourcePort=q.sport, destinationPort=point[1], inIface=q.iface, outIface=None)
    if q.ctstate is not None:
        packet["ctstate"] = q.ctstate
    result.update(left=trace(a, packet), right=trace(b, packet))
    direction = "sameVerdict" if a.verdict == b.verdict else "gained" if b.verdict == "ACCEPT" else "lost"
    return result, direction


def verify(q, sides, report, partition):
    model = dict(family=q.family, proto=q.proto, table="filter", chain="INPUT")
    if q.iface is not None:
        model["inIface"] = q.iface
    if q.ctstate is not None:
        model["ctstate"] = q.ctstate
    whole = q.region((q.src.network_address, q.src.broadcast_address), (q.ports[0], q.ports[-1]))
    diagnostics = list(missing_states(q, sides))
    header = dict(model=model, region=whole, leftUri="before.v4", rightUri="after.v4",
                  diagnostics=diagnostics)
    limits = dict(maxSteps=q.max_steps, maxTotalSteps=q.total, maxRegions=q.regions)
    counts = dict(gained=0, lost=0, sameVerdict=0, unknown=0)
    first = dict(gained=None, lost=None)
    if diagnostics:
        # Missing state precedes even a zero region or step allowance.
        cell = dict(region=whole, leftSteps=0, rightSteps=0, left=None, right=None,
                    reason=dict(kind="unsupported", side=None, span=None))
        budget = dict(limits, stepsUsed=0, regionsUsed=0)
        expect(report, dict(header, verdict="UNKNOWN", firstDifference=None, budget=budget,
                            cells=[cell]), "report")
        counts["unknown"] = q.src.num_addresses * len(q.ports)
        return dict(verdict="UNKNOWN", firstDifference=None, counts=counts, first=first,
                    stepsUsed=0, regionsUsed=0, unsupported="state")

    cells = report.pop("cells", None)
    boxes = list(grid(q, sides, partition))
    require(type(cells) is list and len(cells) == len(boxes), "cells: wrong type or count")
    unclaimed = {(addr, port) for addr in q.src for port in q.ports}
    used = allocated = 0
    difference = None
    for i, (sources, ports, assigned) in enumerate(boxes):
        at = f"cells[{i}]"
        cell = cells[i]
        require(type(cell) is dict, f"{at}: expected object")
        # Every member gets the same starting allowance as the lower corner.
        # Compare even skipped instructions. Only the representative is billed.
        representative = sources[0], ports[0]
        runs = replay(q, sides, representative, q.total - used, assigned)
        expected, direction = evidence(q, representative, runs)
        expect(cell, dict(expected, region=q.region(sources, ports)), at)
        start, end = sources
        addr = start
        while True:
            for port in range(ports[0], ports[1] + 1):
                point = addr, port
                require(point in unclaimed, f"{at}: duplicate or outside query")
                unclaimed.remove(point)
                if point != representative:
                    other = replay(q, sides, point, q.total - used, assigned)
                    require(other == runs, f"{at}: nonuniform evidence")
                counts[direction] += 1
            if addr == end:
                break
            addr += 1
        allocated += int(assigned)
        used += expected["leftSteps"] + expected["rightSteps"]
        if direction in first and first[direction] is None:
            if difference is None:
                difference = i
            first[direction] = dict(cell=i, steps=used, sourceIp=addr_text(sources[0]), destinationPort=ports[0],
                                    leftLine=expected["left"]["stopSpan"]["line"],
                                    rightLine=expected["right"]["stopSpan"]["line"])
    require(not unclaimed, "query has uncovered points")
    verdict = "DIFFERENT" if difference is not None else "UNKNOWN" if counts["unknown"] else "EQUIVALENT"
    budget = dict(limits, stepsUsed=used, regionsUsed=allocated)
    expect(report, dict(header, verdict=verdict, firstDifference=difference, budget=budget), "report")
    return dict(verdict=verdict, firstDifference=difference, counts=counts, first=first,
                stepsUsed=used, regionsUsed=allocated)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--partition", choices=("global", "local"), action="append",
                        help="expected CLI partition, at most once (default: global)")
    parser.add_argument("--family", choices=("ipv4", "ipv6"), default="ipv4",
                        help="address family of the rules and query")
    for name in ("left", "right", "query", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if args.partition and len(args.partition) != 1:
        parser.error("--partition may be specified only once")
    partition = args.partition[0] if args.partition else "global"
    ipv6 = args.family == "ipv6"
    try:
        sides = policy(args.left, ipv6=ipv6), policy(args.right, ipv6=ipv6)
        result = verify(query(args.query, ipv6=ipv6), sides, document(args.report, 4 * 1024**2), partition)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"M25 rejected ({partition}): {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
