"""Check one M25 before.v4 / after.v4 comparison from four files, offline.

Python 3.10+, standard library only. No imports from the producer. See docs/m25.md
for the accepted grammar, grid, budgets and trust boundary.
"""

import argparse
import json
import re
import sys
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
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


def network(text):
    require(type(text) is str, "expected IPv4 address or CIDR")
    net = IPv4Network(text, strict=True)
    canonical = str(net) if "/" in text else str(net.network_address)
    require(text == canonical, "noncanonical IPv4 address or CIDR")
    return net


IFACE = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}"
RULE = re.compile(
    rf"-A INPUT(?: -i (?P<iface>{IFACE}\+?))?"
    r"(?:(?P<ns> !)? -s (?P<src>[0-9./]+))? -p tcp"
    r"(?:(?P<nd> !)? --dport (?P<one>[0-9]+)"
    r"| -m multiport(?P<nm> !)? --dports (?P<many>[0-9,]+))?"
    r" -j (?P<action>ACCEPT|DROP)"
)


@dataclass(frozen=True)
class Rule:
    iface: str | None
    src: IPv4Network
    negate_src: bool
    ports: frozenset[int] | None
    negate_ports: bool
    action: str

    def interface(self, name):
        if self.iface is None:
            return True
        if self.iface.endswith("+"):
            return name.startswith(self.iface[:-1])
        return name == self.iface

    def source(self, addr):
        return (addr in self.src) != self.negate_src

    def port(self, port):
        return self.ports is None or (port in self.ports) != self.negate_ports

    def exact(self):
        return self.iface is None and not self.negate_src and not self.negate_ports

    def includes(self, other):
        return other.src.subnet_of(self.src) and (
            self.ports is None or other.ports is not None and other.ports <= self.ports
        )


@dataclass(frozen=True)
class Policy:
    default: str
    rules: tuple[Rule, ...]


def parse_rule(line, index):
    match = RULE.fullmatch(line)
    require(match, f"unsupported syntax on rule line {index}")
    ports = match["one"] or match["many"]
    if ports is not None:
        parts = ports.split(",")
        require(len(parts) <= 15, f"too many ports on line {index}")
        ports = frozenset(number(unsigned(p), 0, 65535, "port") for p in parts)
        require(len(ports) == len(parts), f"duplicate port on line {index}")
    return Rule(match["iface"], network(match["src"] or "0.0.0.0/0"),
                bool(match["ns"]), ports, bool(match["nd"] or match["nm"]), match["action"])


def policy(path):
    lines = read(path, 64 * 1024).removesuffix("\n").split("\n")
    require(3 <= len(lines) <= 35 and lines[0] == "*filter" and lines[-1] == "COMMIT",
            "expected one filter table and up to 32 rules")
    header = re.fullmatch(r":INPUT (ACCEPT|DROP) \[0:0\]", lines[1])
    require(header, "expected INPUT declaration on line 2")
    rules = tuple(parse_rule(line, i) for i, line in enumerate(lines[2:-1], 3))
    return Policy(header[1], rules)


@dataclass(frozen=True)
class Query:
    src: IPv4Network
    dst: str
    sport: int
    ports: range
    iface: str
    max_steps: int
    total: int
    regions: int

    def region(self, sources, ports):
        return dict(src=list(map(str, sources)), dst=[self.dst, self.dst],
                    sport=[self.sport, self.sport], dport=list(ports))


def query(path):
    data = document(path, 16 * 1024)
    required = {"src", "dst", "sport", "dport", "proto", "inIface"}
    optional = {"chain", "maxSteps", "maxTotalSteps", "maxRegions"}
    require(required <= data.keys() <= required | optional, "missing or unsupported query field")
    require(data["proto"] == "tcp" and data.get("chain", "INPUT") == "INPUT",
            "expected tcp and INPUT")
    iface = data["inIface"]
    require(type(iface) is str and re.fullmatch(IFACE, iface), "invalid inIface")
    src, dst = network(data["src"]), data["dst"]
    require(type(dst) is str and str(IPv4Address(dst)) == dst, "expected a fixed IPv4 destination")
    dport = data["dport"]
    require(type(dport) is list and len(dport) == 2, "expected a dport pair")
    lo, hi = (number(p, 0, 65535, "dport") for p in dport)
    require(lo <= hi and src.num_addresses * (hi - lo + 1) <= 4096, "invalid or oversized domain")
    return Query(src, dst, number(data["sport"], 0, 65535, "sport"), range(lo, hi + 1), iface,
                 number(data.get("maxSteps", 10000), 1, 100000, "maxSteps"),
                 number(data.get("maxTotalSteps", 50000), 0, 50000, "maxTotalSteps"),
                 number(data.get("maxRegions", 256), 0, 256, "maxRegions"))


def selectors(q, side):
    """Find predicates that cut the query. Never remove instructions from a trace."""
    prior = None
    for rule in side.rules:
        if not rule.interface(q.iface):
            continue
        sources = [rule.source(addr) for addr in q.src]
        ports = [rule.port(p) for p in q.ports]
        if not any(sources) or not any(ports):
            continue
        if all(sources) and all(ports):
            break
        if rule.exact():
            # Containment is on the original selectors, before query clipping.
            if prior and prior.includes(rule):
                continue
            prior = rule
        yield sources, ports


def runs(values, masks):
    """Maximal consecutive points with the same predicate truth vector."""
    start = 0
    for i in range(1, len(values)):
        if any(mask[i] != mask[i - 1] for mask in masks):
            yield values[start], values[i - 1]
            start = i
    yield values[start], values[-1]


def rows(q, sides, partition):
    """Derive both axes from the texts, never from the submitted rectangles."""
    masks = [pair for side in sides for pair in selectors(q, side)]
    # Each source test is one CIDR or its complement. Only the latter can
    # leave two live runs, with a hole strictly inside the query. Even one
    # such cut on either side forces the whole local comparison to be global.
    local = partition == "local" and not any(
        src[0] and src[-1] and not all(src) for src, _ in masks
    )
    # At most 64 selectors and 129 source bands. Fixed dst and sport add
    # no narrowing scans, so even 64 * (1 + 129) visits fit in 65,536.
    for band in runs(list(q.src), [s for s, _ in masks]):
        # All source predicates are constant throughout this band.
        index = int(band[0]) - int(q.src.network_address)
        active = [ports for src, ports in masks if not local or src[index]]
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


def span(line):
    return dict(line=line, column=1, length=6 if line == 2 else 2)


@dataclass(frozen=True)
class Run:
    cost: int
    line: int | None
    verdict: str | None
    reason: str | None = None


def walk(q, policy, addr, port, remaining):
    if not remaining:
        return Run(0, None, None, "stepBudget")
    for used in range(len(policy.rules) + 1):
        end = used == len(policy.rules)
        line = 2 if end else used + 3
        if used == min(remaining, q.max_steps):
            kind = "stepLimit" if used == q.max_steps else "stepBudget"
            return Run(used, line, None, kind)
        if end:
            return Run(used + 1, line, policy.default)
        rule = policy.rules[used]
        if rule.interface(q.iface) and rule.source(addr) and rule.port(port):
            return Run(used + 1, line, rule.action)


def trace(policy, run, packet):
    steps = []
    # In this grammar the executed prefix has no jumps or returns.
    for i, rule in enumerate(policy.rules[:run.cost], 3):
        event = dict(kind="matched" if run.line == i else "skipped",
                     action=dict(kind=rule.action.lower()))
        steps.append(dict(chain="INPUT", span=span(i), event=event))
    if run.line == 2:
        steps.append(dict(chain="INPUT", span=span(2), event=dict(kind="endOfChain")))
        outcome = dict(kind="defaultPolicy", message=f"default policy {run.verdict}")
    else:
        outcome = dict(kind="ruleVerdict", message=run.verdict)
    return dict(table="filter", entryChain="INPUT", packet=packet, steps=steps,
                outcome=dict(outcome, verdict=run.verdict), stopChain="INPUT", stopSpan=span(run.line))


def replay(q, sides, point, remaining, assigned):
    """For this straight-line language, cost and stop identify the entire prefix."""
    if not assigned:
        return None, None
    left = walk(q, sides[0], *point, remaining)
    if left.reason:
        return left, None
    return left, walk(q, sides[1], *point, remaining - left.cost)


def evidence(q, sides, point, runs):
    a, b = runs
    result = dict(leftSteps=a.cost if a else 0, rightSteps=b.cost if b else 0,
                  left=None, right=None, reason=None)
    if a is None:
        result["reason"] = dict(kind="regionLimit", side=None, span=None)
        return result, "unknown"
    if a.reason or b.reason:
        name, stop = ("left", a) if a.reason else ("right", b)
        result["reason"] = dict(kind=stop.reason, side=name, span=span(stop.line) if stop.line else None)
        return result, "unknown"
    packet = dict(sourceIp=str(point[0]), destinationIp=q.dst, protocol="tcp",
                  sourcePort=q.sport, destinationPort=point[1], inIface=q.iface, outIface=None)
    result.update(left=trace(sides[0], a, packet), right=trace(sides[1], b, packet))
    direction = "sameVerdict" if a.verdict == b.verdict else "gained" if b.verdict == "ACCEPT" else "lost"
    return result, direction


def verify(q, sides, report, partition):
    cells = report.pop("cells", None)
    boxes = list(grid(q, sides, partition))
    require(type(cells) is list and len(cells) == len(boxes), "cells: wrong type or count")
    counts = dict(gained=0, lost=0, sameVerdict=0, unknown=0)
    first = dict(gained=None, lost=None)
    unclaimed = set(product(q.src, q.ports))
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
        expected, direction = evidence(q, sides, representative, runs)
        expect(cell, dict(expected, region=q.region(sources, ports)), at)
        for ip in range(int(sources[0]), int(sources[1]) + 1):
            for port in range(ports[0], ports[1] + 1):
                point = IPv4Address(ip), port
                require(point in unclaimed, f"{at}: duplicate or outside query")
                unclaimed.remove(point)
                if point != representative:
                    other = replay(q, sides, point, q.total - used, assigned)
                    require(other == runs, f"{at}: nonuniform evidence")
                counts[direction] += 1
        allocated += int(assigned)
        used += expected["leftSteps"] + expected["rightSteps"]
        if direction in first and first[direction] is None:
            if difference is None:
                difference = i
            first[direction] = dict(cell=i, steps=used, sourceIp=str(sources[0]), destinationPort=ports[0],
                                    leftLine=expected["left"]["stopSpan"]["line"],
                                    rightLine=expected["right"]["stopSpan"]["line"])
    require(not unclaimed, "query has uncovered points")
    verdict = "DIFFERENT" if difference is not None else "UNKNOWN" if counts["unknown"] else "EQUIVALENT"
    budget = dict(maxSteps=q.max_steps, maxTotalSteps=q.total, maxRegions=q.regions,
                  stepsUsed=used, regionsUsed=allocated)
    model = dict(family="ipv4", proto="tcp", table="filter", chain="INPUT", inIface=q.iface)
    whole = q.region((q.src.network_address, q.src.broadcast_address), (q.ports[0], q.ports[-1]))
    expect(report, dict(verdict=verdict, firstDifference=difference, model=model, region=whole,
                        leftUri="before.v4", rightUri="after.v4", budget=budget, diagnostics=[]), "report")
    return dict(verdict=verdict, firstDifference=difference, counts=counts, first=first,
                stepsUsed=used, regionsUsed=allocated)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--partition", choices=("global", "local"), action="append",
                        help="expected CLI partition, at most once (default: global)")
    for name in ("left", "right", "query", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if args.partition and len(args.partition) != 1:
        parser.error("--partition may be specified only once")
    partition = args.partition[0] if args.partition else "global"
    try:
        sides = policy(args.left), policy(args.right)
        result = verify(query(args.query), sides, document(args.report, 4 * 1024**2), partition)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"M25 rejected ({partition}): {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
