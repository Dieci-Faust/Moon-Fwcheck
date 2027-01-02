"""Independent, fixed-fixture M26.3 oracle for inline compare-range JSON."""

import json
from itertools import groupby, product

_RULES = b"""*filter
:INPUT DROP [0:0]
-A INPUT ! -s 192.0.2.2/31 -d 198.51.100.1 -p tcp --sport 1001 --dport 2001 -j ACCEPT
-A INPUT -s 192.0.2.6 -d 198.51.100.6 -p tcp --sport 1006 --dport 2006 -j %s
COMMIT
"""
_DOMAIN = (range(8),) * 4  # final octets, then offsets from 1000 and 2000


def _budget(slots, fuel):
    if type(slots) is not int or not 0 <= slots <= 256:
        raise ValueError("invalid maxRegions")
    if type(fuel) is not int or not 0 <= fuel <= 50000:
        raise ValueError("invalid maxTotalSteps")


def inputs(slots: int, fuel: int) -> tuple[bytes, bytes, bytes]:
    _budget(slots, fuel)
    query = dict(src="192.0.2.0/29", dst="198.51.100.0/29", sport=[1000, 1007],
                 dport=[2000, 2007], proto="tcp", maxTotalSteps=fuel, maxRegions=slots)
    return _RULES % b"ACCEPT", _RULES % b"DROP", json.dumps(query).encode()


def _grid(candidate, prefix=(), active=(1, 6)):
    """Group consecutive coordinates by the rules still possible on this axis."""
    if len(prefix) == 4:
        yield prefix
        return

    def matching(n):
        # Each rule is named by the common offset on its three inner axes.
        if not prefix:
            return tuple(r for r in active if (n not in (2, 3) if r == 1 else n == 6))
        return tuple(r for r in active if n == r)

    for possible, run in groupby(range(8), matching):
        values = list(run)
        part = range(values[0], values[-1] + 1)
        yield from _grid(candidate, prefix + (part,), possible if candidate else active)


def _tail(next_box):
    """Start at the first unallocated dport and unwind the three outer axes."""
    for i in reversed(range(4)):
        start = next_box[i].start if i == 3 else next_box[i].stop
        if start < 8:
            yield next_box[:i] + (range(start, 8),) + _DOMAIN[i + 1:]


def _region(box):
    src, dst, sport, dport = ([axis[0], axis[-1]] for axis in box)
    return dict(src=[f"192.0.2.{n}" for n in src], dst=[f"198.51.100.{n}" for n in dst],
                sport=[1000 + n for n in sport], dport=[2000 + n for n in dport])


def _run(point, remaining):
    # For both sides the last line decides and all earlier rules were skipped.
    if point[0] not in (2, 3) and point[1:] == (1, 1, 1):
        path = (3,)
    elif point == (6, 6, 6, 6):
        path = (3, 4)
    else:
        path = (3, 4, 2)
    left = min(remaining, len(path))
    right = min(remaining - left, len(path))
    return path, left, right


def _span(line):
    return dict(line=line, column=1, length=6 if line == 2 else 2)


def _trace(region, path, second):
    packet = dict(sourceIp=region["src"][0], destinationIp=region["dst"][0],
                  protocol="tcp", sourcePort=region["sport"][0],
                  destinationPort=region["dport"][0], inIface=None, outIface=None)
    actions = {2: "DROP", 3: "ACCEPT", 4: second}
    stop = path[-1]
    steps = []
    for line in path:
        event = dict(kind="endOfChain")
        if line != 2:
            event = dict(kind="matched" if line == stop else "skipped",
                         action=dict(kind=actions[line].lower()))
        steps.append(dict(chain="INPUT", span=_span(line), event=event))
    verdict = actions[stop]
    outcome = dict(kind="defaultPolicy" if stop == 2 else "ruleVerdict",
                   message="default policy DROP" if stop == 2 else verdict, verdict=verdict)
    return dict(table="filter", entryChain="INPUT", packet=packet, outcome=outcome,
                stopChain="INPUT", stopSpan=_span(stop), steps=steps)


def _cell(box, path, left, right):
    region = _region(box)
    cell = dict(region=region, leftSteps=left, rightSteps=right,
                left=None, right=None, reason=None)
    if not path:
        cell["reason"] = dict(kind="regionLimit", side=None, span=None)
    elif right < len(path):
        side, used = ("left", left) if left < len(path) else ("right", right)
        cell["reason"] = dict(kind="stepBudget", side=side,
                              span=_span(path[used]) if used else None)
    else:
        cell["left"] = _trace(region, path, "ACCEPT")
        cell["right"] = _trace(region, path, "DROP")
    return cell


def _expected(slots, fuel, candidate):
    grid = list(_grid(candidate))
    regions = min(len(grid), slots)
    boxes = grid[:regions]
    if not slots:
        boxes.append(_DOMAIN)
    elif regions < len(grid):
        boxes.extend(_tail(grid[regions]))

    unseen = set(product(*_DOMAIN))
    cells = []
    first = None
    steps = decided = 0
    for i, box in enumerate(boxes):
        points = list(product(*box))
        # All points see the same starting balance. Charge the representative once.
        remaining = fuel - steps
        run = _run(points[0], remaining) if i < regions else ((), 0, 0)
        for point in points:
            if point not in unseen or (i < regions and _run(point, remaining) != run):
                raise ValueError(f"overlap, out of range or mixed paths at {point}")
            unseen.remove(point)
        cell = _cell(box, *run)
        cells.append(cell)
        steps += cell["leftSteps"] + cell["rightSteps"]
        if cell["reason"] is None:
            decided += len(points)
            left = cell["left"]["outcome"]["verdict"]
            right = cell["right"]["outcome"]["verdict"]
            if first is None and left != right:
                first = i
    if unseen:
        raise ValueError("incomplete coverage")

    unknown = 4096 - decided
    verdict = "DIFFERENT" if first is not None else "UNKNOWN" if unknown else "EQUIVALENT"
    report = dict(verdict=verdict, firstDifference=first, leftUri="before.v4", rightUri="after.v4",
                  model=dict(family="ipv4", proto="tcp", table="filter", chain="INPUT"),
                  region=_region(_DOMAIN), diagnostics=[], cells=cells,
                  budget=dict(maxRegions=slots, maxTotalSteps=fuel, maxSteps=10000,
                              regionsUsed=regions, stepsUsed=steps))
    return report, dict(decided=decided, unknown=unknown, steps=steps, first=first, regions=regions)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _check(actual, expected, where):
    if type(actual) is not type(expected):  # JSON true and 1.0 must not pass for 1.
        raise ValueError(f"{where}: expected {type(expected).__name__}")
    if isinstance(expected, dict):
        if actual.keys() != expected.keys():
            raise ValueError(f"{where}: missing or unexpected keys")
        for key, value in expected.items():
            _check(actual[key], value, f"{where}.{key}")
    elif isinstance(expected, list):
        if len(actual) != len(expected):
            raise ValueError(f"{where}: expected {len(expected)} items")
        for i, value in enumerate(expected):
            _check(actual[i], value, f"{where}[{i}]")
    elif actual != expected:
        raise ValueError(f"{where}: expected {expected!r}, got {actual!r}")


def verify(raw: bytes, slots: int, fuel: int, candidate: bool) -> dict:
    """Check every field against the budgeted grid. Return point counts and zero-based first."""
    _budget(slots, fuel)
    if type(candidate) is not bool or not isinstance(raw, bytes):
        raise ValueError("expected raw bytes and a boolean partition selector")
    actual = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    expected, summary = _expected(slots, fuel, candidate)
    _check(actual, expected, "report")
    return summary
