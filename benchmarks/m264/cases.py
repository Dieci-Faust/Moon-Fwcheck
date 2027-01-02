"""Fixed 4**4 packet domains for the isolated adaptive partition experiment."""

from functools import partial

from m164 import differential as diff


def _rule(proto, target, *selectors, goto=False):
    return proto, None, selectors, target, goto


def _policy(*rules, child=()):
    chains = {"INPUT": rules}
    if child:
        chains["A"] = child
    return "DROP", chains


def _case(name, bits, proto, pair, **limits):
    return name, *diff.prepare(4, bits, proto, None, pair, limits)


def examples():
    """Yield name, query, CLI files, coordinate origins and both paths per point."""
    tcp = partial(_rule, "tcp")
    udp = partial(_rule, "udp")
    s1, s2 = (0, (1,), False), (0, (2,), False)
    except1, except2 = (0, (1,), True), (0, (2,), True)
    low, high = (0, (0, 1), False), (0, (2, 3), False)
    p0, p1, p2, p3 = ((3, (i,), False) for i in range(4))

    # Outside source 1 the first hit hides the changed verdict. Inside it
    # the second rule still contributes both port boundaries.
    first = tcp("ACCEPT", except1, p1)
    overlap = (_policy(first, tcp("ACCEPT", p1)), _policy(first, tcp("DROP", p1)))
    yield _case("overlap", 32, "tcp", overlap)
    yield _case("overlap-reverse", 32, "tcp", overlap[::-1])

    # The flat side fills the hole with the opposite port set. The cuts
    # coincide even though neither policy alone supplies them everywhere.
    both = (_policy(udp("ACCEPT", except1, p1)),
            _policy(udp("ACCEPT", s1, (3, (0, 2, 3), False))))
    yield _case("both-sides", 128, "udp", both)
    yield _case("both-sides-reverse", 128, "udp", both[::-1])

    # Only source 1 lacks the cut before port 2. The first difference is
    # (2, 0, 0, 0), cell index 5. Costs are 5+2+6, 5+6, 4.
    # An extra split spends one slot and six steps before this witness.
    missing = (_policy(first, tcp("ACCEPT", high, p0)), _policy(first, tcp("DROP", p0)))
    yield _case("one-cut", 32, "tcp", missing)
    for slots in (5, 6):
        yield _case(f"one-cut-slots-{slots}", 32, "tcp", missing, maxRegions=slots)
    for steps in (27, 28):
        yield _case(f"one-cut-steps-{steps}", 32, "tcp", missing, maxTotalSteps=steps)

    # Equal numbers of transitions can hide different positions.
    shifted = (_policy(udp("ACCEPT", except2, p1)), _policy(udp("ACCEPT", s2, p2)))
    yield _case("shifted", 32, "udp", shifted)

    # Port 3 is 65535. Only source 2 has cuts {1, 3} instead of {1, 2, 3}.
    multi = (_policy(tcp("ACCEPT", except2, (3, (0, 2), True))),
             _policy(tcp("ACCEPT", s2, (3, (0, 3), False))))
    yield _case("multiport", 128, "tcp", multi, maxRegions=11)

    # The apparent contributor for source 1 is shadowed by a terminal.
    shadow = _policy(tcp("DROP", s1), tcp("ACCEPT", s1, p1), first)
    yield _case("shadow", 128, "tcp", (shadow, _policy(first)))

    # The child has no source guard, yet neither caller admits source 1.
    # Compare both jump and goto with a direct rule for the same packets.
    calls = _policy(udp("A", (0, (0,), False)), udp("A", high, goto=True),
                    child=[udp("ACCEPT", (3, (0, 2), True))])
    direct = _policy(udp("ACCEPT", except1, (3, (1, 3), False)))
    yield _case("calls", 128, "udp", (calls, direct))

    # The same child exclusion trims the first call and misses the second.
    clipped = _policy(tcp("A", low), tcp("A", high, goto=True), child=[first])
    yield _case("clipped-self", 32, "tcp", (clipped, clipped))

    # Every source supplies the same dport cuts, but a narrower inner
    # selector leaves some destination addresses or source ports without them.
    dst = (_policy(tcp("ACCEPT", except1, (1, (1,), False), p1)),
           _policy(tcp("ACCEPT", s1, p1)))
    yield _case("destination", 128, "tcp", dst)
    sport = (_policy(udp("ACCEPT", except2, (2, (0, 2), False), p3)),
             _policy(udp("ACCEPT", s2, p3)))
    yield _case("source-port", 32, "udp", sport)
