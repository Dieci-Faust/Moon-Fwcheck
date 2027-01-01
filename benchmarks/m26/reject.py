"""Controlled single edits to the M26.1 offline evidence; never write the source."""
import json
import sys
from pathlib import Path

from check import verify


def exercise(lines):
    print(verify(iter(lines)))

    def rejected(label, candidate):
        try:
            verify(iter(candidate))
        except ValueError:
            print(f"PASS rejected {label}")
        else:
            raise SystemExit(f"accepted {label}")

    def change(label, plan, edit):
        record = json.loads(lines[plan])
        edit(record)
        candidate = lines.copy()
        candidate[plan] = json.dumps(record)
        rejected(label, candidate)

    change("missing rectangle", 0, lambda p: p["cells"].pop())
    change("overlapping rectangles", 0, lambda p: p["cells"][0].update(bounds=[[0, 2], [21, 21]]))
    change("merge across a hole", 1, lambda p: p["cells"][3].update(bounds=[[0, 7], [24, 24]]))
    change("stale cached coordinates", 1, lambda p: p["cells"][7].update(bounds=p["cells"][0]["bounds"]))
    change("oversized rectangle", 0, lambda p: p["cells"][0].update(bounds=[[0, 10**16], [21, 21]]))
    change("bad trace order", 0, lambda p: p["cells"].reverse())
    change("reported false cache hit", 21, lambda p: p["build"].update(hits=1))
    change("missed discard cost", 6, lambda p: p["discarded"].update(scans=0))
    change("wrong fallback", 6, lambda p: p.update(actual="P"))
    change("hidden rule bit lost", 16, lambda p: p["cells"][1].update(mask=13))
    change("incorrect stop line", 16, lambda p: p["runs"][11]["visits"][2][1].update(result=[2, False]))
    change("wrong decision", 0, lambda p: p["runs"][13]["visits"][3][1].update(result=[3, False]))
    change("undercharge", 1, lambda p: p["runs"][12].update(spent=11))
    change("early gain", 0, lambda p: p["runs"][12].update(first_added=[3, 12]))
    change("false loss", 6, lambda p: p["runs"][13].update(first_lost=[2, 9]))
    change("copied partial outcome", 8, lambda p: p["runs"][65]["visits"][11][1].update(result=[4, False]))
    change("unknown count", 1, lambda p: p["runs"][13].update(unknown=22))
    change("bool as integer", 0, lambda p: p["runs"][13]["visits"][3][1].update(result=[3, 1]))
    change("missing budget", 0, lambda p: p["runs"].pop())
    rejected("duplicate JSON field", ['{"sample":"fake",' + lines[0][1:]] + lines[1:])
    rejected("truncated suite", lines[:-1])
    rejected("extra trial", lines + [lines[0]])


if __name__ == "__main__":
    with Path(sys.argv[1]).open(encoding="utf-8") as stream:
        exercise(list(stream))
