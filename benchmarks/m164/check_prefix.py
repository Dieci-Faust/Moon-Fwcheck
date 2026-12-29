"""Check that a staged Wasm CLI keeps the complete cells of the archived grid."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

if __package__:
    from . import run
else:
    import run


def read(case, binary, folder):
    result = subprocess.run(
        ["moonrun", str(binary), "--", "compare-range", "left", "right", "range.json", "--family", case.family],
        cwd=folder, capture_output=True, timeout=30,
    )
    row = run.counts(case, result)
    cells = json.loads(result.stdout)["cells"]
    return row, [(run.bounds(c["region"], case.family), c) for c in cells if not c["reason"]]


def contains(outer, box):
    return all(x <= a and b <= y for (a, b), (x, y) in zip(box, outer, strict=True))


def paths(cell):
    # A larger region may select an earlier representative. Both sides must
    # keep the steps, source locations, stop and verdict of the old packet.
    return [{k: v for k, v in cell[s].items() if k != "packet"} for s in ("left", "right")]


def check(folder, original, local):
    cases = list(run.cases())
    run.materialize(folder, cases)
    archives = [json.loads(p.read_text(encoding="utf-8"))["cases"] for p in (run.REFERENCE, run.LOCAL)]
    complete = changes = gains = 0
    for case in cases:
        before, after = [read(case, binary, folder / case.name) for binary in (original, local)]
        for (row, _), saved in zip((before, after), archives, strict=True):
            run.expect(row["outputSHA256"], saved[case.name]["outputSHA256"], case.name)
        for box, cell in before[1]:
            owners = [c for outer, c in after[1] if contains(outer, box)]
            run.expect(len(owners), 1, f"{case.name} {box}")
            run.expect(paths(owners[0]), paths(cell), f"{case.name} {box}")
            complete += 1
            changes += cell["left"]["outcome"]["verdict"] != cell["right"]["outcome"]["verdict"]
        gain = before[0]["unknownPackets"] - after[0]["unknownPackets"]
        gains += gain > 0
        print(case.name, "oldComplete", len(before[1]), "newComplete", len(after[1]), "gainedPackets", gain)
    print(f"PASS {complete} decided cells including {changes} differences retained, {gains} cases gained coverage")

    # With a duplicate at the end one more skip is charged for a miss.
    # Crossing 256 collected selectors must not discard the local prefix.
    case = next(c for c in cases if c.name == "v6-scale-128")
    dest = folder / case.name
    (dest / "left").write_bytes(case.left.replace(b"COMMIT", case.left.splitlines()[2] + b"\nCOMMIT"))
    data, _ = read(case, local, dest)
    run.expect(data["packets"]["both"], 82 * 512**3)
    print("PASS 257 selectors after duplicating one rule", data["packets"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("global_wasm", type=Path)
    parser.add_argument("local_wasm", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="fwcheck-prefix-") as tmp:
        check(Path(tmp), args.global_wasm.resolve(), args.local_wasm.resolve())
