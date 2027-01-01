"""Repeat a trusted, local M21.5 Linux run under GNU time, or review saved RSS data."""

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m215.run import R7, aggregate, paired

FIELDS = ("index", "name", "side", "grid", "warmup", "exit", "stdoutSHA256")


def read_peak(output, label):
    kib = int((output / "timings" / f"{label}.txt").read_text(encoding="ascii"))
    if kib <= 0:
        raise ValueError(f"Invalid peak for {label}")
    return kib * 1024


def record(output, label, command, cwd):
    path = output / "timings" / f"{label}.txt"
    process = subprocess.run(["/usr/bin/time", "--quiet", "-f", "%M", "-o", path, *command],
                             cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    return process, read_peak(output, label)


def sample(index, row, peak):
    return dict({field: row[field] for field in FIELDS}, row=index, rssBytes=peak)


def capture(root, output, rows):
    # Only repeat a fresh build in place. Never execute command strings from a log.
    if sys.platform != "linux":
        raise ValueError("GNU time capture requires Linux")
    commands = {}
    cases = paired.workloads(False)
    for index, row in rows:
        binary = root / row["side"] / "_build/native/release/build/cmd/main/main.exe"
        command = paired.experiment.command([str(binary)], cases[row["name"]], row["grid"])
        paired.expect(command, row["command"], "original local command")
        commands[index] = command
    output.mkdir()
    (output / "timings").mkdir()
    controls = []
    for i in range(16):
        process, peak = record(output, f"control-{i}", ["/usr/bin/true"], root)
        process.check_returncode()
        controls.append(peak)
    (output / "control.json").write_text(json.dumps(controls), encoding="ascii")
    trial = root / "trial"
    with (output / "samples.jsonl").open("x", encoding="ascii") as log:
        for index, row in rows:
            cwd = trial / "inputs" / row["name"]
            process, peak = record(output, index, commands[index], cwd)
            paired.expect(process.returncode, row["exit"], "exit")
            for key in ("stdout", "stderr"):
                if getattr(process, key) != (trial / "raw" / row[key + "SHA256"]).read_bytes():
                    raise ValueError(f"{key} mismatch at row {index}")
            print(json.dumps(sample(index, row, peak)), file=log, flush=True)


def check_binding(output, trial_digest, rss_digest):
    binding = output / "binding.json"
    if binding.exists():
        paired.expect(paired.decode(binding.read_bytes()),
                      dict(trialSHA256=trial_digest, rssSHA256=rss_digest), "RSS binding")
        return
    # The two original trials predate binding.json. Accept only their published pairs.
    trials = paired.decode(Path(__file__).with_name("results.json").read_bytes())["trials"]
    for key in ("linux1", "linux"):
        original = trials[key]
        if (trial_digest == original["samplesSHA256"]
                and rss_digest == original["nativeGnuTime"]["samplesSHA256"]):
            return
    raise ValueError("missing RSS binding or mismatched trial")


def review(output, rows, trial_digest, *, pinned=R7):
    raw = (output / "samples.jsonl").read_bytes()
    if pinned != R7 and not (output / "binding.json").exists():
        raise ValueError("missing RSS binding")
    check_binding(output, trial_digest, paired.digest(raw))
    controls = [read_peak(output, f"control-{i}") for i in range(16)]
    paired.expect(paired.decode((output / "control.json").read_bytes()), controls)
    groups = defaultdict(lambda: defaultdict(list))
    saved = raw.splitlines()
    for (index, row), line in zip(rows, saved, strict=True):
        peak = read_peak(output, index)
        paired.expect(paired.decode(line), sample(index, row, peak), f"row {index}")
        if not row["warmup"]:
            groups[row["name"], row["grid"]][row["side"]].append(peak)
    print("Control median bytes", median(controls))
    for short in (False, True):
        medians = []
        higher = 0
        for (name, _), sides in groups.items():
            if name.startswith("edge-") != short:
                continue
            a, b = sides["baseline"], sides["candidate"]
            paired.expect((len(a), len(b)), (pinned.rounds, pinned.rounds))
            ratios = [y / x for x, y in zip(a, b, strict=True)]
            medians.append(median(ratios))
            higher += sum(r > 1 for r in ratios)
        print("short" if short else "large", dict(ratio=median(medians), total=len(medians),
              higher=sum(m > 1 for m in medians), higherPairs=higher))


def main(*, pinned=R7, description=__doc__):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("action", choices=["measure", "review"])
    parser.add_argument("directory", type=Path, help=f"full {pinned.experiment} paired trial directory")
    parser.add_argument("rss", type=Path, help="separate directory for GNU time records")
    args = parser.parse_args()
    root, output = args.directory.resolve(), args.rss.resolve()
    result = paired.finish(root, True, pinned=pinned, aggregate=aggregate)
    meta = result["meta"]
    if meta["smoke"] or not meta["system"]["os"].startswith("Linux"):
        raise ValueError("need a formal Linux trial")
    data = (root / "trial/samples.jsonl").read_bytes()
    paired.expect(paired.digest(data), result["samplesSHA256"])
    samples = map(paired.decode, data.splitlines())
    rows = [(i, row) for i, row in enumerate(samples) if row["target"] == "native"]
    if args.action == "measure":
        capture(root, output, rows)
        with (output / "binding.json").open("x", encoding="ascii") as f:
            json.dump(dict(trialSHA256=result["samplesSHA256"],
                           rssSHA256=paired.sha(output / "samples.jsonl")), f)
    review(output, rows, result["samplesSHA256"], pinned=pinned)


if __name__ == "__main__":
    main()
