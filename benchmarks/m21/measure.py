"""Serial M21.1 whole-process samples. Validation and file I/O stay outside the timer."""

import hashlib
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m164.process_metrics import measure
from m164.run import source_id


FILES = ("before.v4", "after.v4", "range.json")
ORDER = (("native", "global"), ("wasm", "local"), ("native", "local"), ("wasm", "global"))
TIMEOUT = 120


def digest(data):
    return hashlib.sha256(data).hexdigest()


def environment():
    version = subprocess.check_output(["moon", "version", "--all"], timeout=30).decode()
    # Do not include host-specific installation directories.
    tools = [line.split(")", 1)[0] + ")" for line in version.splitlines()[:3]]
    return dict(utc=datetime.now(timezone.utc).isoformat(), toolchain=tools,
                system=dict(os=platform.platform(), machine=platform.machine(), cpu=platform.processor(),
                            logicalCPUs=os.cpu_count(), python=platform.python_version()))


def prepare(root, cases):
    inputs = {}
    (root / "inputs").mkdir()
    (root / "raw").mkdir()
    for case in cases:
        files = case.files()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", case.name) or set(files) != set(FILES):
            raise ValueError(f"invalid benchmark input names: {case.name!r}")
        path = root / "inputs" / case.name
        path.mkdir()
        (root / "raw" / case.name).mkdir()
        for name in FILES:
            with (path / name).open("xb") as f:
                f.write(files[name])
        inputs[case.name] = {name: digest(files[name]) for name in FILES}
    return inputs


def capture(folder, partition, target, result, reference):
    identity = dict(exit=result.returncode)
    for stream, suffix in (("stdout", ".json"), ("stderr", ".stderr")):
        data = getattr(result, stream)
        identity[stream + "Bytes"] = len(data)
        identity[stream + "SHA256"] = digest(data)
        if reference is None:
            with (folder / (partition + "-" + target + suffix)).open("xb") as f:
                f.write(data)
    if reference is not None and identity != reference:
        raise ValueError(f"{folder.name}/{partition}: exit or output changed across backends or repetitions")
    if result.returncode not in (0, 2, 3, 4):
        raise ValueError(f"{folder.name}/{partition}: exit {result.returncode}, stderr={result.stderr[:300]!r}")
    return identity


def collect(root, cases, commands, warmups, rounds, *, source_fingerprint=None):
    """Run both release CLIs once per case and partition per pass, including warmups."""
    if source_fingerprint is None:
        source_fingerprint = source_id
    cases = list(cases)
    if not cases or warmups < 0 or rounds < 1 or set(commands) != {"native", "wasm"}:
        raise ValueError("need cases, both backends, nonnegative warmups and at least one round")
    if len(commands["native"]) != 1 or len(commands["wasm"]) != 3 or commands["wasm"][2] != "--":
        raise ValueError("expected native executable and moonrun WASM --")
    binaries = {"native": Path(commands["native"][0]).resolve(), "wasm": Path(commands["wasm"][1]).resolve()}
    prefixes = {"native": [str(binaries["native"])], "wasm": [commands["wasm"][0], str(binaries["wasm"]), "--"]}

    def executable_ids():
        return {name: digest(path.read_bytes()) for name, path in binaries.items()}

    inputs = prepare(root, cases)
    meta = dict(**environment(), sourceSHA256=source_fingerprint(), executables=executable_ids(), inputs=inputs,
                warmups=warmups, rounds=rounds, timeoutSeconds=TIMEOUT)
    rows = {(case.name, target, part): dict(name=case.name, target=target, partition=part,
                                          warmupSamples=[], samples=[])
            for case in cases for target, part in ORDER}
    references = {}
    shared = {}
    for i in range(warmups + rounds):
        # Rotate both case order and which backend/partition takes the first slot.
        start = i % len(cases)
        for j in range(len(cases)):
            index = (start + j) % len(cases)
            name = cases[index].name
            offset = (i + index) % len(ORDER)
            for slot, (target, part) in enumerate(ORDER[offset:] + ORDER[:offset]):
                cmd = [*prefixes[target], "compare-range", *FILES, "--partition", part]
                result, ns, peak = measure(cmd, root / "inputs" / name, timeout=TIMEOUT)
                if ns <= 0 or peak <= 0:
                    raise ValueError(f"{name}/{target}/{part}: invalid duration or peak")
                key = name, target, part
                reference = capture(root / "raw" / name, part, target, result, references.get(key))
                references[key] = reference
                # Windows Native ends diagnostics in CRLF, moonrun uses LF.
                # Preserve both streams. Only normalize diagnostic line ends across targets.
                pair = result.returncode, reference["stdoutSHA256"], result.stderr.replace(b"\r\n", b"\n")
                if shared.setdefault((name, part), pair) != pair:
                    raise ValueError(f"{name}/{part}: exit or output changed across backends")
                sample = dict(order=j * len(ORDER) + slot, ns=ns, peakBytes=peak)
                rows[name, target, part]["warmupSamples" if i < warmups else "samples"].append(sample)

    if source_fingerprint() != meta["sourceSHA256"] or executable_ids() != meta["executables"]:
        raise ValueError("CLI source or executable changed during measurement")
    for name, files in inputs.items():
        for filename, expected in files.items():
            if digest((root / "inputs" / name / filename).read_bytes()) != expected:
                raise ValueError(f"input changed during measurement: {name}/{filename}")
    for row in rows.values():
        samples = row["samples"]
        row.update(references[row["name"], row["target"], row["partition"]])
        row.update(medianNs=median(s["ns"] for s in samples),
                   medianPeakBytes=median(s["peakBytes"] for s in samples),
                   maxPeakBytes=max(s["peakBytes"] for s in samples))
    return dict(meta=meta, runs=list(rows.values()))
