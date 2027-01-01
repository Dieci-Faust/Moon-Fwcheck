"""Compare M10 evidence in isolated copies of the pinned probe tree."""

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import NamedTuple


# c4e0812 binds both JSONL digests. Never infer the exception from absent reads.
WSL_ENV = "4ff7acecb00f10ccddd217ae9bd29816c68ee7a3d65e6d0f0a67b528ac1fb610"
FLAGS = {"ok", "netnsDiffers", "preRulesClean", "preRoutesLoopbackOnly",
         "routeIsLo", "ruleMapOk", "calibrationOk"}


class Decision(NamedTuple):
    verdict: str
    stop: int
    hits: tuple[int, ...]


@dataclass(frozen=True)
class Batch:
    historical: bool
    kernel: str
    python: str
    rounds: tuple[dict[str, Decision], dict[str, Decision]]
    digests: tuple[str, str]


def _object(pairs):
    # The pinned verifier uses Python equality, where False == 0 and True == 1.
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate M10 key: {key}")
        if (key in FLAGS) != isinstance(value, bool):
            raise ValueError(f"unexpected M10 boolean type: {key}")
        obj[key] = value
    return obj


def _non_integer(value):
    raise ValueError(f"non-integer M10 number: {value}")


def _load(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_object,
                      parse_float=_non_integer, parse_constant=_non_integer)


def _sha(data):
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def _check_sizes(record):
    # verify_probe.py checks packet deltas. A hit in INPUT or a user chain
    # must also account for exactly the packet admitted by the OUTPUT guard.
    after = "\n".join(s.strip() for s in record["after"].splitlines()
                      if not s.strip().startswith("#"))
    output = re.findall(r"^\[(\d+):(\d+)\] -A OUTPUT ", after, re.M)
    if len(output) != 2 or int(output[0][1]) == 0:
        raise ValueError(f"{record['id']}: missing OUTPUT packet size")
    size = int(output[0][1])
    header = 20 if record["af"] == 4 else 40
    transport = size - header
    # The frozen sender writes nine UDP payload bytes or connects with a TCP SYN.
    packet = record if record["kind"] == "calibration" else record["packet"]
    if packet["proto"] == "udp":
        valid = transport == 8 + 9
    else:
        valid = 20 <= transport <= 60 and transport % 4 == 0
    if not valid:
        raise ValueError(f"{record['id']}: impossible OUTPUT byte counter")
    for packets, length in re.findall(r"\[(\d+):(\d+)\](?! -A OUTPUT )", after):
        if int(length) != int(packets) * size:
            raise ValueError(f"{record['id']}: inconsistent byte counter")
    drops, length = map(int, output[1])
    # In the isolated probe the only expected reply is a TCP reset or an
    # ICMP port-unreachable quoting the IP header and at least the UDP header.
    # A missing reply alone says nothing about the INPUT verdict.
    if drops == 0:
        valid = length == 0
    elif packet["proto"] == "udp":
        quoted = length - header - 8
        valid = header + 8 <= quoted <= size
    else:
        reset = length - header
        valid = 20 <= reset <= 60 and reset % 4 == 0
    if drops > 1 or not valid:
        raise ValueError(f"{record['id']}: inconsistent OUTPUT drop counter")


def _round(data, ids):
    # The pinned check compares calibration and query order separately. Also
    # enforce the wire order: eight controls first, then the 240 pilot cases.
    lines = data.splitlines()
    if len(lines) != len(ids):
        raise ValueError("expected 248 M10 rows")
    results = {}
    for line, expected in zip(lines, ids, strict=True):
        row = _load(line)
        if (row["kind"], row["id"]) != expected:
            raise ValueError(f"M10 record out of order, expected {expected}")
        if (any(type(n) is not int for n in row["matchedLines"])
                or any(type(n) is not int for hit in row["terminalHits"] for n in (hit[0], hit[3]))):
            raise ValueError(f"{row['id']}: invalid hit coordinates")
        _check_sizes(row)
        results[row["id"]] = Decision(row["verdict"], row["stopLine"], tuple(row["matchedLines"]))
    return results


def _same(reference, actual, label):
    if list(reference) != list(actual):
        raise ValueError(f"{label}: M10 ID order differs")
    for rid, expected in reference.items():
        if actual[rid] != expected:
            raise ValueError(f"{label}: {rid} expected {expected}, got {actual[rid]}")


def verify(probe: Path, *, historical: bool = False, log: bytes | None = None) -> Batch:
    """Caller supplies a fresh directory containing only verified Git sources and data."""
    try:
        return _verify(probe, historical, log)
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError) as exc:
        raise ValueError("malformed M10 evidence") from exc


def _verify(probe, historical, log):
    raw = (probe / "environment.json").read_bytes()
    if (_sha(raw) == WSL_ENV) != historical:
        raise ValueError("M10 historical WSL2 digest and evidence mode disagree")
    env = _load(raw)
    kernel = env["linux"]["kernel"]
    if not isinstance(kernel, str) or ("wsl" in kernel.lower()) != historical:
        raise ValueError("M10 kernel and evidence mode disagree")
    if not isinstance(env["rounds"], list) or len(env["rounds"]) != 2:
        raise ValueError("expected two M10 rounds")
    pilot = _load((probe.parent / "pilot.json").read_bytes())
    ids = [("calibration", f"calibration-{i:02d}") for i in range(1, 9)]
    ids.extend(("query", f"{row['family']}-v{row['af']}-{i:02d}")
               for row in pilot for i in range(len(row["cases"])))
    if len(ids) != 248 or len(set(ids)) != 248:
        raise ValueError("unexpected M10 pilot")
    rounds = []
    for i in (1, 2):
        data = (probe / f"round{i}.jsonl").read_bytes()
        if _sha(data) != env["rounds"][i - 1]["sha256LF"]:
            raise ValueError(f"M10 round{i} digest mismatch")
        rounds.append(_round(data, ids))

    # Recompute every claim from the tables, validate the read statuses for new
    # records, then run the pinned verifier's own mutation tests in isolation.
    check = subprocess.run([sys.executable, "-IBS", "verify_probe.py"], cwd=probe,
                           capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    if check.returncode:
        raise ValueError("M10 verification failed: " + check.stderr.strip()[-500:])
    if log is not None:
        # evidence.unpack checks the job header. Both pinned releases use the
        # same probe and log every 40 queries before printing the manifest.
        progress = []
        for i in (1, 2):
            progress.append(f"round {i}: calibrations\n")
            progress.extend(f"round {i}: {n}/240\n" for n in range(40, 241, 40))
            progress.append(f"round {i}: wrote round{i}.jsonl\n")
        expected = "".join(progress).encode() + raw + check.stdout.encode()
        if log.partition(b"\n")[2] != expected:
            raise ValueError("M10 progress, environment or verifier output differs from run.log")
    _same(rounds[0], rounds[1], "round2")
    print(check.stdout, end="")
    return Batch(historical, kernel, env["python"], (rounds[0], rounds[1]),
                 tuple(item["sha256LF"] for item in env["rounds"]))


def compare(first: Batch, second: Batch, wsl: Batch):
    """The calling archive verifier binds the two native batches to their run IDs."""
    batches = [first, second, wsl]
    if [b.historical for b in batches] != [False, False, True]:
        raise ValueError("expected two native M10 batches and one archived WSL2 batch")
    if len({digest for b in batches for digest in b.digests}) != 6:
        raise ValueError("reused M10 round")
    reference = wsl.rounds[0]
    for label, batch in zip(("native1", "native2", "WSL2"), batches, strict=True):
        for index, results in enumerate(batch.rounds, 1):
            _same(reference, results, f"{label}/round{index}")
    controls, queries = Counter(), Counter()
    for rid, result in reference.items():
        counts = controls if rid.startswith("calibration-") else queries
        counts[result.verdict] += 1
    ordered = [[rid, *result] for rid, result in reference.items()]
    digest = _sha(json.dumps(ordered, separators=(",", ":")).encode())
    print("PASS M10: verdict, stop line and matched lines agree by ID across 4 native "
          f"+ 2 WSL2 rounds. Same {sum(queries.values())} queries ({queries['ACCEPT']} ACCEPT, "
          f"{queries['DROP']} DROP) and {sum(controls.values())} controls "
          f"({controls['ACCEPT']} ACCEPT, {controls['DROP']} DROP) per round. "
          f"WSL2 save exit codes unknown (digest exception). Ordered decisions SHA-256 {digest}")
