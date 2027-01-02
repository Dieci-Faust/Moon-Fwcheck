"""Rotate three full compare-range CLIs of one backend, keeping every invocation."""

import hashlib
import json
import sys
from itertools import permutations
from pathlib import Path
from statistics import median

from m164.process_metrics import measure as measure_process
from m263 import measure

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import check_m12 as m12
sys.path.pop(0)


VERSIONS = ("baseline", "fragment", "adaptive")
ORDERS = tuple(permutations(VERSIONS))
SPARSE = ("stress-sparse", "groups-16", "groups-17", "groups-33")
CASES = ("axes", "overlap", "stress", "positive", *SPARSE)


def inputs(name):
    if name not in SPARSE:
        return measure.inputs(name)
    before, after, query = measure.inputs("stress")
    tail = b"-A INPUT -s 192.0.2.6 -p tcp --dport 83 -j DROP\nCOMMIT\n"
    if name == "groups-33":
        # The same 8,190 unreachable rules now cycle through 30 keys.
        # Average position 17.5, including the two leading terminals.
        # All five port selectors retain only the transitions at 81/82.
        cycle = b"".join(
            f"-A INPUT ! -s 192.0.2.{n} -p tcp --dport {p} -j ACCEPT\n".encode()
            for p in ("80", "81", "82:87", "80:81", "81:87") for n in range(1, 7))
        return tuple(b"\n".join(p.split(b"\n", 4)[:4]) + b"\n" + cycle * 273 + tail
                     for p in (before, after)) + (query,)
    if name != "stress-sparse":
        # Replace exactly eight unreachable rules. The last two share a
        # source in one case and differ by one address in the other.
        # Ports 80 and 82:87 introduce only existing transitions at 81/82.
        extra = [(n, "80") for n in range(1, 7)]
        extra.extend([(1, "82:87"), (1 if name == "groups-16" else 2, "82:87")])
        tail = b"".join(f"-A INPUT ! -s 192.0.2.{n} -p tcp --dport {p} -j ACCEPT\n".encode()
                        for n, p in extra) + tail
        return tuple(p.rsplit(b"-A INPUT ", 8)[0] + tail for p in (before, after)) + (query,)
    return before.replace(b"COMMIT\n", tail), after.replace(b"COMMIT\n", tail), query


def _trace(cell, index, side, packet):
    # Only .2 and .3 skip the first ACCEPT and reach the changed second rule.
    second = packet["sourceIp"] in ("192.0.2.2", "192.0.2.3")
    verdict = "DROP" if second and side == "right" else "ACCEPT"
    steps = [m12.step("INPUT", 3, "accept", hit=not second)]
    if second:
        steps.append(m12.step("INPUT", 4, verdict.lower()))
    outcome = dict(kind="ruleVerdict", message=verdict, verdict=verdict)
    return m12.expect_path(cell, index, side, packet, steps, "INPUT", 4 if second else 3, outcome)


def _check(name, version, proc, digest):
    if name not in SPARSE:
        role = "candidate" if version == "fragment" else version
        return measure.check_report(name, role, proc, digest)

    raw = proc.stdout
    if (proc.returncode != 4 or proc.stderr or len(raw) > m12.REPORT_LIMIT
            or not raw.startswith(b"{") or not raw.endswith(b"}\n") or b"\r" in raw or b"\n" in raw[:-1]):
        raise ValueError(f"{name}/{version}: invalid CLI result")
    report = json.loads(raw.decode(), object_pairs_hook=m12.unique_object, parse_constant=m12.invalid_constant)
    first = m12.check_evidence(report, measure.PORTS, 4, uris=tuple(measure.ARGS[1:3]), trace_check=_trace)
    # The fragment sweep spends 32,768 starts and 16,382 rechecks.
    # The next ~13,650 leave too little for .3, so .3 onward uses global cuts.
    baseline = version == "baseline"
    starts = [(f"192.0.2.{i}", port, None) for i in range(8)
              for port in ((80, 81, 82, 83, 84) if baseline or i >= 3 else (80, 81, 82))]
    m12.expect([(c["region"]["src"][0], c["region"]["dport"][0], c["reason"])
                for c in report["cells"]], starts, "sparse grid")
    budget = report["budget"]
    m12.expect((budget["regionsUsed"], budget["stepsUsed"], first),
               (40, 100, 10) if baseline else (34, 84, 6))
    return dict(verdict=report["verdict"], firstDifference=first, assigned=budget["regionsUsed"],
                steps=budget["stepsUsed"], decided=64, unknown=0, outputBytes=len(raw), outputSHA256=digest)


def benchmark(output: Path, commands: dict[str, list[str]], rounds: int) -> dict:
    """Warm each version once per case, then cycle through all six orders."""
    if rounds < 0 or rounds % len(ORDERS) or set(commands) != set(VERSIONS):
        raise ValueError("need complete cycles of six rounds and baseline, fragment, adaptive commands")
    output.mkdir(parents=True)
    commands = {v: [*commands[v], *measure.ARGS] for v in VERSIONS}
    (output / "commands.json").write_text(json.dumps(commands, indent=2) + "\n", encoding="utf-8")
    summary = dict(rounds=rounds, warmups=1, cases={})
    with (output / "samples.jsonl").open("x", encoding="utf-8") as log:
        for name in CASES:
            folder = output / name
            folder.mkdir()
            for file, data in zip(measure.ARGS[1:4], inputs(name), strict=True):
                (folder / file).write_bytes(data)
            references, case = {}, {}
            samples = {v: [] for v in VERSIONS}
            for n in range(rounds + 1):
                order = ORDERS[(n - 1) % len(ORDERS)] if n else VERSIONS
                for version in order:
                    proc, ns, peak = measure_process(commands[version], folder)
                    stem = f"{name}/{n:03}-{version}"
                    (output / f"{stem}.stdout").write_bytes(proc.stdout)
                    (output / f"{stem}.stderr").write_bytes(proc.stderr)
                    digest = hashlib.sha256(proc.stdout).hexdigest()
                    row = dict(case=name, round=n, warmup=n == 0, version=version, stem=stem,
                               exitCode=proc.returncode, outputBytes=len(proc.stdout), outputSHA256=digest,
                               elapsedNs=ns, peakBytes=peak)
                    print(json.dumps(row), file=log, flush=True)
                    # Validate both references once. Even when adaptive runs first,
                    # every repeat must match the verified bytes, exit code and stderr.
                    ref = "fragment" if version == "adaptive" else version
                    result = proc.returncode, proc.stdout, proc.stderr
                    if ref not in references:
                        case[ref] = _check(name, ref, proc, digest)
                        references[ref] = result
                    elif result != references[ref]:
                        raise ValueError(f"{stem}: differs from {ref} warm-up")
                    if n:
                        samples[version].append(row)
            case["adaptive"] = case["fragment"].copy()
            for version, rows in samples.items():
                if not rows:  # One consistency pass, no timing comparison.
                    continue
                case[version].update(medianMs=median(r["elapsedNs"] for r in rows) / 1e6,
                                     medianPeakBytes=median(r["peakBytes"] for r in rows))
            summary["cases"][name] = case
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary
