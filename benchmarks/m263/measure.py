"""Paired M26.3 local comparisons. The caller supplies two release CLIs of one backend."""

import hashlib
import json
import sys
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "m164"))
from process_metrics import measure as measure_process
sys.path.pop(0)


ARGS = ["compare-range", "before.v4", "after.v4", "query.json", "--partition", "local"]
# Exact stdout including LF, decided and unknown packet counts. Only the
# four-axis candidate differs. Its 7 + 1 + 7 + 13 + 7 cells cost 192 steps.
EXPECTED = {
    "axes": ("ed63e743e06ab7caf6ffdde736b0b9efaa7336e9c2c533376590b8d9cf311ec4", 2066, 2030),
    "axes-candidate": ("41c3eb68a5f0fda2d4a5f93ed9e04f68149e007e1df2d48bbed26428f8197796", 4096, 0),
    "overlap": ("8e470b8eb0c7e30e102856dd2b5f5fd49a3ab7e85710640353e1cf5069bfa20b", 64, 0),
    "stress": ("40d88925ac3212f98b92ee414c6a115c7499124fd13ec5bff536a0060605a13e", 64, 0),
    "positive": ("00a2c6800e7614599c615c98610f9e91818b3749cf55a748b19b834e8131a49c", 4096, 0),
}
AXES = dict(src="192.0.2.0/29", dst="198.51.100.0/29", sport=[1000, 1007], dport=[2000, 2007],
            proto="tcp", maxTotalSteps=50000, maxRegions=256)
PORTS = dict(src="192.0.2.0/29", dst="198.51.100.20", sport=42000, dport=[80, 87],
             proto="tcp", inIface="eth1", maxTotalSteps=50000, maxRegions=256)


def inputs(name):
    tail = ""
    if name in ("axes", "positive"):
        # Issue #24 with an interior exclusion, and the original M16.5 positive control.
        src = "! -s 192.0.2.2/31" if name == "axes" else "-s 192.0.2.0/30"
        first = f"{src} -d 198.51.100.1 -p tcp --sport 1001 --dport 2001"
        second = "-s 192.0.2.6 -d 198.51.100.6 -p tcp --sport 1006 --dport 2006"
        query = AXES
    elif name == "overlap":
        # M26.2: the second rule still needs port 81 in the excluded band.
        first, second = "! -s 192.0.2.2/31 -p tcp --dport 81", "-p tcp --dport 81"
        query = PORTS
    elif name == "stress":
        # Two partial terminals cover the domain together. No trace reaches
        # the 8190 overlapping cut providers, keeping the report small.
        first, second = "! -s 192.0.2.2/31 -p tcp", "-s 192.0.2.2/31 -p tcp"
        query = PORTS
        tail = "".join(f"-A INPUT ! -s 192.0.2.{n} -p tcp --dport 81 -j ACCEPT\n"
                       for n in range(1, 7)) * 1365
    else:
        raise ValueError(name)
    policies = [
        f"*filter\n:INPUT DROP [0:0]\n-A INPUT {first} -j ACCEPT\n"
        f"-A INPUT {second} -j {action}\n{tail}COMMIT\n".encode()
        for action in ("ACCEPT", "DROP")
    ]
    return policies[0], policies[1], json.dumps(query).encode()


def check_report(name, version, result, digest):
    key = "axes-candidate" if (name, version) == ("axes", "candidate") else name
    expected, decided, unknown = EXPECTED[key]
    if result.returncode != (3 if unknown else 4) or result.stderr or digest != expected:
        raise ValueError(f"{name}/{version}: unexpected report, exit {result.returncode}, "
                         f"stderr={result.stderr[:120]!r}, stdout SHA-256 {digest}")
    report = json.loads(result.stdout)
    return dict(verdict=report["verdict"], firstDifference=report["firstDifference"],
                assigned=report["budget"]["regionsUsed"], steps=report["budget"]["stepsUsed"],
                decided=decided, unknown=unknown, outputBytes=len(result.stdout), outputSHA256=digest)


def sample(output, log, name, pair, version, command):
    proc, ns, peak = measure_process(command, output / name)
    stem = f"{name}/{pair:03}-{version}"
    (output / f"{stem}.stdout").write_bytes(proc.stdout)
    (output / f"{stem}.stderr").write_bytes(proc.stderr)
    digest = hashlib.sha256(proc.stdout).hexdigest()
    row = dict(case=name, pair=pair, warmup=pair == 0, version=version, stem=stem,
               exitCode=proc.returncode, outputBytes=len(proc.stdout), outputSHA256=digest,
               elapsedNs=ns, peakBytes=peak)
    print(json.dumps(row), file=log, flush=True)
    return row, check_report(name, version, proc, digest)


def benchmark(output: Path, baseline: list[str], candidate: list[str], rounds: int) -> dict:
    """Run one warm-up pair and rounds measured pairs per case. Keep raw streams even on mismatch."""
    if rounds < 1:
        raise ValueError("need at least one measured round")
    output.mkdir(parents=True)
    commands = dict(baseline=[*baseline, *ARGS], candidate=[*candidate, *ARGS])
    summary = dict(rounds=rounds, warmups=1, cases={})
    (output / "commands.json").write_text(json.dumps(commands, indent=2) + "\n", encoding="utf-8")
    with (output / "samples.jsonl").open("x", encoding="utf-8") as log:
        for index, name in enumerate(("axes", "overlap", "stress", "positive")):
            folder = output / name
            folder.mkdir()
            for file, data in zip(ARGS[1:4], inputs(name), strict=True):
                (folder / file).write_bytes(data)
            samples = {v: [] for v in commands}
            case = {}
            for pair in range(rounds + 1):
                # Alternate AB/BA, balancing the first program across cases too.
                order = list(commands)
                if (pair + index) % 2:
                    order.reverse()
                for version in order:
                    row, case[version] = sample(output, log, name, pair, version, commands[version])
                    if pair:
                        samples[version].append(row)
            for version, rows in samples.items():
                case[version].update(medianMs=median(r["elapsedNs"] for r in rows) / 1e6,
                                     medianPeakBytes=median(r["peakBytes"] for r in rows))
            case["ratio"] = {k: case["candidate"][k] / case["baseline"][k]
                             for k in ("medianMs", "medianPeakBytes")}
            summary["cases"][name] = case
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary
