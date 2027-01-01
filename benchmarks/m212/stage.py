"""Copy just the CLI sources. Add coarse, nested intervals only in the second tree."""

import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
from m164.run import fingerprint

R6_COMMIT = "506d98343c54f8d5d1aa404cac4bbb635700e73e"
R6_SOURCE = "905fd4c87ca8b8f0a153cc773dd116d4fb63a1216dc02244cae47bc98f2af1dd"

PHASES = ("query", "preflight", "parse", "relex", "partition", "trace", "admitted",
          "freeze", "render", "snapshot", "recorded", "write")
FLAGS = ("globalProjection", "globalEmptyOrLarge", "innerAxes")


def sources(folder):
    files = [folder / "moon.mod"]
    for path in (folder, folder / "cmd/main", *(folder / "internal").iterdir()):
        if (path / "moon.pkg").is_file():
            files.append(path / "moon.pkg")
            files.extend(p for p in path.glob("*.mbt") if not p.name.endswith(("_test.mbt", "_wbtest.mbt")))
    return {p.relative_to(folder).as_posix(): p.read_bytes().replace(b"\r\n", b"\n") for p in files}


def git_sources(commit, expected):
    """Read a pinned CLI tree from local Git objects, independent of the working tree."""
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("expected a full commit SHA")
    paths = [":(glob)" + folder + pattern for folder in ("", "cmd/main/", "internal/*/")
             for pattern in ("moon.pkg", "*.mbt")]
    paths += [":(exclude,glob)**/*_test.mbt", ":(exclude,glob)**/*_wbtest.mbt"]
    try:
        raw = subprocess.check_output(
            ["git", "--no-replace-objects", "-c", "core.autocrlf=false", "archive", "--format=tar",
             commit, "--", "moon.mod", *paths], cwd=ROOT, env=dict(os.environ, GIT_NO_LAZY_FETCH="1"),
            stderr=subprocess.PIPE)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"cannot read {commit} locally. Use a full Git checkout (fetch-depth: 0). "
                         "For a shallow clone, run git fetch --unshallow before retrying.") from exc
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        if archive.pax_headers.get("comment") != commit:
            raise ValueError(f"unexpected Git archive for {commit}")
        for item in archive:
            if item.isdir():
                continue
            if not item.isfile() or item.name in files:
                raise ValueError(f"unexpected archive entry: {item.name}")
            files[item.name] = archive.extractfile(item).read().replace(b"\r\n", b"\n")
    actual = fingerprint(files)
    if actual != expected:
        raise ValueError(f"wrong CLI sources at {commit}: {len(files)} files, {actual} != {expected}")
    return files


def r6_sources():
    """M21.2 and M21.3 both need the historical double scan."""
    return git_sources(R6_COMMIT, R6_SOURCE)


def instrument(original):
    files = {name: data.decode() for name, data in original.items()}

    def replace(name, anchor, new):
        if files[name].count(anchor) != 1:
            raise ValueError(f"expected exactly one {anchor!r} in {name}")
        files[name] = files[name].replace(anchor, new)

    verify = "internal/verify/"
    cli = "cmd/main/main.mbt"
    comparison = verify + "comparison.mbt"
    adapter = verify + "iptables_adapter.mbt"
    regions = verify + "comparison_regions.mbt"
    local = verify + "comparison_local.mbt"
    replace(verify + "moon.pkg", '  "moonbitlang/core/bench",\n', "")
    for name in (verify + "moon.pkg", "cmd/main/moon.pkg"):
        anchor = '  "moonbitlang/core/encoding/utf8",'
        replace(name, anchor, anchor + '\n  "moonbitlang/core/bench",')

    # Anchors are checked before writing. Time successful reports, including
    # incomplete comparisons. Missing endpoints are an error in the reader.
    def span(file, phase, start, end, indent="  "):
        label = "start_" + phase
        prefix = "@verify." if file == cli else ""
        begin = f"let {label} = @bench.monotonic_clock_start()"
        finish = f"{prefix}record_cost({PHASES.index(phase)}, {label})"
        replace(file, start, begin + "\n" + indent + start)
        replace(file, end, end + "\n" + indent + finish)

    span(cli, "query", "let query = @verify.parse_comparison_query(input, ipv6~) catch {",
         "@verify.Invalid(message) => raise Invalid(message)\n      }", "      ")
    span(comparison, "preflight", "let preparation = self.preflight(", "self.preflight(left, right, left_uri~, right_uri~)")
    span(adapter, "parse", "let parsed = if self.ipv6 {", "@lib.parse_iptables_v4(text)\n  }")
    span(adapter, "relex", "let lex = @lib.lex_iptables(text)", "let lex = @lib.lex_iptables(text)")
    span(regions, "partition", "self.validate()\n  let r = self.region", "let (cells, rest) = partition(r, cuts, self.max_regions)")
    span(regions, "trace", "let mut remaining = self.max_total_steps", "evidence: RegionLimit,\n    })\n  }")
    span(comparison, "admitted", "let (verdict, steps_used) = summarize_comparison(",
         "Ready(pair) => Some(pair)\n      _ => None\n    },\n  )")
    replace(comparison, "  Ok({\n    left_uri,", "  let frozen : ComparisonReport = {\n    left_uri,")
    replace(comparison, "original_traces: cells.map(ComparisonCell::snapshot),\n  })",
            "original_traces: cells.map(ComparisonCell::snapshot),\n  }\n  Ok(frozen)")
    span(comparison, "freeze", "let cells = ReadOnlyArray::from_array(cells)",
         "original_traces: cells.map(ComparisonCell::snapshot),\n  }")
    span(cli, "render", "let text = @verify.render_comparison(",
         "max_bytes=max_output_bytes - 1,\n      compact~,\n    )", "    ")
    span(verify + "comparison_report.mbt", "snapshot", "report.check_snapshot()", "report.check_snapshot()")
    span(verify + "comparison_snapshot.mbt", "recorded", "let (verdict, spent) = fold_comparison(",
         "Recorded(self),\n    self.max_total_steps,\n  )")
    span(cli, "write", "write_output(stdout.text, text)", "write_output(stdout.text, text)")
    replace(cli, "  code\n}\n\n///|\nasync fn write_output",
            "  eprintln(@verify.probe_report())\n  code\n}\n\n///|\nasync fn write_output")

    for i, marker in enumerate(("        partition(r, cuts, limit)", "    return partition(r, cuts, limit)",
                                "    global = Some(axes)")):
        indent = marker[:len(marker) - len(marker.lstrip())]
        replace(local, marker, f"{indent}flags[{i}] += 1\n" + marker)
    files[verify + "probes.mbt"] = PROBES.replace("PHASE_COUNT", str(len(PHASES))).replace("FLAG_COUNT", str(len(FLAGS)))
    return {name: text.encode() for name, text in files.items()}


# Calibration follows write_output, outside all measured intervals. Time the
# whole loop as an estimate of clock-pair + accumulator cost, not a correction.
PROBES = """
///|
let durations : Array[Double] = Array::make(PHASE_COUNT + 1, 0.0)

///|
let calls : Array[Int] = Array::make(PHASE_COUNT + 1, 0)

///|
let flags : Array[Int] = Array::make(FLAG_COUNT, 0)

///|
pub fn record_cost(i : Int, t : @bench.Timestamp) -> Unit {
  durations[i] += @bench.monotonic_clock_end(t)
  calls[i] += 1
}

///|
pub fn probe_report() -> String {
  let start = @bench.monotonic_clock_start()
  for _ in 0..<512 {
    record_cost(PHASE_COUNT, @bench.monotonic_clock_start())
  }
  let calibration = @bench.monotonic_clock_end(start)
  @json.to_json((durations, calls, flags, calibration)).stringify()
}
"""


def build(folder, files):
    folder.mkdir(parents=True)
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data)
    commands = {}
    for target in ("native", "wasm"):
        result = subprocess.check_output(["moon", "build", "cmd/main", "--target", target,
                                          "--release", "--output-json"], cwd=folder, encoding="utf-8")
        artifacts = [json.loads(line) for line in result.splitlines() if line.startswith("{")]
        path, = [a["path"] for a in artifacts if a.get("$message_type") == "artifact"
                 and a["package"].endswith("/cmd/main")]
        binary = (folder / path).resolve()
        if not binary.is_relative_to(folder.resolve()):
            raise ValueError(f"artifact outside isolated copy: {binary}")
        commands[target] = [str(binary)] if target == "native" else ["moonrun", str(binary), "--"]
    if fingerprint(sources(folder)) != fingerprint(files):
        raise ValueError("staged sources changed during build")
    return commands
