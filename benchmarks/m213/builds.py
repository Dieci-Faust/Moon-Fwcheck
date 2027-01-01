"""Create all M21.3 release builds under a new directory, leaving the checkout alone."""

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from m212 import stage
from m21 import measure, run as baseline
from check_m8b_ranges import expect
from check_range_demo import decode

VARIANTS = ("original", "reuse")
MODES = ("plain", "timed")
ADAPTER = "internal/verify/iptables_adapter.mbt"
PARSE = """  let parsed = if self.ipv6 {
    @lib.parse_iptables_v6(text)
  } else {
    @lib.parse_iptables_v4(text)
  }"""
RELEX = """  // The parser includes lexer diagnostics. Use the same decoded text for
  // token evidence since the public AST omits TableBuilder.explicit.
  let lex = @lib.lex_iptables(text)
"""


def change(files, path, anchor, replacement):
    if files[path].count(anchor.encode()) != 1:
        raise ValueError(f"expected exactly one {anchor!r} in {path}")
    files[path] = files[path].replace(anchor.encode(), replacement.encode())


def transform(original, mode, variant):
    """A temporary root-package bridge returns the lexer output paired with its own AST."""
    if mode not in MODES or variant not in VARIANTS:
        raise ValueError("unknown build")
    timed = mode == "timed"
    files = stage.instrument(original) if timed else original.copy()
    if variant == "reuse":
        signature = "fn parse_iptables_internal(input : String, is_ipv6 : Bool) -> ParseResult {"
        change(files, "parser.mbt", signature, signature + """
  m213_parse_once(input, is_ipv6).0
}

///|
// Generated only in the M21.3 candidate. Never accept externally supplied tokens.
pub fn m213_parse_once(input : String, is_ipv6 : Bool) -> (ParseResult, LexResult) {""")
        result = "{ policy: { is_ipv6, tables, }, diagnostics, }"
        change(files, "parser.mbt", result, f"let parsed : ParseResult = {result}\n  (parsed, lex)")
        change(files, ADAPTER, PARSE, "  let (parsed, lex) = @lib.m213_parse_once(text, self.ipv6)")
        remove = RELEX
        if timed:
            remove = remove.replace("  let lex =", "  let start_relex = @bench.monotonic_clock_start()\n  let lex =")
            remove += f"  record_cost({stage.PHASES.index('relex')}, start_relex)\n"
        change(files, ADAPTER, remove, "")
    if timed:
        # Verify actual entry counts, including the two scans inside the parsers.
        signature = "pub fn lex_iptables(input : String) -> LexResult {"
        change(files, "lexer.mbt", signature, signature + "\n  m213_scans[0] += 1")
        files["lexer.mbt"] += b"""
///|
let m213_scans : Array[Int] = [0]

///|
pub fn m213_scan_count() -> Int {
  m213_scans[0]
}
"""
        change(files, "internal/verify/probes.mbt", "flags, calibration)",
               "flags, calibration, @lib.m213_scan_count())")
    return files


def build(root):
    source = stage.r6_sources()
    print(f"M21.3 historical CLI: {stage.R6_COMMIT} ({stage.R6_SOURCE})", flush=True)
    root.mkdir(parents=True)
    info = dict(environment=measure.environment(), builds={})
    for mode in MODES:
        for variant in VARIANTS:
            key = f"{mode}-{variant}"
            files = transform(source, mode, variant)
            print(f"Building {key}", flush=True)
            commands = stage.build(root / key, files)
            paths = {t: Path(cmd[0 if t == "native" else 1]) for t, cmd in commands.items()}
            info["builds"][key] = dict(source=stage.fingerprint(files),
                                       binaries={t: p.relative_to(root).as_posix() for t, p in paths.items()},
                                       hashes={t: measure.digest(p.read_bytes()) for t, p in paths.items()})
    expect(stage.fingerprint(source), stage.R6_SOURCE, "source during build")
    baseline.write(root / "builds.json", info)
    verify(root)


def verify(root):
    info = decode((root / "builds.json").read_bytes())
    original = stage.sources(root / "plain-original")
    expect(stage.fingerprint(original), stage.R6_SOURCE, "historical M21.3 CLI")
    commands = {}
    for mode in MODES:
        for variant in VARIANTS:
            key = f"{mode}-{variant}"
            expected = transform(original, mode, variant)
            item = info["builds"][key]
            expect(item["source"], stage.fingerprint(expected), key)
            expect(item["source"], stage.fingerprint(stage.sources(root / key)), key)
            expect(set(item["binaries"]), set(baseline.TARGETS))
            expect(set(item["hashes"]), set(baseline.TARGETS))
            for target, name in item["binaries"].items():
                binary = (root / name).resolve()
                if not binary.is_relative_to(root / key / "_build" / target / "release"):
                    raise ValueError(f"unexpected release path {name}")
                expect(item["hashes"][target], measure.digest(binary.read_bytes()), name)
                commands[mode, variant, target] = ([str(binary)] if target == "native"
                                                    else ["moonrun", str(binary), "--"])
    return info, commands


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for all four isolated trees")
    build(parser.parse_args().output.resolve())
