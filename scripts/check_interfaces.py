"""Check moon info output against Git, accounting for the RC3 banner change."""

import argparse
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BANNERS = (
    b"// Generated using `moon info`, DON'T EDIT IT",
    b"// Generated file, DON'T EDIT IT",
)


def interface_body(data):
    header, newline, body = data.replace(b"\r\n", b"\n").partition(b"\n")
    if header not in BANNERS or not newline or not body.startswith(b'package "'):
        raise ValueError(f"Unknown moon info header: {header!r}")
    return body


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def check_root(baseline):
    """Pin every declaration to v0.1.0 plus the reviewed M19 and M21.5 deltas."""
    original = interface_body(git("show", f"{baseline}:pkg.generated.mbti"))
    expected = original
    for anchor, replacement in [
        (b"pub fn lex_iptables(", b"pub fn is_ctstate(String) -> Bool\n\npub fn lex_iptables("),
        (b"pub fn parse_iptables_v6(String) -> ParseResult\n\n",
         b"pub fn parse_iptables_v6(String) -> ParseResult\n\n"
         b"pub fn parse_iptables_with_markers(String, ipv6~ : Bool) -> (ParseResult, Array[Token])\n\n"),
        (b"}\npub fn Packet::new(", b"  ctstate : String?\n}\npub fn Packet::new("),
        (b"out_iface? : String) -> Self?", b"out_iface? : String, ctstate? : String) -> Self?"),
        (b"pub fn Rule::is_exact_match_space(",
         b"pub fn Rule::ctstate_selector(Self) -> StateMatchClause?\npub fn Rule::is_exact_match_space("),
        (b"  states : Array[String]\n  negated : Bool\n}",
         b"  states : Array[String]\n  negated : Bool\n  // private fields\n}"),
    ]:
        if expected.count(anchor) != 1:
            raise SystemExit(f"Expected one root interface declaration containing {anchor!r}")
        expected = expected.replace(anchor, replacement)
    if interface_body((ROOT / "pkg.generated.mbti").read_bytes()) != expected:
        raise SystemExit("Unexpected root API change beyond the recorded M19 and M21.5 declarations")
    print(f"PASS root interface matches {baseline} plus M19 and M21.5")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root-baseline", help="compare the root API with this release plus M19 and M21.5")
    args = parser.parse_args()
    if args.root_baseline:
        check_root(args.root_baseline)
        return
    # Compare all regenerated packages with the committed interfaces.
    files = git("ls-files", "-co", "--exclude-standard", "-z", "--", "*.mbti")
    paths = [p.decode() for p in files.split(b"\0") if p]
    if "pkg.generated.mbti" not in paths:
        raise SystemExit("Missing root interface")
    for path in paths:
        before = git("show", f"HEAD:{path}")
        after = (ROOT / path).read_bytes()
        if interface_body(before) != interface_body(after):
            raise SystemExit(f"Regenerate and review changed interface: {path}")
    print(f"PASS {len(paths)} generated interfaces")


if __name__ == "__main__":
    main()
