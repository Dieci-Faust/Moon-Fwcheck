"""Check moon info output against Git, accounting for the RC3 banner change."""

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


def main():
    # Keep the release interface comparison byte-for-byte in CI, before
    # generation. Here only the two known SDK banners are interchangeable.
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
