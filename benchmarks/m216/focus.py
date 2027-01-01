"""M21.6: compare a production candidate against the accepted M21.5 sources."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m215 import run

R8 = run.paired.LocalBaseline(
    experiment="M21.6",
    sha256="cec85d5ab1afcd281018cae78eebf9512cb1261188ceaed25205107e2df99cf2",
    file_count=64,
    names=("dense-1000", "negated-1000", "shared-1000", "shared-10000",
           "shared-limited-10000", "negated-limited-10000", "edge-quoted",
           "edge-ipv6", "edge-ufw-limited", "edge-invalid-lexer"),
    warmups=1, rounds=8,
)


if __name__ == "__main__":
    run.main(pinned=R8, description=__doc__)
