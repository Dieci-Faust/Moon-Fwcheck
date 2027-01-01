"""Repeat a trusted M21.6 Linux run under GNU time, or review its Native RSS records."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from m215 import rss
from m216.focus import R8


if __name__ == "__main__":
    rss.main(pinned=R8, description=__doc__)
