"""Run the existing range regression suite on four freshly built uninstrumented CLIs."""

import argparse
import tempfile
from pathlib import Path

if __package__:
    from . import builds
else:
    import builds
import check_m12 as check


def crosscheck(root):
    info, commands = builds.verify(root)
    if info["builds"]["plain-original"]["source"] != builds.measure.source_id():
        raise ValueError("rebuild the release pair for the current checkout")
    pair = [commands["plain", v, t] for v in builds.VARIANTS for t in builds.baseline.TARGETS]
    check.check_reports(pair)
    check.check_interfaces(pair)
    check.check_ctstate(pair)
    with tempfile.TemporaryDirectory(dir=root) as folder:
        for test in (check.check_entries, check.check_user_chains, check.check_subnets, check.check_exclusions,
                     check.check_protocols, check.check_ipv6, check.check_inserted_ports, check.check_full_domain,
                     check.check_long_replay, check.check_default_budget, check.check_errors, check.check_messages,
                     check.check_report_limit, check.check_output):
            test(pair, Path(folder))
    print("PASS range regression suite on original and reuse Native/Wasm")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="new release trees created locally by builds.py")
    crosscheck(parser.parse_args().root.resolve())
