"""Check budgets and diagnostics against the reviewed commit and explain changes since v0.1.0."""

import argparse
import itertools
import json
import random
import shutil
import subprocess
import tempfile
from pathlib import Path

from check_equivalence import BASELINES
from preflight import HERE, OUTPUT, build_probe, prepare_library

SEED = 20261221
# Last audited results for this fixed corpus, including post-release fixes.
REVIEWED = "86319e1903c4a66403b6434244115bcc9d256cae"


def policies():
    for v6 in (False, True):
        family = "ipv6" if v6 else "ipv4"
        wide, small, dst = ("::/1", "2001:db8::/48", "2001:db8:1::/48") if v6 else (
            "0.0.0.0/1", "192.0.2.0/24", "198.51.100.0/24")

        def make(name, body, default="DROP", forward="DROP", children=("A", "B")):
            lines = ["*filter", ":INPUT " + default, ":FORWARD " + forward, ":OUTPUT DROP"]
            lines += [":" + c + " -" for c in children]
            return family + "/" + name, v6, "\n".join(lines + body + ["COMMIT", ""])

        for default, call, sub, matcher in itertools.product(
                ("DROP", "ACCEPT"), ("-j", "-g"), ("-j", "-g"),
                ("", "-i eth0 ", "! -i eth+ ", "-m limit --limit 1/min ",
                 "-m conntrack --ctstate NEW ", "-p tcp -m multiport --ports 22,3389 ",
                 "-p tcp --dport 22 --dport 80 ", f"! -s {small} ")):
            yield make(f"return/{default}/{call}/{sub}/{matcher}", [
                f"-A INPUT -p tcp -m multiport --dports 22,6379 {call} A",
                "-A INPUT -p tcp --dport 22 -j ACCEPT",
                "-A FORWARD -i eth+ -o br+ -j A",
                "-A FORWARD -p udp --dport 3389 -j ACCEPT",
                f"-A A {sub} B",
                "-A A -o br0 -j ACCEPT",
                "-A A -j RETURN",
                f"-A B {matcher}-j RETURN",
                "-A B -m limit --limit 2/min -j ACCEPT",
                "-A B -j DROP",
            ], default)
        for target in ("-j A", "-g A", "-j B", "-j MISSING", "-j FORWARD", "-j RETURN"):
            yield make(f"cycle/{target}", [
                "-A INPUT -j A", "-A INPUT -p tcp --dport 22 -j ACCEPT",
                "-A FORWARD -g B", "-A A -p tcp --dport 22 -j B",
                "-A A -j RETURN", f"-A B {target}", "-A B -j ACCEPT",
            ], forward="ACCEPT")
        yield make("shared-cache", [
            "-A INPUT -j A", "-A INPUT -j A", "-A FORWARD -j A",
            "-A A -j B", "-A A -p tcp --dport 6379 -j ACCEPT", "-A A -j RETURN",
            "-A B -i eth0 -p tcp --dport 22 -j ACCEPT",
            "-A B -m limit --limit 1/min -p tcp --dport 22 -j ACCEPT",
            "-A B -m limit --limit 2/min -j ACCEPT", "-A B -j RETURN",
        ])
        yield make("conflicts", [
            f"-A INPUT -s {small} -j ACCEPT", f"-A INPUT -d {dst} -j DROP",
            f"-A INPUT -s {small} -j DROP", f"-A INPUT -d {dst} -j DROP",
            "-A INPUT -p tcp --dport 22 -j ACCEPT", "-A FORWARD -j RETURN",
        ], children=())
        # Include both forms of exhaustion after an index switch. In the
        # first the entry emits a review; in the second the generic notice
        # needs the old candidate counts and the table analysis is replayed.
        axis = [f"-A OUTPUT -p tcp --sport {1000 + i} --dport 443 -j " +
                ("DROP" if i % 2 else "ACCEPT") for i in range(64)]
        yield make("switched-entry", ["-A INPUT -j DROP", "-A FORWARD -j DROP"] + axis,
                   children=())
        yield make("switched-replay", [
            f"-A INPUT -s {wide} -j ACCEPT",
            f"-A INPUT -s {small} -j A", "-A INPUT -p tcp --dport 443 -j DROP",
        ] + ["-A A -j LOG"] * 12 + axis, children=("A",))
        names = [f"C{i}" for i in range(66)]
        yield make("depth", ["-A INPUT -p tcp --dport 22 -j C0"] +
                   [f"-A {a} -j {b}" for a,b in zip(names, names[1:])] +
                   ["-A C65 -j ACCEPT"], children=names)

        rng = random.Random(f"{SEED}/{family}")
        conditions = ["", "-i eth+", "! -i eth1", "-o br+", "-m limit --limit 1/min",
                      "-p tcp --dport 22", "-p udp --dport 3389", f"-d {dst}", f"-s {wide}",
                      f"! -s {small}", "-p tcp ! --dport 6379", "-p tcp --sport 100:500",
                      "-p tcp -m multiport --dports 22,3306,6379", "-m state --state ESTABLISHED"]
        for case in range(48):
            body = []
            for chain, targets in (("INPUT", ["A", "B"]), ("FORWARD", ["A", "B"]),
                                   ("A", ["B", "C"]), ("B", ["C"]), ("C", [])):
                actions = ["-j ACCEPT", "-j DROP", "-j REJECT", "-j LOG", "-j RETURN", ""]
                calls = [f"{c} {t}" for c in ("-j", "-g") for t in targets]
                for i in range(rng.randint(2, 4)):
                    action = rng.choice(calls if i == 0 and calls else actions + calls)
                    body.append(f"-A {chain} {rng.choice(conditions)} {action}".rstrip())
            yield make(f"random/{case}", body, rng.choice(["ACCEPT", "DROP"]),
                       rng.choice(["ACCEPT", "DROP"]), ("A", "B", "C"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help="require byte-for-byte parity with v0.1.0")
    args = parser.parse_args()
    commit = BASELINES["v0.1.0"]
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUTPUT) as folder:
        work = Path(folder)
        versions = [("old", commit), ("current", None)]
        if not args.strict:
            versions.append(("reviewed", REVIEWED))
        for name, revision in versions:
            source = work / name
            prepare_library(source, revision)
            shutil.copyfile(HERE / "flow_probe.mbt", source / "flow_probe.mbt")
            build_probe(source)
        (work / "cases.json").write_text(json.dumps(list(policies())), encoding="utf-8")
        shutil.copyfile(HERE / "check_flow.mjs", work / "check_flow.mjs")
        cmd = ["node", "check_flow.mjs"] + (["--strict"] if args.strict else [])
        subprocess.run(cmd, cwd=work, check=True, timeout=180)
    baseline = commit if args.strict else REVIEWED
    print(f"PASS {baseline[:7]} vs checkout: identical JS diagnostics and budget metrics")


if __name__ == "__main__":
    main()
