"""Materialize the proposed M21.4 change outside the checkout's production sources."""

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT / "scripts"))
from m212 import stage
from m21.measure import digest
from check_interfaces import interface_body

BASE = "506d98343c54f8d5d1aa404cac4bbb635700e73e"
SOURCE = "905fd4c87ca8b8f0a153cc773dd116d4fb63a1216dc02244cae47bc98f2af1dd"
PRODUCTION = {"parser.mbt", "internal/verify/iptables_adapter.mbt"}
TEST = "internal/verify/m214_wbtest.mbt"
API = (b"pub fn[R] inspect_iptables(String, ipv6~ : Bool, inspect~ : "
       b"(ParseResult, ArrayView[Token], ArrayView[LexError]) -> R) -> R")


def manifest(tree):
    return {p.relative_to(tree).as_posix(): digest(p.read_bytes())
            for p in tree.rglob("*") if p.is_file() and "_build" not in p.relative_to(tree).parts}


def check_delta(before, after):
    """Check the entire proposed delta separately. This is NOT release API approval."""
    original, proposed = stage.sources(before), stage.sources(after)
    if stage.fingerprint(original) != SOURCE or set(original) != set(proposed):
        raise ValueError("unexpected R6 production files")
    if {name for name in original if original[name] != proposed[name]} != PRODUCTION:
        raise ValueError("unexpected production changes")
    interfaces = {p.relative_to(before) for p in before.rglob("*.mbti") if "_build" not in p.relative_to(before).parts}
    if len(interfaces) != 8 or interfaces != {
            p.relative_to(after) for p in after.rglob("*.mbti") if "_build" not in p.relative_to(after).parts}:
        raise ValueError("generated package set changed")
    for path in interfaces:
        expected = interface_body((before / path).read_bytes())
        if path == Path("pkg.generated.mbti"):
            anchor = b"pub fn is_builtin_chain_in_table("
            if expected.count(anchor) != 1 or API in expected:
                raise ValueError("unexpected root baseline")
            expected = expected.replace(anchor, API + b"\n\n" + anchor)
        if interface_body((after / path).read_bytes()) != expected:
            raise ValueError(f"unexpected interface delta in {path}")


def create(folder):
    folder.mkdir(parents=True)
    before, after = folder / "original", folder / "candidate"
    raw = subprocess.check_output(["git", "-c", "core.autocrlf=false", "archive", "--format=tar", BASE], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for item in archive:
            if item.isdir():
                continue
            path = (before / item.name).resolve()
            if not item.isfile() or not path.is_relative_to(before):
                raise ValueError(item.name)
            path.parent.mkdir(exist_ok=True, parents=True)
            with path.open("xb") as stream:
                stream.write(archive.extractfile(item).read())
    if stage.fingerprint(stage.sources(before)) != SOURCE:
        raise ValueError("wrong R6 sources")
    shutil.copytree(before, after)
    # Never apply to a parent repository or use its index.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(folder)
    patch = (HERE / "inspect.patch").read_bytes().replace(b"\r\n", b"\n")
    subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index", "--whitespace=error-all", "-"], cwd=after,
                   input=patch, env=env, check=True)
    (after / TEST).write_bytes((ROOT / TEST).read_bytes().replace(b"\r\n", b"\n"))
    staged = manifest(after)
    subprocess.run(["moon", "info"], cwd=after, check=True)
    subprocess.run(["moon", "fmt"], cwd=after, check=True)
    check_delta(before, after)
    old, new = manifest(before), manifest(after)
    changed = {k for k in old.keys() | new.keys() if old.get(k) != new.get(k)}
    if {k for k in changed if not k.endswith(".mbti")} != PRODUCTION | {TEST, "m214_test.mbt"}:
        raise ValueError("unexpected patch contents")
    if any(staged.get(k) != new.get(k) for k in staged.keys() | new.keys() if not k.endswith(".mbti")):
        raise ValueError("moon fmt changed candidate sources")
    record = dict(base=BASE, patch=digest(patch), original=SOURCE, candidate=stage.fingerprint(stage.sources(after)),
                  proposal=API.decode(), changed={k: new[k] for k in sorted(changed)})
    for name, data in (("original", old), ("candidate", new), ("delta", record)):
        (folder / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"R6 + ONE proposed root declaration (pending approval): {after}\n{record['candidate']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for original and candidate")
    create(parser.parse_args().output.resolve())
