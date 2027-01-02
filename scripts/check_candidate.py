"""Package this source tree and exercise the ZIP from an empty local workspace."""

import argparse
import io
import json
import os
import re
import stat
import tempfile
import zipfile
from hashlib import sha256
from pathlib import Path

from check_package import MODULE, ROOT, check_dependency, check_range, module_version, moon


def unpack(data, library, version):
    """Only materialize ordinary files matching the source, including the manifest."""
    seen = set()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for item in archive.infolist():
            name = item.filename
            parts = name.split("/")
            if name.casefold().endswith((".ast", ".typechecked")):
                raise ValueError(f"unexpected compiler output in source package: {name}")
            if (name != item.orig_filename or "\\" in name or ":" in name
                    or any(p in ("", ".", "..") or p.endswith((" ", ".")) for p in parts)
                    or name.casefold() in seen
                    or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)):
                raise ValueError(f"unsafe or duplicate package entry: {name!r}")
            seen.add(name.casefold())
            source = ROOT / name
            content = archive.read(item)
            if (source.resolve() != source
                    or not source.is_file() or source.read_bytes() != content):
                raise ValueError(f"package differs from source: {name}")
            dest = library / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as stream:
                stream.write(content)
    for name in ("moon.mod", "LICENSE", "README.md", "moon.pkg", "range/moon.pkg",
                 "pkg.generated.mbti", "range/pkg.generated.mbti"):
        if not (library / name).is_file():
            raise ValueError(f"missing package file: {name}")
    if module_version(library) != version:
        raise ValueError("packaged version differs from source")


def consume(work, library, version):
    consumer = work / "consumer"
    consumer.mkdir()
    (consumer / "moon.mod").write_text(
        'name = "scratch/fwcheck_consumer"\nversion = "0.0.1"\n'
        f'import {{ "{MODULE}@{version}", }}\n', encoding="utf-8"
    )
    (work / "moon.work").write_text('members = ["./consumer", "./library"]\n', encoding="utf-8")
    check_dependency(json.loads(moon(consumer, "tree", "--json")), consumer, version, local=library)
    check_range(consumer, library)


def export(data, output, digest):
    # Link a complete, verified copy without replacing even a dangling symlink.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        staged = Path(tmp) / "candidate.zip"
        staged.write_bytes(data)
        if sha256(staged.read_bytes()).hexdigest() != digest:
            raise ValueError("SHA256 mismatch reading back the exported package")
        os.link(staged, output)


def check_candidate(output):
    version = module_version(ROOT)
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
        raise ValueError("invalid source version")
    name = f"{MODULE.replace('/', '-')}-{version}.zip"
    with tempfile.TemporaryDirectory(prefix="fwcheck-package-") as tmp:
        work = Path(tmp).resolve()
        if work.is_relative_to(ROOT) or any((p / "moon.work").exists() for p in work.parents):
            raise ValueError("choose a temporary directory outside the source and MoonBit workspaces")
        target = work / "build"
        moon(ROOT, "package", "--frozen", "--target-dir", str(target))
        folder = target / "publish"
        archive = folder / name
        if ([p.name for p in folder.iterdir()] != [name]
                or archive.is_symlink() or not archive.is_file()):
            raise ValueError(f"expected moon package to produce only {name}")
        data = archive.read_bytes()
        digest = sha256(data).hexdigest()
        library = work / "library"
        unpack(data, library, version)
        consume(work, library, version)
    if output is not None:
        export(data, output, digest)
    print(f"PASS {MODULE}@{version} local package: Wasm + JS README TRACE001 ACCEPT L3, check_ssh 255/128/0")
    print(f"archive={name} bytes={len(data)} sha256={digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, metavar="FILE", help="save the verified ZIP to a new file")
    args = parser.parse_args()
    if args.output is not None and os.path.lexists(args.output):
        parser.error("--output already exists")
    try:
        check_candidate(args.output)
    except (OSError, ValueError, KeyError, IndexError, TypeError, zipfile.BadZipFile) as exc:
        raise SystemExit(f"FAIL candidate: {exc}") from None


if __name__ == "__main__":
    main()
