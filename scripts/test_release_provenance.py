"""Reject wrong commits, wrong versions, missing files and tampered digests."""

import hashlib
import json
import tempfile
from pathlib import Path

from check_release_provenance import verify_release_dir


COMMIT = "a" * 40
OLD_COMMIT = "0" * 40


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_sums(folder, override=None):
    override = override or {}
    lines = []
    for name in ("index.html", "main.wasm", "build.json"):
        value = override.get(name, digest((folder / name).read_bytes()))
        lines.append(f"{value}  {name}")
    (folder / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="ascii")


def make_release(folder, commit=COMMIT, version="0.2.1"):
    folder.mkdir()
    (folder / "index.html").write_bytes(b"<!doctype html><title>workbench</title>\n")
    (folder / "main.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")
    meta = {"version": version, "commit": commit, "toolchain": ["moon 0.1.20261126"]}
    (folder / "build.json").write_bytes((json.dumps(meta, indent=2) + "\n").encode())
    write_sums(folder)
    return folder


def must_reject(folder, label, **kwargs):
    try:
        verify_release_dir(folder, **kwargs)
    except ValueError:
        return
    raise AssertionError(f"accepted invalid release: {label}")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        good = make_release(root / "good")
        meta = verify_release_dir(good, expected_commit=COMMIT, expected_version="0.2.1")
        assert meta["commit"] == COMMIT and meta["version"] == "0.2.1"

        old = make_release(root / "old", commit=OLD_COMMIT)
        must_reject(old, "old commit", expected_commit=COMMIT)

        wrong_version = make_release(root / "version", version="0.2.0")
        must_reject(wrong_version, "wrong version", expected_version="0.2.1")

        tampered_html = make_release(root / "html")
        (tampered_html / "index.html").write_bytes(b"changed\n")
        must_reject(tampered_html, "tampered index.html")

        tampered_wasm = make_release(root / "wasm")
        (tampered_wasm / "main.wasm").write_bytes(b"\x00asm\x01\x00\x00\x01")
        must_reject(tampered_wasm, "tampered main.wasm")

        bad_digest = make_release(root / "digest")
        write_sums(bad_digest, {"main.wasm": "f" * 64})
        must_reject(bad_digest, "wrong digest")

        missing = make_release(root / "missing")
        (missing / "main.wasm").unlink()
        must_reject(missing, "missing main.wasm")

        extra = make_release(root / "extra")
        (extra / "notes.txt").write_text("unexpected\n", encoding="utf-8")
        must_reject(extra, "extra file")

        malformed = make_release(root / "malformed")
        (malformed / "SHA256SUMS").write_text("not a checksum\n", encoding="ascii")
        must_reject(malformed, "malformed SHA256SUMS")

        duplicate = make_release(root / "duplicate")
        text = (duplicate / "SHA256SUMS").read_text(encoding="ascii")
        first = text.splitlines()[0]
        (duplicate / "SHA256SUMS").write_text(text + first + "\n", encoding="ascii")
        must_reject(duplicate, "duplicate SHA256SUMS entry")

        bad_commit = make_release(root / "badcommit")
        meta = json.loads((bad_commit / "build.json").read_text(encoding="utf-8"))
        meta["commit"] = "abc"
        (bad_commit / "build.json").write_text(json.dumps(meta) + "\n", encoding="utf-8")
        write_sums(bad_commit)
        must_reject(bad_commit, "malformed build.json commit")

    print("PASS release provenance rejection fixtures")


if __name__ == "__main__":
    main()
