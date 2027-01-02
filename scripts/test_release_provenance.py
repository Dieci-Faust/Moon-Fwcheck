"""Check release smoke-test selection and reject invalid release provenance."""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from build_release import UFW, V010_COMMIT, check_m19, configure_legacy_warnings, decode_smoke_report, smoke_test
from check_m8a import check_batch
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


def must_reject(folder, label, *, expected_commit=COMMIT, **kwargs):
    try:
        verify_release_dir(folder, expected_commit=expected_commit, **kwargs)
    except ValueError:
        return
    raise AssertionError(f"accepted invalid release: {label}")


def check_cli(folder, *args, status, message):
    script = Path(__file__).with_name("check_release_provenance.py")
    proc = subprocess.run([sys.executable, script, folder, *args], capture_output=True,
                          text=True, timeout=10)
    if proc.returncode != status or message not in (proc.stderr if status else proc.stdout):
        raise AssertionError(f"unexpected provenance CLI result: {proc}")


def check_legacy_warnings(source):
    package = source / "moon.pkg"
    package.write_bytes(b'import {}\n')
    with patch("build_release.output") as warn_help:
        assert configure_legacy_warnings(source, COMMIT) is None
        warn_help.assert_not_called()
        warn_help.return_value = b"another_warning pub_struct_all_private_extra"
        assert configure_legacy_warnings(source, V010_COMMIT) is None
        assert package.read_bytes() == b'import {}\n'
        warn_help.return_value = b"pub_struct_all_private 102"
        assert configure_legacy_warnings(source, V010_COMMIT) == "-pub_struct_all_private"
        assert package.read_bytes() == b'import {}\n\nwarnings = "-pub_struct_all_private"\n'


def check_m19_archive(root):
    source = root / "source"
    scripts = source / "scripts"
    scripts.mkdir(parents=True)
    wasm = root / "staged files" / "main.wasm"
    wasm.parent.mkdir()
    wasm.write_bytes(b"candidate")
    # Old archives have check_m12.py but no check_ctstate or UFW fixtures.
    checker = scripts / "check_m12.py"
    checker.write_bytes(b"")
    if check_m19(wasm, source, (0, 3, 7)):
        raise AssertionError("expected the pre-M19 archive to skip the UFW smoke test")

    def missing(version, path):
        try:
            check_m19(wasm, source, version)
        except SystemExit as exc:
            assert path in str(exc), exc
            return
        raise AssertionError(f"skipped M19 with missing {path}")

    missing((0, 3, 8), UFW[0])
    (source / "examples/compare").mkdir(parents=True)
    (source / UFW[0]).write_bytes(b"archive")
    missing((0, 3, 7), UFW[1])
    for name in UFW[1:]:
        (source / name).write_bytes(b"archive")
    checker.unlink()
    missing((0, 3, 8), "scripts/check_m12.py")

    # Probe the real subprocess boundary, including paths with spaces. No
    # compiler or real Wasm is needed for the dispatch and failure tests.
    checker.write_text("""
import json
from pathlib import Path

def check_ctstate(commands):
    Path("calls").write_text(json.dumps(commands), encoding="utf8")
    if Path(commands[0][1]).read_bytes() != b"candidate":
        raise SystemExit(42)
""", encoding="utf8")
    calls = source / "calls"
    for version in ((0, 3, 7), (0, 3, 8)):
        if not check_m19(wasm, source, version):
            raise AssertionError(f"skipped M19 for {version}")
        assert json.loads(calls.read_text(encoding="utf8")) == [["moonrun", str(wasm.resolve()), "--"]]
        calls.unlink()
    wasm.write_bytes(b"wrong executable")
    try:
        check_m19(wasm, source, (0, 3, 8))
    except subprocess.CalledProcessError as exc:
        assert exc.returncode == 42, exc
    else:
        raise AssertionError("accepted failed M19 smoke test")


def check_replay_evidence():
    reference = dict(sourceUri=UFW[0], parseDiagnostics=[], diagnostics=[],
                     traces=[dict(stopSpan=dict(line=5, column=1))])
    good = json.dumps(reference, sort_keys=True, separators=(",", ":")).encode()
    decode_smoke_report(good, reference)
    for before, after in (
        (b'"sourceUri":', b'"sourceUri":"other","sourceUri":'),
        (b'"line":5', b'"line":4,"line":5'),
        (b'"line":5', b'"line":5.0'),
        (b'"column":1', b'"column":true'),
        (b'"diagnostics":[]', b'"diagnostics":null'),
        (b'"parseDiagnostics":[]', b'"parseDiagnostics":{}'),
        (b'"line":5', b'"line":NaN'),
    ):
        changed = good.replace(before, after)
        try:
            decode_smoke_report(changed, reference)
        except ValueError:
            continue
        raise AssertionError(f"accepted altered file replay: {after!r}")


def check_smoke_numbers():
    # Exercise the smoke checks themselves, including reports with no replay reference.
    trace = dict(outcome=dict(verdict="ACCEPT"), stopSpan=dict(line=6))
    findings = []
    for rule, line in (("FW001", 7), ("FW002", 8), ("FW007", 6)):
        location = dict(artifactLocation=dict(uri="examples/ai-order.v4"), region=dict(startLine=line))
        findings.append(dict(ruleId=rule, locations=[dict(physicalLocation=location)]))
    compare = dict(verdictChanged=2, pathChanged=1, same=1, undecided=0)
    before = dict(summary=dict(satisfied=2, violated=2, undecided=0),
                  checks=[dict(index=i, status=s) for i, s in enumerate(["violated", "satisfied"] * 2)])
    after = dict(summary=dict(satisfied=4, violated=0, undecided=0),
                 checks=[dict(index=i, status="satisfied") for i in range(4)])
    ranges = dict(proven=3, violated=0, unknown=0)
    local = dict(verdict="ACCEPT", stepsUsed=3, stop=dict(stage="filter", chain="INPUT", span=dict(line=8)), nat={})
    forward = dict(verdict="ACCEPT", stepsUsed=2, stop=dict(stage="filter", chain="FORWARD", span=dict(line=9)),
                   nat=dict(rewrite=dict(span=dict(line=3))),
                   filter=dict(packet=dict(destinationIp="198.51.100.20", destinationPort=8080)))

    def smoke():
        reports = [
            (0, dict(parseDiagnostics=[], traces=[trace])),
            (1, dict(version="2.1.0", runs=[dict(results=findings)])),
            (0, dict(summary=compare)), (4, before), (0, after),
            (0, dict(summary=ranges)), (0, local), (0, forward),
        ]
        runs = [subprocess.CompletedProcess([], code, json.dumps(data).encode(), b"") for code, data in reports]
        with (patch("build_release.subprocess.run", side_effect=runs),
              patch("build_release.check_m19", return_value=False)):
            smoke_test(Path("main.wasm"), Path("."), "0.3.0")

    batch_summary = dict(verdictChanged=0, pathChanged=0, same=1, undecided=0)

    batch_index = dict(index=0)

    def batch():
        # One same-verdict pair, with single-packet replay skipped for indexed tables.
        side = dict(steps=[], stopChain="INPUT", stopSpan=None, outcome=dict(kind="ruleVerdict", verdict="ACCEPT"))
        pair = dict(**batch_index, classification="same", firstDifference=None, left=side, right=side)
        req = dict(family="ipv4", left=dict(tableIndex=0), right=dict(tableIndex=0), packets=[{}])
        report = dict(left={}, right={}, packets=[pair], summary=batch_summary)
        sarif = dict(version="2.1.0", runs=[{}, {}])
        with (patch("check_m8a.run_batch", side_effect=[report, sarif]),
              patch("check_m8a.check_diagnostics"), patch("check_m8a.check_sarif_traces")):
            check_batch([], "batch", req, 0, None)

    smoke()
    batch()
    for check, obj, key, bad in (
        (smoke, trace["stopSpan"], "line", 6.0),
        (smoke, findings[0]["locations"][0]["physicalLocation"]["region"], "startLine", 7.0),
        (smoke, compare, "same", True), (smoke, compare, "pathChanged", 1.0),
        (smoke, before["summary"], "violated", 2.0), (smoke, after["summary"], "undecided", False),
        (smoke, before["checks"][1], "index", True), (smoke, ranges, "unknown", False),
        (smoke, local, "stepsUsed", 3.0), (smoke, forward["stop"]["span"], "line", 9.0),
        (smoke, forward["nat"]["rewrite"]["span"], "line", 3.0),
        (smoke, forward["filter"]["packet"], "destinationPort", 8080.0),
        (batch, batch_summary, "same", True), (batch, batch_summary, "same", 1.0),
        (batch, batch_index, "index", False), (batch, batch_index, "index", 0.0),
    ):
        with patch.dict(obj, {key: bad}):
            try:
                check()
            except ValueError as exc:
                if "expected int" in str(exc):
                    continue
                raise
            raise AssertionError(f"{check.__name__} accepted {key}={bad!r}")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        check_legacy_warnings(root)
        check_m19_archive(root)
        check_replay_evidence()
        check_smoke_numbers()
        good = make_release(root / "good")
        meta = verify_release_dir(good, expected_commit=COMMIT, expected_version="0.2.1")
        assert meta["commit"] == COMMIT and meta["version"] == "0.2.1"

        old = make_release(root / "old", commit=OLD_COMMIT)
        must_reject(old, "old commit", expected_commit=COMMIT)
        check_cli(old, status=2, message="--commit")
        check_cli(old, "--version", "0.2.1", status=2, message="--commit")
        check_cli(old, "--commit", COMMIT[:7], status=2, message="40-character")
        check_cli(old, "--commit", COMMIT, status=1, message="does not match expected")
        check_cli(good, "--commit", COMMIT.upper(), "--version", "0.2.1",
                  status=0, message=f"commit={COMMIT}")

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

        subdir = make_release(root / "subdir")
        (subdir / "other").mkdir()
        must_reject(subdir, "extra directory")

        malformed = make_release(root / "malformed")
        (malformed / "SHA256SUMS").write_text("not a checksum\n", encoding="ascii")
        must_reject(malformed, "malformed SHA256SUMS")

        duplicate = make_release(root / "duplicate")
        text = (duplicate / "SHA256SUMS").read_text(encoding="ascii")
        first = text.splitlines()[0]
        (duplicate / "SHA256SUMS").write_text(text + first + "\n", encoding="ascii")
        must_reject(duplicate, "duplicate SHA256SUMS entry")

        incomplete = make_release(root / "incomplete")
        sums = incomplete / "SHA256SUMS"
        lines = sums.read_text(encoding="ascii").splitlines(keepends=True)
        sums.write_text("".join(lines[:-1]), encoding="ascii")
        must_reject(incomplete, "missing build.json digest")
        sums.write_text("".join(lines).replace("\n", "\v"), encoding="ascii")
        must_reject(incomplete, "invalid checksum separators")

        ambiguous = make_release(root / "ambiguous")
        metadata = ambiguous / "build.json"
        text = metadata.read_text(encoding="utf-8")
        metadata.write_text('{"commit": "' + OLD_COMMIT + '",' + text[1:], encoding="utf-8")
        write_sums(ambiguous)
        must_reject(ambiguous, "duplicate commit in build.json")

        bad_commit = make_release(root / "badcommit")
        meta = json.loads((bad_commit / "build.json").read_text(encoding="utf-8"))
        meta["commit"] = "abc"
        (bad_commit / "build.json").write_text(json.dumps(meta) + "\n", encoding="utf-8")
        write_sums(bad_commit)
        must_reject(bad_commit, "malformed build.json commit")

    print("PASS release provenance rejection fixtures, legacy warnings and archived M19 smoke tests")


if __name__ == "__main__":
    main()
