"""Preregister a public range replay. No private corpus or live probe input."""
import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
M10 = HERE.parent
ROOT = M10.parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "benchmarks"), str(M10 / "probe")]
import verify_probe as probe
from check_m8b import invalid_constant, unique_object
from check_m8b_ranges import expect
from check_m12 import LIMITS, check_evidence, check_span
from cli_runner import build
from m164.run import source_id

PUBLIC = "dbebefc9edb55fcce84d1a2d2bc5a17f36bc889efda8add2c13e8d63e762c887"
VERDICTS = ("ACCEPT", "DROP")
FAILURES = ("timeout", "error")


def read(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def write(path, value):
    path.write_bytes(encoded(value))


def digest(path):
    return probe.sha256_lf(path.read_bytes())


def moon_script(folder, name, data):
    path = folder / f"{name}.json"
    write(path, data)
    cmd = ["moon", "run", M10 / f"{name}.mbtx", "--target", "wasm",
           "--target-dir", folder / name, "--", path]
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=90)
    (folder / f"{name}.stdout").write_bytes(result.stdout)
    (folder / f"{name}.stderr").write_bytes(result.stderr)
    expect(result.returncode, 0, result.stderr.decode(errors="replace"))
    return read(result.stdout)


def inventory():
    plan = read((HERE / "public.json").read_bytes())
    expect(digest(HERE / "public.json"), PUBLIC, "public plan")
    expect(plan["scope"], "public-regression")
    for label, path in (("seen", M10 / "seen.json"), ("pilot", probe.PILOT),
                        ("environment", probe.ENVIRONMENT), ("observations", probe.OBSERVATIONS)):
        expect(digest(path), plan[label + "Sha256LF"], label)
    seen = read((M10 / "seen.json").read_bytes())
    excluded = {g["family"]: list(g["sha256LF"].values()) for g in seen["families"]}
    for group in seen["families"]:
        for path, sha in group["sha256LF"].items():
            expect(digest(ROOT / path), sha, path)
            excluded[group["family"]].extend(h["sha256LF"] for h in seen["history"] if h["path"] == path)
    variants = {}
    for row in read(probe.PILOT.read_bytes()):
        expect(probe.sha256_lf(row["rules"].encode()), row["sha256LF"])
        variants[f"{row['family']}-v{row['af']}"] = row
        excluded.setdefault(row["family"], []).append(row["sha256LF"])
    return plan, variants, {family: sorted(set(values)) for family, values in excluded.items()}


def check_preregistration(groups, environment, registration, expected_sha256):
    """Custodian preflight on metadata only. Never choose a representative."""
    expect(hashlib.sha256(encoded(registration)).hexdigest(), expected_sha256, "registration changed")
    expect(registration["publicSha256LF"], PUBLIC)
    expect(registration["versions"]["cliSourceSha256LF"], source_id(), "CLI source changed")
    excluded = registration["holdoutProtocol"]["excluded"]
    _, variants, known = inventory()
    expect(excluded, known, "source exclusions")
    for key in ("kernel", "backend", "iptables", "ip6tables", "modulesSha256", "probeSha256"):
        value = environment.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"missing reference environment: {key}")
        if key.endswith("Sha256") and not re.fullmatch("[0-9a-f]{64}", value):
            raise ValueError(f"invalid {key}")
    names = set(excluded) | set(variants)
    hashes = {sha for group in excluded.values() for sha in group}
    if not groups:
        raise ValueError("no source reviews")
    for group in groups:
        expect(set(group), {"family", "ancestors", "originalSha256LF", "rulesSha256LF", "reviewSha256",
                            "review", "license", "packet", "af", "intent"})
        if not isinstance(group["ancestors"], list):
            raise ValueError("expected source lineage")
        lineage = [group["family"], *group["ancestors"]]
        if not all(isinstance(name, str) and re.fullmatch("[a-z0-9-]{1,80}", name) for name in lineage):
            raise ValueError("invalid source family")
        if len(set(lineage)) != len(lineage):
            raise ValueError("duplicate or cyclic source lineage")
        contents = {group["originalSha256LF"], group["rulesSha256LF"]}
        if not names.isdisjoint(lineage) or hashes & contents:
            raise ValueError("seen or related source family")
        if not all(re.fullmatch("[0-9a-f]{64}", sha) for sha in contents | {group["reviewSha256"]}):
            raise ValueError("invalid content or provenance digest")
        if group["review"] != "independent" or not group["license"].strip():
            raise ValueError("unresolved provenance, exposure or license")
        q = group["packet"]
        expect(set(q), {"src", "dst", "proto", "sport", "dport"})
        for field in ("src", "dst"):
            if not isinstance(q[field], str) or "%" in q[field]:
                raise ValueError("expected an unscoped address")
            expect(ip_address(q[field]).version, group["af"])
        for field in ("sport", "dport"):
            if type(q[field]) is not int or not 0 < q[field] <= 65535:
                raise ValueError("invalid port")
        expect(q["proto"] in ("tcp", "udp"), True)
        expect(group["intent"] in VERDICTS, True)
        names.update(lineage)
        hashes.update(contents)
    # Return the checked proposal for the custodian, without selecting, signing or storing it.
    return encoded(dict(registrationSha256LF=expected_sha256, protocol=registration["holdoutProtocol"],
                        versions=registration["versions"], environment=environment, families=groups))


def points(window, row):
    """Join by the full packet, never by the expected action or the cell index."""
    query = window["query"]
    axis = "sport" if isinstance(query["sport"], list) else "dport"
    lo, hi = query[axis]
    cases = {tuple(case[:5]): i for i, case in enumerate(row["cases"])}
    expect(len(cases), len(row["cases"]))
    unknown = window.get("unknown", [None] * (hi - lo + 1))
    result = []
    for port, case, expected, reason in zip(range(lo, hi + 1), window["cases"],
                                             window["expected"], unknown, strict=True):
        packet = query | {axis: port}
        key = tuple(packet[k] for k in ("src", "dst", "proto", "sport", "dport"))
        expect(cases.get(key), case, f"{window['variant']}:{port}")
        expect("insufficient" if case is None else row["cases"][case][5], expected)
        rid = None if case is None else f"{window['variant']}-{case:02d}"
        result.append(dict(id=f"{window['variant']}-{axis}-{port}", port=port, axis=axis,
                           archiveId=rid, expected=expected, unknown=reason))
    return result


def register(folder, command):
    plan, variants, excluded = inventory()
    candidates = []
    for w in plan["windows"]:
        key = w["variant"]
        row = variants[key]
        candidates.append(dict(id=key, family=row["family"], sha256LF=row["sha256LF"]))
        w["points"] = points(w, row)
        w["query"] = LIMITS | dict(chain="INPUT", inIface="lo") | w["query"]
        w["rulesSha256LF"] = row["sha256LF"]
        # Fixed pilot syntax only. Bind every recorded step to the declaring
        # or appending chain on its physical line, including chain returns.
        w["lineChains"] = {
            str(i): line.split()[1] if line.startswith("-A ") else line.split()[0][1:]
            for i, line in enumerate(row["rules"].splitlines(), 1) if line.startswith(("-A ", ":"))
        }
        w["family"] = f"ipv{row['af']}"
        w["args"] = ["compare-range", key, key, key + ".json", "--family", w["family"],
                     "--partition", "global"]
        (folder / key).write_bytes(row["rules"].encode())
        write(folder / (key + ".json"), w["query"])
    screen = moon_script(folder, "screen", candidates)
    expect(screen["excluded"], len(candidates))
    expect(screen["pending"], 0)
    for g in screen["groups"]:
        expect(g["reason"], "seenFamily")
    # These are all retired families. Never pass them through as holdouts.
    versions = dict(python=platform.python_version(), platform=platform.platform(),
                    moon=subprocess.check_output(["moon", "version", "--all"], cwd=ROOT).decode().splitlines(),
                    cliSourceSha256LF=source_id(), wasmSha256=hashlib.sha256(Path(command[1]).read_bytes()).hexdigest(),
                    build="moon build --output-json --target wasm cmd/main --release")
    scripts = [Path(__file__), M10 / "screen.mbtx", M10 / "score.mbtx", Path(probe.__file__),
               ROOT / "benchmarks/probe_evidence.py", ROOT / "scripts/check_m12.py",
               ROOT / "scripts/check_m8b_ranges.py", ROOT / "scripts/check_m8b.py",
               ROOT / "scripts/cli_runner.py", ROOT / "benchmarks/m164/run.py"]
    versions["scriptsSha256LF"] = {p.relative_to(ROOT).as_posix(): digest(p) for p in scripts}
    protocol = dict(excluded=excluded, unit="one predeclared packet per source family per environment",
                    entry="filter/INPUT lo", actions=VERDICTS, positive="ACCEPT", rounds=2,
                    model="compare-range same policy twice, singleton global", limits=LIMITS,
                    requireReadExitCodes=True, timeoutSeconds=plan["timeoutSeconds"],
                    noComparison=["rejected", "timeout", "unavailable", "insufficient", "incompatible"],
                    modelFailures=["unknown", *FAILURES], denominators=["comparable/N", "decided/C", "correct/D"])
    registration = dict(versions=versions, holdoutProtocol=protocol, public=plan, publicSha256LF=PUBLIC,
                        archive=read(probe.ENVIRONMENT.read_bytes()), archiveReadExitCodes="unknown")
    write(folder / "registration.json", registration)
    return registration


def references():
    """Rebuild the two independent counter deltas per ID and require agreement."""
    env = read(probe.ENVIRONMENT.read_bytes())
    expect(digest(probe.ENVIRONMENT), probe.ARCHIVED_ENV_SHA256)
    pilot = read(probe.PILOT.read_bytes())
    obs = read(probe.OBSERVATIONS.read_bytes())
    rounds = []
    for item in env["rounds"]:
        raw = (probe.HERE / item["file"]).read_bytes()
        expect(probe.sha256_lf(raw), item["sha256LF"], item["file"])
        records = [read(line) for line in raw.splitlines() if line]
        rounds.append(probe.check_round(records, pilot, obs["stopLines"], env))
    first, second = rounds
    expect(first, second, "counter evidence")
    return first


def trace_check(cell, index, side, packet, chains):
    trace = cell[side]
    expect(trace["packet"], packet)
    expect(trace["table"], "filter")
    expect(trace["entryChain"], "INPUT")
    expect(isinstance(trace["steps"], list) and bool(trace["steps"]), True)
    expect(cell[side + "Steps"], len(trace["steps"]))
    check_span(trace["stopSpan"], "stop")
    for step in trace["steps"]:
        check_span(step["span"], "step")
        expect(step["chain"], chains[str(step["span"]["line"])], "step chain")
        expect(step["event"]["kind"] in ("matched", "skipped", "endOfChain"), True)
    expect(trace["outcome"]["kind"] in ("ruleVerdict", "defaultPolicy"), True)
    action = trace["outcome"]["verdict"]
    expect(action in VERDICTS, True)
    final = trace["steps"][-1]
    expect(final["chain"], trace["stopChain"])
    expect(final["span"], trace["stopSpan"])
    if trace["outcome"]["kind"] == "ruleVerdict":
        expect(final["event"], dict(kind="matched", action=dict(kind=action.lower())))
        expect(trace["outcome"]["message"], action)
    else:
        expect(final["event"], dict(kind="endOfChain"))
        expect(trace["outcome"]["message"], "default policy " + action)
    return action


def project(window, report, code):
    key = window["variant"]
    expect(code in (0, 3), True, "self-comparison exit")
    check_evidence(report, window["query"], code, family=window["family"], uris=(key, key),
                   trace_check=lambda *args: trace_check(*args, window["lineChains"]))
    # This public window contains two statically reachable interface negations.
    if key == "pilot01-p04-v6":
        expect([(d["side"], d["code"], d["span"]["line"]) for d in report["diagnostics"]],
               [(side, "interface", line) for side in ("left", "right") for line in (6, 9)],
               "interface diagnostics")
    predictions = {}
    for point in window["points"]:
        axis, port = point["axis"], point["port"]
        cell, = [c for c in report["cells"] if c["region"][axis][0] <= port <= c["region"][axis][1]]
        if cell["reason"] is not None:
            pred = dict(model="unknown", unknown=cell["reason"]["kind"])
        else:
            t = cell["left"]
            expect(t, cell["right"], "self-comparison traces")
            matches = sorted(s["span"]["line"] for s in t["steps"] if s["event"]["kind"] == "matched")
            pred = dict(model=t["outcome"]["verdict"], reason=t["outcome"]["kind"],
                        stopLine=t["stopSpan"]["line"], matchedLines=matches)
        predictions[point["id"]] = pred
    return predictions


def predict(folder, command, window, timeout):
    key = window["variant"]
    expect(digest(folder / key), window["rulesSha256LF"])
    expect(read((folder / (key + ".json")).read_bytes()), window["query"])
    try:
        proc = subprocess.run([*command, *window["args"]], cwd=folder, capture_output=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        status = "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "error"
        out, err, code, detail = getattr(exc, "stdout", None), getattr(exc, "stderr", None), None, str(exc)
    else:
        out, err, code, status, detail = proc.stdout, proc.stderr, proc.returncode, "error", ""
    (folder / (key + ".stdout")).write_bytes(out or b"")
    (folder / (key + ".stderr")).write_bytes(err or b"")
    if code is not None:
        try:
            expect(err, b"", "model stderr")
            result = project(window, read(out), code)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            detail = str(exc)
        else:
            write(folder / (key + ".exit.json"), dict(exit=code))
            return result
    write(folder / (key + ".exit.json"), dict(exit=code, failure=status, detail=detail))
    return {point["id"]: dict(model=status) for point in window["points"]}


def compare(planned, refs, predictions):
    ids = [p["id"] for p in planned]
    expect(len(ids), len(set(ids)), "unique plan")
    expect(set(predictions), set(ids), "complete model results")
    rows, failures = {}, []
    fp = fn = 0
    for point in planned:
        key, rid = point["id"], point["archiveId"]
        ref = refs[rid] if rid is not None else None
        actual = ref["verdict"] if ref is not None else "insufficient"
        expect(actual, point["expected"], key)
        pred = predictions[key]
        model = pred["model"]
        wrong = model in FAILURES or pred.get("unknown") != point["unknown"]
        if ref is not None and model in VERDICTS:
            fp += actual == "DROP" and model == "ACCEPT"
            fn += actual == "ACCEPT" and model == "DROP"
            wrong |= actual != model or any(ref[k] != pred[k] for k in ("reason", "stopLine", "matchedLines"))
        elif model not in VERDICTS:
            wrong |= model != "unknown" or not point["unknown"]
        if wrong:
            failures.append(key)
        rows[key] = dict(reference=actual, archiveId=rid, counters=ref, **pred)
    return dict(rows=rows, falseAccept=fp, falseDrop=fn, failed=failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-only", action="store_true", help="build and register without running the model")
    parser.add_argument("--expect-registration", metavar="SHA256", help="require a previous plan digest")
    args = parser.parse_args()
    source = source_id()
    command = build(SimpleNamespace(target="wasm", release=True))
    folder = Path(tempfile.mkdtemp(prefix="m10-external-", dir=ROOT / "_build"))
    print(folder, flush=True)
    registration = register(folder, command)
    stamp = digest(folder / "registration.json")
    print("public registration", stamp, flush=True)
    expect(registration["versions"]["cliSourceSha256LF"], source, "source changed during build")
    if args.expect_registration is not None:
        expect(stamp, args.expect_registration, "registration changed")
    if args.plan_only:
        return
    plan = registration["public"]
    refs = references()
    planned, predictions = [], {}
    for window in plan["windows"]:
        planned.extend(window["points"])
        predictions.update(predict(folder, command, window, plan["timeoutSeconds"]))
    expect(digest(folder / "registration.json"), stamp)
    expect(source_id(), source, "CLI source changed")
    for path, sha in registration["versions"]["scriptsSha256LF"].items():
        expect(digest(ROOT / path), sha, path)
    expect(hashlib.sha256(Path(command[1]).read_bytes()).hexdigest(), registration["versions"]["wasmSha256"])
    result = compare(planned, refs, predictions)
    write(folder / "results.json", result)
    stats = moon_script(folder, "score", dict(scope="rehearsal", planned=[p["id"] for p in planned],
                                             rows=result["rows"]))
    summary = dict(scope=plan["scope"], registrationSha256LF=stamp, statistics=stats,
                   **{key: val for key, val in result.items() if key != "rows"})
    write(folder / "summary.json", summary)
    print(json.dumps(summary, sort_keys=True))
    if result["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
