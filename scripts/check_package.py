"""Install the published Mooncakes module and run its README example as a consumer."""

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE = "Dieci-Faust/moon_fwcheck"


def module_version(folder):
    manifest = (folder / "moon.mod").read_text(encoding="utf-8")
    if not re.search(rf'^name\s*=\s*"{re.escape(MODULE)}"\s*$', manifest, re.MULTILINE):
        raise SystemExit(f"Expected module {MODULE} in moon.mod")
    version = re.search(r'^version\s*=\s*"([^"]+)"', manifest, re.MULTILINE)
    if not version:
        raise SystemExit("Missing version in moon.mod")
    return version[1]


def moon(folder, *args):
    try:
        result = subprocess.run(
            ["moon", *args], cwd=folder, capture_output=True, timeout=360
        )
    except FileNotFoundError:
        raise SystemExit("MoonBit CLI not found on PATH") from None
    except subprocess.TimeoutExpired:
        raise SystemExit(f"moon {args[0]} timed out") from None
    if result.returncode:
        # Avoid recording the temporary project, toolchain or home paths in logs.
        raise SystemExit(f"moon {' '.join(args)} failed (exit {result.returncode})")
    return result.stdout


def check_dependency(graph, consumer, version, *, local=None):
    # The registry and a workspace override may have the same name and version.
    if graph["status"] != "success":
        raise ValueError("moon tree did not resolve the consumer")

    def module(index):
        if type(index) is not int or not 0 <= index < len(graph["modules"]):
            raise ValueError("invalid module index in moon tree")
        return graph["modules"][index]

    root = module(graph["root"])
    if root["source"]["kind"] != "local" or Path(root["source"]["path"]).resolve() != consumer:
        raise ValueError("expected the consumer as the dependency tree root")
    edges = [edge for edge in graph["edges"] if edge["from"] == graph["root"]]
    if len(edges) != 1 or edges[0]["name"] != MODULE or edges[0]["kind"] != "regular":
        raise ValueError(f"expected a single direct dependency on {MODULE}")
    dep = module(edges[0]["to"])
    source = dep["source"]
    if dep["name"] != MODULE or dep["version"] != version:
        raise ValueError(f"expected exactly {MODULE}@{version}")
    if local is None:
        if (source != {"kind": "registry"} or dep["workspace_member"] is not False
                or root["workspace_member"] is not False):
            raise ValueError(f"expected {MODULE}@{version} from the registry")
    elif source["kind"] != "local" or Path(source["path"]).resolve() != local:
        raise ValueError(f"consumer did not resolve the extracted {MODULE}@{version}")


def ssh_example():
    # The documentation and policies are test inputs, not required package contents.
    doc = (ROOT / "docs/m12.md").read_text(encoding="utf-8")
    block = re.search(r"^```moonbit\n(.*?)^```$", doc, re.MULTILINE | re.DOTALL)
    if not block or "fn check_ssh(" not in block[1]:
        raise ValueError("expected check_ssh in the first M12 MoonBit block")
    before = (ROOT / "examples/compare/after.v4").read_text(encoding="utf-8")
    after = (ROOT / "examples/range-demo/candidate.v4").read_text(encoding="utf-8")
    if after.count("192.0.2.10/32") != 1 or after.replace("192.0.2.10/32", "192.0.2.0/24") != before:
        raise ValueError("expected only the documented SSH rule to change")
    program = "///|\n" + block[1] + """
///|
fn lost(before : Bytes, after : Bytes, allowed : String) -> UInt {
  let report = check_ssh(before, after).unwrap()
  guard report.complete() else { abort("incomplete SSH comparison") }
  let subnet = @fw.Ipv4Cidr::parse("192.0.2.0/24").unwrap().to_range()
  let retained = @fw.Ipv4Cidr::parse(allowed).unwrap().to_range()
  let mut count = 0U
  let mut covered = 0U
  for cell in report.cells {
    guard cell.src is V4(src) else { abort("expected IPv4") }
    guard src.start == subnet.start + covered && subnet.contains(src) else {
      abort("gap or overlap in SSH coverage")
    }
    let size = src.end - src.start + 1U
    covered += size
    match cell.outcome {
      Compared(_, Accept, Drop) if src.end < retained.start || src.start > retained.end => count += size
      Compared(_, Accept, Accept) if retained.contains(src) => ()
      _ => abort("unexpected SSH outcome")
    }
  }
  guard covered == 256U else { abort("expected a complete /24") }
  count
}

///|
fn main {
"""
    program += f"  let before = b{json.dumps(before)}\n"
    for cidr in ("192.0.2.10/32", "192.0.2.0/25", "192.0.2.0/24"):
        policy = after.replace("192.0.2.10/32", cidr)
        program += f"  println(lost(before, b{json.dumps(policy)}, {json.dumps(cidr)}))\n"
    return program + "}\n"


def check_consumer(folder, version, no_update, *, with_range=False):
    # A workspace override could silently replace the requested registry module.
    if any((parent / "moon.work").exists() for parent in (folder, *folder.parents)):
        raise SystemExit("Choose a temporary directory outside any MoonBit workspace")
    (folder / "moon.mod").write_text(
        'name = "scratch/fwcheck_consumer"\nversion = "0.0.1"\n', encoding="utf-8"
    )
    flags = ["--no-update"] if no_update else []
    moon(folder, "add", *flags, f"{MODULE}@{version}")
    check_dependency(json.loads(moon(folder, "tree", "--json")), folder, version)
    installed = folder / ".mooncakes" / MODULE
    if module_version(installed) != version:
        raise SystemExit(f"Resolved a different version than {MODULE}@{version}")
    if with_range:
        check_range(folder, installed)
    else:
        check_readme(folder, installed)


def check_readme(folder, library):
    readme = (library / "README.md").read_text(encoding="utf-8")
    section = readme.partition("\n## 库调用示例\n")[2].partition("\n## ")[0]
    example = re.search(r"^```moonbit\n(.+?)^```$", section, re.MULTILINE | re.DOTALL)
    if not example:
        raise SystemExit("README has no MoonBit library example")
    (folder / "moon.pkg").write_text(
        f'import {{ "{MODULE}", }}\npkgtype(kind: "executable")\n', encoding="utf-8"
    )
    (folder / "main.mbt").write_text(
        "///|\nfn main {\nprintln(@moon_fwcheck.version())\n"
        + example[1] + "\nprintln(report)\n}\n", encoding="utf-8"
    )
    stdout = moon(folder, "run", ".", "--target", "wasm", "--release", "--frozen")
    banner, _, output = stdout.partition(b"\n")
    if banner.rstrip(b"\r") != f"moon-fwcheck {module_version(library)}".encode():
        raise SystemExit("Library version and moon.mod disagree")
    try:
        report = json.loads(output)
        run, = report["runs"]
        result, = run["results"]
        trace = result["properties"]
        actual = (
            report["version"], run["tool"]["driver"]["name"], result["ruleId"],
            trace["table"], trace["entryChain"],
            trace["packet"]["protocol"], trace["packet"]["destinationPort"],
            trace["outcome"]["kind"], trace["outcome"]["verdict"], trace["stopSpan"]["line"],
        )
    except (ValueError, KeyError, TypeError):
        raise SystemExit("Expected one SARIF run containing only the README trace") from None
    expected = ("2.1.0", "moon-fwcheck", "TRACE001", "filter", "INPUT", "tcp", 443, "ruleVerdict", "ACCEPT", 3)
    if actual != expected:
        raise SystemExit(f"Unexpected README trace: expected {expected!r}, got {actual!r}")
    return stdout


def check_range(consumer, library):
    if not (library / "range/moon.pkg").is_file():
        raise ValueError(f"{MODULE}@{module_version(library)} has no range package")
    wasm = check_readme(consumer, library)
    if moon(consumer, "run", ".", "--target", "js", "--release", "--frozen") != wasm:
        raise ValueError("README version or SARIF output differs between Wasm and JS")
    ssh = consumer / "ssh"
    ssh.mkdir()
    (ssh / "moon.pkg").write_text(
        f'import {{ "{MODULE}" @fw, "{MODULE}/range", }}\npkgtype(kind: "executable")\n',
        encoding="utf-8",
    )
    (ssh / "main.mbt").write_text(ssh_example(), encoding="utf-8")
    for target in ("wasm", "js"):
        flags = ("--target", target, "--release", "--frozen")
        counts = moon(consumer, "run", "ssh", *flags).splitlines()
        if counts != [b"255", b"128", b"0"]:
            raise ValueError(f"{target} check_ssh: unexpected loss counts {counts!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", help="exact Mooncakes version (default: checkout moon.mod)")
    parser.add_argument("--no-update", action="store_true", help="skip refreshing the registry index")
    parser.add_argument("--range", action="store_true",
                        help="check README and M12 SSH on Wasm and JS (requires range and Node.js)")
    args = parser.parse_args()
    version = module_version(ROOT) if args.version is None else args.version
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
        parser.error("expected a version such as 0.2.0")
    try:
        with tempfile.TemporaryDirectory(prefix="fwcheck-consumer-") as tmp:
            check_consumer(Path(tmp).resolve(), version, args.no_update, with_range=args.range)
    except OSError as exc:
        raise SystemExit(f"Consumer project I/O failed ({exc.strerror})") from None
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise SystemExit(f"FAIL published package: {exc}") from None
    targets = "Wasm + JS" if args.range else "Wasm"
    ssh = ", check_ssh 255/128/0" if args.range else ""
    print(f"PASS {MODULE}@{version} published README: {targets} SARIF 2.1.0 TRACE001 filter/INPUT ACCEPT L3{ssh}")


if __name__ == "__main__":
    main()
