"""Run the checkout's README example from an independent MoonBit consumer."""

import json
import tempfile
from pathlib import Path

from check_package import MODULE, ROOT, check_readme, module_version, moon


def check_source(workspace, version):
    consumer = workspace / "consumer"
    consumer.mkdir()
    (consumer / "moon.mod").write_text(
        'name = "scratch/fwcheck_consumer"\nversion = "0.0.1"\n'
        f'import {{ "{MODULE}@{version}", }}\n',
        encoding="utf-8",
    )
    moon(workspace, "work", "init", "consumer", str(ROOT))

    # A registry cache can contain the very same module name and version.
    # Check the consumer's dependency edge, not just workspace membership.
    graph = json.loads(moon(consumer, "tree", "--json"))
    sources = [
        graph["modules"][edge["to"]]["source"] for edge in graph["edges"]
        if edge["from"] == graph["root"] and edge["name"] == MODULE
    ]
    if len(sources) != 1:
        raise SystemExit(f"Expected exactly one consumer dependency on {MODULE}")
    source = sources[0]
    if source["kind"] != "local" or Path(source["path"]).resolve() != ROOT:
        raise SystemExit(f"Expected {MODULE} to resolve to the local checkout")
    check_readme(consumer, ROOT)


def main():
    version = module_version(ROOT)
    with tempfile.TemporaryDirectory(prefix="fwcheck-source-") as tmp:
        check_source(Path(tmp).resolve(), version)
    print(f"PASS {MODULE}@{version} local README: Wasm SARIF 2.1.0 TRACE001 filter/INPUT TCP 443 ACCEPT L3")


if __name__ == "__main__":
    main()
