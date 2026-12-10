"""Print Cargo target arguments for one half of the bald linker suite."""

import argparse
import json
from pathlib import Path
import subprocess


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", choices=("1", "2"))
    shard = parser.parse_args().shard
    metadata = subprocess.check_output(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"])
    package = next(package for package in json.loads(metadata)["packages"] if package["name"] == "bald")
    first_shard = set(Path(".github/linker-test-shard-1.txt").read_text().splitlines())
    arguments = []
    for target in package["targets"]:
        kind = target["kind"]
        if target["doctest"] or (target["test"] and kind not in (["bin"], ["test"])):
            raise SystemExit(f"Unsupported linker test target: {target}")
        if target["test"] and (target["name"] in first_shard) == (shard == "1"):
            arguments.extend(("--bin" if kind == ["bin"] else "--test", target["name"]))
    if not arguments:
        raise SystemExit(f"No linker test targets selected for shard {shard}")
    print(*arguments, sep="\n")


if __name__ == "__main__":
    main()
