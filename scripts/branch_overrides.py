#!/usr/bin/env python3
import argparse
import json
import os
import re
import subprocess
import sys

KNOWN_KEYS = (
    "kernel",
    "devicetree",
    "modules",
    "anykernel3",
    "ksu",
    "ksu_susfs",
    "ksun",
    "ksun_susfs",
    "bakasu",
    "bakasu_susfs",
    "sukisu",
    "sukisu_susfs",
    "finasu",
    "finasu_susfs",
)


def validate_branch(key: str, value: str) -> str:
    if value.startswith("-"):
        raise SystemExit(f"Branch non valido per {key}: {value}")
    check = subprocess.run(
        ["git", "check-ref-format", "--branch", value],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if check.returncode != 0:
        raise SystemExit(f"Branch non valido per {key}: {value}")
    return value


def parse_overrides(text: str) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for raw in re.split(r"[\n,;]+", text or ""):
        item = raw.strip()
        if not item:
            continue
        if "=" not in item:
            raise SystemExit(
                f"Override branch non valido '{item}': usa chiave=branch "
                f"(chiavi: {', '.join(KNOWN_KEYS)})"
            )
        key, value = item.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key not in KNOWN_KEYS:
            raise SystemExit(
                f"Chiave branch sconosciuta '{key}'. Valide: {', '.join(KNOWN_KEYS)}"
            )
        if key in overrides:
            raise SystemExit(f"Chiave branch duplicata: {key}")
        if value:
            value = validate_branch(key, value)
        overrides[key] = value
    return overrides


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=os.environ.get("BRANCH_INPUT", ""))
    parser.add_argument("--output", default="")
    args = parser.parse_args()

    overrides = parse_overrides(args.input)
    compact = json.dumps(overrides, separators=(",", ":"))
    print(f"Branch overrides: {compact or 'nessuno (default repo)'}", file=sys.stderr)
    if args.output:
        with open(args.output, "a", encoding="utf-8") as out:
            out.write(f"branches={compact}\n")
    else:
        print(compact)


if __name__ == "__main__":
    main()
