#!/usr/bin/env python3
import argparse
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from resolve_finasu import API, download, parse_manager_version, select_apk


def verify_version(filename: str, expected: str) -> None:
    version = parse_manager_version(filename)
    if not version:
        raise RuntimeError(f"impossibile leggere la versione manager da {filename}")
    if version != expected:
        raise RuntimeError(
            f"versione manager non corrispondente per {filename}: {version} != {expected}"
        )


def install_release(output_dir: Path, url: str, asset: str, expected: str) -> list[Path]:
    if not url or not asset:
        raise RuntimeError("manager release URL o asset mancante")
    name = os.path.basename(asset)
    verify_version(name, expected)
    dest = output_dir / name
    download(url, str(dest))
    return [dest]


def install_run(output_dir: Path, owner: str, repo: str, artifacts: str, expected: str) -> list[Path]:
    items = [item for item in artifacts.split(",") if item.strip()]
    if not items:
        raise RuntimeError("nessun artifact manager specificato")
    installed = []
    for item in items:
        if ":" not in item:
            raise RuntimeError(f"artifact manager non valido: {item}")
        artifact_id, artifact_name = item.split(":", 1)
        artifact_url = f"{API}/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/zip"
        with tempfile.TemporaryDirectory() as tmp:
            archive = os.path.join(tmp, "manager.zip")
            download(artifact_url, archive)
            with zipfile.ZipFile(archive) as zf:
                entries = [n for n in zf.namelist() if n.lower().endswith(".apk")]
                if not entries:
                    raise RuntimeError(f"artifact {artifact_name} senza APK")
                chosen = select_apk([os.path.basename(n) for n in entries])
                verify_version(chosen, expected)
                member = next(n for n in entries if os.path.basename(n) == chosen)
                dest = output_dir / chosen
                if dest.exists() and dest.name in {p.name for p in installed}:
                    continue
                with zf.open(member) as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                installed.append(dest)
    return installed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--source", choices=("run", "release"), required=True)
    parser.add_argument("--artifacts", default="")
    parser.add_argument("--release-url", default="")
    parser.add_argument("--release-asset", default="")
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if args.source == "run":
        paths = install_run(
            output_dir, args.owner, args.repo, args.artifacts, args.expected_version
        )
    else:
        paths = install_release(
            output_dir, args.release_url, args.release_asset, args.expected_version
        )
    for path in paths:
        print(f"Manager: {path} (version={parse_manager_version(path.name)})")
    if not paths:
        raise RuntimeError("nessun APK manager installato")
    return 0


if __name__ == "__main__":
    sys.exit(main())
