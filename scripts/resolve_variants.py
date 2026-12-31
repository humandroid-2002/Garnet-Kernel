#!/usr/bin/env python3
import argparse
import datetime
import json
import os
import re
import sys
import tempfile
import urllib.parse
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from resolve_finasu import (
    API,
    cert_from_apk,
    download,
    get_json,
    parse_manager_version,
    select_apk,
)

VARIANT_ORDER = [
    "Vanilla",
    "KSU",
    "KSU_SUSFS",
    "KSUN",
    "KSUN_SUSFS",
    "BAKASU",
    "BAKASU_SUSFS",
    "SUKISU",
    "SUKISU_SUSFS",
    "FINASU",
    "FINASU_SUSFS",
]

VARIANT_SPECS = {
    "Vanilla": {"root_variant": "none", "enable_ksu": False, "susfs": False},
    "KSU": {"root_variant": "KernelSU", "enable_ksu": True, "susfs": False},
    "KSU_SUSFS": {"root_variant": "KernelSU", "enable_ksu": True, "susfs": True},
    "KSUN": {"root_variant": "KernelSU-Next", "enable_ksu": True, "susfs": False},
    "KSUN_SUSFS": {
        "root_variant": "KernelSU-Next",
        "enable_ksu": True,
        "susfs": True,
        "manager_key": "KernelSU-Next",
        "root_repo": "pershoot/KernelSU-Next",
        "root_branch": "dev-susfs",
    },
    "BAKASU": {"root_variant": "BakaSU", "enable_ksu": True, "susfs": False},
    "BAKASU_SUSFS": {"root_variant": "BakaSU", "enable_ksu": True, "susfs": True},
    "SUKISU": {"root_variant": "SukiSU-Nova", "enable_ksu": True, "susfs": False},
    "SUKISU_SUSFS": {
        "root_variant": "SukiSU-Nova",
        "enable_ksu": True,
        "susfs": True,
        "root_repo": "SukiSU-Nova/SukiSU-Nova",
        "root_branch": "builtin",
    },
    "FINASU": {"root_variant": "FinaSU", "enable_ksu": True, "susfs": False},
    "FINASU_SUSFS": {"root_variant": "FinaSU", "enable_ksu": True, "susfs": True},
}

MANAGERS = {
    "KernelSU": {
        "owner": "tiann",
        "repo": "KernelSU",
        "workflow": "build-manager.yml",
        "branch": "main",
        "required_artifacts": ["manager"],
        "include_artifacts": ["manager"],
        "version_artifact": "manager",
        "root_repo": "tiann/KernelSU",
        "root_branch": "main",
        "release_only": False,
    },
    "KernelSU-Next": {
        "owner": "KernelSU-Next",
        "repo": "KernelSU-Next",
        "workflow": "build-manager-ci.yml",
        "branch": "dev",
        "required_artifacts": ["manager"],
        "include_artifacts": ["manager", "manager-spoofed"],
        "version_artifact": "manager",
        "root_repo": "KernelSU-Next/KernelSU-Next",
        "root_branch": "dev",
        "release_only": False,
    },
    "BakaSU": {
        "owner": "Baka-SU",
        "repo": "BakaSU",
        "workflow": "build-manager.yml",
        "branch": "main",
        "required_artifacts": ["Manager-release"],
        "include_artifacts": ["Manager-release"],
        "version_artifact": "Manager-release",
        "root_repo": "Baka-SU/BakaSU",
        "root_branch": "main",
        "release_only": False,
    },
    "FinaSU": {
        "owner": "LyraVoid",
        "repo": "FinaSU",
        "workflow": "build-manager.yml",
        "branch": "master",
        "required_artifacts": ["manager"],
        "include_artifacts": ["manager"],
        "version_artifact": "manager",
        "root_repo": "LyraVoid/FinaSU",
        "root_branch": "master",
        "release_only": False,
        "needs_cert": True,
    },
    "SukiSU-Nova": {
        "owner": "SukiSU-Nova",
        "repo": "SukiSU-Nova",
        "root_repo": "SukiSU-Nova/SukiSU-Nova",
        "root_branch": "main",
        "release_only": True,
        "release_arch": "arm64-v8a",
    },
}

ALIASES = {}
for _name in VARIANT_ORDER:
    _key = re.sub(r"[^A-Z0-9]+", "_", _name.upper()).strip("_")
    ALIASES[_key] = _name
ALIASES.update(
    {
        "KERNELSU": "KSU",
        "KERNELSU_SUSFS": "KSU_SUSFS",
        "KERNELSU_NEXT": "KSUN",
        "KERNELSU_NEXT_SUSFS": "KSUN_SUSFS",
        "KSU_NEXT": "KSUN",
        "KSU_NEXT_SUSFS": "KSUN_SUSFS",
        "BAKA": "BAKASU",
        "BAKA_SUSFS": "BAKASU_SUSFS",
        "SUKI": "SUKISU",
        "SUKI_SUSFS": "SUKISU_SUSFS",
    }
)


def parse_variants(raw: str) -> list[str]:
    text = (raw or "all").strip()
    if not text or text.lower() == "all":
        return list(VARIANT_ORDER)
    selected = set()
    for token in re.split(r"[\s,;]+", text):
        if not token:
            continue
        if token.lower() == "all":
            return list(VARIANT_ORDER)
        key = re.sub(r"[^A-Z0-9]+", "_", token.upper()).strip("_")
        if key not in ALIASES:
            valid = ", ".join(VARIANT_ORDER)
            raise SystemExit(f"Variante sconosciuta: {token}. Valide: {valid}")
        selected.add(ALIASES[key])
    return [v for v in VARIANT_ORDER if v in selected]


def resolve_tag_commit(repo: str, tag: str) -> str:
    encoded = urllib.parse.quote(tag, safe="")
    ref = get_json(f"{API}/repos/{repo}/git/ref/tags/{encoded}")
    obj = ref["object"]
    if obj["type"] == "tag":
        annotated = get_json(f"{API}/repos/{repo}/git/tags/{obj['sha']}")
        return annotated["object"]["sha"]
    return obj["sha"]


def find_latest_run(spec: dict):
    url = (
        f"{API}/repos/{spec['owner']}/{spec['repo']}/actions/workflows/"
        f"{spec['workflow']}/runs?status=success&branch={spec['branch']}&per_page=30"
    )
    runs = get_json(url).get("workflow_runs", [])
    for run in runs:
        if run.get("head_branch") not in (None, spec["branch"]):
            continue
        arts = get_json(
            f"{API}/repos/{spec['owner']}/{spec['repo']}/actions/runs/{run['id']}/artifacts?per_page=100"
        ).get("artifacts", [])
        active = {a["name"]: a for a in arts if not a.get("expired")}
        if all(name in active for name in spec["required_artifacts"]):
            return run, active
    raise RuntimeError(
        f"no successful {spec['workflow']} run with artifacts {spec['required_artifacts']}"
    )


def choose_release_asset(assets: list[dict], spec: dict) -> dict:
    apks = [a for a in assets if a.get("name", "").lower().endswith(".apk")]
    if not apks:
        raise RuntimeError("release has no APK asset")
    arch = spec.get("release_arch", "")
    candidates = [
        a for a in apks
        if not re.search(r"debug|spoofed", a["name"], re.IGNORECASE)
    ] or apks
    if arch:
        for asset in candidates:
            if arch.lower() in asset["name"].lower():
                return asset
    def rank(asset: dict) -> tuple[int, str]:
        lower = asset["name"].lower()
        if "universal" in lower:
            return (0, lower)
        if "arm64" in lower:
            return (1, lower)
        if "armeabi" in lower:
            return (2, lower)
        return (3, lower)
    return sorted(candidates, key=rank)[0]


def inspect_artifact(spec: dict, artifact: dict, need_cert: bool):
    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, "artifact.zip")
        download(
            f"{API}/repos/{spec['owner']}/{spec['repo']}/actions/artifacts/{artifact['id']}/zip",
            archive,
        )
        with zipfile.ZipFile(archive) as zf:
            apk_entries = [n for n in zf.namelist() if n.lower().endswith(".apk")]
            if not apk_entries:
                raise RuntimeError(f"artifact {artifact['name']} contains no APK")
            chosen = select_apk([os.path.basename(n) for n in apk_entries])
            version = parse_manager_version(chosen)
            if not version:
                raise RuntimeError(f"cannot parse manager version from {chosen}")
            cert = None
            if need_cert:
                member = next(n for n in apk_entries if os.path.basename(n) == chosen)
                apk = os.path.join(tmp, chosen)
                with zf.open(member) as src, open(apk, "wb") as dst:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        dst.write(chunk)
                cert = cert_from_apk(apk)
    return version, cert, chosen


def build_run_manager(spec: dict, run: dict, active: dict):
    owner, repo = spec["owner"], spec["repo"]
    artifact = active[spec["version_artifact"]]
    version, cert, chosen = inspect_artifact(spec, artifact, bool(spec.get("needs_cert")))
    artifacts = []
    for name in spec["include_artifacts"]:
        if name in active:
            artifacts.append(f"{active[name]['id']}:{name}")
    print(
        f"{owner}/{repo}: run={run['id']} head={run['head_sha']} "
        f"manager={version} apk={chosen} artifacts={','.join(artifacts)}",
        file=sys.stderr,
    )
    return {
        "manager_source": "run",
        "manager_owner": owner,
        "manager_repo": repo,
        "manager_run_id": str(run["id"]),
        "manager_commit": run["head_sha"],
        "manager_tag": "",
        "manager_artifacts": ",".join(artifacts),
        "manager_release_url": "",
        "manager_release_asset": "",
        "manager_version": version,
        "manager_apk": chosen,
        "cert_size": cert[0] if cert else "",
        "cert_hash": cert[1] if cert else "",
    }


def build_release_manager(spec: dict, rel: dict):
    owner, repo = spec["owner"], spec["repo"]
    asset = choose_release_asset(rel.get("assets", []), spec)
    version = parse_manager_version(asset["name"])
    if not version:
        raise RuntimeError(f"cannot parse manager version from release asset {asset['name']}")
    commit = resolve_tag_commit(f"{owner}/{repo}", rel["tag_name"])
    cert = None
    if spec.get("needs_cert"):
        with tempfile.TemporaryDirectory() as tmp:
            apk = os.path.join(tmp, os.path.basename(asset["name"]))
            download(asset["browser_download_url"], apk)
            cert = cert_from_apk(apk)
    print(
        f"{owner}/{repo}: release={rel['tag_name']} commit={commit} "
        f"manager={version} asset={asset['name']}",
        file=sys.stderr,
    )
    return {
        "manager_source": "release",
        "manager_owner": owner,
        "manager_repo": repo,
        "manager_run_id": "",
        "manager_commit": commit,
        "manager_tag": rel["tag_name"],
        "manager_artifacts": "",
        "manager_release_url": asset["browser_download_url"],
        "manager_release_asset": asset["name"],
        "manager_version": version,
        "manager_apk": asset["name"],
        "cert_size": cert[0] if cert else "",
        "cert_hash": cert[1] if cert else "",
    }


def candidate_time(value: str):
    if not value:
        return None
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def resolve_manager(spec: dict):
    candidates = []
    owner, repo = spec["owner"], spec["repo"]
    if not spec.get("release_only"):
        try:
            run, active = find_latest_run(spec)
            run_time = candidate_time(
                run.get("created_at") or run.get("run_started_at") or run.get("updated_at")
            )
            candidates.append(
                {"kind": "run", "time": run_time, "run": run, "active": active}
            )
        except Exception as exc:
            print(
                f"WARNING: {owner}/{repo} latest CI run unavailable ({exc}); trying release",
                file=sys.stderr,
            )
    try:
        rel = get_json(f"{API}/repos/{owner}/{repo}/releases/latest")
        release_time = candidate_time(rel.get("published_at") or rel.get("created_at"))
        candidates.append({"kind": "release", "time": release_time, "release": rel})
    except Exception as exc:
        if not candidates:
            raise
        print(
            f"WARNING: {owner}/{repo} latest release unavailable ({exc}); using CI run",
            file=sys.stderr,
        )
    if not candidates:
        raise RuntimeError(f"no manager source available for {owner}/{repo}")
    floor = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
    candidates.sort(key=lambda item: item["time"] or floor, reverse=True)
    last_error = None
    for candidate in candidates:
        try:
            if candidate["kind"] == "run":
                return build_run_manager(spec, candidate["run"], candidate["active"])
            return build_release_manager(spec, candidate["release"])
        except Exception as exc:
            last_error = exc
            print(
                f"WARNING: {owner}/{repo} {candidate['kind']} manager unavailable ({exc}); trying older source",
                file=sys.stderr,
            )
    raise RuntimeError(f"no usable manager source for {owner}/{repo}: {last_error}")


MANAGER_CACHE = {}


def branch_override(variant: str) -> str:
    raw = os.environ.get("BRANCH_OVERRIDES", "").strip()
    if not raw:
        return ""
    try:
        overrides = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"BRANCH_OVERRIDES non valido: {exc}") from exc
    if not isinstance(overrides, dict):
        raise SystemExit("BRANCH_OVERRIDES deve essere un oggetto JSON")
    value = overrides.get(variant.lower(), "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SystemExit(f"Branch override non stringa per {variant}")
    return value.strip()


def get_manager(manager_key: str):
    if manager_key not in MANAGER_CACHE:
        MANAGER_CACHE[manager_key] = resolve_manager(MANAGERS[manager_key])
    return MANAGER_CACHE[manager_key]


def build_entry(variant: str):
    vspec = VARIANT_SPECS[variant]
    if not vspec["enable_ksu"]:
        return {
            "variant": variant,
            "root_variant": "none",
            "root_repo": "",
            "root_branch": "",
            "enable_ksu": "false",
            "susfs": "false",
            "has_manager": "false",
            "manager_version": "",
            "manager_source": "",
            "manager_owner": "",
            "manager_repo": "",
            "manager_run_id": "",
            "manager_commit": "",
            "manager_tag": "",
            "manager_artifacts": "",
            "manager_release_url": "",
            "manager_release_asset": "",
            "manager_apk": "",
            "finasu_cert_size": "",
            "finasu_cert_hash": "",
        }

    manager_key = vspec.get("manager_key", vspec["root_variant"])
    manager = get_manager(manager_key)
    root_repo = vspec.get("root_repo", MANAGERS[manager_key]["root_repo"])
    root_branch = branch_override(variant) or vspec.get(
        "root_branch", MANAGERS[manager_key]["root_branch"]
    )

    entry = {
        "variant": variant,
        "root_variant": vspec["root_variant"],
        "root_repo": root_repo,
        "root_branch": root_branch,
        "enable_ksu": "true",
        "susfs": "true" if vspec["susfs"] else "false",
        "has_manager": "true",
        "finasu_cert_size": manager["cert_size"] if vspec["root_variant"] == "FinaSU" else "",
        "finasu_cert_hash": manager["cert_hash"] if vspec["root_variant"] == "FinaSU" else "",
    }
    for key in (
        "manager_version",
        "manager_source",
        "manager_owner",
        "manager_repo",
        "manager_run_id",
        "manager_commit",
        "manager_tag",
        "manager_artifacts",
        "manager_release_url",
        "manager_release_asset",
        "manager_apk",
    ):
        entry[key] = manager[key]
    return entry


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--variants", default="all")
    parser.add_argument("--output", default=os.environ.get("GITHUB_OUTPUT"))
    args = parser.parse_args()

    variants = parse_variants(args.variants)
    entries = [build_entry(variant) for variant in variants]
    manager_entries = [entry for entry in entries if entry["has_manager"] == "true"]
    manager_variants = [entry["variant"] for entry in manager_entries]
    matrix = {"include": entries}
    manager_matrix = {"include": manager_entries}
    matrix_json = json.dumps(matrix, separators=(",", ":"))
    manager_matrix_json = json.dumps(manager_matrix, separators=(",", ":"))
    print(f"Varianti selezionate ({len(entries)}): {', '.join(variants)}", file=sys.stderr)
    print(
        f"Manager da scaricare ({len(manager_entries)}): {', '.join(manager_variants) or 'nessuno'}",
        file=sys.stderr,
    )
    if args.output:
        with open(args.output, "a", encoding="utf-8") as out:
            out.write(f"matrix={matrix_json}\n")
            out.write(f"manager_matrix={manager_matrix_json}\n")
            out.write(f"count={len(entries)}\n")
            out.write(f"manager_count={len(manager_entries)}\n")
            out.write(f"variants={','.join(variants)}\n")
            out.write(f"manager_variants={','.join(manager_variants)}\n")
    else:
        print(matrix_json)


if __name__ == "__main__":
    main()
