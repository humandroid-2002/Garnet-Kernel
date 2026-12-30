#!/usr/bin/env python3
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


def env_true(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def needed_sources():
    names = set()
    enable_susfs = env_true("ENABLE_SUSFS")
    use_zram = env_true("USE_ZRAM", True)
    use_bbg = env_true("USE_BBG", True)
    use_min_kdp = env_true("USE_MIN_KDP", True)
    use_net = env_true("USE_NET_ENHANCE")
    use_rekernel = env_true("USE_REKERNEL")
    use_nomount = env_true("USE_NOMOUNT")
    cve = env_true("CVE_PATCH") or env_true("CVE_2026_43499_PATCH")
    supp_op = env_true("SUPP_OP")
    droidspaces = os.environ.get("DROIDSPACES", "off").strip()
    ntsync = env_true("DROIDSPACES_NTSYNC")

    if use_zram or cve or supp_op or use_net:
        names.add("anykernel")
    if enable_susfs:
        names.add("action_build")
        names.add("susfs")
    if use_zram:
        names.add("sukisu_patch")
    if use_bbg:
        names.add("bbg")
    if use_min_kdp or use_net or (droidspaces != "off" and ntsync):
        names.add("kernel_patches")
    if droidspaces != "off":
        names.add("droidspaces")
    if use_rekernel:
        names.add("rekernel")
    if use_nomount:
        names.add("nomount")
    return names


def source_specs():
    android = os.environ.get("ANDROID_VERSION", "android15")
    kernel = os.environ.get("KERNEL_VERSION", "6.6")
    return {
        "anykernel": ("https://github.com/LingLuo17/AnyKernel3.git", None),
        "action_build": ("https://github.com/Numbersf/Action-Build.git", None),
        "bbg": ("https://github.com/vc-teahouse/Baseband-guard.git", None),
        "kernel_patches": ("https://github.com/WildKernels/kernel_patches.git", None),
        "sukisu_patch": ("https://github.com/ShirkNeko/SukiSU_patch.git", None),
        "droidspaces": ("https://github.com/ravindu644/Droidspaces-OSS.git", None),
        "rekernel": ("https://github.com/Sakion-Team/Re-Kernel.git", None),
        "nomount": ("https://github.com/maxsteeel/nomount.git", None),
        "susfs": ("https://gitlab.com/simonpunk/susfs4ksu.git", f"gki-{android}-{kernel}"),
    }


def git_output(path, *args):
    result = subprocess.run(
        ["git", "-C", str(path), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=120,
    )
    return result.stdout.strip()


def clone_source(name, url, branch, dest):
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    env.setdefault("GIT_HTTP_LOW_SPEED_LIMIT", "1000")
    env.setdefault("GIT_HTTP_LOW_SPEED_TIME", "60")
    last_error = None
    for attempt in range(1, 4):
        shutil.rmtree(dest, ignore_errors=True)
        dest.parent.mkdir(parents=True, exist_ok=True)
        cmd = ["git", "clone", "--quiet", "--depth", "1", "--single-branch"]
        if branch:
            cmd.extend(["--branch", branch])
        cmd.extend([url, str(dest)])
        try:
            subprocess.run(cmd, check=True, env=env, timeout=600)
            sha = git_output(dest, "rev-parse", "HEAD")
            date = git_output(dest, "log", "-1", "--format=%cI")
            ref = git_output(dest, "rev-parse", "--abbrev-ref", "HEAD")
            if ref == "HEAD" and branch:
                ref = branch
            shutil.rmtree(dest / ".git", ignore_errors=True)
            return {"repo": url, "branch": ref, "commit": sha, "date": date}
        except Exception as exc:
            last_error = exc
            print(f"::warning::clone {name} fallito (tentativo {attempt}/3): {exc}", file=sys.stderr)
            if attempt < 3:
                time.sleep(5 * attempt)
    raise RuntimeError(f"impossibile clonare {name} da {url}: {last_error}")


def write_summary(metadata):
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    lines = [
        "### Feature sources",
        "",
        "| Source | Branch | Commit |",
        "| --- | --- | --- |",
    ]
    for name, info in sorted(metadata["sources"].items()):
        lines.append(f"| {name} | {info['branch']} | `{info['commit']}` |")
    lines.append("")
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=os.environ.get("FEATURES_DIR", "/tmp/garnet-features"))
    args = parser.parse_args()

    output = Path(args.output).resolve()
    sources_dir = output / "sources"
    sources_dir.mkdir(parents=True, exist_ok=True)

    needed = needed_sources()
    specs = source_specs()
    metadata = {
        "android_version": os.environ.get("ANDROID_VERSION", "android15"),
        "kernel_version": os.environ.get("KERNEL_VERSION", "6.6"),
        "sources": {},
    }

    print(f"==> Recupero sorgenti feature upstream in {output}")
    for name in sorted(needed):
        url, branch = specs[name]
        print(f"    {name}: {url}" + (f" ({branch})" if branch else ""))
        info = clone_source(name, url, branch, sources_dir / name)
        metadata["sources"][name] = info
        print(f"        {info['branch']} @ {info['commit']} ({info['date']})")

    metadata_path = output / "metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_summary(metadata)
    print(f"    metadata: {metadata_path}")



if __name__ == "__main__":
    main()
