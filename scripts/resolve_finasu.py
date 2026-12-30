#!/usr/bin/env python3
"""Resolve the FinaSU source commit and manager signing certificate."""

import argparse
import io
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "finasu_compat"))
from extract_manager_cert import extract_certs

REPO = "LyraVoid/FinaSU"
API = "https://api.github.com"
USER_AGENT = "Garnet-Kernel-Build"
TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()


class _StripAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if urllib.parse.urlparse(newurl).hostname != urllib.parse.urlparse(req.full_url).hostname:
            new_req.remove_header("Authorization")
        return new_req


OPENER = urllib.request.build_opener(_StripAuthOnRedirect())


def request(url, dest=None):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if TOKEN:
        headers["Authorization"] = "Bearer " + TOKEN
    last_error = None
    for attempt in range(1, 4):
        req = urllib.request.Request(url, headers=headers)
        try:
            with OPENER.open(req, timeout=60) as resp:
                if dest is not None:
                    with open(dest, "wb") as out:
                        while True:
                            chunk = resp.read(1024 * 1024)
                            if not chunk:
                                break
                            out.write(chunk)
                    return None
                return resp.read()
        except Exception as exc:
            last_error = exc
            if attempt < 3:
                time.sleep(3 * attempt)
    raise RuntimeError(f"request failed for {url}: {last_error}")


def get_json(url):
    data = request(url)
    return json.loads(data.decode("utf-8"))


def download(url, dest):
    request(url, dest)


def parse_manager_version(name):
    base = re.sub(
        r"-(arm64-v8a|armeabi-v7a|armv7|riscv64|x86_64|x86|universal)-release\.apk$",
        ".apk",
        os.path.basename(name),
        flags=re.IGNORECASE,
    )
    matches = re.findall(r"_([0-9]+)", base)
    return matches[-1] if matches else ""


def select_apk(names):
    candidates = [
        n for n in names
        if n.lower().endswith(".apk")
        and not re.search(r"debug|spoofed", n, re.IGNORECASE)
    ]
    if not candidates:
        candidates = [n for n in names if n.lower().endswith(".apk")]
    if not candidates:
        raise RuntimeError("no APK found in manager artifact")

    def rank(name):
        lower = name.lower()
        if "universal" in lower:
            return 0
        if "arm64" in lower:
            return 1
        return 2

    return sorted(candidates, key=rank)[0]


def cert_from_apk(path):
    with open(path, "rb") as fh:
        data = fh.read()
    seen = set()
    for der in extract_certs(data):
        digest = __import__("hashlib").sha256(der).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        return f"0x{len(der):04x}", digest
    raise RuntimeError("no APK signing certificate found")


def resolve_tag_commit(tag):
    encoded = urllib.parse.quote(tag, safe="")
    ref = get_json(f"{API}/repos/{REPO}/git/ref/tags/{encoded}")
    obj = ref["object"]
    if obj["type"] == "tag":
        annotated = get_json(f"{API}/repos/{REPO}/git/tags/{obj['sha']}")
        return annotated["object"]["sha"]
    return obj["sha"]


def resolve_release():
    rel = get_json(f"{API}/repos/{REPO}/releases/latest")
    assets = [a for a in rel.get("assets", []) if a.get("name", "").lower().endswith(".apk")]
    if not assets:
        raise RuntimeError(f"release {rel.get('tag_name')} has no APK asset")
    assets.sort(key=lambda a: 0 if "universal" in a["name"].lower() else 1)
    asset = assets[0]
    tag = rel["tag_name"]
    ref = resolve_tag_commit(tag)
    with tempfile.TemporaryDirectory() as tmp:
        apk = os.path.join(tmp, os.path.basename(asset["name"]))
        download(asset["browser_download_url"], apk)
        size, digest = cert_from_apk(apk)
        version = parse_manager_version(asset["name"])
    return {
        "ref": ref,
        "cert_size": size,
        "cert_hash": digest,
        "manager_version": version,
        "source": "release",
        "tag": tag,
        "apk": asset["name"],
    }


def resolve_latest():
    runs = get_json(
        f"{API}/repos/{REPO}/actions/workflows/build-manager.yml/runs"
        "?status=success&branch=master&per_page=30"
    )
    run = None
    artifact = None
    for candidate in runs.get("workflow_runs", []):
        if candidate.get("head_branch") not in (None, "master"):
            continue
        arts = get_json(f"{API}/repos/{REPO}/actions/runs/{candidate['id']}/artifacts")
        for art in arts.get("artifacts", []):
            if art.get("name") == "manager" and not art.get("expired"):
                run = candidate
                artifact = art
                break
        if artifact is not None:
            break
    if run is None or artifact is None:
        raise RuntimeError("no successful build-manager.yml run with a 'manager' artifact")

    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, "manager.zip")
        download(f"{API}/repos/{REPO}/actions/artifacts/{artifact['id']}/zip", archive)
        with zipfile.ZipFile(archive) as zf:
            apk_names = [n for n in zf.namelist() if n.lower().endswith(".apk")]
            if not apk_names:
                raise RuntimeError("manager artifact contains no APK")
            chosen = select_apk([os.path.basename(n) for n in apk_names])
            member = next(n for n in apk_names if os.path.basename(n) == chosen)
            apk = os.path.join(tmp, chosen)
            with zf.open(member) as src, open(apk, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
        size, digest = cert_from_apk(apk)
        version = parse_manager_version(chosen)
    return {
        "ref": run["head_sha"],
        "cert_size": size,
        "cert_hash": digest,
        "manager_version": version,
        "source": "latest",
        "tag": "",
        "apk": chosen,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--channel", choices=("release", "latest"), required=True)
    parser.add_argument("--output", default=os.environ.get("GITHUB_OUTPUT"))
    args = parser.parse_args()

    info = None
    if args.channel == "latest":
        try:
            info = resolve_latest()
        except Exception as exc:
            print(f"WARNING: latest FinaSU manager unavailable ({exc}); falling back to release", file=sys.stderr)
            info = resolve_release()
    else:
        try:
            info = resolve_release()
        except Exception as exc:
            print(f"WARNING: FinaSU release unavailable ({exc}); falling back to latest CI build", file=sys.stderr)
            if TOKEN:
                info = resolve_latest()
            else:
                raise

    print(
        f"FinaSU source={info['source']} ref={info['ref']} "
        f"manager={info['manager_version']} apk={info['apk']} "
        f"cert_size={info['cert_size']} cert_hash={info['cert_hash']}",
        file=sys.stderr,
    )
    lines = [
        f"ref={info['ref']}",
        f"cert_size={info['cert_size']}",
        f"cert_hash={info['cert_hash']}",
        f"manager_version={info['manager_version']}",
        f"source={info['source']}",
        f"tag={info['tag']}",
        f"apk={info['apk']}",
    ]
    text = "\n".join(lines) + "\n"
    if args.output:
        with open(args.output, "a", encoding="utf-8") as out:
            out.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
