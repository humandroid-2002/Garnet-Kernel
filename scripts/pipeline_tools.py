#!/usr/bin/env python3
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from resolve_finasu import parse_manager_version


def now_utc():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path, data):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def parse_csv(value):
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def human_bytes(size):
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{int(size)} B"


def workflow_info():
    return {
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "run_number": os.environ.get("GITHUB_RUN_NUMBER", ""),
        "repository": os.environ.get("GITHUB_REPOSITORY", ""),
        "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
        "ref": os.environ.get("GITHUB_REF_NAME", os.environ.get("GITHUB_REF", "")),
        "sha": os.environ.get("GITHUB_SHA", ""),
        "actor": os.environ.get("GITHUB_ACTOR", ""),
        "server_url": os.environ.get("GITHUB_SERVER_URL", "https://github.com"),
    }


def emit_report(kind, variant, checks, output, extra=None):
    passed = bool(checks) and all(item["passed"] for item in checks)
    report = {
        "schema": 1,
        "kind": kind,
        "variant": variant,
        "generated_at": now_utc(),
        "passed": passed,
        "checks": checks,
    }
    if extra:
        report.update(extra)
    if output:
        write_json(output, report)
    for item in checks:
        marker = "PASS" if item["passed"] else "FAIL"
        detail = f" ({item['detail']})" if item.get("detail") else ""
        print(f"{marker} {item['name']}{detail}")
    if not passed:
        for item in checks:
            if not item["passed"]:
                print(
                    f"::error title=Validazione {kind} fallita::{item['name']}: {item.get('detail', '')}",
                    file=sys.stderr,
                )
    return 0 if passed else 1


def add_check(checks, name, passed, detail=""):
    checks.append({"name": name, "passed": bool(passed), "detail": str(detail)})


def read_status_env(path):
    result = {}
    source = Path(path) if path else None
    if not source or not source.exists():
        return result
    for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if key.endswith("_APPLIED") or key.endswith("_SKIPPED"):
            result[key] = value.lower() in ("1", "true", "yes", "on")
    return result


def shell_syntax(path):
    try:
        result = subprocess.run(
            ["sh", "-n", str(path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return result.returncode == 0, (result.stderr or result.stdout).strip()
    except FileNotFoundError:
        return True, "sh non disponibile"


def inspect_wrapper_zip(path):
    try:
        with zipfile.ZipFile(path) as archive:
            bad_entry = archive.testzip()
            if bad_entry:
                return False, f"CRC error: {bad_entry}"
            names = archive.namelist()
            required = [
                "anykernel.sh",
                "META-INF/com/google/android/update-binary",
                "META-INF/com/google/android/updater-script",
                "payload/erofs.zip",
            ]
            missing = [name for name in required if name not in names]
            if missing:
                return False, f"missing {', '.join(missing)}"
            ak3_payloads = sorted(
                name for name in names if re.fullmatch(r"payload/garnet-[^/]*\.zip", name)
            )
            if len(ak3_payloads) != 1:
                return False, f"expected 1 payload/garnet-*.zip, found {len(ak3_payloads)}"
            for name in ("anykernel.sh", "payload/erofs.zip", ak3_payloads[0]):
                if archive.getinfo(name).file_size <= 0:
                    return False, f"empty {name}"
            return True, ak3_payloads[0]
    except (OSError, zipfile.BadZipFile) as exc:
        return False, str(exc)


def inspect_wrapper_dir(path):
    root = Path(path)
    if not root.is_dir():
        return False, f"directory not found: {root}"
    required = [
        "anykernel.sh",
        "META-INF/com/google/android/update-binary",
        "META-INF/com/google/android/updater-script",
        "payload/erofs.zip",
    ]
    missing = [name for name in required if not (root / name).is_file()]
    if missing:
        return False, f"missing {', '.join(missing)}"
    payload_dir = root / "payload"
    ak3_payloads = sorted(
        item.name
        for item in payload_dir.iterdir()
        if item.is_file() and re.fullmatch(r"garnet-[^/]*\.zip", item.name)
    ) if payload_dir.is_dir() else []
    if len(ak3_payloads) != 1:
        return False, f"expected 1 payload/garnet-*.zip, found {len(ak3_payloads)}"
    for name in ("anykernel.sh", "payload/erofs.zip", f"payload/{ak3_payloads[0]}"):
        if (root / name).stat().st_size <= 0:
            return False, f"empty {name}"
    return True, f"payload/{ak3_payloads[0]}"


def write_wrapper_zip(source_dir, destination):
    root = Path(source_dir)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(item for item in root.rglob("*") if item.is_file())
    with zipfile.ZipFile(destination, "w") as archive:
        for item in files:
            arcname = item.relative_to(root).as_posix()
            info = zipfile.ZipInfo.from_file(item, arcname=arcname)
            info.create_system = 3
            mode = 0o100755 if arcname == "META-INF/com/google/android/update-binary" else 0o100644
            info.external_attr = mode << 16
            data = item.read_bytes()
            if arcname.startswith("payload/") and arcname.endswith(".zip"):
                info.compress_type = zipfile.ZIP_STORED
                archive.writestr(info, data, compress_type=zipfile.ZIP_STORED)
            else:
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(
                    info,
                    data,
                    compress_type=zipfile.ZIP_DEFLATED,
                    compresslevel=9,
                )


def cmd_build_metadata(args):
    ak3_dir = Path(args.ak3_dir)
    if not ak3_dir.is_dir():
        print(f"::error::Directory AK3 non trovata: {ak3_dir}", file=sys.stderr)
        return 1
    zip_path = Path(args.zip)
    if not zip_path.is_file():
        print(f"::error::ZIP AK3 non trovato: {zip_path}", file=sys.stderr)
        return 1
    vendor_dir = ak3_dir / "modules" / "vendor" / "lib" / "modules"
    ramdisk_dir = ak3_dir / "vendor_ramdisk" / "lib" / "modules"
    vendor_ko = sorted(vendor_dir.glob("*.ko")) if vendor_dir.is_dir() else []
    ramdisk_ko = sorted(ramdisk_dir.glob("*.ko")) if ramdisk_dir.is_dir() else []
    kernel_release = ""
    if args.build_root:
        release_file = (
            Path(args.build_root)
            / "KERNEL_OBJ"
            / "include"
            / "config"
            / "kernel.release"
        )
        if release_file.is_file():
            kernel_release = release_file.read_text(encoding="utf-8", errors="replace").strip()
    feature_sources = {}
    if args.features_metadata and Path(args.features_metadata).is_file():
        try:
            feature_meta = load_json(args.features_metadata)
            feature_sources = {
                "android_version": feature_meta.get("android_version", ""),
                "kernel_version": feature_meta.get("kernel_version", ""),
                "sources": feature_meta.get("sources", {}),
            }
        except Exception as exc:
            print(f"::warning::Metadata feature non leggibile: {exc}", file=sys.stderr)
    metadata = {
        "schema": 1,
        "generated_at": now_utc(),
        "variant": args.variant,
        "root_variant": args.root_variant,
        "enable_ksu": args.enable_ksu.lower() == "true",
        "susfs": args.susfs.lower() == "true",
        "has_manager": args.has_manager.lower() == "true",
        "manager_version": args.manager_version,
        "manager_apk": args.manager_apk,
        "kernel_release": kernel_release,
        "module_counts": {
            "vendor": len(vendor_ko),
            "vendor_ramdisk": len(ramdisk_ko),
            "total": len(vendor_ko) + len(ramdisk_ko),
        },
        "artifact": {
            "zip_name": zip_path.name,
            "zip_sha256": sha256_file(zip_path),
            "zip_bytes": zip_path.stat().st_size,
        },
        "features": read_status_env(args.status_env),
        "feature_sources": feature_sources,
        "workflow": workflow_info(),
    }
    write_json(args.output, metadata)
    print(
        f"Metadata {args.variant}: release={kernel_release or 'n/a'} "
        f"modules={len(vendor_ko)}+{len(ramdisk_ko)} zip={metadata['artifact']['zip_sha256']}"
    )
    return 0


def cmd_validate_ak3(args):
    artifact = Path(args.artifact_dir)
    checks = []
    add_check(checks, "artifact_dir", artifact.is_dir(), str(artifact))
    required_files = [
        "anykernel.sh",
        "ak3-loader.sh",
        "Image",
        "dtb",
        "dtbo.img",
        "META-INF/com/google/android/update-binary",
    ]
    required_dirs = [
        "META-INF",
        "modules/vendor/lib/modules",
        "vendor_ramdisk/lib/modules",
        "patch",
        "ramdisk",
        "tools",
    ]
    for rel in required_files:
        path = artifact / rel
        add_check(checks, f"file:{rel}", path.is_file() and path.stat().st_size > 0)
    for rel in required_dirs:
        path = artifact / rel
        add_check(checks, f"dir:{rel}", path.is_dir())
    update_binary = artifact / "META-INF/com/google/android/update-binary"
    ok, detail = shell_syntax(update_binary)
    add_check(checks, "update-binary:sh-syntax", ok, detail)
    add_check(checks, "no-git-metadata", not any(artifact.rglob(".git")))
    vendor_dir = artifact / "modules" / "vendor" / "lib" / "modules"
    ramdisk_dir = artifact / "vendor_ramdisk" / "lib" / "modules"
    vendor_ko = sorted(vendor_dir.glob("*.ko")) if vendor_dir.is_dir() else []
    ramdisk_ko = sorted(ramdisk_dir.glob("*.ko")) if ramdisk_dir.is_dir() else []
    add_check(checks, "vendor-module-count", len(vendor_ko) > 0, str(len(vendor_ko)))
    add_check(checks, "ramdisk-module-count", len(ramdisk_ko) > 0, str(len(ramdisk_ko)))
    vendor_dups = sorted({p.name for p in vendor_ko if sum(1 for q in vendor_ko if q.name == p.name) > 1})
    ramdisk_dups = sorted({p.name for p in ramdisk_ko if sum(1 for q in ramdisk_ko if q.name == p.name) > 1})
    add_check(checks, "vendor-module-duplicates", not vendor_dups, ",".join(vendor_dups))
    add_check(checks, "ramdisk-module-duplicates", not ramdisk_dups, ",".join(ramdisk_dups))
    for rel in ("modules/vendor/lib/modules/modules.load", "vendor_ramdisk/lib/modules/modules.load"):
        path = artifact / rel
        entries = [line.strip() for line in path.read_text(errors="replace").splitlines() if line.strip() and not line.startswith("#")] if path.is_file() else []
        add_check(checks, f"nonempty:{rel}", bool(entries), str(len(entries)))
    extra = {
        "module_counts": {"vendor": len(vendor_ko), "vendor_ramdisk": len(ramdisk_ko)},
        "file_count": sum(1 for p in artifact.rglob("*") if p.is_file()) if artifact.is_dir() else 0,
    }
    return emit_report("ak3", args.variant, checks, args.output, extra)


def cmd_validate_kernel(args):
    artifact = Path(args.artifact_dir)
    checks = []
    add_check(checks, "artifact_dir", artifact.is_dir(), str(artifact))
    image = artifact / "Image"
    image_size = image.stat().st_size if image.is_file() else 0
    header = b""
    if image.is_file():
        with open(image, "rb") as handle:
            header = handle.read(0x100)
    add_check(checks, "Image:exists", image_size > 0, human_bytes(image_size))
    add_check(checks, "Image:arm64-magic", len(header) >= 60 and header[0x38:0x3C] == b"ARMd")
    header_image_size = struct.unpack_from("<Q", header, 16)[0] if len(header) >= 24 else 0
    add_check(
        checks,
        "Image:image-size",
        header_image_size == 0 or 64 <= header_image_size <= 1024 * 1024 * 1024,
        f"{header_image_size} (file {image_size})",
    )
    dtb = artifact / "dtb"
    dtb_size = dtb.stat().st_size if dtb.is_file() else 0
    dtb_head = dtb.read_bytes()[:8] if dtb.is_file() else b""
    dtb_total = struct.unpack_from(">I", dtb_head, 4)[0] if len(dtb_head) == 8 else 0
    add_check(checks, "dtb:exists", dtb_size > 0, human_bytes(dtb_size))
    add_check(checks, "dtb:fdt-magic", len(dtb_head) >= 4 and dtb_head[:4] == b"\xd0\x0d\xfe\xed")
    add_check(checks, "dtb:header-size", 40 <= dtb_total <= dtb_size, str(dtb_total))
    dtbo = artifact / "dtbo.img"
    dtbo_size = dtbo.stat().st_size if dtbo.is_file() else 0
    footer = b""
    if dtbo.is_file():
        with open(dtbo, "rb") as handle:
            handle.seek(max(0, dtbo_size - 64))
            footer = handle.read(64)
    add_check(checks, "dtbo:exists", dtbo_size > 0, human_bytes(dtbo_size))
    add_check(checks, "dtbo:page-aligned", dtbo_size > 0 and dtbo_size % 4096 == 0, str(dtbo_size % 4096))
    add_check(checks, "dtbo:avb-footer", len(footer) == 64 and footer[:4] == b"AVBf")
    extra = {"image_bytes": image_size, "dtb_bytes": dtb_size, "dtbo_bytes": dtbo_size}
    return emit_report("kernel", args.variant, checks, args.output, extra)


def elf_info(path):
    with open(path, "rb") as handle:
        header = handle.read(64)
    if len(header) < 64 or header[:4] != b"\x7fELF":
        return False, "not ELF"
    if header[4] != 2 or header[5] != 1:
        return False, "not ELF64 little-endian"
    machine = struct.unpack_from("<H", header, 18)[0]
    if machine != 183:
        return False, f"e_machine={machine}"
    return True, "AArch64 ELF64"


def elf_has_btf(path):
    try:
        with open(path, "rb") as handle:
            header = handle.read(64)
            if len(header) < 64 or header[:4] != b"\x7fELF":
                return False
            endian = "<" if header[5] == 1 else ">"
            shoff = struct.unpack_from(endian + "Q", header, 0x28)[0]
            shentsize = struct.unpack_from(endian + "H", header, 0x3A)[0]
            shnum = struct.unpack_from(endian + "H", header, 0x3C)[0]
            shstrndx = struct.unpack_from(endian + "H", header, 0x3E)[0]
            if not shoff or not shnum or shentsize < 64 or shstrndx >= shnum:
                return False
            handle.seek(shoff + shstrndx * shentsize)
            shstr = handle.read(shentsize)
            if len(shstr) < shentsize:
                return False
            offset = struct.unpack_from(endian + "Q", shstr, 0x18)[0]
            size = struct.unpack_from(endian + "Q", shstr, 0x20)[0]
            handle.seek(offset)
            return b".BTF\x00" in handle.read(size)
    except Exception:
        return False


def load_entries(path):
    if not path.is_file():
        return []
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def cmd_validate_modules(args):
    artifact = Path(args.artifact_dir)
    checks = []
    add_check(checks, "artifact_dir", artifact.is_dir(), str(artifact))
    vendor_dir = artifact / "modules" / "vendor" / "lib" / "modules"
    ramdisk_dir = artifact / "vendor_ramdisk" / "lib" / "modules"
    add_check(checks, "vendor_dir", vendor_dir.is_dir(), str(vendor_dir))
    add_check(checks, "ramdisk_dir", ramdisk_dir.is_dir(), str(ramdisk_dir))
    all_modules = []
    for label, directory in (("vendor", vendor_dir), ("vendor_ramdisk", ramdisk_dir)):
        modules = sorted(directory.glob("*.ko")) if directory.is_dir() else []
        invalid = []
        btf_count = 0
        for module in modules:
            ok, detail = elf_info(module)
            if not ok:
                invalid.append(f"{module.name}: {detail}")
            elif elf_has_btf(module):
                btf_count += 1
        names = [p.name for p in modules]
        dups = sorted({name for name in names if names.count(name) > 1})
        add_check(checks, f"{label}:module-count", len(modules) > 0, str(len(modules)))
        add_check(checks, f"{label}:aarch64-elf", not invalid, "; ".join(invalid[:5]))
        add_check(checks, f"{label}:duplicates", not dups, ",".join(dups))
        add_check(checks, f"{label}:modules.dep", (directory / "modules.dep").is_file() and (directory / "modules.dep").stat().st_size > 0)
        for meta in ("modules.alias", "modules.softdep", "modules.blocklist"):
            add_check(checks, f"{label}:{meta}", (directory / meta).exists())
        load_sets = [("modules.load", True)]
        if label == "vendor_ramdisk":
            load_sets.append(("modules.load.recovery", True))
        for filename, required in load_sets:
            entries = load_entries(directory / filename)
            missing = []
            for entry in entries:
                name = entry if entry.endswith(".ko") else entry + ".ko"
                if not (directory / name).is_file():
                    missing.append(name)
            add_check(checks, f"{label}:{filename}", (not required or bool(entries)) and not missing, f"entries={len(entries)} missing={','.join(missing[:5])}")
        all_modules.append({"label": label, "count": len(modules), "btf": btf_count})
    extra = {"modules": all_modules}
    return emit_report("modules", args.variant, checks, args.output, extra)


def cmd_validate_manager(args):
    artifact = Path(args.artifact_dir)
    checks = []
    add_check(checks, "artifact_dir", artifact.is_dir(), str(artifact))
    apks = sorted(artifact.rglob("*.apk")) if artifact.is_dir() else []
    add_check(checks, "apk-count", len(apks) > 0, str(len(apks)))
    apk_info = []
    for apk in apks:
        name = apk.name
        info = {"name": name, "bytes": apk.stat().st_size, "sha256": sha256_file(apk)}
        valid_zip = False
        manifest_ok = False
        dex_ok = False
        try:
            with zipfile.ZipFile(apk) as archive:
                names = archive.namelist()
                valid_zip = archive.testzip() is None
                manifest_ok = "AndroidManifest.xml" in names
                dex_ok = any(n.endswith(".dex") for n in names)
        except Exception as exc:
            info["error"] = str(exc)
        version = parse_manager_version(name)
        info["version"] = version
        info["zip"] = valid_zip
        info["manifest"] = manifest_ok
        info["dex"] = dex_ok
        add_check(checks, f"apk:{name}:zip", valid_zip and manifest_ok and dex_ok)
        version_ok = bool(version) and (not args.expected_version or version == args.expected_version)
        add_check(checks, f"apk:{name}:version", version_ok, f"{version} expected={args.expected_version}")
        apk_info.append(info)
    return emit_report("manager", args.variant, checks, args.output, {"apks": apk_info})


def cmd_validate_metadata(args):
    artifacts_dir = Path(args.artifacts_dir)
    checks = []
    expected_variants = parse_csv(args.variants)
    add_check(checks, "artifacts_dir", artifacts_dir.is_dir(), str(artifacts_dir))
    metadata_by_variant = {}
    duplicate_variants = []
    invalid_json = []
    for item in sorted(artifacts_dir.rglob("*.json")) if artifacts_dir.is_dir() else []:
        try:
            data = load_json(item)
        except Exception as exc:
            invalid_json.append(f"{item}: {exc}")
            continue
        variant = data.get("variant")
        if variant in metadata_by_variant:
            duplicate_variants.append(variant)
            continue
        metadata_by_variant[variant] = (item, data)
    add_check(checks, "valid-json", not invalid_json, "; ".join(invalid_json[:5]))
    add_check(checks, "no-duplicates", not duplicate_variants, ",".join(duplicate_variants))
    missing = [variant for variant in expected_variants if variant not in metadata_by_variant]
    unexpected = [variant for variant in metadata_by_variant if variant not in expected_variants]
    add_check(checks, "variant-coverage", not missing, ",".join(missing))
    add_check(checks, "unexpected-variants", not unexpected, ",".join(str(v) for v in unexpected))
    issues = []
    required = [
        "variant",
        "root_variant",
        "enable_ksu",
        "susfs",
        "has_manager",
        "manager_version",
        "kernel_release",
        "module_counts",
        "artifact",
        "workflow",
    ]
    for variant in expected_variants:
        if variant not in metadata_by_variant:
            continue
        _, data = metadata_by_variant[variant]
        for key in required:
            if key not in data:
                issues.append(f"{variant}: missing {key}")
        artifact = data.get("artifact", {})
        if not re.fullmatch(r"[0-9a-f]{64}", str(artifact.get("zip_sha256", ""))):
            issues.append(f"{variant}: invalid zip_sha256")
        if int(artifact.get("zip_bytes", 0)) <= 0:
            issues.append(f"{variant}: invalid zip_bytes")
        counts = data.get("module_counts", {})
        if int(counts.get("vendor", 0)) <= 0 or int(counts.get("vendor_ramdisk", 0)) <= 0:
            issues.append(f"{variant}: invalid module_counts")
        if bool(data.get("susfs")) != variant.endswith("_SUSFS"):
            issues.append(f"{variant}: susfs mismatch")
        if bool(data.get("has_manager")):
            if not str(data.get("manager_version", "")).strip():
                issues.append(f"{variant}: missing manager_version")
        run_id = os.environ.get("GITHUB_RUN_ID", "")
        if run_id and str(data.get("workflow", {}).get("run_id", "")) != run_id:
            issues.append(f"{variant}: workflow run_id mismatch")
    add_check(checks, "metadata-fields", not issues, "; ".join(issues[:10]))
    extra = {"variants": expected_variants, "metadata_files": len(metadata_by_variant)}
    return emit_report("metadata", "all", checks, args.output, extra)


def cmd_collect(args):
    collected = Path(args.collected_dir)
    output = Path(args.output_dir)
    expected_variants = parse_csv(args.variants)
    if not expected_variants:
        print("::error::Nessuna variante da collezionare", file=sys.stderr)
        return 1
    metadata_root = collected / "metadata"
    metadata_by_variant = {}
    for item in sorted(metadata_root.rglob("*.json")) if metadata_root.is_dir() else []:
        data = load_json(item)
        variant = data.get("variant")
        if variant:
            metadata_by_variant[variant] = (item, data)
    validation_root = collected / "validation"
    validation_reports = {}
    for item in sorted(validation_root.rglob("*.json")) if validation_root.is_dir() else []:
        data = load_json(item)
        kind = data.get("kind", "")
        variant = data.get("variant", "")
        if kind == "metadata":
            validation_reports[("metadata", "metadata")] = (item, data)
        elif kind and variant:
            validation_reports[(variant, kind)] = (item, data)
    if ("metadata", "metadata") not in validation_reports:
        print("::error::Report validazione metadata mancante", file=sys.stderr)
        return 1
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, exist_ok=True)
    for sub in ("managers", "metadata", "validation"):
        (output / sub).mkdir(parents=True, exist_ok=True)
    manifest_variants = []
    manager_zip_entries = []
    ak3_root = collected / "ak3"
    wrapper_root = collected / "wrapper"
    manager_root = collected / "managers"
    for variant in expected_variants:
        if variant not in metadata_by_variant:
            print(f"::error::Metadata mancante per {variant}", file=sys.stderr)
            return 1
        metadata_path, metadata = metadata_by_variant[variant]
        ak3_dir = ak3_root / f"garnet-{variant}-ak3-inner"
        if not ak3_dir.is_dir() and len(expected_variants) == 1 and (ak3_root / "anykernel.sh").is_file():
            ak3_dir = ak3_root
        if not ak3_dir.is_dir():
            print(f"::error::Artifact AK3 mancante per {variant}: {ak3_dir}", file=sys.stderr)
            return 1
        zip_name = f"garnet-{variant}-AnyKernel3.zip"
        wrapper_dir = wrapper_root / f"garnet-{variant}-AnyKernel3"
        wrapper_zip = wrapper_dir / zip_name
        if not wrapper_zip.is_file() and len(expected_variants) == 1 and (wrapper_root / zip_name).is_file():
            wrapper_zip = wrapper_root / zip_name
        wrapper_source_dir = wrapper_dir
        if not wrapper_zip.is_file():
            if not wrapper_source_dir.is_dir() and len(expected_variants) == 1 and (wrapper_root / "META-INF").is_dir():
                wrapper_source_dir = wrapper_root
            if not wrapper_source_dir.is_dir():
                print(f"::error::Wrapper mancante per {variant}: {wrapper_dir}", file=sys.stderr)
                return 1
            wrapper_ok, wrapper_detail = inspect_wrapper_dir(wrapper_source_dir)
        else:
            wrapper_ok, wrapper_detail = inspect_wrapper_zip(wrapper_zip)
        if not wrapper_ok:
            print(f"::error::Wrapper non valido per {variant}: {wrapper_detail}", file=sys.stderr)
            return 1
        expected_payload = f"payload/{zip_name}"
        if wrapper_detail != expected_payload:
            print(
                f"::error::Payload AK3 inatteso nel wrapper per {variant}: "
                f"{wrapper_detail} != {expected_payload}",
                file=sys.stderr,
            )
            return 1
        zip_path = output / zip_name
        if wrapper_zip.is_file():
            shutil.copy2(wrapper_zip, zip_path)
        else:
            write_wrapper_zip(wrapper_source_dir, zip_path)
        zip_sha = sha256_file(zip_path)
        zip_bytes = zip_path.stat().st_size
        metadata["release_zip_name"] = zip_name
        metadata["release_zip_sha256"] = zip_sha
        metadata["release_zip_bytes"] = zip_bytes
        metadata["artifact"]["zip_name"] = zip_name
        metadata["artifact"]["zip_sha256"] = zip_sha
        metadata["artifact"]["zip_bytes"] = zip_bytes
        metadata_out = output / "metadata" / f"{variant}.json"
        write_json(metadata_out, metadata)
        manager_apks = []
        manager_rel = None
        has_manager = bool(metadata.get("has_manager"))
        manager_dir = manager_root / f"garnet-{variant}-manager"
        if has_manager:
            expected_managers = [
                v
                for v in expected_variants
                if v in metadata_by_variant and bool(metadata_by_variant[v][1].get("has_manager"))
            ]
            if not manager_dir.is_dir() and len(expected_managers) == 1 and any(manager_root.glob("*.apk")):
                manager_dir = manager_root
            if not manager_dir.is_dir():
                print(f"::error::Artifact manager mancante per {variant}: {manager_dir}", file=sys.stderr)
                return 1
            dest_dir = output / "managers" / variant
            dest_dir.mkdir(parents=True, exist_ok=True)
            for apk in sorted(manager_dir.rglob("*.apk")):
                target = dest_dir / apk.name
                shutil.copy2(apk, target)
                manager_apks.append(apk.name)
                manager_zip_entries.append((f"{variant}/{apk.name}", target))
            if not manager_apks:
                print(f"::error::Nessun APK manager in {manager_dir}", file=sys.stderr)
                return 1
            manager_rel = f"managers/{variant}/"
        validation_map = {}
        expected_reports = ["ak3", "kernel", "modules"] + (["manager"] if has_manager else [])
        for kind in expected_reports:
            key = (variant, kind)
            if key not in validation_reports:
                print(f"::error::Report validazione {kind} mancante per {variant}", file=sys.stderr)
                return 1
            report_path, report = validation_reports[key]
            if not report.get("passed"):
                print(f"::error::Validazione {kind} fallita per {variant}", file=sys.stderr)
                return 1
            target_name = f"{variant}-{kind}.json"
            shutil.copy2(report_path, output / "validation" / target_name)
            validation_map[kind] = f"validation/{target_name}"
        if ("metadata", "metadata") in validation_reports:
            meta_report_path, meta_report = validation_reports[("metadata", "metadata")]
            if not meta_report.get("passed"):
                print("::error::Validazione metadata fallita", file=sys.stderr)
                return 1
            shutil.copy2(meta_report_path, output / "validation" / "metadata-validation.json")
        manifest_variants.append(
            {
                "variant": variant,
                "zip": zip_name,
                "zip_sha256": zip_sha,
                "zip_bytes": zip_bytes,
                "metadata": f"metadata/{variant}.json",
                "manager_dir": manager_rel,
                "manager_apks": manager_apks,
                "validations": validation_map,
            }
        )
    if ("metadata", "metadata") in validation_reports:
        meta_report_path, _ = validation_reports[("metadata", "metadata")]
        if not (output / "validation" / "metadata-validation.json").exists():
            shutil.copy2(meta_report_path, output / "validation" / "metadata-validation.json")
    managers_zip = None
    if manager_zip_entries:
        managers_zip_path = output / "garnet-managers.zip"
        with zipfile.ZipFile(managers_zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for arcname, path in sorted(manager_zip_entries):
                archive.write(path, arcname)
        managers_zip = {
            "path": "garnet-managers.zip",
            "sha256": sha256_file(managers_zip_path),
            "bytes": managers_zip_path.stat().st_size,
            "apk_count": len(manager_zip_entries),
        }
    manifest = {
        "schema": 1,
        "generated_at": now_utc(),
        "workflow": workflow_info(),
        "variants": manifest_variants,
        "managers_zip": managers_zip,
        "summary": {
            "variant_count": len(manifest_variants),
            "ak3_zip_count": len(manifest_variants),
            "manager_apk_count": len(manager_zip_entries),
        },
    }
    write_json(output / "manifest.json", manifest)
    print(
        f"Collezionati {len(manifest_variants)} ZIP AK3, "
        f"{len(manager_zip_entries)} APK manager, {len(validation_reports)} report di validazione"
    )
    return 0


def cmd_checksums(args):
    release_dir = Path(args.release_dir)
    files = sorted(release_dir.glob("garnet-*.zip")) if release_dir.is_dir() else []
    if not files:
        print(f"::error::Nessun asset ZIP in {release_dir}", file=sys.stderr)
        return 1
    lines = []
    entries = []
    for path in files:
        digest = sha256_file(path)
        lines.append(f"{digest}  {path.name}")
        entries.append({"file": path.name, "sha256": digest, "bytes": path.stat().st_size})
    checksums_file = Path(args.checksums_file)
    checksums_file.parent.mkdir(parents=True, exist_ok=True)
    checksums_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest = release_dir / "manifest.json"
    provenance = {
        "schema": 1,
        "generated_at": now_utc(),
        "algorithm": "sha256",
        "workflow": workflow_info(),
        "manifest_sha256": sha256_file(manifest) if manifest.is_file() else "",
        "files": entries,
    }
    write_json(args.provenance_file, provenance)
    print(f"Calcolati checksum per {len(entries)} asset")
    return 0


def validation_state(release_dir, rel_path):
    if not rel_path:
        return None
    report = load_json(release_dir / rel_path)
    return bool(report.get("passed"))


def cmd_summary(args):
    release_dir = Path(args.release_dir)
    manifest = load_json(release_dir / "manifest.json")
    workflow = manifest.get("workflow", {})
    lines = [
        "# Garnet Kernel Build Summary",
        "",
        f"- Run: `{workflow.get('run_id', 'n/a')}` attempt `{workflow.get('run_attempt', 'n/a')}`",
        f"- Ref: `{workflow.get('ref', 'n/a')}` @ `{workflow.get('sha', 'n/a')}`",
        f"- Varianti: **{manifest.get('summary', {}).get('variant_count', 0)}**",
        f"- APK manager: **{manifest.get('summary', {}).get('manager_apk_count', 0)}**",
        "",
        "| Variant | AnyKernel3 ZIP | Size | Modules | Manager | AK3 | Kernel | Modules | Manager |",
        "| --- | --- | ---: | ---: | --- | --- | --- | --- | --- |",
    ]
    all_passed = True
    for item in manifest.get("variants", []):
        variant = item["variant"]
        metadata = load_json(release_dir / item["metadata"])
        counts = metadata.get("module_counts", {})
        validations = item.get("validations", {})
        states = {}
        for kind in ("ak3", "kernel", "modules", "manager"):
            rel = validations.get(kind)
            if rel is None:
                states[kind] = "—"
            else:
                state = validation_state(release_dir, rel)
                states[kind] = "PASS" if state else "FAIL"
                if not state:
                    all_passed = False
        manager = metadata.get("manager_version") or "—"
        modules = f"{counts.get('vendor', 0)} / {counts.get('vendor_ramdisk', 0)}"
        lines.append(
            f"| {variant} | `{item['zip']}` | {human_bytes(item['zip_bytes'])} | {modules} | "
            f"{manager} | {states['ak3']} | {states['kernel']} | {states['modules']} | {states['manager']} |"
        )
    meta_report = release_dir / "validation" / "metadata-validation.json"
    if meta_report.is_file():
        meta_ok = bool(load_json(meta_report).get("passed"))
        lines.extend(["", f"- Metadata validation: **{'PASS' if meta_ok else 'FAIL'}**"])
        if not meta_ok:
            all_passed = False
    lines.extend(["", f"- Esito complessivo: **{'PASS' if all_passed else 'FAIL'}**", ""])
    markdown = "\n".join(lines)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(markdown, encoding="utf-8")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary and step_summary != "/dev/null":
        with open(step_summary, "a", encoding="utf-8") as handle:
            handle.write(markdown + "\n")
    print(markdown)
    return 0 if all_passed else 1


def parse_changelog_entry(raw_value, source, lineno):
    value = raw_value.strip()
    if value.startswith('"'):
        end = None
        escaped = False
        for index in range(1, len(value)):
            char = value[index]
            if escaped:
                escaped = False
                continue
            if char == "\\":
                escaped = True
                continue
            if char == '"':
                end = index
                break
        if end is None:
            raise ValueError(f"{source}:{lineno}: stringa YAML non terminata")
        trailing = value[end + 1:].strip()
        if trailing and not trailing.startswith("#"):
            raise ValueError(f"{source}:{lineno}: testo non valido dopo la stringa YAML")
        try:
            parsed = json.loads(value[: end + 1])
        except json.JSONDecodeError as exc:
            raise ValueError(f"{source}:{lineno}: stringa YAML non valida: {exc}") from exc
    elif value.startswith("'"):
        end = None
        index = 1
        while index < len(value):
            if value[index] == "'":
                if index + 1 < len(value) and value[index + 1] == "'":
                    index += 2
                    continue
                end = index
                break
            index += 1
        if end is None:
            raise ValueError(f"{source}:{lineno}: stringa YAML non terminata")
        trailing = value[end + 1:].strip()
        if trailing and not trailing.startswith("#"):
            raise ValueError(f"{source}:{lineno}: testo non valido dopo la stringa YAML")
        parsed = value[1:end].replace("''", "'")
    else:
        parsed = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    if not isinstance(parsed, str) or not parsed:
        raise ValueError(f"{source}:{lineno}: voce del changelog vuota")
    return parsed


def load_changelog_entries(path):
    if not path:
        return []
    changelog_path = Path(path)
    if not changelog_path.is_file():
        return []
    entries = []
    in_changelog = False
    for lineno, raw_line in enumerate(
        changelog_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not in_changelog:
            if re.fullmatch(r"changelog\s*:\s*(?:\[\s*\]\s*)?(?:#.*)?", stripped):
                in_changelog = True
                continue
            raise ValueError(
                f"{changelog_path}:{lineno}: attesa la chiave 'changelog:', trovato: {stripped}"
            )
        if not raw_line[0].isspace() or not stripped.startswith("- "):
            raise ValueError(
                f"{changelog_path}:{lineno}: attesa una voce di lista YAML sotto 'changelog:'"
            )
        entries.append(parse_changelog_entry(stripped[2:], changelog_path, lineno))
    return entries


def cmd_release_prep(args):
    collection = Path(args.collection_dir)
    checksums_dir = Path(args.checksums_dir)
    output = Path(args.output_dir)
    manifest = load_json(collection / "manifest.json")
    try:
        changelog_entries = load_changelog_entries(args.changelog_file)
    except ValueError as exc:
        print(f"::error::Changelog non valido: {exc}", file=sys.stderr)
        return 1
    assets = output / "release-assets"
    if output.exists():
        shutil.rmtree(output)
    assets.mkdir(parents=True, exist_ok=True)
    for item in manifest.get("variants", []):
        zip_path = collection / item["zip"]
        if not zip_path.is_file():
            print(f"::error::ZIP release mancante: {zip_path}", file=sys.stderr)
            return 1
        wrapper_ok, wrapper_detail = inspect_wrapper_zip(zip_path)
        if not wrapper_ok:
            print(f"::error::ZIP release non valido per {item.get('variant', zip_path.name)}: {wrapper_detail}", file=sys.stderr)
            return 1
        expected_payload = f"payload/{zip_path.name}"
        if wrapper_detail != expected_payload:
            print(
                f"::error::Payload AK3 inatteso nel wrapper release per {item.get('variant', zip_path.name)}: "
                f"{wrapper_detail} != {expected_payload}",
                file=sys.stderr,
            )
            return 1
        shutil.copy2(zip_path, assets / zip_path.name)
    managers_zip = manifest.get("managers_zip")
    if managers_zip:
        managers_path = collection / managers_zip["path"]
        if not managers_path.is_file():
            print(f"::error::ZIP manager mancante: {managers_path}", file=sys.stderr)
            return 1
        shutil.copy2(managers_path, assets / managers_path.name)
    shutil.copy2(collection / "manifest.json", assets / "manifest.json")
    checksums_file = checksums_dir / "SHA256SUMS"
    if not checksums_file.is_file():
        print(f"::error::SHA256SUMS mancante: {checksums_file}", file=sys.stderr)
        return 1
    shutil.copy2(checksums_file, assets / "SHA256SUMS")
    provenance = checksums_dir / "provenance.json"
    if provenance.is_file():
        shutil.copy2(provenance, assets / "provenance.json")
    summary_text = ""
    if args.summary_file and Path(args.summary_file).is_file():
        summary_text = Path(args.summary_file).read_text(encoding="utf-8", errors="replace")
        shutil.copy2(args.summary_file, output / "summary.md")
    workflow = manifest.get("workflow", {})
    run_number = workflow.get("run_number") or workflow.get("run_id") or "manual"
    lines = [
        f"# Garnet Kernel {run_number}",
        "",
        f"Run `{workflow.get('run_id', 'n/a')}` attempt `{workflow.get('run_attempt', 'n/a')}`  ",
        f"Commit `{workflow.get('sha', 'n/a')}` on `{workflow.get('ref', 'n/a')}`",
        "",
    ]
    if changelog_entries:
        lines.extend(["## Modifiche e fix", ""])
        lines.extend(f"- {entry}" for entry in changelog_entries)
        lines.append("")
    lines.extend(["## Assets", ""])
    for item in manifest.get("variants", []):
        lines.append(f"- `{item['zip']}` ({human_bytes(item['zip_bytes'])})")
        for apk in item.get("manager_apks", []):
            lines.append(f"  - manager: `{apk}`")
    if managers_zip:
        lines.append(f"- `{managers_zip['path']}` ({human_bytes(managers_zip['bytes'])})")
    lines.extend(["", "## Verifiche", "", f"- Checksums: `SHA256SUMS`", f"- Manifest: `manifest.json`", ""])
    if summary_text:
        lines.extend([summary_text, ""])
    (output / "RELEASE_NOTES.md").write_text("\n".join(lines), encoding="utf-8")
    prep_info = {
        "schema": 1,
        "generated_at": now_utc(),
        "assets": sorted(p.name for p in assets.iterdir()),
        "checksums_file": "SHA256SUMS",
        "release_notes": "RELEASE_NOTES.md",
    }
    write_json(output / "release-prep.json", prep_info)
    print(f"Release preparation completata: {len(prep_info['assets'])} file in release-assets")
    return 0


def cmd_finalize(args):
    ready = Path(args.release_ready_dir)
    assets = ready / "release-assets"
    checks = []
    add_check(checks, "release-ready-dir", ready.is_dir(), str(ready))
    add_check(checks, "release-assets-dir", assets.is_dir(), str(assets))
    add_check(checks, "release-notes", (ready / "RELEASE_NOTES.md").is_file())
    manifest_path = assets / "manifest.json"
    add_check(checks, "manifest", manifest_path.is_file())
    checksums_path = assets / "SHA256SUMS"
    add_check(checks, "checksums", checksums_path.is_file())
    manifest = load_json(manifest_path) if manifest_path.is_file() else {}
    checksum_entries = {}
    if checksums_path.is_file():
        for line in checksums_path.read_text(encoding="utf-8", errors="replace").splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line.strip())
            if match:
                checksum_entries[match.group(2)] = match.group(1)
    add_check(checks, "checksums-format", bool(checksum_entries), str(len(checksum_entries)))
    expected_zips = [item["zip"] for item in manifest.get("variants", [])]
    if manifest.get("managers_zip"):
        expected_zips.append(manifest["managers_zip"]["path"])
    missing_zips = [name for name in expected_zips if not (assets / name).is_file()]
    missing_checksums = [name for name in expected_zips if name not in checksum_entries]
    add_check(checks, "all-release-zips", not missing_zips, ",".join(missing_zips))
    add_check(checks, "all-release-checksums", not missing_checksums, ",".join(missing_checksums))
    mismatched = []
    for name in expected_zips:
        if name in checksum_entries and (assets / name).is_file():
            actual = sha256_file(assets / name)
            if actual != checksum_entries[name]:
                mismatched.append(name)
    add_check(checks, "checksums-match", not mismatched, ",".join(mismatched))
    gate = {
        "schema": 1,
        "generated_at": now_utc(),
        "workflow": workflow_info(),
        "passed": all(item["passed"] for item in checks),
        "checks": checks,
        "release_assets": expected_zips,
        "release_asset_count": len(expected_zips),
    }
    output = Path(args.output)
    write_json(output, gate)
    for item in checks:
        print(f"{'PASS' if item['passed'] else 'FAIL'} {item['name']} {item.get('detail', '')}")
    summary = [
        "",
        "## Release Gate",
        "",
        f"- Esito: **{'PASS' if gate['passed'] else 'FAIL'}**",
        f"- Asset: **{len(expected_zips)}**",
        "",
    ]
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary and step_summary != "/dev/null":
        with open(step_summary, "a", encoding="utf-8") as handle:
            handle.write("\n".join(summary))
    if not gate["passed"]:
        print("::error::Release gate fallito", file=sys.stderr)
        return 1
    print(f"Release gate superato: {len(expected_zips)} asset verificati")
    return 0


def build_parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    meta = sub.add_parser("build-metadata")
    meta.add_argument("--variant", required=True)
    meta.add_argument("--root-variant", default="")
    meta.add_argument("--enable-ksu", default="false")
    meta.add_argument("--susfs", default="false")
    meta.add_argument("--has-manager", default="false")
    meta.add_argument("--manager-version", default="")
    meta.add_argument("--manager-apk", default="")
    meta.add_argument("--ak3-dir", required=True)
    meta.add_argument("--zip", required=True)
    meta.add_argument("--status-env", default="")
    meta.add_argument("--features-metadata", default="")
    meta.add_argument("--build-root", default="")
    meta.add_argument("--output", required=True)
    meta.set_defaults(func=cmd_build_metadata)

    ak3 = sub.add_parser("validate-ak3")
    ak3.add_argument("--variant", required=True)
    ak3.add_argument("--artifact-dir", required=True)
    ak3.add_argument("--output", default="")
    ak3.set_defaults(func=cmd_validate_ak3)

    kernel = sub.add_parser("validate-kernel")
    kernel.add_argument("--variant", required=True)
    kernel.add_argument("--artifact-dir", required=True)
    kernel.add_argument("--output", default="")
    kernel.set_defaults(func=cmd_validate_kernel)

    modules = sub.add_parser("validate-modules")
    modules.add_argument("--variant", required=True)
    modules.add_argument("--artifact-dir", required=True)
    modules.add_argument("--output", default="")
    modules.set_defaults(func=cmd_validate_modules)

    manager = sub.add_parser("validate-manager")
    manager.add_argument("--variant", required=True)
    manager.add_argument("--artifact-dir", required=True)
    manager.add_argument("--expected-version", default="")
    manager.add_argument("--output", default="")
    manager.set_defaults(func=cmd_validate_manager)

    metadata = sub.add_parser("validate-metadata")
    metadata.add_argument("--artifacts-dir", required=True)
    metadata.add_argument("--variants", required=True)
    metadata.add_argument("--output", default="")
    metadata.set_defaults(func=cmd_validate_metadata)

    collect = sub.add_parser("collect")
    collect.add_argument("--collected-dir", required=True)
    collect.add_argument("--output-dir", required=True)
    collect.add_argument("--variants", required=True)
    collect.set_defaults(func=cmd_collect)

    checksums = sub.add_parser("checksums")
    checksums.add_argument("--release-dir", required=True)
    checksums.add_argument("--checksums-file", required=True)
    checksums.add_argument("--provenance-file", required=True)
    checksums.set_defaults(func=cmd_checksums)

    summary = sub.add_parser("summary")
    summary.add_argument("--release-dir", required=True)
    summary.add_argument("--output", required=True)
    summary.set_defaults(func=cmd_summary)

    prep = sub.add_parser("release-prep")
    prep.add_argument("--collection-dir", required=True)
    prep.add_argument("--checksums-dir", required=True)
    prep.add_argument("--summary-file", default="")
    prep.add_argument("--changelog-file", default="")
    prep.add_argument("--output-dir", required=True)
    prep.set_defaults(func=cmd_release_prep)

    finalize = sub.add_parser("finalize")
    finalize.add_argument("--release-ready-dir", required=True)
    finalize.add_argument("--output", required=True)
    finalize.set_defaults(func=cmd_finalize)
    return parser


def main():
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
