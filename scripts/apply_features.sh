#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
FEATURES_DIR_WAS_SET="${FEATURES_DIR:+true}"
FEATURES_DIR="${FEATURES_DIR:-/tmp/garnet-features}"
KERNEL_SRC="${KERNEL_SRC:?KERNEL_SRC is required}"
DEFCONFIG="$KERNEL_SRC/arch/arm64/configs/gki_defconfig"

ROOT_DIR="${ROOT_DIR:-${FINASU_DIR:-}}"
FINASU_DIR="${FINASU_DIR:-$ROOT_DIR}"
ROOT_VARIANT="${ROOT_VARIANT:-FinaSU}"
MANAGER_VERSION="${MANAGER_VERSION:-}"
ANYKERNEL3_DIR="${ANYKERNEL3_DIR:-}"
STATUS_ENV="${STATUS_ENV:-/dev/null}"
SUMMARY_FILE="${SUMMARY_FILE:-/dev/null}"
SKIP_INCOMPATIBLE="${SKIP_INCOMPATIBLE:-false}"
ANDROID_VERSION="${ANDROID_VERSION:-android15}"
KERNEL_VERSION="${KERNEL_VERSION:-6.6}"
OS_PATCH_LEVEL="${OS_PATCH_LEVEL:-2026-12-05}"
SUB_LEVEL="${SUB_LEVEL:-163}"

KSU_MODE="${KSU_MODE:-关闭}"
ENABLE_KSU="${ENABLE_KSU:-true}"
ENABLE_SUSFS="${ENABLE_SUSFS:-false}"
USE_ZRAM="${USE_ZRAM:-true}"
USE_BBG="${USE_BBG:-true}"
USE_NET_ENHANCE="${USE_NET_ENHANCE:-false}"
USE_REKERNEL="${USE_REKERNEL:-false}"
USE_NOMOUNT="${USE_NOMOUNT:-false}"
USE_KPM="${USE_KPM:-false}"
CVE_PATCH="${CVE_PATCH:-false}"
DROIDSPACES="${DROIDSPACES:-off}"
DROIDSPACES_NTSYNC="${DROIDSPACES_NTSYNC:-false}"
FINASU_CERT_SIZE="${FINASU_CERT_SIZE:-}"
FINASU_CERT_HASH="${FINASU_CERT_HASH:-}"

case "$KSU_MODE" in
  "禁用KSU") ENABLE_KSU=false; ENABLE_SUSFS=false ;;
  "禁用SUSFS") ENABLE_SUSFS=false ;;
esac

log() { printf '==> %s\n' "$*"; }
warn() { printf '::warning::%s\n' "$*"; }
ok() { printf '    %s\n' "$*"; }

record() { printf '%s\n' "$1" >> "$STATUS_ENV"; }
record_summary() { printf '%s\n' "$1" >> "$SUMMARY_FILE"; }

skip_feature() {
  local title="$1" key="$2" msg="$3"
  if [ "$SKIP_INCOMPATIBLE" = "true" ]; then
    printf '::warning title=%s 已跳过::%s\n' "$title" "$msg"
    record "${key}_SKIPPED=true"
    record_summary "> ⏭️ **${title}** 已跳过：${msg}"
    return 0
  fi
  printf '::error title=%s::%s\n' "$title" "$msg"
  exit 1
}

applied() {
  record "${1}_APPLIED=true"
  record_summary "> ✅ **${2:-$1}** 已集成"
}

set_config() {
  local key="$1" value="$2"
  sed -i "/^${key}=/d; /^# ${key} is not set\$/d" "$DEFCONFIG"
  printf '%s=%s\n' "$key" "$value" >> "$DEFCONFIG"
}

disable_config() {
  local key="$1"
  sed -i "/^${key}=/d; /^# ${key} is not set\$/d" "$DEFCONFIG"
  printf '# %s is not set\n' "$key" >> "$DEFCONFIG"
}

config_defined() {
  local name="${1#CONFIG_}"
  grep -RqsE --include='Kconfig*' "^[[:space:]]*(menuconfig|config)[[:space:]]+${name}\$" \
    "$KERNEL_SRC" ${ROOT_DIR:+"$ROOT_DIR"} 2>/dev/null
}

enable_if_defined() {
  local key="$1" value="${2:-y}"
  if config_defined "$key"; then
    set_config "$key" "$value"
    ok "$key=$value"
  else
    ok "$key: 当前内核未定义，跳过"
  fi
}

ensure_line() {
  local file="$1" line="$2"
  [ -f "$file" ] || return 0
  grep -qxF "$line" "$file" || printf '%s\n' "$line" >> "$file"
}

ensure_source() {
  local file="$1" source_path="$2"
  [ -f "$file" ] || return 0
  grep -qF "source \"$source_path\"" "$file" || printf '\nsource "%s"\n' "$source_path" >> "$file"
}

ensure_config_file() {
  [ -f "$DEFCONFIG" ] || { printf '::error::DEFCONFIG non trovato: %s\n' "$DEFCONFIG"; exit 1; }
}

apply_ksu_susfs_driver_patch() {
  local patch_dir="$FEATURES_DIR/sources/susfs/kernel_patches/KernelSU"
  local patch_file=""
  local adapted_patch=""
  local candidate
  local candidates=(
    "$patch_dir/10_enable_susfs_for_ksu.patch"
    "$patch_dir/10_enable_susfs_for_ksu_v3.3.2.patch"
  )
  for candidate in "${candidates[@]}"; do
    [ -f "$candidate" ] || continue
    if (cd "$ROOT_DIR" && patch --batch --forward --dry-run -p1 < "$candidate" >/dev/null 2>&1); then
      patch_file="$candidate"
      break
    fi
  done
  if [ -z "$patch_file" ]; then
    for candidate in "${candidates[@]}"; do
      [ -f "$candidate" ] || continue
      adapted_patch="$(mktemp)"
      if python3 - "$candidate" "$adapted_patch" <<'PYEOF'
import sys
from pathlib import Path

src, dst = map(Path, sys.argv[1:3])
sections = []
current = []
for line in src.read_text(encoding="utf-8").splitlines(keepends=True):
    if line.startswith("diff --git ") and current:
        sections.append(current)
        current = []
    current.append(line)
if current:
    sections.append(current)

out = []
removed = 0
for section in sections:
    if section[0].startswith("diff --git a/kernel/selinux/rules.c "):
        first_hunk = next(i for i, line in enumerate(section) if line.startswith("@@"))
        prefix = section[:first_hunk]
        hunks = []
        hunk = []
        for line in section[first_hunk:]:
            if line.startswith("@@"):
                if hunk:
                    hunks.append(hunk)
                hunk = [line]
            else:
                hunk.append(line)
        if hunk:
            hunks.append(hunk)
        kept = []
        for hunk in hunks:
            if any(line.startswith("-") and "ksu_set_original_types" in line for line in hunk):
                removed += 1
            else:
                kept.append(hunk)
        section = prefix + [line for hunk in kept for line in hunk]
    out.extend(section)
if removed != 1:
    raise SystemExit(f"hunk ksu_set_original_types: attesi 1, trovati {removed}")
dst.write_text("".join(out), encoding="utf-8")
PYEOF
      then
        if (cd "$ROOT_DIR" && patch --batch --forward --dry-run -p1 < "$adapted_patch" >/dev/null 2>&1); then
          patch_file="$adapted_patch"
          break
        fi
      fi
      rm -f "$adapted_patch"
      adapted_patch=""
    done
  fi
  if [ -z "$patch_file" ]; then
    printf '::error::Nessuna patch driver SUSFS applicabile a %s\n' "$ROOT_DIR"
    exit 1
  fi
  if [ -n "$adapted_patch" ] && [ "$patch_file" = "$adapted_patch" ]; then
    log "Applicazione patch driver SUSFS per KernelSU: $(basename "$candidate") (adattata)"
  else
    log "Applicazione patch driver SUSFS per KernelSU: $(basename "$patch_file")"
  fi
  (cd "$ROOT_DIR" && patch --batch --forward --no-backup-if-mismatch -p1 < "$patch_file" >/dev/null)
  if [ -n "$adapted_patch" ] && [ "$patch_file" = "$adapted_patch" ]; then
    python3 - "$ROOT_DIR/kernel/selinux/rules.c" <<'PYEOF'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
pattern = re.compile(
    r"^[ \t]*pol->latest_granting = old_pol->latest_granting \+ 1;\n"
    r"[ \t]*if \(!ksu_set_original_types\([^\n]*\)\n"
    r"[ \t]*pr_warn\([^\n]*\);\n\n",
    re.M,
)
matches = pattern.findall(text)
if len(matches) != 1:
    raise SystemExit(f"blocco ksu_set_original_types: attesi 1, trovati {len(matches)}")
text = pattern.sub("", text, count=1)
if "susfs_set_batch_sid();" not in text or "ksu_set_original_types(" in text:
    raise SystemExit("verifica patch driver SUSFS fallita in rules.c")
path.write_text(text, encoding="utf-8")
PYEOF
  fi
  [ -z "$adapted_patch" ] || rm -f "$adapted_patch"
  if find "$ROOT_DIR" -name '*.rej' -print -quit | grep -q .; then
    printf '::error::Patch driver SUSFS applicata con file .rej in %s\n' "$ROOT_DIR"
    exit 1
  fi
  ok "Patch driver SUSFS applicata"
}

pin_manager_version() {
  local version_file="$ROOT_DIR/kernel/Kbuild"
  [ -f "$version_file" ] || version_file="$ROOT_DIR/kernel/Makefile"
  [ -f "$version_file" ] || { printf '::error::File versione KernelSU mancante in %s/kernel\n' "$ROOT_DIR"; exit 1; }
  if [ -z "$MANAGER_VERSION" ] || ! [[ "$MANAGER_VERSION" =~ ^[0-9]+$ ]]; then
    printf '::error::MANAGER_VERSION non valido: %s\n' "$MANAGER_VERSION"
    exit 1
  fi
  python3 - "$version_file" "$MANAGER_VERSION" <<'PYEOF'
import re
import sys

path, version = sys.argv[1:3]
text = open(path, encoding="utf-8").read()
patterns = [
    re.compile(r"^\$\(eval\s+KSU_VERSION\s*[:?]?=.*\)\s*$"),
    re.compile(r"^KSU_VERSION\s*[:?]?=\s*\$\(shell\s+expr\s+30000\b.*$"),
    re.compile(r"^KSU_VERSION\s*[:?]?=\s*\$\(if\s+\$\(LOCAL_COUNT\).*$"),
]
replaced = 0
out = []
for line in text.splitlines():
    if any(pattern.match(line) for pattern in patterns):
        out.append(f"KSU_VERSION := {version}")
        replaced += 1
    else:
        out.append(line)
if replaced > 1:
    raise SystemExit(f"multiple KSU_VERSION formulas matched in {path}: {replaced}")
if replaced == 0:
    out.extend(["", f"KSU_VERSION := {version}"])
new_text = "\n".join(out) + "\n"
with open(path, "w", encoding="utf-8") as fh:
    fh.write(new_text)
if f"KSU_VERSION := {version}" not in new_text.splitlines():
    raise SystemExit("KSU_VERSION override verification failed")
print(f"Versione driver fissata a {version} in {path}")
PYEOF
  grep -qxF "KSU_VERSION := ${MANAGER_VERSION}" "$version_file" \
    || { printf '::error::Override versione driver fallito in %s\n' "$version_file"; exit 1; }
  ok "Manager/driver version: ${MANAGER_VERSION}"
}

disable_root_preinit() {
  local preinit_c="$ROOT_DIR/kernel/preinit/preinit.c"
  if [ ! -f "$preinit_c" ]; then
    if grep -RqsE --include='Kbuild' --include='*.mk' --include='*.h' --include='*.c' \
        'preinit/preinit\.o|ksu_preinit_enabled|module_param_named\(preinit' "$ROOT_DIR/kernel"; then
      printf '::error::preinit presente in %s ma %s mancante\n' "$ROOT_VARIANT" "$preinit_c"
      exit 1
    fi
    log "preinit assente in ${ROOT_VARIANT}: nulla da disabilitare"
    return 0
  fi
  log "Disabilitazione preinit in ${ROOT_VARIANT}"
  python3 - "$preinit_c" "$ROOT_VARIANT" <<'PYEOF'
import re
import sys

path, variant = sys.argv[1:3]
with open(path, encoding="utf-8") as fh:
    text = fh.read()

decl = re.compile(r"^static bool ksu_preinit_enabled(?:\s*=\s*(?:true|false))?;\n", re.M)
param = re.compile(r"^module_param_named\(preinit, ksu_preinit_enabled, bool, 0\);\n", re.M)
if not decl.search(text):
    raise SystemExit(f"preinit non riconosciuto in {variant}: dichiarazione ksu_preinit_enabled mancante in {path}")

new_text = decl.sub("static bool ksu_preinit_enabled;\n", text, count=1)
new_text = param.sub("", new_text, count=1)
if new_text == text:
    print(f"preinit {variant} già disabilitato")
    raise SystemExit(0)
if not decl.search(new_text) or param.search(new_text):
    raise SystemExit(f"verifica disabilitazione preinit {variant} fallita")
with open(path, "w", encoding="utf-8") as fh:
    fh.write(new_text)
print(f"preinit {variant} disabilitato (default off, parametro rimosso)")
PYEOF
  grep -qxF 'static bool ksu_preinit_enabled;' "$preinit_c" \
    || { printf '::error::Disabilitazione preinit %s fallita\n' "$ROOT_VARIANT"; exit 1; }
  if grep -q 'module_param_named(preinit' "$preinit_c"; then
    printf '::error::Parametro preinit ancora presente in %s\n' "$preinit_c"
    exit 1
  fi
  ok "preinit ${ROOT_VARIANT} disabilitato"
}

prepare_root() {
  [ "$ENABLE_KSU" = "true" ] || { log "KernelSU disabilitato: salto preparazione root"; return 0; }
  [ "$ROOT_VARIANT" != "none" ] || { printf '::error::ROOT_VARIANT non specificato\n'; exit 1; }
  if [ -z "$ROOT_DIR" ] || [ ! -d "$ROOT_DIR/.git" ]; then
    printf '::error::Root %s non trovato in ROOT_DIR=%s\n' "$ROOT_VARIANT" "$ROOT_DIR"
    exit 1
  fi
  log "Preparazione root ${ROOT_VARIANT}"

  if [ "$ROOT_VARIANT" = "KernelSU" ] && [ "$ENABLE_SUSFS" = "true" ]; then
    apply_ksu_susfs_driver_patch
  fi

  disable_root_preinit

  if [ "$ROOT_VARIANT" = "FinaSU" ]; then
    local kbuild="$ROOT_DIR/kernel/Kbuild"
    [ -f "$kbuild" ] || { printf '::error::FinaSU kernel/Kbuild mancante\n'; exit 1; }
    if [ -z "$FINASU_CERT_SIZE" ] || [ -z "$FINASU_CERT_HASH" ]; then
      printf '::error::Certificato manager FinaSU mancante\n'
      exit 1
    fi
    python3 - "$kbuild" "$FINASU_CERT_SIZE" "$FINASU_CERT_HASH" <<'PYEOF'
import sys

path, size, digest = sys.argv[1:4]
with open(path, encoding="utf-8") as f:
    text = f.read()

if "KSU_EXPECTED_SIZE2 :=" in text or "KSU_EXPECTED_HASH2 :=" in text:
    print("Certificato FinaSU già iniettato, salto")
    raise SystemExit(0)

block = (
    "# Garnet: trust the official FinaSU manager via the second signature slot\n"
    f"KSU_EXPECTED_SIZE2 := {size}\n"
    f"KSU_EXPECTED_HASH2 := {digest}\n"
    "KSU_SECOND_SIGNATURE_RELEASE := 1\n"
)

marker = "\nifdef KSU_EXPECTED_SIZE2"
if marker in text:
    text = text.replace(marker, "\n" + block + "ifdef KSU_EXPECTED_SIZE2", 1)
else:
    old_anchor = "ccflags-y += -DEXPECTED_HASH="
    lines = text.splitlines(keepends=True)
    out = []
    inserted = False
    for line in lines:
        out.append(line)
        if not inserted and line.startswith(old_anchor):
            out.append("\n" + block)
            inserted = True
    if not inserted:
        sys.stderr.write("Ancora Kbuild FinaSU non trovata per l'iniezione del certificato\n")
        raise SystemExit(1)
    text = "".join(out)

with open(path, "w", encoding="utf-8") as f:
    f.write(text)
print("Certificato manager FinaSU iniettato nel secondo slot")
PYEOF
    grep -q '^KSU_EXPECTED_SIZE2 := ' "$kbuild" \
      && grep -q '^KSU_EXPECTED_HASH2 := ' "$kbuild" \
      && grep -q '^KSU_SECOND_SIGNATURE_RELEASE := 1' "$kbuild" \
      || { printf '::error::Verifica iniezione certificato FinaSU fallita\n'; exit 1; }
    if grep -qF '@$(KSU_VERSION_BRANCH)' "$kbuild"; then
      sed -i 's/@\$(KSU_VERSION_BRANCH)/@MuLing/g' "$kbuild"
      ok "Branch FinaSU fissato a @MuLing"
    else
      warn "KSU_VERSION_BRANCH non trovato in kernel/Kbuild; salto sostituzione branch"
    fi
    git -C "$ROOT_DIR" update-index --skip-worktree kernel/Kbuild || true
  fi

  pin_manager_version
}

apply_common_config() {
  log "Applicazione configurazioni comuni"
  ensure_config_file
  set_config CONFIG_KALLSYMS_ALL y
  set_config CONFIG_TMPFS_XATTR y
  set_config CONFIG_TMPFS_POSIX_ACL y
}

apply_susfs() {
  [ "$ENABLE_SUSFS" = "true" ] || { log "SUSFS disabilitato: salto"; return 0; }
  log "Applicazione SUSFS (${ANDROID_VERSION}-${KERNEL_VERSION})"
  local apply_script="$SCRIPT_DIR/susfs_fixes/apply.sh"
  local susfs_src="$FEATURES_DIR/sources/susfs"
  local patch_file="$susfs_src/kernel_patches/50_add_susfs_in_gki-${ANDROID_VERSION}-${KERNEL_VERSION}.patch"
  if [ ! -f "$apply_script" ] || [ ! -f "$patch_file" ]; then
    skip_feature "SUSFS" SUSFS "sorgenti SUSFS mancanti"
    return 0
  fi

  local wrapper backup_selinux rc
  wrapper="$(mktemp -d)"
  backup_selinux="$(mktemp)"
  if [ -f "$ROOT_DIR/kernel/feature/selinux_hide.c" ]; then
    cp -a "$ROOT_DIR/kernel/feature/selinux_hide.c" "$backup_selinux"
  fi
  ln -s "$KERNEL_SRC" "$wrapper/common"
  ln -s "$ROOT_DIR" "$wrapper/KernelSU"

  set +e
  (
    cd "$wrapper"
    env ANDROID_VERSION="$ANDROID_VERSION" \
        KERNEL_VERSION="$KERNEL_VERSION" \
        KSU_VARIANT="$ROOT_VARIANT" \
        OS_PATCH_LEVEL="$OS_PATCH_LEVEL" \
        SUB_LEVEL="$SUB_LEVEL" \
        KERNEL_ROOT="$wrapper" \
        SUSFS4KSU="$susfs_src" \
        KERNEL_PATCHES="$FEATURES_DIR/sources/kernel_patches" \
        LEGACY_SUKISU_CONFIG="" \
        bash "$apply_script"
  )
  rc=$?
  set -e

  local rejects
  if git -C "$KERNEL_SRC" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    rejects="$(git -C "$KERNEL_SRC" status --porcelain -- '*.rej' 2>/dev/null | head -20)"
  else
    rejects="$(find "$KERNEL_SRC" -type f -name '*.rej' 2>/dev/null | head -20)"
  fi
  if [ "$rc" -ne 0 ] || [ -n "$rejects" ]; then
    if [ -s "$backup_selinux" ]; then
      cp -a "$backup_selinux" "$ROOT_DIR/kernel/feature/selinux_hide.c"
    fi
    warn "SUSFS non applicabile (rc=$rc): ripristino il kernel allo stato pulito"
    [ -n "$rejects" ] && printf '%s\n' "$rejects"
    git -C "$KERNEL_SRC" reset --hard HEAD >/dev/null 2>&1 || true
    git -C "$KERNEL_SRC" clean -fd >/dev/null 2>&1 || true
    rm -rf "$wrapper" "$backup_selinux"
    skip_feature "SUSFS" SUSFS "patch SUSFS incompatibile o conflitti .rej"
    return 0
  fi

  local unicode_name="unicode_bypass_fix_6.1+.patch"
  case "$KERNEL_VERSION" in
    5.10|5.15) unicode_name="unicode_bypass_fix_6.1-.patch" ;;
  esac
  local unicode_patch="$FEATURES_DIR/sources/action_build/patches/$unicode_name"
  if [ -f "$unicode_patch" ]; then
    if (cd "$KERNEL_SRC" && patch --batch --forward --dry-run -p1 < "$unicode_patch" >/dev/null 2>&1); then
      (cd "$KERNEL_SRC" && patch --batch --forward --no-backup-if-mismatch -p1 < "$unicode_patch" >/dev/null)
      ok "Unicode bypass applicato"
    else
      warn "Unicode bypass non applicabile o già presente: continuo"
    fi
  fi

  local path_hide="$ROOT_DIR/kernel/feature/path_hide.c"
  if [ -f "$path_hide" ]; then
    python3 "$SCRIPT_DIR/finasu_compat/patch_path_hide_susfs.py" "$path_hide"
    ok "Compatibilità path_hide.c SUSFS applicata"
  fi

  if [ "$ROOT_VARIANT" = "BakaSU" ]; then
    disable_config CONFIG_KSU_TRACEPOINT_HOOK
    disable_config CONFIG_KSU_MANUAL_HOOK
  fi

  for cfg in CONFIG_KSU_SUSFS CONFIG_KSU_SUSFS_SUS_PATH CONFIG_KSU_SUSFS_SUS_MOUNT \
             CONFIG_KSU_SUSFS_SUS_KSTAT CONFIG_KSU_SUSFS_SPOOF_UNAME \
             CONFIG_KSU_SUSFS_ENABLE_LOG \
             CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG CONFIG_KSU_SUSFS_OPEN_REDIRECT \
             CONFIG_KSU_SUSFS_SUS_MAP; do
    set_config "$cfg" y
  done
  if config_defined CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS; then
    disable_config CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
  fi
  if config_defined CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER; then
    set_config CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER y
  fi
  if config_defined CONFIG_KSU_HOOK_SUSFS_INLINE; then
    if [ -f "$ROOT_DIR/kernel/tools/check_susfs_inline.sh" ]; then
      if bash "$ROOT_DIR/kernel/tools/check_susfs_inline.sh" "$KERNEL_SRC" >/dev/null 2>&1; then
        set_config CONFIG_KSU_HOOK_SUSFS_INLINE y
        ok "SUSFS inline hook abilitato"
      else
        warn "SUSFS inline hook non compatibile con questo kernel: fallback Tracepoint"
      fi
    else
      log "SUSFS inline hook non supportato da ${ROOT_VARIANT}: uso Tracepoint"
    fi
  else
    log "SUSFS inline hook non previsto da ${ROOT_VARIANT}: uso Tracepoint"
  fi

  rm -rf "$wrapper" "$backup_selinux"
  applied SUSFS "SUSFS"
}

disable_susfs_configs() {
  local cfg
  for cfg in CONFIG_KSU_SUSFS CONFIG_KSU_SUSFS_SUS_PATH CONFIG_KSU_SUSFS_SUS_MOUNT \
             CONFIG_KSU_SUSFS_SUS_KSTAT CONFIG_KSU_SUSFS_SPOOF_UNAME \
             CONFIG_KSU_SUSFS_ENABLE_LOG CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS \
             CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG CONFIG_KSU_SUSFS_OPEN_REDIRECT \
             CONFIG_KSU_SUSFS_SUS_MAP CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER \
             CONFIG_KSU_HOOK_SUSFS_INLINE; do
    if config_defined "$cfg"; then
      disable_config "$cfg"
    fi
  done
}

integrate_root() {
  [ "$ENABLE_KSU" = "true" ] || { log "KernelSU disabilitato: salto integrazione driver"; return 0; }
  log "Integrazione root ${ROOT_VARIANT} nel kernel"
  local driver_dir="$KERNEL_SRC/drivers"
  local ksu_kernel="$ROOT_DIR/kernel"
  [ -d "$ksu_kernel" ] || { printf '::error::Root %s kernel directory mancante\n' "$ROOT_VARIANT"; exit 1; }
  ln -sfn "$(realpath --relative-to="$driver_dir" "$ksu_kernel")" "$driver_dir/kernelsu"
  ensure_line "$driver_dir/Makefile" 'obj-$(CONFIG_KSU) += kernelsu/'
  ensure_source "$driver_dir/Kconfig" 'drivers/kernelsu/Kconfig'
  set_config CONFIG_KSU y
  enable_if_defined CONFIG_KPROBES y
  enable_if_defined CONFIG_EXT4_FS y

  case "$ROOT_VARIANT" in
    BakaSU)
      if config_defined CONFIG_KSU_MULTI_MANAGER_SUPPORT; then
        disable_config CONFIG_KSU_MULTI_MANAGER_SUPPORT
        ok "CONFIG_KSU_MULTI_MANAGER_SUPPORT disabilitato"
      fi
      if [ "$ENABLE_SUSFS" != "true" ]; then
        if config_defined CONFIG_KSU_TRACEPOINT_HOOK; then
          set_config CONFIG_KSU_TRACEPOINT_HOOK y
        fi
        if config_defined CONFIG_KSU_MANUAL_HOOK; then
          disable_config CONFIG_KSU_MANUAL_HOOK
        fi
      fi
      ;;
    FinaSU)
      if config_defined CONFIG_KSU_DYNAMIC_MANAGER; then
        disable_config CONFIG_KSU_DYNAMIC_MANAGER
        ok "CONFIG_KSU_DYNAMIC_MANAGER disabilitato"
      fi
      ;;
  esac

  if [ "$ENABLE_SUSFS" != "true" ]; then
    case "$ROOT_VARIANT" in
      BakaSU|SukiSU-Nova|FinaSU)
        disable_susfs_configs
        ;;
    esac
  fi
  ok "Driver ${ROOT_VARIANT} collegato (CONFIG_KSU=y)"
}

apply_droidspaces() {
  [ "$DROIDSPACES" != "off" ] || { log "Droidspaces disabilitato: salto"; return 0; }
  log "Applicazione Droidspaces (slot ${DROIDSPACES})"
  local patch_name patch_file
  case "$DROIDSPACES" in
    678) patch_name="001.GKI-below-6.12-fix_sysvipc_kabi_6_7_8.patch" ;;
    123) patch_name="001.GKI-below-6.12-fix_sysvipc_kabi_1_2_3.patch" ;;
    345) patch_name="001.GKI-below-6.12-fix_sysvipc_kabi_3_4_5.patch" ;;
    *)
      skip_feature "Droidspaces" DROIDSPACES "slot Droidspaces non valido: $DROIDSPACES"
      return 0
      ;;
  esac
  patch_file="$FEATURES_DIR/sources/droidspaces/Documentation/resources/kernel-patches/GKI/below-kernel-6.12/$patch_name"
  if [ "$KERNEL_VERSION" = "6.12" ]; then
    patch_file="$FEATURES_DIR/sources/droidspaces/Documentation/resources/kernel-patches/GKI/kernel-6.12/001.GKI-6.12-or-above-fix_sysvipc_kabi.patch"
  fi
  if [ ! -f "$patch_file" ]; then
    skip_feature "Droidspaces" DROIDSPACES "patch Droidspaces mancante: $patch_name"
    return 0
  fi
  local required cfg
  for cfg in CONFIG_SYSVIPC CONFIG_POSIX_MQUEUE CONFIG_IPC_NS CONFIG_PID_NS CONFIG_DEVTMPFS; do
    config_defined "$cfg" || { skip_feature "Droidspaces" DROIDSPACES "config richiesta non definita: $cfg"; return 0; }
  done
  if ! (cd "$KERNEL_SRC" && patch --batch --forward --dry-run -p1 < "$patch_file" >/dev/null 2>&1); then
    skip_feature "Droidspaces" DROIDSPACES "patch kABI ${DROIDSPACES} incompatibile con questa sorgente"
    return 0
  fi
  (cd "$KERNEL_SRC" && patch --batch --forward --no-backup-if-mismatch -p1 < "$patch_file" >/dev/null)

  for cfg in CONFIG_SYSVIPC CONFIG_POSIX_MQUEUE CONFIG_IPC_NS CONFIG_PID_NS CONFIG_DEVTMPFS; do
    set_config "$cfg" y
  done
  for cfg in CONFIG_NETFILTER_XT_MATCH_ADDRTYPE CONFIG_NETFILTER_XT_TARGET_LOG \
             CONFIG_NETFILTER_XT_MATCH_RECENT CONFIG_IP_SET CONFIG_IP_SET_HASH_IP \
             CONFIG_IP_SET_HASH_NET CONFIG_NETFILTER_XT_SET \
             CONFIG_NETFILTER_XT_TARGET_REJECT CONFIG_IP_NF_TARGET_REJECT \
             CONFIG_IP6_NF_TARGET_REJECT CONFIG_IP6_NF_NAT \
             CONFIG_IP6_NF_TARGET_MASQUERADE CONFIG_MACVLAN CONFIG_USER_NS \
             CONFIG_TMPFS_POSIX_ACL CONFIG_TMPFS_XATTR \
             CONFIG_CFS_BANDWIDTH CONFIG_CGROUP_PIDS; do
    enable_if_defined "$cfg" y
  done
  if config_defined CONFIG_ANDROID_PARANOID_NETWORK; then
    disable_config CONFIG_ANDROID_PARANOID_NETWORK
    ok "CONFIG_ANDROID_PARANOID_NETWORK disabilitato"
  fi
  applied DROIDSPACES "Droidspaces (slot ${DROIDSPACES})"
}

apply_ntsync() {
  if [ "$DROIDSPACES" = "off" ] || [ "$DROIDSPACES_NTSYNC" != "true" ]; then
    log "NTSync non richiesto: salto"
    return 0
  fi
  if ! grep -q '^DROIDSPACES_APPLIED=true$' "$STATUS_ENV" 2>/dev/null; then
    log "Droidspaces saltato/non applicato: salto anche NTSync"
    return 0
  fi

  log "Applicazione NTSync"
  local ntsync_src="$FEATURES_DIR/sources/kernel_patches/common/ntsync"
  local base_patch="$ntsync_src/ntsync_base.patch"
  local compat_patch="$ntsync_src/ntsync_compat_${ANDROID_VERSION}-${KERNEL_VERSION}.patch"
  local lockdep_header="$SCRIPT_DIR/ntsync_compat/ntsync_lockdep_compat.h"
  [ -f "$base_patch" ] && [ -f "$compat_patch" ] || { skip_feature "NTSync" NTSYNC "sorgenti NTSync mancanti"; return 0; }

  local backup_dir
  backup_dir="$(mktemp -d)"
  cp -a "$KERNEL_SRC/drivers/misc/Kconfig" "$backup_dir/Kconfig"
  cp -a "$KERNEL_SRC/drivers/misc/Makefile" "$backup_dir/Makefile"

  ntsync_rollback() {
    rm -f "$KERNEL_SRC/drivers/misc/ntsync.c" "$KERNEL_SRC/drivers/misc/ntsync_lockdep_compat.h" \
          "$KERNEL_SRC/include/uapi/linux/ntsync.h"
    cp -a "$backup_dir/Kconfig" "$KERNEL_SRC/drivers/misc/Kconfig"
    cp -a "$backup_dir/Makefile" "$KERNEL_SRC/drivers/misc/Makefile"
    rm -rf "$backup_dir"
  }

  local base_needed=true
  if [ -f "$KERNEL_SRC/drivers/misc/ntsync.c" ] && [ -f "$KERNEL_SRC/include/uapi/linux/ntsync.h" ]; then
    base_needed=false
  else
    if [ -e "$KERNEL_SRC/drivers/misc/ntsync.c" ] || [ -e "$KERNEL_SRC/include/uapi/linux/ntsync.h" ]; then
      rm -rf "$backup_dir"
      skip_feature "NTSync" NTSYNC "sorgenti NTSync parziali già presenti"
      return 0
    fi
    if ! (cd "$KERNEL_SRC" && patch --batch --forward --dry-run -p1 < "$base_patch" >/dev/null 2>&1); then
      rm -rf "$backup_dir"
      skip_feature "NTSync" NTSYNC "patch base NTSync incompatibile"
      return 0
    fi
  fi

  local compat_ok=true
  if ! (cd "$KERNEL_SRC" && patch --batch --forward --dry-run -p1 < "$compat_patch" >/dev/null 2>&1); then
    if ! grep -q '^config NTSYNC$' "$KERNEL_SRC/drivers/misc/Kconfig" || \
       ! grep -Fq 'obj-$(CONFIG_NTSYNC)' "$KERNEL_SRC/drivers/misc/Makefile"; then
      compat_ok=false
    fi
  fi

  set +e
  (
    set -e
    cd "$KERNEL_SRC"
    if [ "$base_needed" = "true" ]; then
      patch --batch --forward --no-backup-if-mismatch -p1 < "$base_patch" >/dev/null
    fi
    if [ "$compat_ok" = "true" ]; then
      if patch --batch --forward --dry-run -p1 < "$compat_patch" >/dev/null 2>&1; then
        patch --batch --forward --no-backup-if-mismatch -p1 < "$compat_patch" >/dev/null
      fi
    else
      if ! grep -q '^config NTSYNC$' drivers/misc/Kconfig; then
        python3 - drivers/misc/Kconfig <<'PY'
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
block = '''config NTSYNC
\ttristate "NT synchronization primitive emulation"
\tdefault\tm
\thelp
\t  This module provides kernel support for emulation of Windows NT
\t  synchronization primitives. It is not a hardware driver.

\t  To compile this driver as a module, choose M here: the
\t  module will be called ntsync.

\t  If unsure, say N.

'''
idx = s.rfind("\nendmenu")
if idx == -1:
    s = s.rstrip() + "\n\n" + block
else:
    s = s[:idx] + "\n" + block + s[idx:]
open(p, "w", encoding="utf-8").write(s)
PY
      fi
      if ! grep -Fq 'obj-$(CONFIG_NTSYNC)' drivers/misc/Makefile; then
        printf 'obj-$(CONFIG_NTSYNC)\t\t+= ntsync.o\n' >> drivers/misc/Makefile
      fi
    fi
    grep -q '^config NTSYNC$' drivers/misc/Kconfig
    grep -Fq 'obj-$(CONFIG_NTSYNC)' drivers/misc/Makefile
    [ -f drivers/misc/ntsync.c ] && [ -f include/uapi/linux/ntsync.h ]
    if ! grep -q 'define lockdep_assert(' include/linux/lockdep.h || \
       ! grep -q 'LOCK_STATE_NOT_HELD' include/linux/lockdep.h; then
      [ -f "$lockdep_header" ]
      cp "$lockdep_header" drivers/misc/ntsync_lockdep_compat.h
      if ! grep -q 'ntsync_lockdep_compat.h' drivers/misc/ntsync.c; then
        sed -i 's|^#define NTSYNC_NAME|#include "ntsync_lockdep_compat.h"\n\n#define NTSYNC_NAME|' drivers/misc/ntsync.c
      fi
      grep -q 'ntsync_lockdep_compat.h' drivers/misc/ntsync.c
    fi
  )
  local rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    ntsync_rollback
    skip_feature "NTSync" NTSYNC "applicazione NTSync fallita"
    return 0
  fi
  rm -rf "$backup_dir"
  set_config CONFIG_NTSYNC y
  applied NTSYNC "NTSync"
}

apply_zram() {
  [ "$USE_ZRAM" = "true" ] || { log "ZRAM disabilitato: salto"; return 0; }
  log "Applicazione ZRAM/LZ4KD"
  local anykernel_zram="$FEATURES_DIR/sources/anykernel/zram"
  local sukisu_zram="$FEATURES_DIR/sources/sukisu_patch/other/zram"
  local lz4k="$sukisu_zram/lz4k"
  local lz4k_oplus="$sukisu_zram/lz4k_oplus"
  local zram_config="$FEATURES_DIR/sources/anykernel/config/zram.config"
  local zram_patch_dir="$sukisu_zram/zram_patch/$KERNEL_VERSION"
  [ -d "$zram_patch_dir" ] || zram_patch_dir="$anykernel_zram/$KERNEL_VERSION"
  local lz4kd_patch="$zram_patch_dir/lz4kd.patch"
  local lz4k_oplus_patch="$zram_patch_dir/lz4k_oplus.patch"
  local missing=""
  local p
  for p in "$anykernel_zram/lz4" "$anykernel_zram/include/linux/lz4.h" "$anykernel_zram/apply_lz4_neon.sh" \
           "$lz4k/crypto/lz4k.c" "$lz4k/crypto/lz4kd.c" \
           "$lz4k/include/linux/lz4k.h" "$lz4k/include/linux/lz4kd.h" \
           "$lz4k/lib/lz4k" "$lz4k/lib/lz4kd" \
           "$lz4k_oplus/lz4k.c" "$lz4kd_patch" "$lz4k_oplus_patch" \
           "$zram_config"; do
    [ -e "$p" ] || missing="$missing $(basename "$p")"
  done
  if [ -n "$missing" ]; then
    skip_feature "ZRAM" ZRAM "sorgenti ZRAM mancanti:$missing"
    return 0
  fi
  if ! (cd "$KERNEL_SRC" && patch --batch --forward --dry-run -p1 -F 3 < "$lz4kd_patch" >/dev/null 2>&1); then
    skip_feature "ZRAM" ZRAM "patch lz4kd.patch incompatibile con questa sorgente"
    return 0
  fi

  zram_rollback() {
    rm -rf "$KERNEL_SRC/lib/lz4/lz4armv8" "$KERNEL_SRC/lib/lz4k" "$KERNEL_SRC/lib/lz4kd" \
           "$KERNEL_SRC/lib/lz4k_oplus" \
           "$KERNEL_SRC/crypto/lz4k.c" "$KERNEL_SRC/crypto/lz4kd.c" \
           "$KERNEL_SRC/include/linux/lz4k.h" "$KERNEL_SRC/include/linux/lz4kd.h"
    git -C "$KERNEL_SRC" checkout -- lib/lz4 include/linux/lz4.h crypto/lz4.c crypto/lz4hc.c \
      fs/f2fs/compress.c fs/f2fs/Makefile include/linux/lz4k.h include/linux/lz4kd.h \
      lib/Kconfig lib/Makefile crypto/Kconfig crypto/Makefile \
      drivers/block/zram/Kconfig drivers/block/zram/zcomp.c kernel/module/main.c \
      >/dev/null 2>&1 || true
  }

  rm -f "$KERNEL_SRC/lib/lz4/lz4_compress.c" \
        "$KERNEL_SRC/lib/lz4/lz4_decompress.c" \
        "$KERNEL_SRC/lib/lz4/lz4defs.h" \
        "$KERNEL_SRC/lib/lz4/lz4hc_compress.c"
  mkdir -p "$KERNEL_SRC/lib/lz4" "$KERNEL_SRC/include/linux" \
           "$KERNEL_SRC/lib/lz4k" "$KERNEL_SRC/lib/lz4kd" \
           "$KERNEL_SRC/lib/lz4k_oplus" "$KERNEL_SRC/crypto"
  cp -a "$anykernel_zram/lz4/." "$KERNEL_SRC/lib/lz4/"
  cp -a "$anykernel_zram/include/linux/." "$KERNEL_SRC/include/linux/"
  (
    cd "$KERNEL_SRC"
    bash "$anykernel_zram/apply_lz4_neon.sh"
  )
  ensure_line "$KERNEL_SRC/fs/f2fs/Makefile" 'f2fs-$(CONFIG_F2FS_IOSTAT) += iostat.o'

  cp -a "$lz4k/include/linux/." "$KERNEL_SRC/include/linux/"
  cp -a "$lz4k/lib/." "$KERNEL_SRC/lib/"
  cp -a "$lz4k/crypto/." "$KERNEL_SRC/crypto/"
  cp -a "$lz4k_oplus/." "$KERNEL_SRC/lib/lz4k_oplus/"

  if ! (cd "$KERNEL_SRC" && patch --batch --forward --no-backup-if-mismatch -p1 -F 3 < "$lz4kd_patch" >/dev/null); then
    zram_rollback
    skip_feature "ZRAM" ZRAM "applicazione lz4kd.patch fallita"
    return 0
  fi
  if ! (cd "$KERNEL_SRC" && patch --batch --forward --dry-run -p1 -F 3 < "$lz4k_oplus_patch" >/dev/null 2>&1) || \
     ! (cd "$KERNEL_SRC" && patch --batch --forward --no-backup-if-mismatch -p1 -F 3 < "$lz4k_oplus_patch" >/dev/null); then
    zram_rollback
    skip_feature "ZRAM" ZRAM "applicazione lz4k_oplus.patch fallita"
    return 0
  fi

  set_config CONFIG_ZSMALLOC y
  set_config CONFIG_ZRAM y
  local line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    case "$line" in
      \#*) continue ;;
      CONFIG_ZRAM_BACKEND_*) continue ;;
      CONFIG_CRYPTO_*)
        set_config "${line%%=*}" "${line#*=}"
        ;;
    esac
  done < "$zram_config"
  if config_defined CONFIG_ZRAM_DEF_COMP_LZ4KD; then
    set_config CONFIG_ZRAM_DEF_COMP_LZ4KD y
  fi
  if config_defined CONFIG_ZRAM_WRITEBACK; then
    set_config CONFIG_ZRAM_WRITEBACK y
  fi
  if config_defined CONFIG_ZRAM_MULTI_COMP; then
    set_config CONFIG_ZRAM_MULTI_COMP y
  fi

  for p in "$KERNEL_SRC/modules.bzl" "$KERNEL_SRC/bazel/modules_private.bzl"; do
    [ -f "$p" ] || continue
    sed -i '/"drivers\/block\/zram\/zram\.ko",/d; /"mm\/zsmalloc\.ko",/d' "$p"
  done
  if [ -n "$ANYKERNEL3_DIR" ]; then
    for p in "$ANYKERNEL3_DIR"/build-data/modules.list.*; do
      [ -f "$p" ] || continue
      sed -i -E '/(^|\/)zram\.ko([[:space:]]|$)/d; /(^|\/)zsmalloc\.ko([[:space:]]|$)/d' "$p"
    done
  fi

  grep -q '^config ZRAM_DEF_COMP_LZ4KD' "$KERNEL_SRC/drivers/block/zram/Kconfig" \
    || { skip_feature "ZRAM" ZRAM "config ZRAM_DEF_COMP_LZ4KD mancante dopo il patch"; return 0; }
  applied ZRAM "ZRAM/LZ4KD"
}

apply_bbg() {
  [ "$USE_BBG" = "true" ] || { log "BBG disabilitato: salto"; return 0; }
  log "Applicazione Baseband Guard"
  local src="$FEATURES_DIR/sources/bbg"
  local dst="$KERNEL_SRC/security/baseband-guard"
  [ -f "$src/Kconfig" ] && [ -f "$src/Makefile" ] || { skip_feature "BBG" BBG "sorgenti BBG mancanti"; return 0; }
  [ -f "$KERNEL_SRC/security/Makefile" ] && [ -f "$KERNEL_SRC/security/Kconfig" ] \
    || { skip_feature "BBG" BBG "security/Kconfig o Makefile mancanti"; return 0; }

  rm -rf "$dst"
  mkdir -p "$dst"
  cp -a "$src/." "$dst/"
  rm -rf "$dst/.github"
  ensure_line "$KERNEL_SRC/security/Makefile" 'obj-$(CONFIG_BBG) += baseband-guard/'
  ensure_source "$KERNEL_SRC/security/Kconfig" 'security/baseband-guard/Kconfig'

  sed -i '/^config LSM$/,/^help$/{ /^[[:space:]]*default/ { /baseband_guard/! s/selinux/selinux,baseband_guard/ } }' \
    "$KERNEL_SRC/security/Kconfig"
  set_config CONFIG_BBG y
  set_config CONFIG_LSM '"landlock,lockdown,yama,loadpin,safesetid,selinux,baseband_guard,smack,tomoyo,apparmor,bpf"'
  applied BBG "Baseband Guard"
}

apply_bbrv3_if_needed() {
  if [ -f "$KERNEL_SRC/net/ipv4/tcp_bbr3.c" ] && grep -q '^config TCP_CONG_BBR3' "$KERNEL_SRC/net/ipv4/Kconfig"; then
    return 0
  fi
  local bbr_dir="$FEATURES_DIR/sources/kernel_patches/common/bbrv3"
  local patch_name="0001-net-tcp-backport-BBRv3-to-${ANDROID_VERSION}-${KERNEL_VERSION}.patch"
  case "$ANDROID_VERSION-$KERNEL_VERSION" in
    android12-5.10|android13-5.15)
      if [ -f "$bbr_dir/0001-net-tcp-backport-BBRv3-to-${ANDROID_VERSION}-${KERNEL_VERSION}-lts.patch" ]; then
        patch_name="0001-net-tcp-backport-BBRv3-to-${ANDROID_VERSION}-${KERNEL_VERSION}-lts.patch"
      fi
      ;;
  esac
  local patch_file="$bbr_dir/$patch_name"
  if [ ! -f "$patch_file" ]; then
    skip_feature "Network Enhance" NET_ENHANCE "patch BBRv3 mancante: $patch_name"
    return 1
  fi
  if ! (cd "$KERNEL_SRC" && patch --batch --forward --dry-run -p1 < "$patch_file" >/dev/null 2>&1); then
    skip_feature "Network Enhance" NET_ENHANCE "patch BBRv3 incompatibile con questa sorgente"
    return 1
  fi
  (cd "$KERNEL_SRC" && patch --batch --forward --no-backup-if-mismatch -p1 < "$patch_file" >/dev/null)
  [ -f "$KERNEL_SRC/net/ipv4/tcp_bbr3.c" ] && grep -q '^config TCP_CONG_BBR3' "$KERNEL_SRC/net/ipv4/Kconfig" \
    || { skip_feature "Network Enhance" NET_ENHANCE "BBRv3 non presenti dopo il patch"; return 1; }
  local sysctl_patch
  for sysctl_patch in "$bbr_dir/sysctl_add_proc_dou8vec_minmax.patch" "$bbr_dir/sysctl_fix_data-races_in_proc_dou8vec_minmax.patch"; do
    [ -f "$sysctl_patch" ] || continue
    if (cd "$KERNEL_SRC" && patch --batch --forward --dry-run -p1 < "$sysctl_patch" >/dev/null 2>&1); then
      (cd "$KERNEL_SRC" && patch --batch --forward --no-backup-if-mismatch -p1 < "$sysctl_patch" >/dev/null)
    fi
  done
  ok "BBRv3 patch applicato"
}

apply_net_enhance() {
  [ "$USE_NET_ENHANCE" = "true" ] || { log "Network enhance disabilitato: salto"; return 0; }
  log "Applicazione network enhance"
  apply_bbrv3_if_needed || return 0
  if ! grep -Eq '^[[:space:]]*((static|extern)[[:space:]]+)*(inline[[:space:]]+)?u32[[:space:]]+tcp_snd_cwnd[[:space:]]*\(' "$KERNEL_SRC/include/net/tcp.h" || \
     ! grep -Eq '^[[:space:]]*((static|extern)[[:space:]]+)*(inline[[:space:]]+)?void[[:space:]]+tcp_snd_cwnd_set[[:space:]]*\(' "$KERNEL_SRC/include/net/tcp.h"; then
    local helper="$FEATURES_DIR/sources/anykernel/scripts/net_compat/add_tcp_snd_cwnd.sh"
    if [ -f "$helper" ] && (cd "$KERNEL_SRC" && bash "$helper" >/dev/null 2>&1); then
      ok "Helper tcp_snd_cwnd aggiunti"
    else
      skip_feature "Network Enhance" NET_ENHANCE "helper tcp_snd_cwnd mancanti"
      return 0
    fi
  fi

  local cfg
  for cfg in CONFIG_IP_SET CONFIG_IP_SET_BITMAP_IP CONFIG_IP_SET_BITMAP_IPMAC \
             CONFIG_IP_SET_BITMAP_PORT CONFIG_IP_SET_HASH_IP CONFIG_IP_SET_HASH_IPMARK \
             CONFIG_IP_SET_HASH_IPPORT CONFIG_IP_SET_HASH_IPPORTIP \
             CONFIG_IP_SET_HASH_IPPORTNET CONFIG_IP_SET_HASH_IPMAC CONFIG_IP_SET_HASH_MAC \
             CONFIG_IP_SET_HASH_NETPORTNET CONFIG_IP_SET_HASH_NET CONFIG_IP_SET_HASH_NETNET \
             CONFIG_IP_SET_HASH_NETPORT CONFIG_IP_SET_HASH_NETIFACE CONFIG_IP_SET_LIST_SET \
             CONFIG_NETFILTER_XT_MATCH_ADDRTYPE CONFIG_NETFILTER_XT_SET \
             CONFIG_NETFILTER_XT_TARGET_LOG CONFIG_NETFILTER_XT_MATCH_RECENT \
             CONFIG_IP6_NF_NAT CONFIG_IP6_NF_TARGET_MASQUERADE; do
    enable_if_defined "$cfg" y
  done
  set_config CONFIG_IP_SET_MAX 65534

  for cfg in CONFIG_TCP_CONG_ADVANCED CONFIG_TCP_CONG_BBR CONFIG_TCP_CONG_CUBIC \
             CONFIG_TCP_CONG_BIC CONFIG_TCP_CONG_WESTWOOD CONFIG_TCP_CONG_HTCP; do
    enable_if_defined "$cfg" y
  done
  set_config CONFIG_TCP_CONG_BBR3 y
  set_config CONFIG_DEFAULT_BBR3 y
  set_config CONFIG_DEFAULT_TCP_CONG '"bbr3"'

  for cfg in CONFIG_NET_SCH_FQ CONFIG_NET_SCH_FQ_CODEL CONFIG_NET_SCH_CAKE \
             CONFIG_NET_ACT_CONNMARK CONFIG_IP_NF_TARGET_TTL \
             CONFIG_IP6_NF_TARGET_HL CONFIG_IP6_NF_MATCH_HL CONFIG_WIREGUARD; do
    enable_if_defined "$cfg" y
  done

  for cfg in CONFIG_CIFS CONFIG_NETWORK_FILESYSTEMS CONFIG_KEYS \
             CONFIG_CIFS_XATTR CONFIG_CIFS_POSIX; do
    enable_if_defined "$cfg" y
  done

  if grep -q '^CONFIG_CIFS=y$' "$DEFCONFIG"; then
    local manifest
    for manifest in "$KERNEL_SRC/modules.bzl" "$KERNEL_SRC/bazel/modules_private.bzl"; do
      [ -f "$manifest" ] || continue
      sed -i '/"fs\/netfs\/netfs\.ko",/d' "$manifest"
    done
  fi

  grep -q '^CONFIG_IP_SET=y$' "$DEFCONFIG" || { skip_feature "Network Enhance" NET_ENHANCE "CONFIG_IP_SET non abilitato"; return 0; }
  grep -q '^CONFIG_NET_SCH_FQ=y$' "$DEFCONFIG" || { skip_feature "Network Enhance" NET_ENHANCE "CONFIG_NET_SCH_FQ non abilitato"; return 0; }
  grep -q '^CONFIG_CIFS=y$' "$DEFCONFIG" || { skip_feature "Network Enhance" NET_ENHANCE "CONFIG_CIFS non abilitato"; return 0; }
  grep -q '^CONFIG_DEFAULT_TCP_CONG="bbr3"$' "$DEFCONFIG" \
    || { skip_feature "Network Enhance" NET_ENHANCE "DEFAULT_TCP_CONG non impostato a bbr3"; return 0; }
  applied NET_ENHANCE "Network enhance (BBRv3/Netfilter/Qdisc/CIFS)"
}

apply_rekernel() {
  [ "$USE_REKERNEL" = "true" ] || { log "Re-Kernel disabilitato: salto"; return 0; }
  log "Applicazione Re-Kernel"
  local src="$FEATURES_DIR/sources/rekernel/LKM-Source"
  local dst="$KERNEL_SRC/drivers/rekernel"
  if [ ! -f "$src/Makefile" ] || [ ! -f "$src/Kconfig" ]; then
    skip_feature "Re-Kernel" REKERNEL "sorgenti Re-Kernel mancanti"
    return 0
  fi
  mkdir -p "$KERNEL_SRC/drivers"
  rm -rf "$dst"
  mkdir -p "$dst"
  cp -a "$src/." "$dst/"
  sed -i 's/^obj-m := rekernel\.o$/obj-$(CONFIG_REKERNEL) += rekernel.o/' "$dst/Makefile"
  ensure_line "$dst/Makefile" 'ccflags-$(CONFIG_REKERNEL_LEGACY_NETLINK) += -DLEGACY_NETLINK'
  sed -i '/^[[:space:]]*depends on MODULES[[:space:]]*$/d' "$dst/Kconfig"
  ensure_source "$KERNEL_SRC/drivers/Kconfig" 'drivers/rekernel/Kconfig'
  ensure_line "$KERNEL_SRC/drivers/Makefile" 'obj-$(CONFIG_REKERNEL) += rekernel/'
  sed -i 's|#include <../android/binder_internal.h>|#include "../android/binder_internal.h"|g' "$dst/rekernel_binder.c"
  grep -qF '#include <linux/seq_file.h>' "$dst/rekernel_binder.c" || \
    sed -i '/#include <linux\/kprobes.h>/a #include <linux/seq_file.h>' "$dst/rekernel_binder.c"
  set_config CONFIG_REKERNEL y
  set_config CONFIG_REKERNEL_NETWORK y
  applied REKERNEL "Re-Kernel"
}

apply_nomount() {
  [ "$USE_NOMOUNT" = "true" ] || { log "NoMount disabilitato: salto"; return 0; }
  log "Applicazione NoMount"
  local src="$FEATURES_DIR/sources/nomount/kernel/src"
  local dst="$KERNEL_SRC/fs/nomount"
  if [ ! -f "$src/Makefile" ] || [ ! -f "$src/Kconfig" ] || [ ! -f "$src/nomount.c" ]; then
    skip_feature "NoMount" NOMOUNT "sorgenti NoMount mancanti"
    return 0
  fi
  rm -rf "$dst"
  mkdir -p "$dst"
  cp -a "$src/." "$dst/"
  ensure_line "$KERNEL_SRC/fs/Makefile" 'obj-$(CONFIG_NOMOUNT) += nomount/'
  ensure_source "$KERNEL_SRC/fs/Kconfig" 'fs/nomount/Kconfig'
  set_config CONFIG_NOMOUNT y
  applied NOMOUNT "NoMount"
}

apply_cve() {
  [ "$CVE_PATCH" = "true" ] || { log "Patch CVE disabilitato: salto"; return 0; }
  log "Applicazione CVE-2026-43499"
  local cve_dir="$FEATURES_DIR/sources/anykernel/security_patch"
  local script="$cve_dir/apply_cve_2026_43499.sh"
  [ -f "$script" ] || { skip_feature "CVE-2026-43499" CVE_PATCH "script CVE mancante"; return 0; }
  local sub="$SUB_LEVEL"
  [[ "$sub" =~ ^[0-9]+$ ]] || sub=99999
  local rc
  set +e
  (cd "$KERNEL_SRC" && bash "$script" "$KERNEL_VERSION" "$sub" "$cve_dir")
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    skip_feature "CVE-2026-43499" CVE_PATCH "applicazione patch CVE fallita"
    return 0
  fi
  applied CVE_PATCH "CVE-2026-43499"
}

apply_kpm() {
  [ "$USE_KPM" = "true" ] || { log "KPM disabilitato: salto"; return 0; }
  log "Applicazione KPM"
  if [ "$ENABLE_KSU" != "true" ]; then
    log "KPM: KSU disabilitato, salto"
    record_summary "> ⏭️ **KPM** non applicato: KSU disabilitato"
    return 0
  fi
  if ! config_defined CONFIG_KPM; then
    log "KPM: CONFIG_KPM non definito per ${ROOT_VARIANT}, salto"
    record_summary "> ⏭️ **KPM** non applicato: non supportato da ${ROOT_VARIANT}"
    return 0
  fi
  set_config CONFIG_KPM y
  applied KPM "KPM"
}

log "Avvio integrazione feature in $KERNEL_SRC"
ensure_config_file
if [ "${FEATURES_DIR_WAS_SET:-false}" != "true" ] || [ ! -f "$FEATURES_DIR/metadata.json" ]; then
  log "Recupero sorgenti feature upstream"
  python3 "$SCRIPT_DIR/fetch_features.py" --output "$FEATURES_DIR"
fi
prepare_root
apply_susfs
integrate_root
apply_kpm
apply_common_config
apply_droidspaces
apply_ntsync
apply_zram
apply_bbg
apply_net_enhance
apply_rekernel
apply_nomount
apply_cve

if [ "$ENABLE_KSU" = "true" ]; then
  grep -qx 'CONFIG_KSU=y' "$DEFCONFIG" || { printf '::error::Verifica finale fallita: CONFIG_KSU=y assente\n'; exit 1; }
fi
if [ "$ENABLE_SUSFS" = "true" ]; then
  grep -qx 'CONFIG_KSU_SUSFS=y' "$DEFCONFIG" || { printf '::error::Verifica finale fallita: CONFIG_KSU_SUSFS=y assente\n'; exit 1; }
fi

record_summary ""
log "Integrazione feature completata"
