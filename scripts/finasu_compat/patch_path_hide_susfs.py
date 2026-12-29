#!/usr/bin/env python3
"""Adapt FinaSU's path_hide.c to the pinned upstream SUSFS 2.4.0 API.

Upstream SUSFS 94986ea (gki-android15-6.6) exposes the single-argument
susfs_is_inode_sus_path(struct inode *) and has no
susfs_is_fuse_dirent_sus_path() helper.  FinaSU v2.2.2 assumes a newer API.
"""

import sys
from pathlib import Path


def replace_once(src: str, old: str, new: str, what: str) -> str:
    count = src.count(old)
    if count != 1:
        raise SystemExit(f"path_hide compat: {what}: expected 1 match, found {count}")
    return src.replace(old, new, 1)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <path_hide.c>", file=sys.stderr)
        return 2

    path = Path(sys.argv[1])
    if not path.is_file():
        return 0

    src = path.read_text(encoding="utf-8")
    if (
        "susfs_is_fuse_dirent_sus_path" not in src
        and "susfs_is_inode_sus_path(file_mnt_idmap(dir), inode)" not in src
        and "extern bool susfs_is_inode_sus_path(struct mnt_idmap *idmap" not in src
    ):
        print(f"path_hide compat: {path} già compatibile")
        return 0

    src = replace_once(
        src,
        "extern bool susfs_is_fuse_dirent_sus_path(struct super_block *sb, u64 ino);\n",
        "",
        "rimozione helper FUSE",
    )
    src = replace_once(
        src,
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)\n"
        "extern bool susfs_is_inode_sus_path(struct mnt_idmap *idmap, struct inode *inode);\n"
        "#else\n"
        "extern bool susfs_is_inode_sus_path(struct inode *inode);\n"
        "#endif\n",
        "extern bool susfs_is_inode_sus_path(struct inode *inode);\n",
        "dichiarazione susfs_is_inode_sus_path",
    )
    src = replace_once(
        src,
        "    if (!inode)\n"
        "        return susfs_is_fuse_dirent_sus_path(sb, ino);\n"
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)\n"
        "    hidden = susfs_is_inode_sus_path(file_mnt_idmap(dir), inode);\n"
        "#else\n"
        "    hidden = susfs_is_inode_sus_path(inode);\n"
        "#endif\n",
        "    if (!inode)\n"
        "        return false;\n"
        "    hidden = susfs_is_inode_sus_path(inode);\n",
        "chiamata susfs_is_inode_sus_path",
    )

    path.write_text(src, encoding="utf-8")
    print(f"path_hide compat: {path} adattato a SUSFS 2.4.0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
