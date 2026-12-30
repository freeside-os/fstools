"""Inode-preserving package staging utilities for fstools."""

from __future__ import annotations

import os
import shutil
import stat


def stage_destdir(dest_dir: str, staging_dir: str, manifest_path: str) -> None:
    """Replicate ``dest_dir`` into ``staging_dir`` preserving links and metadata.

    Ensures ``<staging_dir>/meta/package.manifest`` is populated from
    ``manifest_path`` and skips any top-level ``meta`` entry in ``dest_dir`` so
    package metadata is never clobbered.

    Hardlink groups, symlinks (including directory and dangling symlinks), file
    permissions (including setuid/setgid), ownership (when running as root), and
    timestamps are preserved.
    Directory stats are applied bottom-up after files are copied so read-only
    directories (e.g. ``0o555``) do not block populating their contents.
    """
    meta_dir = os.path.join(staging_dir, "meta")
    os.makedirs(meta_dir, exist_ok=True)
    shutil.copy2(manifest_path, os.path.join(meta_dir, "package.manifest"))

    is_root = os.geteuid() == 0
    seen_inodes: dict[tuple[int, int], str] = {}
    dir_stats: list[tuple[str, str]] = []

    for root, dirs, files in os.walk(dest_dir, topdown=True, followlinks=False):
        dirs.sort()
        files.sort()

        rel_root = os.path.relpath(root, dest_dir)
        dst_root = staging_dir if rel_root == "." else os.path.join(staging_dir, rel_root)

        if rel_root == ".":
            dirs[:] = [d for d in dirs if d != "meta"]
            files[:] = [f for f in files if f != "meta"]
        else:
            os.makedirs(dst_root, exist_ok=True)
            dir_stats.append((root, dst_root))

        real_dirs: list[str] = []
        for name in dirs:
            src = os.path.join(root, name)
            dst = os.path.join(dst_root, name)
            if os.path.islink(src):
                st = os.lstat(src)
                os.symlink(os.readlink(src), dst)
                if is_root:
                    os.lchown(dst, st.st_uid, st.st_gid)
            else:
                real_dirs.append(name)
        dirs[:] = real_dirs

        for name in files:
            src = os.path.join(root, name)
            dst = os.path.join(dst_root, name)
            if os.path.islink(src):
                st = os.lstat(src)
                os.symlink(os.readlink(src), dst)
                if is_root:
                    os.lchown(dst, st.st_uid, st.st_gid)
                continue

            st = os.lstat(src)
            if not stat.S_ISREG(st.st_mode):
                continue

            key = (st.st_dev, st.st_ino)
            if st.st_nlink > 1 and key in seen_inodes:
                os.link(seen_inodes[key], dst)
            else:
                shutil.copyfile(src, dst, follow_symlinks=False)
                if is_root:
                    os.lchown(dst, st.st_uid, st.st_gid)
                shutil.copystat(src, dst, follow_symlinks=False)
                if st.st_nlink > 1:
                    seen_inodes[key] = dst

    for src_dir, dst_dir in reversed(dir_stats):
        if is_root:
            st = os.lstat(src_dir)
            os.lchown(dst_dir, st.st_uid, st.st_gid)
        shutil.copystat(src_dir, dst_dir, follow_symlinks=False)
