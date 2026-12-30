"""Centralized ELF binary stripping for Freeside OS package staging trees.

Handles executable (`ET_EXEC`), shared library / PIE (`ET_DYN`), and kernel
module (`ET_REL` ending in `.ko`) stripping while skipping relocatable object
files (`.o`, e.g. `crt1.o`/`Scrt1.o`), symlinks, and `meta/`.

Deduplicates work by `(st_dev, st_ino)` so hardlinked binaries (such as
busybox/git/llvm multicall trees) are stripped once and hardlinks broken by
atomic rename during stripping are restored afterward.
"""

from __future__ import annotations

import os
import shutil
import stat
import struct
import subprocess
from dataclasses import dataclass
from typing import Optional

_ELF_MAGIC = b"\x7fELF"
_ELF_HEADER_PREFIX_LEN = 20

_EI_DATA_OFFSET = 5
_ELFDATA2LSB = 1
_ELFDATA2MSB = 2

_E_TYPE_OFFSET = 16
_ET_REL = 1
_ET_EXEC = 2
_ET_DYN = 3

_STRIP_FLAGS = {
    "exec": "--strip-all",
    "dyn": "--strip-unneeded",
    "kmod": "--strip-debug",
}


@dataclass
class StripStats:
    """Summary counters for a `strip_staging_dir` pass."""

    stripped: int = 0
    skipped: int = 0
    failed: int = 0
    bytes_before: int = 0
    bytes_after: int = 0

    @property
    def bytes_saved(self) -> int:
        return max(0, self.bytes_before - self.bytes_after)


def _classify_elf(path: str) -> Optional[str]:
    """Classify an ELF file as `'exec'`, `'dyn'`, `'kmod'`, or `None`.

    Reads only the first 20 bytes of `path`:
    - `ET_EXEC` (2) -> `'exec'` (`--strip-all`)
    - `ET_DYN` (3)  -> `'dyn'` (`--strip-unneeded`; covers `.so` and PIE binaries)
    - `ET_REL` (1)  -> `'kmod'` (`--strip-debug`) only if `path.endswith('.ko')`,
      otherwise `None` so toolchain startup objects (`.o`) are never stripped.
    """
    try:
        with open(path, "rb") as fh:
            header = fh.read(_ELF_HEADER_PREFIX_LEN)
    except OSError:
        return None

    if len(header) < _ELF_HEADER_PREFIX_LEN or header[:4] != _ELF_MAGIC:
        return None

    ei_data = header[_EI_DATA_OFFSET]
    if ei_data == _ELFDATA2LSB:
        fmt = "<H"
    elif ei_data == _ELFDATA2MSB:
        fmt = ">H"
    else:
        return None

    (e_type,) = struct.unpack(fmt, header[_E_TYPE_OFFSET : _E_TYPE_OFFSET + 2])
    if e_type == _ET_EXEC:
        return "exec"
    if e_type == _ET_DYN:
        return "dyn"
    if e_type == _ET_REL:
        return "kmod" if path.endswith(".ko") else None
    return None


def find_strip_binary(strip_bin: Optional[str] = None) -> Optional[str]:
    """Return `strip_bin` if provided, else locate `llvm-strip` or `strip`."""
    if strip_bin:
        return strip_bin
    return shutil.which("llvm-strip") or shutil.which("strip")


def strip_staging_dir(
    staging_dir: str,
    strip_bin: Optional[str] = None,
    prefix: str = "",
) -> StripStats:
    """Strip eligible ELF files in `staging_dir` while preserving hardlinks and modes."""
    tool = find_strip_binary(strip_bin)
    if tool is None:
        print(
            f"{prefix}Warning: neither llvm-strip nor strip found; "
            "skipping binary stripping."
        )
        return StripStats()

    stats = StripStats()
    root_abs = os.path.abspath(staging_dir)
    inode_groups: dict[tuple[int, int], list[str]] = {}

    for dirpath, dirnames, filenames in os.walk(staging_dir, followlinks=False):
        if os.path.abspath(dirpath) == root_abs and "meta" in dirnames:
            dirnames.remove("meta")
        dirnames.sort()
        filenames.sort()

        for name in filenames:
            full_path = os.path.join(dirpath, name)
            try:
                st = os.lstat(full_path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            key = (st.st_dev, st.st_ino)
            inode_groups.setdefault(key, []).append(full_path)

    for paths in inode_groups.values():
        paths.sort()
        primary = paths[0]
        kind = _classify_elf(primary)
        if kind is None:
            stats.skipped += 1
            continue

        orig_stat = os.lstat(primary)
        orig_mode = stat.S_IMODE(orig_stat.st_mode)
        orig_uid = orig_stat.st_uid
        orig_gid = orig_stat.st_gid
        orig_atime_ns = orig_stat.st_atime_ns
        orig_mtime_ns = orig_stat.st_mtime_ns
        orig_ino = (orig_stat.st_dev, orig_stat.st_ino)
        size_before = orig_stat.st_size
        flag = _STRIP_FLAGS[kind]

        ro_dirs: dict[str, int] = {}
        for d in sorted({os.path.dirname(p) for p in paths}):
            d_mode = stat.S_IMODE(os.lstat(d).st_mode)
            if (d_mode & 0o200) == 0:
                ro_dirs[d] = d_mode

        modified_dirs: list[tuple[str, int]] = []
        try:
            for d, d_mode in ro_dirs.items():
                os.chmod(d, d_mode | 0o200)
                modified_dirs.append((d, d_mode))

            if (orig_mode & 0o200) == 0:
                os.chmod(primary, orig_mode | 0o200)

            try:
                proc = subprocess.run(
                    [tool, flag, "--", primary],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                if os.path.exists(primary):
                    if os.geteuid() == 0:
                        cur_stat = os.lstat(primary)
                        if cur_stat.st_uid != orig_uid or cur_stat.st_gid != orig_gid:
                            os.chown(primary, orig_uid, orig_gid)
                    os.chmod(primary, orig_mode)
                    os.utime(primary, ns=(orig_atime_ns, orig_mtime_ns))

            if proc.returncode != 0:
                rel = os.path.relpath(primary, staging_dir)
                print(f"{prefix}Warning: strip failed on {rel}: {proc.stderr.strip()}")
                stats.failed += 1
                continue

            new_stat = os.lstat(primary)
            if len(paths) > 1 and (new_stat.st_dev, new_stat.st_ino) != orig_ino:
                for sibling in paths[1:]:
                    os.unlink(sibling)
                    os.link(primary, sibling)

            stats.stripped += 1
            stats.bytes_before += size_before
            stats.bytes_after += new_stat.st_size
        finally:
            for d, d_mode in reversed(modified_dirs):
                os.chmod(d, d_mode)

    return stats
