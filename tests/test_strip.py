"""Unit tests for centralized ELF stripping in `fstools.strip`."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

import pytest

from fstools.strip import (
    StripStats,
    _classify_elf,
    find_strip_binary,
    strip_staging_dir,
)


def _make_elf(
    e_type: int,
    *,
    endian: str = "<",
    ei_data: int | None = None,
    payload_size: int = 256,
) -> bytes:
    """Build a synthetic ELF header prefix (20+ bytes) with optional padding."""
    if ei_data is None:
        ei_data = 1 if endian == "<" else 2
    header = bytearray(20)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = ei_data
    header[6] = 1  # EV_CURRENT
    struct.pack_into(f"{endian}H", header, 16, e_type)
    struct.pack_into(f"{endian}H", header, 18, 62)  # EM_X86_64
    return bytes(header) + (b"\x90" * payload_size)


def _make_mock_strip(
    tmp_path: Path,
    log_path: Path,
    *,
    fail_on: set[str] | None = None,
) -> str:
    """Create an executable Python mock `strip` script that mimics atomic rename."""
    script = tmp_path / "mock-strip"
    fail_json = json.dumps(sorted(fail_on or set()))
    script.write_text(
        f"""#!{sys.executable}
import json
import os
import sys
import tempfile

log_path = {str(log_path)!r}
fail_on = set({fail_json})

assert len(sys.argv) == 4, f"expected 3 args, got {{sys.argv[1:]!r}}"
assert sys.argv[2] == "--", f"expected '--' separator, got {{sys.argv[2]!r}}"
flag, target = sys.argv[1], sys.argv[3]
with open(log_path, "a", encoding="utf-8") as log:
    log.write(json.dumps({{"flag": flag, "target": target}}) + "\\n")

if os.path.basename(target) in fail_on:
    sys.stderr.write(f"simulated failure for {{os.path.basename(target)}}\\n")
    sys.exit(1)

with open(target, "rb") as fh:
    data = fh.read()

# Simulate real strip/llvm-strip: write a smaller temp file and rename over target.
# Intentionally use 0o600 to verify strip_staging_dir restores the original mode.
stripped = data[: max(20, len(data) // 2)]
target_dir = os.path.dirname(target)
fd, tmp_name = tempfile.mkstemp(dir=target_dir, prefix=".strip-tmp-")
try:
    os.write(fd, stripped)
    os.close(fd)
    os.chmod(tmp_name, 0o600)
    os.replace(tmp_name, target)
except Exception:
    if os.path.exists(tmp_name):
        os.unlink(tmp_name)
    raise
""",
        encoding="utf-8",
    )
    os.chmod(script, 0o755)
    return str(script)


def _read_log(log_path: Path) -> list[dict[str, str]]:
    if not log_path.exists():
        return []
    return [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


class TestStripStats:
    def test_bytes_saved_positive_and_clamped(self) -> None:
        assert StripStats(bytes_before=1000, bytes_after=400).bytes_saved == 600
        assert StripStats(bytes_before=200, bytes_after=250).bytes_saved == 0
        assert StripStats().bytes_saved == 0


class TestClassifyElf:
    def test_et_exec_little_and_big_endian(self, tmp_path: Path) -> None:
        le_path = tmp_path / "prog_le"
        le_path.write_bytes(_make_elf(2, endian="<"))
        assert _classify_elf(str(le_path)) == "exec"

        be_path = tmp_path / "prog_be"
        be_path.write_bytes(_make_elf(2, endian=">"))
        assert _classify_elf(str(be_path)) == "exec"

    def test_et_dyn(self, tmp_path: Path) -> None:
        so_path = tmp_path / "libfoo.so"
        so_path.write_bytes(_make_elf(3, endian="<"))
        assert _classify_elf(str(so_path)) == "dyn"

        be_pie = tmp_path / "pie_be"
        be_pie.write_bytes(_make_elf(3, endian=">"))
        assert _classify_elf(str(be_pie)) == "dyn"

    def test_et_rel_ko_vs_object(self, tmp_path: Path) -> None:
        ko_path = tmp_path / "dummy.ko"
        ko_path.write_bytes(_make_elf(1, endian="<"))
        assert _classify_elf(str(ko_path)) == "kmod"

        o_path = tmp_path / "crt1.o"
        o_path.write_bytes(_make_elf(1, endian="<"))
        assert _classify_elf(str(o_path)) is None

    def test_non_elf_truncated_and_invalid_header(self, tmp_path: Path) -> None:
        script = tmp_path / "hello.sh"
        script.write_text("#!/bin/sh\necho hello world\n", encoding="utf-8")
        assert _classify_elf(str(script)) is None

        truncated = tmp_path / "short.bin"
        truncated.write_bytes(b"\x7fELF" + b"\x00" * 10)
        assert _classify_elf(str(truncated)) is None

        bad_endian = tmp_path / "bad_endian"
        bad_endian.write_bytes(_make_elf(2, ei_data=9))
        assert _classify_elf(str(bad_endian)) is None

        core = tmp_path / "core"
        core.write_bytes(_make_elf(4))
        assert _classify_elf(str(core)) is None


class TestFindStripBinary:
    def test_explicit_override(self) -> None:
        assert find_strip_binary("/custom/my-strip") == "/custom/my-strip"

    def test_prefers_llvm_strip(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "fstools.strip.shutil.which",
            lambda name: f"/usr/bin/{name}" if name in {"llvm-strip", "strip"} else None,
        )
        assert find_strip_binary() == "/usr/bin/llvm-strip"

    def test_falls_back_to_strip(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "fstools.strip.shutil.which",
            lambda name: "/usr/bin/strip" if name == "strip" else None,
        )
        assert find_strip_binary() == "/usr/bin/strip"

    def test_returns_none_when_unavailable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("fstools.strip.shutil.which", lambda name: None)
        assert find_strip_binary() is None


class TestStripStagingDir:
    def test_hardlinked_et_dyn_stripped_once_and_relinked(self, tmp_path: Path) -> None:
        staging = tmp_path / "staging"
        libexec = staging / "usr" / "libexec" / "git-core"
        libexec.mkdir(parents=True)

        primary = libexec / "git"
        raw_bytes = _make_elf(3, payload_size=512)
        primary.write_bytes(raw_bytes)
        os.chmod(primary, 0o755)

        links = [primary]
        for name in ("git-add", "git-commit", "git-status"):
            dst = libexec / name
            os.link(primary, dst)
            links.append(dst)

        orig_stat = os.lstat(primary)
        assert orig_stat.st_nlink == 4

        log_path = tmp_path / "calls.jsonl"
        mock_strip = _make_mock_strip(tmp_path, log_path)

        stats = strip_staging_dir(str(staging), strip_bin=mock_strip)

        calls = _read_log(log_path)
        assert len(calls) == 1
        assert calls[0]["flag"] == "--strip-unneeded"
        assert calls[0]["target"] == str(primary)

        assert stats.stripped == 1
        assert stats.skipped == 0
        assert stats.failed == 0
        assert stats.bytes_before == len(raw_bytes)
        assert stats.bytes_after < stats.bytes_before
        assert stats.bytes_saved == stats.bytes_before - stats.bytes_after

        new_stats = [os.lstat(p) for p in links]
        inodes = {(s.st_dev, s.st_ino) for s in new_stats}
        assert len(inodes) == 1
        assert all(s.st_nlink == 4 for s in new_stats)
        assert all(stat.S_IMODE(s.st_mode) == 0o755 for s in new_stats)
        assert all(p.read_bytes() == raw_bytes[: max(20, len(raw_bytes) // 2)] for p in links)

    def test_readonly_binary_stripped_and_mode_preserved(self, tmp_path: Path) -> None:
        staging = tmp_path / "staging"
        bin_dir = staging / "usr" / "bin"
        bin_dir.mkdir(parents=True)

        target = bin_dir / "ro-tool"
        raw_bytes = _make_elf(2, payload_size=400)
        target.write_bytes(raw_bytes)
        os.chmod(target, 0o555)

        log_path = tmp_path / "calls.jsonl"
        mock_strip = _make_mock_strip(tmp_path, log_path)

        stats = strip_staging_dir(str(staging), strip_bin=mock_strip)

        calls = _read_log(log_path)
        assert len(calls) == 1
        assert calls[0]["flag"] == "--strip-all"
        assert stat.S_IMODE(os.lstat(target).st_mode) == 0o555
        assert stats.stripped == 1
        assert stats.bytes_saved > 0

    def test_skips_symlinks_meta_and_object_files_and_strips_ko(
        self, tmp_path: Path
    ) -> None:
        staging = tmp_path / "staging"
        meta_dir = staging / "meta"
        lib_dir = staging / "usr" / "lib"
        mod_dir = staging / "usr" / "lib" / "modules"
        meta_dir.mkdir(parents=True)
        mod_dir.mkdir(parents=True)

        # ELF inside meta/ must never be touched
        meta_elf = meta_dir / "helper"
        meta_bytes = _make_elf(2, payload_size=300)
        meta_elf.write_bytes(meta_bytes)

        # Relocatable .o must be skipped untouched
        crt = lib_dir / "crt1.o"
        crt_bytes = _make_elf(1, payload_size=300)
        crt.write_bytes(crt_bytes)

        # Non-ELF text file must be skipped untouched
        readme = lib_dir / "notes.txt"
        readme.write_text("plain text file\n", encoding="utf-8")

        # Symlink pointing to meta ELF or external file must not be followed
        sym = lib_dir / "sym-helper"
        os.symlink(meta_elf, sym)

        # Kernel module .ko MUST be stripped with --strip-debug
        kmod = mod_dir / "driver.ko"
        kmod_bytes = _make_elf(1, payload_size=400)
        kmod.write_bytes(kmod_bytes)

        log_path = tmp_path / "calls.jsonl"
        mock_strip = _make_mock_strip(tmp_path, log_path)

        stats = strip_staging_dir(str(staging), strip_bin=mock_strip)

        calls = _read_log(log_path)
        assert calls == [{"flag": "--strip-debug", "target": str(kmod)}]
        assert stats.stripped == 1
        assert stats.skipped == 2  # crt1.o and notes.txt
        assert stats.failed == 0
        assert meta_elf.read_bytes() == meta_bytes
        assert crt.read_bytes() == crt_bytes
        assert os.path.islink(sym)
        assert len(kmod.read_bytes()) < len(kmod_bytes)

    def test_failing_strip_increments_failed_without_raising(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        staging = tmp_path / "staging"
        bin_dir = staging / "usr" / "bin"
        bin_dir.mkdir(parents=True)

        bad = bin_dir / "broken-bin"
        bad_bytes = _make_elf(2, payload_size=256)
        bad.write_bytes(bad_bytes)
        os.chmod(bad, 0o555)

        good = bin_dir / "good-bin"
        good_bytes = _make_elf(2, payload_size=256)
        good.write_bytes(good_bytes)

        log_path = tmp_path / "calls.jsonl"
        mock_strip = _make_mock_strip(tmp_path, log_path, fail_on={"broken-bin"})

        stats = strip_staging_dir(str(staging), strip_bin=mock_strip, prefix="[pkg] ")

        assert stats.failed == 1
        assert stats.stripped == 1
        assert bad.read_bytes() == bad_bytes
        assert stat.S_IMODE(os.lstat(bad).st_mode) == 0o555
        assert len(good.read_bytes()) < len(good_bytes)

        out = capsys.readouterr().out
        assert "[pkg] Warning: strip failed on usr/bin/broken-bin:" in out
        assert "simulated failure for broken-bin" in out

    def test_missing_strip_binary_returns_empty_stats(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        staging = tmp_path / "staging"
        staging.mkdir()
        target = staging / "prog"
        raw_bytes = _make_elf(2, payload_size=256)
        target.write_bytes(raw_bytes)

        monkeypatch.setattr("fstools.strip.shutil.which", lambda name: None)

        stats = strip_staging_dir(str(staging), prefix="[pkg] ")

        assert stats == StripStats()
        assert target.read_bytes() == raw_bytes
        out = capsys.readouterr().out
        assert (
            "[pkg] Warning: neither llvm-strip nor strip found; "
            "skipping binary stripping."
        ) in out

    def test_hardlinked_binaries_in_readonly_dirs_preserve_modes_mtime_and_separator(
        self, tmp_path: Path
    ) -> None:
        staging = tmp_path / "staging"
        bin_dir = staging / "usr" / "bin"
        libexec_dir = staging / "usr" / "libexec" / "core"
        bin_dir.mkdir(parents=True)
        libexec_dir.mkdir(parents=True)

        primary = bin_dir / "tool"
        raw_bytes = _make_elf(3, payload_size=512)
        primary.write_bytes(raw_bytes)
        sibling_same = bin_dir / "tool-alias"
        sibling_other = libexec_dir / "tool-core"
        os.link(primary, sibling_same)
        os.link(primary, sibling_other)
        links = [primary, sibling_same, sibling_other]

        atime_ns = 1_700_000_200_000_000_000
        mtime_ns = 1_700_000_123_000_000_000
        os.chmod(primary, 0o555)
        os.utime(primary, ns=(atime_ns, mtime_ns))
        os.chmod(bin_dir, 0o555)
        os.chmod(libexec_dir, 0o555)

        log_path = tmp_path / "calls.jsonl"
        mock_strip = _make_mock_strip(tmp_path, log_path)

        try:
            stats = strip_staging_dir(str(staging), strip_bin=mock_strip)

            calls = _read_log(log_path)
            assert calls == [{"flag": "--strip-unneeded", "target": str(primary)}]
            assert stats.stripped == 1
            assert stats.failed == 0
            assert stats.bytes_before == len(raw_bytes)
            assert stats.bytes_after < stats.bytes_before

            # Both parent directories must be restored to 0o555.
            assert stat.S_IMODE(os.lstat(bin_dir).st_mode) == 0o555
            assert stat.S_IMODE(os.lstat(libexec_dir).st_mode) == 0o555

            # Hardlinks must be restored and share mode 0o555 and original mtime.
            link_stats = [os.lstat(p) for p in links]
            assert len({(s.st_dev, s.st_ino) for s in link_stats}) == 1
            assert all(s.st_nlink == 3 for s in link_stats)
            assert all(stat.S_IMODE(s.st_mode) == 0o555 for s in link_stats)
            assert all(s.st_mtime_ns == mtime_ns for s in link_stats)
        finally:
            os.chmod(bin_dir, 0o755)
            os.chmod(libexec_dir, 0o755)
            os.chmod(primary, 0o755)

    def test_root_ownership_restored_before_mode_and_utime(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from fstools.staging import stage_destdir

        dest = tmp_path / "dest"
        src_dir = dest / "usr" / "bin"
        src_dir.mkdir(parents=True)
        src_bin = src_dir / "suid-tool"
        src_bin.write_bytes(_make_elf(2, payload_size=300))
        os.chmod(src_bin, 0o755)
        src_link = src_dir / "suid-link"
        os.symlink("suid-tool", src_link)
        manifest = tmp_path / "package.manifest"
        manifest.write_text('[package]\nname = "demo"\n', encoding="utf-8")

        events: list[tuple[str, str]] = []
        real_lchown = os.lchown
        real_chown = os.chown
        real_chmod = os.chmod
        real_utime = os.utime

        def fake_lchown(path: os.PathLike[str] | str, uid: int, gid: int) -> None:
            events.append(("lchown", str(path)))

        def fake_chown(path: os.PathLike[str] | str, uid: int, gid: int) -> None:
            events.append(("chown", str(path)))

        def spy_chmod(
            path: os.PathLike[str] | str, mode: int, *args: object, **kwargs: object
        ) -> None:
            events.append(("chmod", str(path)))
            real_chmod(path, mode, *args, **kwargs)  # type: ignore[arg-type]

        def spy_utime(path: os.PathLike[str] | str, *args: object, **kwargs: object) -> None:
            events.append(("utime", str(path)))
            real_utime(path, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr("os.geteuid", lambda: 0)
        monkeypatch.setattr("os.lchown", fake_lchown)
        monkeypatch.setattr("os.chown", fake_chown)
        monkeypatch.setattr("os.chmod", spy_chmod)
        monkeypatch.setattr("os.utime", spy_utime)

        # Verify stage_destdir calls lchown for symlink, file (before copystat chmod/utime), and dir.
        staging = tmp_path / "staging"
        stage_destdir(str(dest), str(staging), str(manifest))
        staged_bin = str(staging / "usr" / "bin" / "suid-tool")
        staged_link = str(staging / "usr" / "bin" / "suid-link")
        staged_dir = str(staging / "usr" / "bin")
        assert ("lchown", staged_link) in events
        assert ("lchown", staged_bin) in events
        assert ("lchown", staged_dir) in events
        assert events.index(("lchown", staged_bin)) < events.index(("chmod", staged_bin))
        assert events.index(("lchown", staged_dir)) < events.index(("chmod", staged_dir))

        # Verify strip_staging_dir calls chown (when uid/gid differs) before chmod and utime.
        log_path = tmp_path / "calls.jsonl"
        mock_strip = _make_mock_strip(tmp_path, log_path)
        events.clear()
        orig_lstat = os.lstat

        def fake_lstat(path: os.PathLike[str] | str) -> os.stat_result:
            st = orig_lstat(path)
            if str(path) == staged_bin and any(e == ("chown", staged_bin) for e in events):
                return st
            # Make post-strip cur_stat report a different uid so chown triggers.
            if str(path) == staged_bin and st.st_size < 300:
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid + 1,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    ),
                    {
                        "st_atime_ns": st.st_atime_ns,
                        "st_mtime_ns": st.st_mtime_ns,
                        "st_ctime_ns": st.st_ctime_ns,
                    },
                )
            return st

        monkeypatch.setattr("os.lstat", fake_lstat)
        try:
            stats = strip_staging_dir(str(staging), strip_bin=mock_strip)
            assert stats.stripped == 1
            chown_idx = events.index(("chown", staged_bin))
            last_chmod_idx = len(events) - 1 - events[::-1].index(("chmod", staged_bin))
            utime_idx = events.index(("utime", staged_bin))
            assert chown_idx < last_chmod_idx < utime_idx
        finally:
            monkeypatch.setattr("os.lstat", orig_lstat)
            monkeypatch.setattr("os.lchown", real_lchown)
            monkeypatch.setattr("os.chown", real_chown)
            monkeypatch.setattr("os.chmod", real_chmod)
            monkeypatch.setattr("os.utime", real_utime)

    def test_end_to_end_stage_strip_ledger_tar(self, tmp_path: Path) -> None:
        from fstools.pkg import generate_files_ledger
        from fstools.staging import stage_destdir

        dest = tmp_path / "destdir"
        ro_src_dir = dest / "usr" / "libexec" / "multicall"
        ro_src_dir.mkdir(parents=True)

        raw_bytes = _make_elf(3, payload_size=512)
        src_primary = ro_src_dir / "tool"
        src_primary.write_bytes(raw_bytes)
        os.link(src_primary, ro_src_dir / "tool-a")
        os.link(src_primary, ro_src_dir / "tool-b")

        mtime_ns = 1_700_000_500_000_000_000
        os.chmod(src_primary, 0o555)
        os.utime(src_primary, ns=(mtime_ns, mtime_ns))
        os.chmod(ro_src_dir, 0o555)

        manifest = tmp_path / "package.manifest"
        manifest.write_text(
            '[package]\nname = "multicall"\nversion = "1.0.0"\n'
            'description = "e2e"\ngroup = "base"\n',
            encoding="utf-8",
        )

        staging = tmp_path / "staging"
        staged_ro_dir = staging / "usr" / "libexec" / "multicall"
        tarball = tmp_path / "multicall.tar.gz"
        log_path = tmp_path / "calls.jsonl"
        mock_strip = _make_mock_strip(tmp_path, log_path)

        try:
            stage_destdir(str(dest), str(staging), str(manifest))
            stats = strip_staging_dir(str(staging), strip_bin=mock_strip)

            assert stats.stripped == 1
            assert stats.failed == 0
            assert stat.S_IMODE(os.lstat(staged_ro_dir).st_mode) == 0o555

            staged_primary = staged_ro_dir / "tool"
            stripped_bytes = staged_primary.read_bytes()
            expected_sha256 = hashlib.sha256(stripped_bytes).hexdigest()
            assert len(stripped_bytes) < len(raw_bytes)
            assert stat.S_IMODE(os.lstat(staged_primary).st_mode) == 0o555
            assert os.lstat(staged_primary).st_mtime_ns == mtime_ns

            ledger_text = generate_files_ledger(str(staging))
            (staging / "meta" / "files.toml").write_text(ledger_text, encoding="utf-8")
            ledger = tomllib.loads(ledger_text)
            entries = ledger["files"]

            file_entries = [e for e in entries if e["type"] == "file"]
            hardlink_entries = [e for e in entries if e["type"] == "hardlink"]
            assert len(file_entries) == 1
            assert len(hardlink_entries) == 2

            primary_entry = file_entries[0]
            assert primary_entry["path"] == "./usr/libexec/multicall/tool"
            assert primary_entry["sha256"] == expected_sha256
            assert primary_entry["size"] == len(stripped_bytes)
            assert primary_entry["mode"] == "0555"
            assert all(
                e["target"] == "./usr/libexec/multicall/tool" for e in hardlink_entries
            )

            subprocess.run(
                ["tar", "-czf", str(tarball), "-C", str(staging), "."],
                check=True,
            )

            with tarfile.open(tarball, "r:gz") as tf:
                tool_members = [
                    m
                    for m in tf.getmembers()
                    if os.path.basename(m.name) in {"tool", "tool-a", "tool-b"}
                ]
            reg_members = [m for m in tool_members if m.isfile()]
            lnk_members = [m for m in tool_members if m.type == tarfile.LNKTYPE]
            assert len(reg_members) == 1
            assert len(lnk_members) == 2
            assert reg_members[0].size == len(stripped_bytes)
            assert stat.S_IMODE(reg_members[0].mode) == 0o555
            assert all(m.linkname == reg_members[0].name for m in lnk_members)
        finally:
            for d in (ro_src_dir, staged_ro_dir):
                if d.exists():
                    os.chmod(d, 0o755)
            for f in (src_primary, staged_ro_dir / "tool"):
                if f.exists():
                    os.chmod(f, 0o755)


class TestManifestStripOption:
    def _write_pkg(self, packages_dir: Path, name: str, build_section: str = "") -> Path:
        pkg_dir = packages_dir / name
        pkg_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = pkg_dir / "package.manifest"
        manifest_path.write_text(
            f'[package]\n'
            f'name = "{name}"\n'
            f'version = "1.0.0"\n'
            f'description = "Test package {name}"\n'
            f'group = "base"\n'
            f"{build_section}",
            encoding="utf-8",
        )
        (pkg_dir / "package.justfile").write_text(
            "build:\n    @true\n\npackage:\n    @true\n",
            encoding="utf-8",
        )
        return manifest_path

    def test_load_manifest_strip_default_and_false(self, tmp_path: Path) -> None:
        from fstools.pkg import load_manifest

        packages_dir = tmp_path / "packages"
        default_manifest = self._write_pkg(packages_dir, "default-pkg")
        nostrip_manifest = self._write_pkg(
            packages_dir,
            "nostrip-pkg",
            build_section="\n[build]\nstrip = false\n",
        )

        assert load_manifest(str(default_manifest)).build.strip is True
        assert load_manifest(str(nostrip_manifest)).build.strip is False

    def test_verify_package_validates_build_strip(self, tmp_path: Path) -> None:
        from fstools.pkg import verify_package

        packages_dir = tmp_path / "packages"
        self._write_pkg(packages_dir, "strip-true", build_section="\n[build]\nstrip = true\n")
        self._write_pkg(packages_dir, "strip-false", build_section="\n[build]\nstrip = false\n")
        self._write_pkg(packages_dir, "strip-bad", build_section='\n[build]\nstrip = "no"\n')

        all_pkgs = {"strip-true", "strip-false", "strip-bad"}
        assert verify_package("strip-true", all_pkgs, {}, str(packages_dir)) == []
        assert verify_package("strip-false", all_pkgs, {}, str(packages_dir)) == []
        assert (
            "[build].strip must be a boolean."
            in verify_package("strip-bad", all_pkgs, {}, str(packages_dir))
        )
