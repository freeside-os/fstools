import io
import os
import tarfile
from pathlib import Path

import pytest

from fstools.image import (
    _ensure_contained_target,
    _is_within_root,
    extract_package_tarball,
    fix_permissions,
)
from fstools.initrd import extract_early_boot_payload
from fstools.sandbox import extract_sandbox_package


def _make_tarball_with_abs_symlink(tarball_path: Path, link_name: str, link_target: str) -> None:
    with tarfile.open(tarball_path, "w:gz") as tar:
        # Regular file
        file_data = b"#!/bin/sh\necho ok\n"
        file_info = tarfile.TarInfo(name="./usr/bin/tool")
        file_info.size = len(file_data)
        file_info.mode = 0o755
        tar.addfile(file_info, io.BytesIO(file_data))

        # Absolute symlink (rejected by Python 3.14+ default data_filter)
        sym_info = tarfile.TarInfo(name=link_name)
        sym_info.type = tarfile.SYMTYPE
        sym_info.linkname = link_target
        tar.addfile(sym_info)

        # Package metadata (skipped by extract_sandbox_package)
        meta_data = b'[package]\nname = "demo"\n'
        meta_info = tarfile.TarInfo(name="meta/manifest.toml")
        meta_info.size = len(meta_data)
        tar.addfile(meta_info, io.BytesIO(meta_data))


def test_extract_sandbox_package_allows_absolute_symlink(tmp_path: Path):
    tarball = tmp_path / "ca-certificates-1.0.tar.gz"
    _make_tarball_with_abs_symlink(
        tarball,
        link_name="./etc/ssl/certs/ca-certificates.crt",
        link_target="/etc/ssl/cert.pem",
    )

    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()

    extract_sandbox_package(tarball, str(sandbox_dir))

    extracted_link = sandbox_dir / "etc" / "ssl" / "certs" / "ca-certificates.crt"
    assert os.path.islink(extracted_link)
    assert os.readlink(extracted_link) == "/etc/ssl/cert.pem"
    assert (sandbox_dir / "usr" / "bin" / "tool").is_file()
    assert not (sandbox_dir / "meta").exists()


def test_extract_early_boot_payload_allows_absolute_symlink(tmp_path: Path):
    tarball = tmp_path / "busybox-1.0.tar.gz"
    _make_tarball_with_abs_symlink(
        tarball,
        link_name="./usr/bin/sh",
        link_target="/bin/busybox",
    )

    dest_dir = tmp_path / "initrd"
    dest_dir.mkdir()

    extract_early_boot_payload(tarball, str(dest_dir))

    extracted_link = dest_dir / "usr" / "bin" / "sh"
    assert os.path.islink(extracted_link)
    assert os.readlink(extracted_link) == "/bin/busybox"
    assert (dest_dir / "usr" / "bin" / "tool").is_file()


def test_extract_package_tarball_writes_db_files_ledger(tmp_path: Path):
    tarball = tmp_path / "demo-1.0.0-1.tar.gz"
    with tarfile.open(tarball, "w:gz") as tar:
        data = b"#!/bin/sh\necho demo\n"
        f_info = tarfile.TarInfo(name="./usr/bin/demo")
        f_info.size = len(data)
        f_info.mode = 0o755
        tar.addfile(f_info, io.BytesIO(data))

        sym_info = tarfile.TarInfo(name="./usr/bin/demo-sym")
        sym_info.type = tarfile.SYMTYPE
        sym_info.linkname = "demo"
        tar.addfile(sym_info)

        lnk_info = tarfile.TarInfo(name="./usr/bin/demo-hard")
        lnk_info.type = tarfile.LNKTYPE
        lnk_info.linkname = "./usr/bin/demo"
        tar.addfile(lnk_info)

        meta_data = b"[files]\n"
        m_info = tarfile.TarInfo(name="meta/files.toml")
        m_info.size = len(meta_data)
        tar.addfile(m_info, io.BytesIO(meta_data))

    dest_dir = tmp_path / "rootfs"
    dest_dir.mkdir()

    extract_package_tarball(str(tarball), str(dest_dir), pkg_name="demo")

    assert (dest_dir / "usr" / "bin" / "demo").is_file()
    assert os.path.islink(dest_dir / "usr" / "bin" / "demo-sym")
    assert os.readlink(dest_dir / "usr" / "bin" / "demo-sym") == "demo"
    assert (dest_dir / "usr" / "bin" / "demo-hard").stat().st_ino == (
        dest_dir / "usr" / "bin" / "demo"
    ).stat().st_ino
    assert not (dest_dir / "meta").exists()

    db_file = dest_dir / "usr" / "lib" / "freeside" / "db" / "demo.files"
    assert db_file.is_file()
    assert db_file.read_text(encoding="utf-8").splitlines() == [
        "usr/bin/demo",
        "usr/bin/demo-hard",
        "usr/bin/demo-sym",
    ]


def test_extract_package_tarball_relocates_etc_to_factory_defaults(tmp_path: Path):
    tarball = tmp_path / "pam-1.0.0-1.tar.gz"
    with tarfile.open(tarball, "w:gz") as tar:
        conf_data = b"auth required pam_unix.so\n"
        f_info = tarfile.TarInfo(name="./etc/pam.d/system-auth")
        f_info.size = len(conf_data)
        f_info.mode = 0o644
        tar.addfile(f_info, io.BytesIO(conf_data))

        lnk_info = tarfile.TarInfo(name="./etc/pam.d/login")
        lnk_info.type = tarfile.LNKTYPE
        lnk_info.linkname = "./etc/pam.d/system-auth"
        tar.addfile(lnk_info)

    dest_dir = tmp_path / "rootfs"
    dest_dir.mkdir()

    extract_package_tarball(str(tarball), str(dest_dir), pkg_name="pam")

    assert not (dest_dir / "etc").exists()
    relocated = dest_dir / "usr" / "share" / "freeside" / "etc" / "pam.d" / "system-auth"
    relocated_hard = dest_dir / "usr" / "share" / "freeside" / "etc" / "pam.d" / "login"
    assert relocated.is_file()
    assert relocated_hard.stat().st_ino == relocated.stat().st_ino

    db_file = dest_dir / "usr" / "lib" / "freeside" / "db" / "pam.files"
    assert db_file.read_text(encoding="utf-8").splitlines() == [
        "usr/share/freeside/etc/pam.d/login",
        "usr/share/freeside/etc/pam.d/system-auth",
    ]


def test_extract_package_tarball_rejects_traversal_and_symlink_escape(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()

    bad_traversal = tmp_path / "bad-traversal.tar.gz"
    with tarfile.open(bad_traversal, "w:gz") as tar:
        f_info = tarfile.TarInfo(name="./usr/../../outside/pwned")
        f_info.size = 2
        tar.addfile(f_info, io.BytesIO(b"no"))

    dest_dir = tmp_path / "rootfs"
    dest_dir.mkdir()
    with pytest.raises(ValueError, match="Unsafe tar path traversal"):
        extract_package_tarball(str(bad_traversal), str(dest_dir))
    assert not (outside / "pwned").exists()

    bad_symlink = tmp_path / "bad-symlink.tar.gz"
    with tarfile.open(bad_symlink, "w:gz") as tar:
        s_info = tarfile.TarInfo(name="./usr/escape")
        s_info.type = tarfile.SYMTYPE
        s_info.linkname = str(outside)
        tar.addfile(s_info)

        f_info = tarfile.TarInfo(name="./usr/escape/pwned")
        f_info.size = 2
        tar.addfile(f_info, io.BytesIO(b"no"))

    with pytest.raises(ValueError, match="escapes destination root"):
        extract_package_tarball(str(bad_symlink), str(dest_dir))
    assert not (outside / "pwned").exists()


def test_fix_permissions_preserves_setuid_and_sticky_bits(tmp_path: Path):
    staging = tmp_path / "staging"
    (staging / "usr" / "bin").mkdir(parents=True)
    (staging / "tmp").mkdir(parents=True)
    os.chmod(staging / "tmp", 0o1777)

    suid_bin = staging / "usr" / "bin" / "pkexec"
    suid_bin.write_bytes(b"\x7fELF")
    os.chmod(suid_bin, 0o4755)

    normal_bin = staging / "usr" / "bin" / "hello"
    normal_bin.write_bytes(b"\x7fELF")
    os.chmod(normal_bin, 0o644)

    fix_permissions(str(staging))

    assert (os.lstat(staging / "tmp").st_mode & 0o7777) == 0o1777
    assert (os.lstat(suid_bin).st_mode & 0o7777) == 0o4755
    assert (os.lstat(normal_bin).st_mode & 0o7777) == 0o0755


def test_is_within_root_handles_filesystem_root():
    assert _is_within_root("/", "/")
    assert _is_within_root("/usr", "/")
    assert _is_within_root("/usr/include", "/")

    assert _is_within_root("/tmp/dest", "/tmp/dest")
    assert _is_within_root("/tmp/dest/usr", "/tmp/dest")
    assert not _is_within_root("/tmp/dest2", "/tmp/dest")
    assert not _is_within_root("/etc/passwd", "/tmp/dest")

    assert _ensure_contained_target("/", "/", "usr/include", create_parents=False) == "/usr/include"
