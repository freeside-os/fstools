import io
import os
import tarfile
from pathlib import Path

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
