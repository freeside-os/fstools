"""Tests for package rebuild staleness detection in `fstools.pkg`."""

from __future__ import annotations

import os
from pathlib import Path

from fstools.pkg import check_package_staleness, load_manifest


def _set_mtime(path: Path, mtime: float) -> None:
    os.utime(path, (mtime, mtime))


def _create_package(
    packages_dir: Path,
    name: str,
    manifest_text: str,
    *,
    justfile_text: str | None = None,
    local_files: dict[str, str] | None = None,
    mtime: float = 1_700_000_000.0,
) -> Path:
    pkg_dir = packages_dir / name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = pkg_dir / "package.manifest"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    _set_mtime(manifest_path, mtime)

    if justfile_text is not None:
        jf_path = pkg_dir / "package.justfile"
        jf_path.write_text(justfile_text, encoding="utf-8")
        _set_mtime(jf_path, mtime)

    if local_files:
        for fname, content in local_files.items():
            fpath = pkg_dir / fname
            fpath.write_text(content, encoding="utf-8")
            _set_mtime(fpath, mtime)

    return pkg_dir


def _create_tarball(output_dir: Path, filename: str, mtime: float) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    tb = output_dir / filename
    tb.write_bytes(b"tarball")
    _set_mtime(tb, mtime)
    return tb


def test_not_stale_when_tarball_is_newest(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"
    t_old = 1_700_000_000.0
    t_tarball = 1_700_000_100.0

    _create_package(
        packages_dir,
        "openssl",
        """
[package]
name = "openssl"
version = "4.1.0"
""",
        mtime=t_old,
    )
    _create_tarball(output_dir, "openssl-4.1.0-1.tar.gz", t_old)

    _create_package(
        packages_dir,
        "cmake",
        """
[package]
name = "cmake"
version = "3.31.0"
""",
        mtime=t_old,
    )
    _create_tarball(output_dir, "cmake-3.31.0-1.tar.gz", t_old)

    pkg_dir = _create_package(
        packages_dir,
        "cryptsetup",
        """
[package]
name = "cryptsetup"
version = "2.8.9"
dependencies = ["openssl"]

[[sources]]
file = "fix.patch"

[build]
dependencies = ["cmake"]
""",
        justfile_text="build:\n\techo ok\n",
        local_files={"fix.patch": "patch"},
        mtime=t_old,
    )
    tarball = _create_tarball(output_dir, "cryptsetup-2.8.9-1.tar.gz", t_tarball)
    manifest = load_manifest(str(pkg_dir / "package.manifest"))

    reason = check_package_staleness(
        str(tarball), str(pkg_dir), manifest, str(packages_dir), str(output_dir)
    )
    assert reason is None


def test_not_stale_when_tarball_missing(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"
    pkg_dir = _create_package(
        packages_dir,
        "cryptsetup",
        """
[package]
name = "cryptsetup"
version = "2.8.9"
""",
    )
    manifest = load_manifest(str(pkg_dir / "package.manifest"))
    missing_tarball = output_dir / "cryptsetup-2.8.9-1.tar.gz"

    reason = check_package_staleness(
        str(missing_tarball), str(pkg_dir), manifest, str(packages_dir), str(output_dir)
    )
    assert reason is None


def test_stale_when_manifest_is_newer(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"
    t_old = 1_700_000_000.0
    t_new = 1_700_000_200.0

    pkg_dir = _create_package(
        packages_dir,
        "cryptsetup",
        """
[package]
name = "cryptsetup"
version = "2.8.9"
""",
        mtime=t_old,
    )
    tarball = _create_tarball(output_dir, "cryptsetup-2.8.9-1.tar.gz", t_old + 50.0)
    _set_mtime(pkg_dir / "package.manifest", t_new)
    manifest = load_manifest(str(pkg_dir / "package.manifest"))

    reason = check_package_staleness(
        str(tarball), str(pkg_dir), manifest, str(packages_dir), str(output_dir)
    )
    assert reason is not None
    assert "package.manifest" in reason


def test_stale_when_justfile_is_newer(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"
    t_old = 1_700_000_000.0
    t_new = 1_700_000_200.0

    pkg_dir = _create_package(
        packages_dir,
        "cryptsetup",
        """
[package]
name = "cryptsetup"
version = "2.8.9"
""",
        justfile_text="build:\n\techo ok\n",
        mtime=t_old,
    )
    tarball = _create_tarball(output_dir, "cryptsetup-2.8.9-1.tar.gz", t_old + 50.0)
    _set_mtime(pkg_dir / "package.justfile", t_new)
    manifest = load_manifest(str(pkg_dir / "package.manifest"))

    reason = check_package_staleness(
        str(tarball), str(pkg_dir), manifest, str(packages_dir), str(output_dir)
    )
    assert reason is not None
    assert "package.justfile" in reason


def test_stale_when_local_source_is_newer(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"
    t_old = 1_700_000_000.0
    t_new = 1_700_000_200.0

    pkg_dir = _create_package(
        packages_dir,
        "cryptsetup",
        """
[package]
name = "cryptsetup"
version = "2.8.9"

[[sources]]
file = "luks.patch"
""",
        local_files={"luks.patch": "diff"},
        mtime=t_old,
    )
    tarball = _create_tarball(output_dir, "cryptsetup-2.8.9-1.tar.gz", t_old + 50.0)
    _set_mtime(pkg_dir / "luks.patch", t_new)
    manifest = load_manifest(str(pkg_dir / "package.manifest"))

    reason = check_package_staleness(
        str(tarball), str(pkg_dir), manifest, str(packages_dir), str(output_dir)
    )
    assert reason is not None
    assert "luks.patch" in reason


def test_stale_when_runtime_dependency_tarball_is_newer(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"
    t_old = 1_700_000_000.0
    t_new = 1_700_000_200.0

    _create_package(
        packages_dir,
        "openssl",
        """
[package]
name = "openssl"
version = "4.1.0"
""",
        mtime=t_old,
    )
    _create_tarball(output_dir, "openssl-4.1.0-1.tar.gz", t_new)

    pkg_dir = _create_package(
        packages_dir,
        "cryptsetup",
        """
[package]
name = "cryptsetup"
version = "2.8.9"
dependencies = ["openssl"]
""",
        mtime=t_old,
    )
    tarball = _create_tarball(output_dir, "cryptsetup-2.8.9-1.tar.gz", t_old + 50.0)
    manifest = load_manifest(str(pkg_dir / "package.manifest"))

    reason = check_package_staleness(
        str(tarball), str(pkg_dir), manifest, str(packages_dir), str(output_dir)
    )
    assert reason is not None
    assert "openssl" in reason
    assert "openssl-4.1.0-1.tar.gz" in reason


def test_stale_when_build_dependency_tarball_is_newer(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"
    t_old = 1_700_000_000.0
    t_new = 1_700_000_200.0

    _create_package(
        packages_dir,
        "cmake",
        """
[package]
name = "cmake"
version = "3.31.0"
""",
        mtime=t_old,
    )
    _create_tarball(output_dir, "cmake-3.31.0-1.tar.gz", t_new)

    pkg_dir = _create_package(
        packages_dir,
        "cryptsetup",
        """
[package]
name = "cryptsetup"
version = "2.8.9"

[build]
dependencies = ["cmake"]
""",
        mtime=t_old,
    )
    tarball = _create_tarball(output_dir, "cryptsetup-2.8.9-1.tar.gz", t_old + 50.0)
    manifest = load_manifest(str(pkg_dir / "package.manifest"))

    reason = check_package_staleness(
        str(tarball), str(pkg_dir), manifest, str(packages_dir), str(output_dir)
    )
    assert reason is not None
    assert "cmake" in reason
    assert "cmake-3.31.0-1.tar.gz" in reason


def test_graceful_handling_for_missing_dep_manifest_or_tarball(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"
    t_old = 1_700_000_000.0

    # Dependency with manifest but no built tarball in output_dir
    _create_package(
        packages_dir,
        "lvm2",
        """
[package]
name = "lvm2"
version = "2.03.30"
""",
        mtime=t_old,
    )

    # Dependency with no manifest at all (e.g., sandbox-provided musl)
    pkg_dir = _create_package(
        packages_dir,
        "cryptsetup",
        """
[package]
name = "cryptsetup"
version = "2.8.9"
dependencies = ["musl", "lvm2"]

[build]
dependencies = ["sandbox-toolchain"]
""",
        mtime=t_old,
    )
    tarball = _create_tarball(output_dir, "cryptsetup-2.8.9-1.tar.gz", t_old + 50.0)
    manifest = load_manifest(str(pkg_dir / "package.manifest"))

    reason = check_package_staleness(
        str(tarball), str(pkg_dir), manifest, str(packages_dir), str(output_dir)
    )
    assert reason is None
