"""Tests for package tarball staleness detection in `fstools.pkg`."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Dict

import pytest

from fstools import pkg as pkg_mod
from fstools.pkg import (
    PackageManifest,
    build_package_impl,
    check_package_staleness,
    load_all_manifests,
)


def _set_mtime(path: Path, mtime: float) -> None:
    os.utime(path, (mtime, mtime))


def _write_pkg(
    packages_dir: Path,
    name: str,
    version: str = "1.0.0",
    deps: list[str] | None = None,
    build_deps: list[str] | None = None,
    local_sources: list[str] | None = None,
    with_justfile: bool = True,
    mtime: float = 1_700_000_000.0,
) -> Path:
    pkg_dir = packages_dir / name
    pkg_dir.mkdir(parents=True, exist_ok=True)

    deps_toml = ", ".join(f'"{d}"' for d in (deps or []))
    bdeps_toml = ", ".join(f'"{d}"' for d in (build_deps or []))
    sources_toml = ""
    for src in local_sources or []:
        sources_toml += f'\n[[sources]]\nfile = "{src}"\n'
        src_path = pkg_dir / src
        src_path.write_text(f"# {src}\n", encoding="utf-8")
        _set_mtime(src_path, mtime)

    manifest_path = pkg_dir / "package.manifest"
    manifest_path.write_text(
        f"""
[package]
name = "{name}"
version = "{version}"
description = "{name} package"
dependencies = [{deps_toml}]
group = "base"

[build]
dependencies = [{bdeps_toml}]
{sources_toml}
""",
        encoding="utf-8",
    )
    _set_mtime(manifest_path, mtime)

    if with_justfile:
        justfile_path = pkg_dir / "package.justfile"
        justfile_path.write_text("build:\n\techo build\npackage:\n\techo package\n", encoding="utf-8")
        _set_mtime(justfile_path, mtime)

    return pkg_dir


def _write_tarball(output_dir: Path, name: str, version: str, mtime: float) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    tb = output_dir / f"{name}-{version}-1.tar.gz"
    tb.write_bytes(b"fake-tarball")
    _set_mtime(tb, mtime)
    return tb


T_OLD = 1_700_000_000.0
T_TAR = 1_700_000_100.0
T_NEW = 1_700_000_200.0


def test_fresh_cached_tarball_not_stale(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "openssl", version="4.1.0", mtime=T_OLD)
    pkg_dir = _write_pkg(
        packages_dir,
        "cryptsetup",
        version="2.8.0",
        deps=["openssl"],
        local_sources=["fix-musl.patch"],
        mtime=T_OLD,
    )
    _write_tarball(output_dir, "openssl", "4.1.0", T_OLD)
    tb = _write_tarball(output_dir, "cryptsetup", "2.8.0", T_TAR)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["cryptsetup"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        manifests=manifests,
    )
    assert reason is None


def test_newer_manifest_is_stale(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    pkg_dir = _write_pkg(packages_dir, "zlib", version="1.3.1", mtime=T_OLD)
    tb = _write_tarball(output_dir, "zlib", "1.3.1", T_TAR)
    _set_mtime(pkg_dir / "package.manifest", T_NEW)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["zlib"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        manifests=manifests,
    )
    assert reason is not None
    assert "package.manifest" in reason


def test_newer_justfile_is_stale(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    pkg_dir = _write_pkg(packages_dir, "zlib", version="1.3.1", mtime=T_OLD)
    tb = _write_tarball(output_dir, "zlib", "1.3.1", T_TAR)
    _set_mtime(pkg_dir / "package.justfile", T_NEW)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["zlib"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        manifests=manifests,
    )
    assert reason is not None
    assert "package.justfile" in reason


def test_newer_local_source_is_stale(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    pkg_dir = _write_pkg(
        packages_dir,
        "cryptsetup",
        version="2.8.0",
        local_sources=["musl.patch"],
        mtime=T_OLD,
    )
    tb = _write_tarball(output_dir, "cryptsetup", "2.8.0", T_TAR)
    _set_mtime(pkg_dir / "musl.patch", T_NEW)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["cryptsetup"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        manifests=manifests,
    )
    assert reason is not None
    assert "musl.patch" in reason


def test_newer_direct_runtime_dependency_tarball_is_stale(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "openssl", version="4.1.0", mtime=T_OLD)
    pkg_dir = _write_pkg(packages_dir, "cryptsetup", version="2.8.0", deps=["openssl"], mtime=T_OLD)
    _write_tarball(output_dir, "openssl", "4.1.0", T_NEW)
    tb = _write_tarball(output_dir, "cryptsetup", "2.8.0", T_TAR)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["cryptsetup"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        manifests=manifests,
    )
    assert reason is not None
    assert "openssl" in reason


def test_newer_transitive_dependency_tarball_is_stale(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "openssl", version="4.1.0", mtime=T_OLD)
    _write_pkg(packages_dir, "tpm2-tss", version="4.1.3", deps=["openssl"], mtime=T_OLD)
    pkg_dir = _write_pkg(packages_dir, "tpm2-tools", version="5.7", deps=["tpm2-tss"], mtime=T_OLD)

    _write_tarball(output_dir, "openssl", "4.1.0", T_NEW)
    _write_tarball(output_dir, "tpm2-tss", "4.1.3", T_OLD)
    tb = _write_tarball(output_dir, "tpm2-tools", "5.7", T_TAR)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["tpm2-tools"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        manifests=manifests,
    )
    assert reason is not None
    assert "openssl" in reason


def test_newer_build_dependency_tarball_is_stale(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "cmake", version="3.31.0", mtime=T_OLD)
    pkg_dir = _write_pkg(packages_dir, "mytool", version="1.0.0", build_deps=["cmake"], mtime=T_OLD)
    _write_tarball(output_dir, "cmake", "3.31.0", T_NEW)
    tb = _write_tarball(output_dir, "mytool", "1.0.0", T_TAR)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["mytool"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        manifests=manifests,
    )
    assert reason is not None
    assert "cmake" in reason


def test_rebuilt_packages_triggers_staleness_even_with_equal_mtime(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "openssl", version="4.1.0", mtime=T_OLD)
    pkg_dir = _write_pkg(packages_dir, "cryptsetup", version="2.8.0", deps=["openssl"], mtime=T_OLD)
    _write_tarball(output_dir, "openssl", "4.1.0", T_TAR)
    tb = _write_tarball(output_dir, "cryptsetup", "2.8.0", T_TAR)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["cryptsetup"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        rebuilt_packages={"openssl"},
        manifests=manifests,
    )
    assert reason is not None
    assert "openssl" in reason


def test_missing_dependency_tarball_does_not_crash(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "openssl", version="4.1.0", mtime=T_OLD)
    pkg_dir = _write_pkg(packages_dir, "cryptsetup", version="2.8.0", deps=["openssl"], mtime=T_OLD)
    tb = _write_tarball(output_dir, "cryptsetup", "2.8.0", T_TAR)

    manifests = load_all_manifests(str(packages_dir))
    reason = check_package_staleness(
        tarball_path=str(tb),
        pkg_dir=str(pkg_dir),
        manifest=manifests["cryptsetup"],
        packages_dir=str(packages_dir),
        output_dir=str(output_dir),
        manifests=manifests,
    )
    assert reason is None


def test_build_package_impl_tracks_rebuilt_and_skips_fresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    packages_dir = tmp_path / "packages"
    build_dir = tmp_path / "build"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "openssl", version="4.1.0", mtime=T_OLD)
    _write_pkg(packages_dir, "cryptsetup", version="2.8.0", deps=["openssl"], mtime=T_OLD)
    _write_pkg(packages_dir, "zlib", version="1.3.1", mtime=T_OLD)

    # openssl has no tarball (will build), cryptsetup has old tarball (will rebuild because openssl rebuilt),
    # zlib has fresh tarball and no rebuilt deps (will skip).
    _write_tarball(output_dir, "cryptsetup", "2.8.0", T_TAR)
    _write_tarball(output_dir, "zlib", "1.3.1", T_TAR)

    installed: list[str] = []
    monkeypatch.setattr(pkg_mod, "install_package", lambda tb_path, prefix="": installed.append(tb_path))

    def fake_run(cmd, *args, **kwargs):
        if cmd and cmd[0] == "tar":
            # cmd = ["tar", "-czf", tarball_path, "-C", staging_dir, "."]
            Path(cmd[2]).write_bytes(b"built-tarball")
        elif cmd and "package" in cmd:
            destdir = kwargs.get("env", {}).get("DESTDIR")
            if destdir:
                bin_dir = Path(destdir) / "usr" / "bin"
                bin_dir.mkdir(parents=True, exist_ok=True)
                (bin_dir / "dummy").write_text("ok", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(pkg_mod.subprocess, "run", fake_run)

    manifests: Dict[str, PackageManifest] = load_all_manifests(str(packages_dir))
    rebuilt_packages: set[str] = set()

    assert build_package_impl(
        "openssl",
        str(packages_dir),
        str(build_dir),
        str(output_dir),
        rebuilt_packages=rebuilt_packages,
        manifests=manifests,
    )
    assert "openssl" in rebuilt_packages

    assert build_package_impl(
        "cryptsetup",
        str(packages_dir),
        str(build_dir),
        str(output_dir),
        rebuilt_packages=rebuilt_packages,
        manifests=manifests,
    )
    assert "cryptsetup" in rebuilt_packages

    assert build_package_impl(
        "zlib",
        str(packages_dir),
        str(build_dir),
        str(output_dir),
        rebuilt_packages=rebuilt_packages,
        manifests=manifests,
    )
    assert "zlib" not in rebuilt_packages
    assert len(installed) == 3


def test_build_package_impl_rejects_empty_payload_unless_meta(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    packages_dir = tmp_path / "packages"
    build_dir = tmp_path / "build"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "empty-pkg", version="1.0.0", mtime=T_OLD)
    monkeypatch.setattr(pkg_mod, "install_package", lambda tb_path, prefix="": None)
    monkeypatch.setattr(
        pkg_mod.subprocess,
        "run",
        lambda cmd, *args, **kwargs: subprocess.CompletedProcess(cmd, 0, "", ""),
    )

    manifests = load_all_manifests(str(packages_dir))
    with pytest.raises(RuntimeError, match="produced 0 payload files"):
        build_package_impl(
            "empty-pkg",
            str(packages_dir),
            str(build_dir),
            str(output_dir),
            manifests=manifests,
        )


def test_build_package_impl_scopes_destdir_to_package_target_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    packages_dir = tmp_path / "packages"
    build_dir = tmp_path / "build"
    output_dir = tmp_path / "output"

    _write_pkg(packages_dir, "rust-pkg", version="1.0.0", mtime=T_OLD)
    monkeypatch.setenv("DESTDIR", "/leaked/from/caller")
    monkeypatch.setattr(pkg_mod, "install_package", lambda tb_path, prefix="": None)

    seen_envs: dict[str, dict[str, str]] = {}

    def fake_run(cmd, *args, **kwargs):
        if cmd and cmd[0] == "tar":
            Path(cmd[2]).write_bytes(b"built-tarball")
        elif cmd and cmd[0] == "just":
            target = cmd[-1]
            env = dict(kwargs.get("env") or {})
            seen_envs[target] = env
            if target == "package":
                destdir = env.get("DESTDIR")
                assert destdir
                bin_dir = Path(destdir) / "usr" / "bin"
                bin_dir.mkdir(parents=True, exist_ok=True)
                (bin_dir / "rust-pkg").write_text("ok", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(pkg_mod.subprocess, "run", fake_run)

    manifests = load_all_manifests(str(packages_dir))
    assert build_package_impl(
        "rust-pkg",
        str(packages_dir),
        str(build_dir),
        str(output_dir),
        manifests=manifests,
    )
    assert "DESTDIR" not in seen_envs["build"]
    assert seen_envs["package"].get("DESTDIR")
    assert seen_envs["package"]["DESTDIR"] != "/leaked/from/caller"
