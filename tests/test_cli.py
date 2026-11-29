import os
from click.testing import CliRunner
import pytest
from fstools.cli import main
from fstools.common import load_config, FstoolsConfig

def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "Freeside OS Developer and Builder Tools" in result.output
    assert "pkg" in result.output
    assert "image" in result.output
    assert "initrd" in result.output

def test_cli_pkg_help():
    runner = CliRunner()
    result = runner.invoke(main, ["pkg", "--help"])
    assert result.exit_code == 0
    assert "resolve" in result.output
    assert "build" in result.output
    assert "verify" in result.output

def test_cli_image_help():
    runner = CliRunner()
    result = runner.invoke(main, ["image", "--help"])
    assert result.exit_code == 0
    assert "build" in result.output

def test_cli_initrd_help():
    runner = CliRunner()
    result = runner.invoke(main, ["initrd", "--help"])
    assert result.exit_code == 0
    assert "build" in result.output
    assert "list" in result.output

def test_config_defaults(monkeypatch):
    # Clear any potential env vars
    monkeypatch.delenv("FSTOOLS_PACKAGES_DIR", raising=False)
    monkeypatch.delenv("STRAYLIGHT_PACKAGES_ROOT", raising=False)
    monkeypatch.delenv("FSTOOLS_BUILD_DIR", raising=False)
    monkeypatch.delenv("STRAYLIGHT_BUILDER_ROOT", raising=False)
    monkeypatch.delenv("FSTOOLS_OUTPUT_DIR", raising=False)
    monkeypatch.delenv("STRAYLIGHT_BUILDER_OUTPUT_ROOT", raising=False)
    
    # Mock existence of /etc/freeside/fstools.toml to return False
    monkeypatch.setattr(os.path, "exists", lambda path: False)
    
    cfg = load_config()
    assert os.path.basename(cfg.packages_dir) == "packages"
    assert os.path.basename(cfg.build_dir) == "build"
    assert os.path.basename(cfg.output_dir) == "packages" # since parent is build/

def test_config_env_overrides(monkeypatch):
    monkeypatch.setenv("FSTOOLS_PACKAGES_DIR", "/tmp/overridden_pkgs")
    monkeypatch.setenv("FSTOOLS_BUILD_DIR", "/tmp/overridden_build")
    monkeypatch.setenv("FSTOOLS_OUTPUT_DIR", "/tmp/overridden_output")
    
    cfg = load_config()
    assert cfg.packages_dir == "/tmp/overridden_pkgs"
    assert cfg.build_dir == "/tmp/overridden_build"
    assert cfg.output_dir == "/tmp/overridden_output"

def test_config_straylight_fallbacks(monkeypatch):
    monkeypatch.delenv("FSTOOLS_PACKAGES_DIR", raising=False)
    monkeypatch.delenv("FSTOOLS_BUILD_DIR", raising=False)
    monkeypatch.delenv("FSTOOLS_OUTPUT_DIR", raising=False)
    monkeypatch.setenv("STRAYLIGHT_PACKAGES_ROOT", "/tmp/sl_pkgs")
    monkeypatch.setenv("STRAYLIGHT_BUILDER_ROOT", "/tmp/sl_build")
    monkeypatch.setenv("STRAYLIGHT_BUILDER_OUTPUT_ROOT", "/tmp/sl_output")
    
    cfg = load_config()
    assert cfg.packages_dir == "/tmp/sl_pkgs"
    assert cfg.build_dir == "/tmp/sl_build"
    assert cfg.output_dir == "/tmp/sl_output"


def test_pkg_checksum_local_file(tmp_path):
    sample = tmp_path / "sample.tar.gz"
    sample.write_bytes(b"freeside-test-payload")
    runner = CliRunner()
    result = runner.invoke(main, ["pkg", "checksum", str(sample)])
    assert result.exit_code == 0
    digest = result.output.strip()
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)


def test_pkg_logs_extracts_errors(tmp_path, monkeypatch):
    build_dir = tmp_path / "build"
    build_dir.mkdir()
    log_file = build_dir / "zlib-20261113-000001.log"
    log_file.write_text(
        "checking gcc... ok\n"
        "src/foo.c:12:5: error: implicit declaration of function 'bar'\n"
        "make: *** [Makefile:10: foo.o] Error 1\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FSTOOLS_BUILD_DIR", str(build_dir))
    runner = CliRunner()
    result = runner.invoke(main, ["pkg", "logs", "zlib", "--tail", "10"])
    assert result.exit_code == 0
    assert "Extracted Error Signatures" in result.output
    assert "implicit declaration of function 'bar'" in result.output


def test_pkg_audit_json(tmp_path, monkeypatch):
    pkgs_dir = tmp_path / "packages"
    pkg_dir = pkgs_dir / "demo"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "package.manifest").write_text(
        '[package]\nname = "demo"\nversion = "1.2.3"\ndescription = "demo"\ngroup = "extra"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("FSTOOLS_PACKAGES_DIR", str(pkgs_dir))
    import fstools.pkg as pkg_mod
    monkeypatch.setattr(
        pkg_mod,
        "query_osv_vulnerabilities",
        lambda queries, timeout=10: {"results": [{"vulns": [{"id": "CVE-2026-0001"}]}]},
    )

    runner = CliRunner()
    result = runner.invoke(main, ["pkg", "audit", "demo", "--json"])
    assert result.exit_code == 0
    assert "CVE-2026-0001" in result.output
    assert '"package": "demo"' in result.output


def test_install_package_skips_only_base_musl(monkeypatch):
    import fstools.image as image_mod
    import fstools.pkg as pkg_mod

    calls = []
    monkeypatch.setattr(
        image_mod,
        "extract_package_tarball",
        lambda tarball_path, dest_dir: calls.append((tarball_path, dest_dir)),
    )
    monkeypatch.setattr(os.path, "exists", lambda path: False)

    pkg_mod.install_package("/tmp/musl-1.2.6-1.tar.gz")
    assert calls == []

    pkg_mod.install_package("/tmp/musl-fts-1.2.7-1.tar.gz")
    assert calls == [("/tmp/musl-fts-1.2.7-1.tar.gz", "/")]

    pkg_mod.install_package("/tmp/musl-obstack-1.1-1.tar.gz")
    assert calls == [
        ("/tmp/musl-fts-1.2.7-1.tar.gz", "/"),
        ("/tmp/musl-obstack-1.1-1.tar.gz", "/"),
    ]

    pkg_mod.install_package("/tmp/musl-utils-1.0.0-1.tar.gz")
    assert calls == [
        ("/tmp/musl-fts-1.2.7-1.tar.gz", "/"),
        ("/tmp/musl-obstack-1.1-1.tar.gz", "/"),
        ("/tmp/musl-utils-1.0.0-1.tar.gz", "/"),
    ]


def test_justfile_build_computes_checksum_after_copy():
    from pathlib import Path

    justfile_path = Path(__file__).resolve().parents[1] / "justfile"
    content = justfile_path.read_text(encoding="utf-8")

    copy_cmd = 'cp "{{root_build}}/fstools" "{{packages_dir}}/fstools/fstools"'
    checksum_cmd = '@checksum="$(sha256sum "{{packages_dir}}/fstools/fstools" | awk \'{print $1}\')" &&'
    sed_cmd = 'sed -i -E "s/value = \\"[a-f0-9]{64}\\"/value = \\"$checksum\\"/g" "{{packages_dir}}/fstools/package.manifest"'

    assert copy_cmd in content
    assert checksum_cmd in content
    assert sed_cmd in content
    assert content.index(copy_cmd) < content.index(checksum_cmd) < content.index(sed_cmd)


def test_check_package_updates_strategies():
    import json
    from fstools.pkg import (
        PackageInfo,
        PackageManifest,
        SourceInfo,
        check_package_updates,
        is_newer_version,
    )

    assert is_newer_version("5.2.21", "5.2.37") is True
    assert is_newer_version("3.12", "3.12") is False
    assert is_newer_version("3.48.0-r1", "3.48.0") is False
    assert is_newer_version("2024.07.02", "2025.02.25") is True

    manifests = {
        "base-files": PackageManifest(
            package=PackageInfo(name="base-files", version="1.1.0", description="", group="base"),
            sources=[SourceInfo(file="base-files-1.1.0.tar.gz")],
        ),
        "bash": PackageManifest(
            package=PackageInfo(name="bash", version="5.2.21", description="", group="base"),
            sources=[SourceInfo(url="https://ftp.gnu.org/gnu/bash/bash-5.2.21.tar.gz")],
        ),
        "zlib": PackageManifest(
            package=PackageInfo(name="zlib", version="1.3.1", description="", group="base"),
            sources=[SourceInfo(url="https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.xz")],
        ),
        "python3": PackageManifest(
            package=PackageInfo(name="python3", version="3.12.11", description="", group="base"),
            sources=[SourceInfo(url="https://www.python.org/ftp/python/3.12.11/Python-3.12.11.tar.xz")],
        ),
    }

    def fake_fetcher(url: str, timeout: int = 10) -> str:
        if url == "https://ftp.gnu.org/gnu/bash/":
            return '<a href="bash-5.2.21.tar.gz"></a><a href="bash-5.2.37.tar.gz"></a><a href="bash-5.3-rc1.tar.gz"></a>'
        if url == "https://api.github.com/repos/madler/zlib/releases/latest":
            return json.dumps({"tag_name": "v1.3.2"})
        if url == "https://www.python.org/ftp/python/":
            return '<a href="3.12.11/"></a><a href="3.13.3/"></a>'
        raise RuntimeError(f"unexpected url: {url}")

    res = check_package_updates(
        manifests,
        ["base-files", "bash", "zlib", "python3"],
        fetcher=fake_fetcher,
    )
    by_pkg = {r["package"]: r for r in res}
    assert by_pkg["base-files"]["status"] == "local"
    assert by_pkg["bash"]["status"] == "outdated"
    assert by_pkg["bash"]["latest"] == "5.2.37"
    assert by_pkg["zlib"]["status"] == "outdated"
    assert by_pkg["zlib"]["latest"] == "1.3.2"
    assert by_pkg["python3"]["status"] == "outdated"
    assert by_pkg["python3"]["latest"] == "3.13.3"
    # Outdated sorted first
    assert res[0]["status"] == "outdated"


