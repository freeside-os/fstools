import os
from click.testing import CliRunner
from fstools.cli import main
from fstools.common import load_config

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
    import json
    import fstools.audit as audit_mod

    pkgs_dir = tmp_path / "packages"
    pkg_dir = pkgs_dir / "demo"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "package.manifest").write_text(
        '[package]\nname = "demo"\nversion = "1.2.3"\ndescription = "demo"\ngroup = "extra"\n'
        '[security]\ncpe = "cpe:2.3:a:example:demo:*:*:*:*:*:*:*:*"\n',
        encoding="utf-8",
    )
    unscanned_dir = pkgs_dir / "bare"
    unscanned_dir.mkdir(parents=True)
    (unscanned_dir / "package.manifest").write_text(
        '[package]\nname = "bare"\nversion = "1.0.0"\ndescription = "bare"\ngroup = "extra"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("FSTOOLS_PACKAGES_DIR", str(pkgs_dir))
    monkeypatch.setattr(audit_mod.shutil, "which", lambda _name: "/usr/bin/grype")

    def fake_grype(cmd):
        return (
            0,
            json.dumps(
                {
                    "matches": [
                        {
                            "vulnerability": {
                                "id": "CVE-2026-0001",
                                "severity": "High",
                                "description": "Demo vuln",
                                "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
                                "fix": {"versions": ["1.2.4"]},
                            },
                            "artifact": {"name": "demo", "version": "1.2.3"},
                        }
                    ]
                }
            ),
            "",
        )

    monkeypatch.setattr(audit_mod, "_default_grype_runner", fake_grype)

    runner = CliRunner()
    result = runner.invoke(main, ["pkg", "audit", "--all", "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["scanner"] == "grype"
    assert payload["scanned_count"] == 1
    assert payload["unscanned_count"] == 1
    assert payload["vulnerable_count"] == 1
    by_pkg = {r["package"]: r for r in payload["packages"]}
    assert by_pkg["demo"]["audit_status"] == "vulnerable"
    assert by_pkg["demo"]["vulnerabilities"] == ["CVE-2026-0001"]
    assert by_pkg["bare"]["audit_status"] == "unscanned"


def test_pkg_audit_grype_filters_and_ignore_cves():
    import json
    from fstools.audit import audit_packages
    from fstools.pkg import PackageInfo, PackageManifest, SecurityInfo, SourceInfo, generate_sbom

    manifests = {
        "curl": PackageManifest(
            package=PackageInfo(name="curl", version="8.23.0", description="curl", group="net"),
            sources=[SourceInfo(url="https://curl.se/download/curl-8.23.0.tar.xz")],
            security=SecurityInfo(
                cpe="cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*",
                ignore_cves=["CVE-2024-IGNORED"],
            ),
        ),
        "zlib": PackageManifest(
            package=PackageInfo(name="zlib", version="1.4", description="zlib", group="base"),
            security=SecurityInfo(cpe="cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*"),
        ),
        "local-meta": PackageManifest(
            package=PackageInfo(name="local-meta", version="1.0.0", description="meta", group="base"),
            security=SecurityInfo(skip_audit=True),
        ),
        "base-files": PackageManifest(
            package=PackageInfo(name="base-files", version="1.0.0", description="base", group="base"),
        ),
        "untracked": PackageManifest(
            package=PackageInfo(name="untracked", version="1.0.0", description="untracked", group="extra"),
        ),
    }

    captured_cmd: list[str] = []

    def fake_grype(cmd: list[str]) -> tuple[int, str, str]:
        captured_cmd.extend(cmd)
        payload = {
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2026-9999",
                        "severity": "Critical",
                        "description": "Heap overflow in curl",
                        "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-9999",
                        "fix": {"versions": ["8.24.0"]},
                    },
                    "artifact": {"name": "curl", "version": "8.23.0"},
                },
                {
                    "vulnerability": {
                        "id": "CVE-2024-IGNORED",
                        "severity": "High",
                        "description": "Ignored via manifest",
                        "fix": {"versions": ["8.23.1"]},
                    },
                    "artifact": {"name": "curl", "version": "8.23.0"},
                },
                {
                    "vulnerability": {
                        "id": "CVE-2026-LOW",
                        "severity": "Low",
                        "description": "Low finding filtered out",
                    },
                    "artifact": {"name": "curl", "version": "8.23.0"},
                },
                {
                    "vulnerability": {
                        "id": "CVE-2026-BASE",
                        "severity": "Critical",
                        "description": "Ignored via --ignore",
                    },
                    "artifact": {"name": "base-files", "version": "1.0.0"},
                },
            ]
        }
        return 0, json.dumps(payload), ""

    report = audit_packages(
        manifests,
        ["curl", "zlib", "local-meta", "base-files", "untracked"],
        sbom_builder=generate_sbom,
        min_severity="high",
        only_fixed=True,
        ignored_packages=["base-files"],
        grype_runner=fake_grype,
    )
    assert report["scanner"] == "grype"
    assert report["total_components"] == 5
    assert report["scanned_count"] == 2
    assert report["skipped_count"] == 2
    assert report["unscanned_count"] == 1
    assert report["vulnerable_count"] == 1
    assert "--only-fixed" in captured_cmd
    by_pkg = {r["package"]: r for r in report["packages"]}
    assert by_pkg["curl"]["audit_status"] == "vulnerable"
    assert by_pkg["curl"]["missing_checksum"] is True
    assert by_pkg["curl"]["vulnerabilities"] == ["CVE-2026-9999"]
    assert by_pkg["curl"]["findings"][0]["fixed_version"] == "8.24.0"
    assert by_pkg["zlib"]["audit_status"] == "clean"
    assert by_pkg["local-meta"]["audit_status"] == "skipped"
    assert by_pkg["base-files"]["audit_status"] == "skipped"
    assert by_pkg["untracked"]["audit_status"] == "unscanned"


def test_sandbox_build_handles_symlinked_sandbox_dir(tmp_path, monkeypatch):
    import fstools.sandbox as sandbox_mod
    from click.testing import CliRunner

    build_dir = tmp_path / "build"
    pkgs_dir = tmp_path / "packages"
    out_dir = build_dir / "packages"
    real_sandbox = tmp_path / "host-sandbox"
    build_dir.mkdir()
    pkgs_dir.mkdir()
    out_dir.mkdir()
    real_sandbox.mkdir()
    marker = real_sandbox / "keep-me"
    marker.write_text("host", encoding="utf-8")

    sandbox_link = build_dir / "sandbox"
    sandbox_link.symlink_to(real_sandbox)

    monkeypatch.setattr(sandbox_mod, "resolve_dependencies", lambda _g, _p: ["musl"])
    monkeypatch.setattr(sandbox_mod, "find_package_tarball", lambda _pd, _od, _p: str(out_dir / "musl-1.2.6-1.tar.gz"))
    (out_dir / "musl-1.2.6-1.tar.gz").write_bytes(b"fake")
    monkeypatch.setattr(sandbox_mod, "load_all_manifests", lambda _p: {})
    monkeypatch.setattr(sandbox_mod, "load_packages_info", lambda _b: {})
    monkeypatch.setattr(sandbox_mod, "extract_sandbox_package", lambda _t, _d: None)
    monkeypatch.setattr(sandbox_mod, "get_current_tarball_sha256", lambda *_a, **_kw: "deadbeef")
    monkeypatch.setattr(sandbox_mod, "record_sandbox_build", lambda *_a, **_kw: None)
    def fake_tar(cmd, **_kw):
        # Create the output tarball path passed to `tar -czf <output> ...`
        if cmd and cmd[0] == "tar" and len(cmd) >= 3:
            with open(cmd[2], "wb") as f:
                f.write(b"fake-tgz")

    monkeypatch.setattr(sandbox_mod.subprocess, "run", fake_tar)

    from fstools.cli import main

    runner = CliRunner()
    res = runner.invoke(
        main,
        ["sandbox", "build"],
        env={
            "FSTOOLS_PACKAGES_DIR": str(pkgs_dir),
            "FSTOOLS_BUILD_DIR": str(build_dir),
            "FSTOOLS_OUTPUT_DIR": str(out_dir),
        },
    )
    assert res.exit_code == 0, res.output
    # Host target directory must remain completely untouched
    assert marker.read_text(encoding="utf-8") == "host"
    assert not sandbox_link.exists() and not sandbox_link.is_symlink()


def test_pkg_list_json_inventory(tmp_path):
    import json
    from click.testing import CliRunner
    from fstools.cli import main

    pkgs_dir = tmp_path / "packages"
    out_dir = tmp_path / "build" / "packages"
    out_dir.mkdir(parents=True)
    curl_dir = pkgs_dir / "curl"
    curl_dir.mkdir(parents=True)
    (curl_dir / "package.manifest").write_text(
        """
[package]
name = "curl"
version = "8.23.0"
description = "URL transfer tool"
group = "net"
dependencies = ["musl"]

[[sources]]
url = "https://curl.se/download/curl-8.23.0.tar.xz"

[upstream]
github = "curl/curl"
""",
        encoding="utf-8",
    )
    (out_dir / "curl-8.23.0-1.tar.gz").write_bytes(b"tar")

    zlib_dir = pkgs_dir / "zlib"
    zlib_dir.mkdir(parents=True)
    (zlib_dir / "package.manifest").write_text(
        '[package]\nname = "zlib"\nversion = "1.3.2"\ndescription = "Compression"\ngroup = "base"\n',
        encoding="utf-8",
    )
    (out_dir / "zlib-1.3.1-1.tar.gz").write_bytes(b"old")

    runner = CliRunner()
    res = runner.invoke(
        main,
        ["pkg", "list", "--json"],
        env={
            "FSTOOLS_PACKAGES_DIR": str(pkgs_dir),
            "FSTOOLS_OUTPUT_DIR": str(out_dir),
        },
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["summary"] == {"total": 2, "built": 1, "outdated": 1, "not_built": 0}
    assert data["groups"] == ["base", "net"]
    by_name = {p["name"]: p for p in data["packages"]}
    assert by_name["curl"]["build_status"] == "built"
    assert by_name["curl"]["built_version"] == "8.23.0"
    assert by_name["curl"]["upstream"] == {"github": "curl/curl"}
    assert by_name["zlib"]["build_status"] == "outdated"
    assert by_name["zlib"]["built_version"] == "1.3.1"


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
    assert by_pkg["base-files"]["provider"] == "local"
    assert by_pkg["bash"]["provider"] == "dir_index"
    assert by_pkg["zlib"]["provider"] == "github"
    assert by_pkg["python3"]["provider"] == "dir_index"


def test_unified_upstream_version_normalization_and_providers(tmp_path):
    import json
    import urllib.error
    from click.testing import CliRunner
    from fstools.cli import main
    from fstools.pkg import (
        PackageInfo,
        PackageManifest,
        SourceInfo,
        UpstreamInfo,
        check_package_updates,
        is_newer_version,
        is_prerelease,
        is_valid_version,
        load_manifest,
        normalize_version,
    )

    assert normalize_version("v8.24.0") == "8.24.0"
    assert normalize_version("curl-8_24_0", package_name="curl") == "8.24.0"
    assert normalize_version("R_2_11_0", package_name="libexpat") == "2.11.0"
    assert normalize_version("release-2.57.0") == "2.57.0"
    assert normalize_version("2024-07-02") == "2024.07.02"
    assert normalize_version("3.48.0-r1") == "3.48.0"
    assert is_prerelease("1.0.0-rc1") is True
    assert is_prerelease("1.0.0") is False
    assert is_valid_version("8.24.0") is True
    assert is_valid_version("R_2_11_0") is True
    assert is_valid_version("master") is False
    assert is_valid_version("latest") is False
    assert is_valid_version("libbitset_2003_06_08") is False
    assert is_newer_version("1.0.0", "1.0.0-rc1") is False
    assert is_newer_version("1.0.0", "1.1.0-rc1") is False
    assert is_newer_version("1.0.0", "1.1.0-rc1", include_prereleases=True) is True
    assert is_newer_version("1.0.0-rc1", "1.0.0") is True
    assert is_newer_version("2.11.0", "R_2_11_0") is False
    assert is_newer_version("2024-07-02", "2025-02-25") is True

    manifests = {
        "ignoredpkg": PackageManifest(
            package=PackageInfo(name="ignoredpkg", version="1.0.0", description="", group="base"),
            upstream=UpstreamInfo(ignore=True),
        ),
        "tagonly": PackageManifest(
            package=PackageInfo(name="tagonly", version="1.3.0", description="", group="base"),
            upstream=UpstreamInfo(github="owner/tagonly"),
        ),
        "mywheel": PackageManifest(
            package=PackageInfo(name="mywheel", version="3.0.0", description="", group="base"),
            sources=[SourceInfo(url="https://files.pythonhosted.org/packages/source/m/mywheel/mywheel-3.0.0.tar.gz")],
        ),
        "glpkg": PackageManifest(
            package=PackageInfo(name="glpkg", version="3.9.0", description="", group="base"),
            sources=[SourceInfo(url="https://gitlab.archlinux.org/archlinux/mkinitcpio/-/archive/v3.9.0/mkinitcpio-v3.9.0.tar.gz")],
        ),
        "patch": PackageManifest(
            package=PackageInfo(name="patch", version="2.8.1", description="", group="builder"),
            sources=[SourceInfo(url="https://mirror.example.org/patch-2.8.1.tar.xz")],
        ),
        "broken": PackageManifest(
            package=PackageInfo(name="broken", version="1.0.0", description="", group="extra"),
            upstream=UpstreamInfo(pypi="broken-pkg"),
        ),
    }

    def fake_fetcher(url: str, timeout: int = 10) -> str:
        if "api.github.com/repos/owner/tagonly/releases" in url:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        if "api.github.com/repos/owner/tagonly/tags" in url:
            return json.dumps([{"name": "tagonly-1.4.0"}, {"name": "tagonly-1.5.0-rc1"}])
        if url == "https://pypi.org/pypi/mywheel/json":
            return json.dumps({"info": {"version": "3.2.1"}, "releases": {"3.2.1": []}})
        if "gitlab.archlinux.org/api/v4/projects/" in url and "/releases" in url:
            return json.dumps([{"tag_name": "v4.0.0"}])
        if url == "https://mirror.example.org/":
            return "<html>no tarball links</html>"
        if "release-monitoring.org/api/v2/projects/?name=patch" in url:
            return json.dumps(
                {
                    "items": [
                        {
                            "id": 379286,
                            "name": "patch",
                            "version": "3.1.0",
                            "stable_versions": ["3.1.0"],
                            "homepage": "https://hannesm.github.io/patch/",
                            "version_url": "hannesm/patch",
                            "backend": "GitHub",
                        },
                        {
                            "id": 2597,
                            "name": "patch",
                            "version": "2.8.2",
                            "stable_versions": ["2.8.2"],
                            "homepage": "https://www.gnu.org/software/patch/",
                            "version_url": "https://mirror.example.org/",
                            "backend": "GNU project",
                        },
                    ]
                }
            )
        if url == "https://pypi.org/pypi/broken-pkg/json":
            raise TimeoutError("network timeout")
        raise RuntimeError(f"unexpected url: {url}")

    results = check_package_updates(
        manifests,
        list(manifests.keys()),
        fetcher=fake_fetcher,
    )
    by_pkg = {r["package"]: r for r in results}
    assert by_pkg["ignoredpkg"]["status"] == "ignored"
    assert by_pkg["ignoredpkg"]["provider"] == "config"
    assert by_pkg["tagonly"]["status"] == "outdated"
    assert by_pkg["tagonly"]["latest"] == "1.4.0"
    assert by_pkg["tagonly"]["provider"] == "github"
    assert by_pkg["mywheel"]["latest"] == "3.2.1"
    assert by_pkg["mywheel"]["provider"] == "pypi"
    assert by_pkg["glpkg"]["latest"] == "4.0.0"
    assert by_pkg["glpkg"]["provider"] == "gitlab"
    assert by_pkg["patch"]["latest"] == "2.8.2"
    assert by_pkg["patch"]["provider"] == "anitya"
    assert by_pkg["patch"]["source_url"] == "https://www.gnu.org/software/patch/"
    assert by_pkg["broken"]["status"] == "error"
    assert "network timeout" in str(by_pkg["broken"]["note"])

    # Verify manifest [upstream] parsing & CLI --ignore / --json
    pkg_dir = tmp_path / "packages" / "demo"
    pkg_dir.mkdir(parents=True)
    manifest_file = pkg_dir / "package.manifest"
    manifest_file.write_text(
        """
[package]
name = "demo"
version = "1.0.0"
description = "Demo"
group = "base"

[upstream]
github = "example/demo"
anitya_id = 42
ignore = true
""",
        encoding="utf-8",
    )
    loaded = load_manifest(str(manifest_file))
    assert loaded.upstream.github == "example/demo"
    assert loaded.upstream.anitya_id == 42
    assert loaded.upstream.ignore is True

    runner = CliRunner()
    res = runner.invoke(
        main,
        ["pkg", "check-updates", "demo", "--json", "--ignore", "demo"],
        env={"FSTOOLS_PACKAGES_DIR": str(tmp_path / "packages")},
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["counts"]["ignored"] == 1
    assert payload["packages"][0]["package"] == "demo"
    assert payload["packages"][0]["status"] == "ignored"



