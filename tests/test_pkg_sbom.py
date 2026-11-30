"""Tests for `fstools pkg sbom` CycloneDX 1.5 generation."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from fstools.cli import main as cli_main
from fstools.pkg import generate_sbom, load_all_manifests_safe


def _write_pkg(root: Path, name: str, content: str) -> None:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "package.manifest").write_text(content, encoding="utf-8")


def test_generate_sbom_purl_cpe_and_dependencies(tmp_path: Path) -> None:
    _write_pkg(
        tmp_path,
        "curl",
        """
[package]
name = "curl"
version = "8.23.0"
description = "URL transfer tool"
dependencies = ["openssl"]
group = "base"

[[sources]]
url = "https://curl.se/download/curl-8.23.0.tar.xz"

[security]
cpe = "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*"
ignore_cves = ["CVE-2024-0001"]
""",
    )
    _write_pkg(
        tmp_path,
        "openssl",
        """
[package]
name = "openssl"
version = "3.4.0"
group = "base"

[[sources]]
url = "https://github.com/openssl/openssl/archive/openssl-3.4.0.tar.gz"
""",
    )
    _write_pkg(
        tmp_path,
        "requests",
        """
[package]
name = "requests"
version = "2.32.3"
group = "python"

[[sources]]
url = "https://files.pythonhosted.org/packages/source/r/requests/requests-2.32.3.tar.gz"
""",
    )

    manifests = load_all_manifests_safe(str(tmp_path))
    sbom = generate_sbom(manifests)

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    comps = {c["name"]: c for c in sbom["components"]}
    assert comps["curl"]["cpe"] == "cpe:2.3:a:haxx:curl:8.23.0:*:*:*:*:*:*:*"
    assert comps["curl"]["purl"] == "pkg:generic/curl@8.23.0"
    assert {"name": "freeside:ignore_cves", "value": "CVE-2024-0001"} in comps["curl"]["properties"]
    assert comps["openssl"]["purl"] == "pkg:github/openssl/openssl@3.4.0"
    assert comps["requests"]["purl"] == "pkg:pypi/requests@2.32.3"


def test_cli_pkg_sbom_stdout_and_file(tmp_path: Path, monkeypatch) -> None:
    pkgs_dir = tmp_path / "packages"
    _write_pkg(
        pkgs_dir,
        "zlib",
        """
[package]
name = "zlib"
version = "1.3.1"
group = "base"
""",
    )
    monkeypatch.setenv("STRAYLIGHT_PACKAGES_ROOT", str(pkgs_dir))

    runner = CliRunner()
    res = runner.invoke(cli_main, ["pkg", "sbom"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["bomFormat"] == "CycloneDX"
    assert len(data["components"]) == 1
    assert data["components"][0]["name"] == "zlib"

    out_file = tmp_path / "out" / "sbom.cdx.json"
    res2 = runner.invoke(cli_main, ["pkg", "sbom", "--group", "base", "--output", str(out_file)])
    assert res2.exit_code == 0, res2.output
    assert out_file.is_file()
    written = json.loads(out_file.read_text(encoding="utf-8"))
    assert written["components"][0]["name"] == "zlib"
