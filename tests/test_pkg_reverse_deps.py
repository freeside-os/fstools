from pathlib import Path
from click.testing import CliRunner
import pytest

from fstools.cli import main
from fstools.pkg import resolve_reverse_dependencies


def _write_manifest(packages_dir: Path, name: str, runtime_deps=None, build_deps=None) -> None:
    pkg_dir = packages_dir / name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    rt = ", ".join(f'"{d}"' for d in (runtime_deps or []))
    bd = ", ".join(f'"{d}"' for d in (build_deps or []))
    (pkg_dir / "package.manifest").write_text(
        f'[package]\nname = "{name}"\nversion = "1.0.0"\ndependencies = [{rt}]\n\n'
        f'[build]\ndependencies = [{bd}]\n',
        encoding="utf-8",
    )


def test_resolve_reverse_dependencies_direct_transitive_and_toposort(tmp_path: Path):
    _write_manifest(tmp_path, "musl")
    _write_manifest(tmp_path, "openssl", runtime_deps=["musl"])
    _write_manifest(tmp_path, "curl", runtime_deps=["openssl"])
    _write_manifest(tmp_path, "btrfs-progs", runtime_deps=["openssl"])
    _write_manifest(tmp_path, "tpm2-tss", runtime_deps=["curl", "openssl"])
    _write_manifest(tmp_path, "tpm2-tools", runtime_deps=["tpm2-tss", "curl"])
    _write_manifest(tmp_path, "unrelated", runtime_deps=["musl"])
    _write_manifest(tmp_path, "build-dep-user", build_deps=["openssl"])

    ordered = resolve_reverse_dependencies("openssl", str(tmp_path))

    assert "openssl" not in ordered
    assert "musl" not in ordered
    assert "unrelated" not in ordered
    assert set(ordered) == {
        "curl",
        "btrfs-progs",
        "tpm2-tss",
        "tpm2-tools",
        "build-dep-user",
    }
    assert ordered.index("curl") < ordered.index("tpm2-tss")
    assert ordered.index("tpm2-tss") < ordered.index("tpm2-tools")


def test_resolve_reverse_dependencies_leaf_package(tmp_path: Path):
    _write_manifest(tmp_path, "openssl")
    _write_manifest(tmp_path, "curl", runtime_deps=["openssl"])

    assert resolve_reverse_dependencies("curl", str(tmp_path)) == []


def test_resolve_reverse_dependencies_missing_package(tmp_path: Path):
    _write_manifest(tmp_path, "openssl")

    with pytest.raises(Exception, match="not found"):
        resolve_reverse_dependencies("nonexistent", str(tmp_path))


def test_cli_pkg_resolve_dependents(tmp_path: Path, monkeypatch):
    _write_manifest(tmp_path, "openssl")
    _write_manifest(tmp_path, "curl", runtime_deps=["openssl"])
    _write_manifest(tmp_path, "tpm2-tss", runtime_deps=["curl"])

    monkeypatch.setenv("FSTOOLS_PACKAGES_DIR", str(tmp_path))
    runner = CliRunner()
    result = runner.invoke(main, ["pkg", "resolve", "--dependents", "openssl"])

    assert result.exit_code == 0
    lines = result.output.strip().splitlines()
    assert lines == ["curl", "tpm2-tss"]
