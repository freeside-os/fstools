"""Unit tests for package group validation, filtering, and listing (including 'extra')."""

from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner

from fstools.pkg import VALID_GROUPS, pkg_group, resolve_dependencies, verify_package


def _write_pkg(packages_dir: Path, name: str, group: str, version: str = "1.0.0", deps=None) -> None:
    pkg_dir = packages_dir / name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    deps_toml = ""
    if deps:
        quoted = ", ".join(f'"{d}"' for d in deps)
        deps_toml = f"dependencies = [{quoted}]\n"
    (pkg_dir / "package.manifest").write_text(
        f'[package]\n'
        f'name = "{name}"\n'
        f'version = "{version}"\n'
        f'description = "Test package {name}"\n'
        f'group = "{group}"\n'
        f"{deps_toml}",
        encoding="utf-8",
    )
    (pkg_dir / "package.justfile").write_text("build:\n    @true\n", encoding="utf-8")


def test_extra_in_valid_groups():
    assert "extra" in VALID_GROUPS


def test_verify_package_accepts_extra_group(tmp_path: Path):
    packages_dir = tmp_path / "packages"
    _write_pkg(packages_dir, "zsh", group="extra", version="5.9")

    errors = verify_package("zsh", {"zsh"}, {}, str(packages_dir))
    assert not any("group" in err.lower() for err in errors), errors


def test_verify_package_rejects_unknown_group(tmp_path: Path):
    packages_dir = tmp_path / "packages"
    _write_pkg(packages_dir, "bogus", group="nonexistent-group")

    errors = verify_package("bogus", {"bogus"}, {}, str(packages_dir))
    assert any("nonexistent-group" in err for err in errors)


def test_extra_excluded_from_default_sandbox_and_live_groups(tmp_path: Path):
    packages_dir = tmp_path / "packages"
    _write_pkg(packages_dir, "base-pkg", group="base")
    _write_pkg(packages_dir, "builder-pkg", group="builder")
    _write_pkg(packages_dir, "system-pkg", group="system")
    _write_pkg(packages_dir, "zsh", group="extra")

    sandbox_pkgs = resolve_dependencies({"base", "builder"}, str(packages_dir))
    live_pkgs = resolve_dependencies({"base", "system"}, str(packages_dir))
    extra_pkgs = resolve_dependencies({"extra"}, str(packages_dir))

    assert "base-pkg" in sandbox_pkgs
    assert "builder-pkg" in sandbox_pkgs
    assert "zsh" not in sandbox_pkgs

    assert "base-pkg" in live_pkgs
    assert "system-pkg" in live_pkgs
    assert "zsh" not in live_pkgs

    assert extra_pkgs == ["zsh"]


def test_pkg_list_filters_extra_group(tmp_path: Path):
    packages_dir = tmp_path / "packages"
    _write_pkg(packages_dir, "base-pkg", group="base", version="1.0")
    _write_pkg(packages_dir, "zsh", group="extra", version="5.9")

    cfg = SimpleNamespace(packages_dir=str(packages_dir))
    runner = CliRunner()
    result = runner.invoke(pkg_group, ["list", "--group", "extra"], obj={"CONFIG": cfg})
    assert result.exit_code == 0, result.output
    assert "zsh" in result.output
    assert "5.9" in result.output
    assert "base-pkg" not in result.output

    groups_result = runner.invoke(pkg_group, ["list", "--groups"], obj={"CONFIG": cfg})
    assert groups_result.exit_code == 0, groups_result.output
    assert "extra" in groups_result.output.splitlines()
