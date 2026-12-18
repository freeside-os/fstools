import json
import click
from fstools.build_meta import (
    evaluate_live_status,
    evaluate_packages_status,
    evaluate_sandbox_status,
)
from fstools.common import load_config
from fstools.pkg import pkg_group
from fstools.image import image_group
from fstools.initrd import initrd_group
from fstools.repo import repo_group
from fstools.sandbox import sandbox_group

@click.group()
@click.option('--simple', is_flag=True, help="Produce simplified, script-friendly output.")
@click.pass_context
def main(ctx, simple):
    """Freeside OS Developer and Builder Tools (fstools)"""
    ctx.ensure_object(dict)
    ctx.obj['SIMPLE'] = simple
    ctx.obj['CONFIG'] = load_config()


def _format_artifact_state(label: str, status: dict, rebuild_hint: str, verbose: bool) -> None:
    state = status["state"]
    color = "green" if state == "UP-TO-DATE" else ("yellow" if state == "MISSING" else "red")
    click.echo(f"{label:<12} ", nl=False)
    click.secho(state, fg=color, bold=True)
    if state != "UP-TO-DATE":
        for reason in status.get("reasons", []):
            click.echo(f"  - {reason}")
        if verbose:
            for pkg, reason in status.get("stale_inputs", []):
                click.echo(f"    * stale input: {pkg} ({reason})")
            for pkg in status.get("missing_inputs", []):
                click.echo(f"    * missing input: {pkg}")
            for item in status.get("changed", []):
                click.echo(f"    * changed: {item}")
        else:
            changed = status.get("changed", [])
            if changed:
                preview = ", ".join(changed[:5])
                suffix = f" (+{len(changed) - 5} more)" if len(changed) > 5 else ""
                click.echo(f"  Changed: {preview}{suffix}")
        click.echo(f"  -> Run `{rebuild_hint}`")


@main.command(name="status")
@click.option("--group", default=None, help="Filter package status by group (e.g. base)")
@click.option("-v", "--verbose", is_flag=True, help="List all stale and missing packages")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON output")
@click.pass_context
def status_cmd(ctx, group, verbose, as_json):
    """Show freshness status of packages, compiler sandbox, and live ISO image."""
    cfg = ctx.obj["CONFIG"]
    pkg_status = evaluate_packages_status(cfg.packages_dir, cfg.build_dir, cfg.output_dir, group=group)
    sandbox_status = evaluate_sandbox_status(cfg.packages_dir, cfg.build_dir, cfg.output_dir)
    live_status = evaluate_live_status(cfg.packages_dir, cfg.build_dir, cfg.output_dir)

    if as_json:
        click.echo(json.dumps({
            "packages": pkg_status,
            "sandbox": sandbox_status,
            "live": live_status,
        }, indent=2))
        return

    fresh_n = len(pkg_status["fresh"])
    stale_list = pkg_status["stale"]
    missing_list = pkg_status["missing"]

    pkg_label = f"Packages ({group}):" if group else "Packages:"
    click.echo(f"{pkg_label:<12} ", nl=False)
    if not stale_list and not missing_list:
        click.secho(f"UP-TO-DATE ({fresh_n} built)", fg="green", bold=True)
    else:
        click.secho(
            f"{fresh_n} fresh, {len(stale_list)} stale, {len(missing_list)} missing",
            fg="yellow" if not stale_list else "red",
            bold=True,
        )
        if stale_list:
            limit = len(stale_list) if verbose else 10
            for pkg_name, reason in stale_list[:limit]:
                click.echo(f"  - stale: {pkg_name} ({reason})")
            if len(stale_list) > limit:
                click.echo(f"  ... and {len(stale_list) - limit} more stale (use --verbose)")
        if missing_list:
            limit = len(missing_list) if verbose else 10
            preview = ", ".join(missing_list[:limit])
            extra = f" (+{len(missing_list) - limit} more)" if len(missing_list) > limit else ""
            click.echo(f"  - missing: {preview}{extra}")

    _format_artifact_state("Sandbox:", sandbox_status, "just sandbox::build", verbose)
    _format_artifact_state("Live ISO:", live_status, "just live::build", verbose)


# Register command groups
main.add_command(pkg_group)
main.add_command(image_group)
main.add_command(initrd_group)
main.add_command(repo_group)
main.add_command(sandbox_group)

if __name__ == "__main__":
    main(obj={})
