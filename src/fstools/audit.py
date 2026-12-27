"""Unified vulnerability and manifest-integrity auditor for Freeside OS.

Uses Grype (`grype sbom:<path> -o json -q`) against a generated CycloneDX 1.5
SBOM so both NVD CPEs (C/system packages via `[security].cpe`) and language
ecosystem PURLs (PyPI, Cargo, Go, etc.) are scanned accurately.

Every package is explicitly classified as `vulnerable`, `clean`, `unscanned`
(missing CPE and unsupported PURL), or `skipped` (`[security].skip_audit = true`
or `--ignore`), so unscanned packages never silently appear clean.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from typing import TYPE_CHECKING, Callable, Dict, List, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from fstools.pkg import PackageManifest

_MAX_TITLE_LEN = 240
_SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "NEGLIGIBLE": 0,
    "UNKNOWN": 0,
}
_GRYPE_SUPPORTED_PURL_PREFIXES = (
    "pkg:pypi/",
    "pkg:cargo/",
    "pkg:golang/",
    "pkg:npm/",
    "pkg:gem/",
    "pkg:maven/",
    "pkg:nuget/",
)

GrypeRunner = Callable[[List[str]], Tuple[int, str, str]]


def _default_grype_runner(cmd: List[str]) -> Tuple[int, str, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return proc.returncode, proc.stdout, proc.stderr


def _severity_passes(sev: str, min_severity: str) -> bool:
    min_key = (min_severity or "low").strip().upper()
    if min_key not in _SEVERITY_RANK or min_key == "LOW":
        return _SEVERITY_RANK.get(sev.upper(), 0) >= 1 or min_key == "LOW"
    return _SEVERITY_RANK.get(sev.upper(), 0) >= _SEVERITY_RANK[min_key]


def _format_fixed_versions(fix_obj: object) -> str:
    if not isinstance(fix_obj, dict):
        return ""
    versions = fix_obj.get("versions")
    if not isinstance(versions, list):
        return ""
    cleaned = [str(v).strip() for v in versions if str(v).strip()]
    if not cleaned:
        return ""
    if len(cleaned) <= 3:
        return ", ".join(cleaned)
    return cleaned[-1]


def _extract_ignore_map(manifests: Dict[str, PackageManifest]) -> Dict[str, set[str]]:
    return {
        name: set(m.security.ignore_cves)
        for name, m in manifests.items()
        if m.security.ignore_cves
    }


def _is_trackable_component(cpe: Optional[str], purl: str) -> bool:
    if cpe and cpe.strip():
        return True
    return any(purl.startswith(prefix) for prefix in _GRYPE_SUPPORTED_PURL_PREFIXES)


def parse_grype_output(
    payload: Dict[str, object],
    *,
    ignore_map: Dict[str, set[str]],
    ignored_packages: Sequence[str] = (),
    min_severity: str = "low",
) -> Dict[str, List[Dict[str, str]]]:
    """Parse `grype sbom:<path> -o json` output into findings grouped by package name."""
    by_pkg: Dict[str, List[Dict[str, str]]] = {}
    seen: set[Tuple[str, str]] = set()
    ignored_pkg_set = {p.strip() for p in ignored_packages if p.strip()}

    raw_matches = payload.get("matches")
    if not isinstance(raw_matches, list):
        return by_pkg

    for match in raw_matches:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability")
        artifact = match.get("artifact")
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            continue

        cve_id = str(vuln.get("id") or "").strip()
        pkg_name = str(artifact.get("name") or "").strip()
        if not cve_id or not pkg_name:
            continue
        if pkg_name in ignored_pkg_set:
            continue
        if cve_id in ignore_map.get(pkg_name, set()):
            continue

        sev = str(vuln.get("severity") or "UNKNOWN").upper()
        if not _severity_passes(sev, min_severity):
            continue

        pair = (pkg_name, cve_id)
        if pair in seen:
            continue
        seen.add(pair)

        urls = vuln.get("urls")
        primary_url = str(vuln.get("dataSource") or "").strip()
        if not primary_url and isinstance(urls, list) and urls:
            primary_url = str(urls[0] or "").strip()

        by_pkg.setdefault(pkg_name, []).append(
            {
                "cve_id": cve_id,
                "severity": sev,
                "installed_version": str(artifact.get("version") or "").strip(),
                "fixed_version": _format_fixed_versions(vuln.get("fix")),
                "title": str(vuln.get("description") or "").strip()[:_MAX_TITLE_LEN],
                "url": primary_url,
            }
        )

    for pkg_findings in by_pkg.values():
        pkg_findings.sort(
            key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["cve_id"])
        )
    return by_pkg


def audit_packages(
    manifests: Dict[str, PackageManifest],
    targets: List[str],
    *,
    sbom_builder: Callable[[Dict[str, PackageManifest], Optional[List[str]]], Dict[str, object]],
    min_severity: str = "low",
    only_fixed: bool = False,
    ignored_packages: Sequence[str] = (),
    grype_bin: Optional[str] = None,
    grype_runner: Optional[GrypeRunner] = None,
) -> Dict[str, object]:
    """Run unified Grype SBOM CVE + checksum audit across `targets`."""
    resolved_bin = (
        (grype_bin or "").strip()
        or os.environ.get("FSTOOLS_GRYPE_BIN", "").strip()
        or "grype"
    )
    ignored_pkg_set = {p.strip() for p in ignored_packages if p.strip()}

    full_sbom = sbom_builder(manifests, targets)
    comp_by_name: Dict[str, Dict[str, object]] = {}
    for comp in full_sbom.get("components", []) or []:
        if isinstance(comp, dict):
            cname = str(comp.get("bom-ref") or comp.get("name") or "").strip()
            if cname:
                comp_by_name[cname] = comp

    skipped_pkgs: set[str] = set()
    unscanned_pkgs: set[str] = set()
    scannable_targets: List[str] = []

    for name in targets:
        m = manifests[name]
        comp = comp_by_name.get(name, {})
        cpe = str(comp.get("cpe") or "").strip() or None
        purl = str(comp.get("purl") or "").strip()
        if name in ignored_pkg_set or m.security.skip_audit:
            skipped_pkgs.add(name)
        elif _is_trackable_component(cpe, purl):
            scannable_targets.append(name)
        else:
            unscanned_pkgs.add(name)

    findings_by_pkg: Dict[str, List[Dict[str, str]]] = {}
    if scannable_targets:
        if grype_runner is None and not shutil.which(resolved_bin):
            raise RuntimeError(
                f"Grype binary '{resolved_bin}' not found on PATH. "
                "Install grype or set FSTOOLS_GRYPE_BIN."
            )
        runner = grype_runner or _default_grype_runner
        scan_sbom = sbom_builder(manifests, scannable_targets)
        with tempfile.TemporaryDirectory(prefix="fstools-sbom-") as tmp_dir:
            sbom_path = os.path.join(tmp_dir, "freeside.cdx.json")
            with open(sbom_path, "w", encoding="utf-8") as f:
                json.dump(scan_sbom, f)
            cmd = [resolved_bin, f"sbom:{sbom_path}", "-o", "json", "-q"]
            if only_fixed:
                cmd.append("--only-fixed")
            rc, stdout, stderr = runner(cmd)

        if rc != 0:
            raise RuntimeError(f"grype failed (exit {rc}): {stderr.strip() or stdout.strip()}")
        try:
            payload = json.loads(stdout) if stdout.strip() else {}
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"grype returned invalid JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("grype returned non-object JSON payload.")

        findings_by_pkg = parse_grype_output(
            payload,
            ignore_map=_extract_ignore_map(manifests),
            ignored_packages=ignored_pkg_set | skipped_pkgs,
            min_severity=min_severity,
        )

    results: List[Dict[str, object]] = []
    vulnerable_count = 0
    for name in targets:
        m = manifests[name]
        comp = comp_by_name.get(name, {})
        missing_checksums = any(
            (s.url or s.file) and (not s.checksum or not s.checksum.value)
            for s in m.sources
        )
        pkg_findings = findings_by_pkg.get(name, [])
        if name in skipped_pkgs:
            audit_status = "skipped"
        elif name in unscanned_pkgs:
            audit_status = "unscanned"
        elif pkg_findings:
            audit_status = "vulnerable"
            vulnerable_count += 1
        else:
            audit_status = "clean"

        results.append(
            {
                "package": name,
                "version": m.package.version,
                "audit_status": audit_status,
                "cpe": comp.get("cpe") or "",
                "purl": comp.get("purl") or "",
                "vulnerabilities": [f["cve_id"] for f in pkg_findings],
                "findings": pkg_findings,
                "missing_checksum": missing_checksums,
            }
        )

    return {
        "scanner": "grype",
        "feed_status": "ok",
        "total_components": len(targets),
        "scanned_count": len(scannable_targets),
        "unscanned_count": len(unscanned_pkgs),
        "skipped_count": len(skipped_pkgs),
        "vulnerable_count": vulnerable_count,
        "packages": results,
    }
