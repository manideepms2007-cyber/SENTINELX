"""Coordinates Phase 5 Semgrep, Trivy, and Gitleaks scans for an ingested repository."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from sentinelx_security.scanners.gitleaks_adapter import run_gitleaks_scan
from sentinelx_security.scanners.models import ScannerExecutionResult
from sentinelx_security.scanners.semgrep_adapter import run_semgrep_scan
from sentinelx_security.scanners.trivy_adapter import run_trivy_scan

SUPPORTED_WHITEBOX_SCANNERS = ("SEMGREP", "TRIVY", "GITLEAKS")


def select_whitebox_scanners(
    categories: Iterable[str] | None,
    requested_scanners: Iterable[str] | None = None,
) -> list[str]:
    """Selects applicable white-box scanners from requested filters or assessment categories."""
    if requested_scanners:
        normalized = [s.strip().upper() for s in requested_scanners if s and s.strip()]
        valid = [s for s in normalized if s in SUPPORTED_WHITEBOX_SCANNERS]
        return list(dict.fromkeys(valid)) or list(SUPPORTED_WHITEBOX_SCANNERS)

    cat_set = {c.strip().upper() for c in (categories or []) if c and c.strip()}
    if not cat_set:
        return list(SUPPORTED_WHITEBOX_SCANNERS)

    selected: list[str] = []
    if "SECURITY_TESTING" in cat_set or "CONFIGURATION_TESTING" in cat_set:
        selected.extend(["SEMGREP", "GITLEAKS"])
    if "DEPENDENCY_TESTING" in cat_set:
        selected.append("TRIVY")
    return selected or list(SUPPORTED_WHITEBOX_SCANNERS)


def run_whitebox_scanners(
    repo_dir: Path,
    *,
    scanners: Iterable[str] | None = None,
    categories: Iterable[str] | None = None,
    prefer_cli: bool = True,
) -> list[ScannerExecutionResult]:
    """Executes all selected white-box scanners against a local checked-out directory."""
    enabled = select_whitebox_scanners(categories, scanners)
    results: list[ScannerExecutionResult] = []
    for scanner_name in enabled:
        if scanner_name == "SEMGREP":
            results.append(run_semgrep_scan(repo_dir, prefer_cli=prefer_cli))
        elif scanner_name == "TRIVY":
            results.append(run_trivy_scan(repo_dir, prefer_cli=prefer_cli))
        elif scanner_name == "GITLEAKS":
            results.append(run_gitleaks_scan(repo_dir, prefer_cli=prefer_cli))
    return results
