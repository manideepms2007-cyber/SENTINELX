"""Coordinates White-box and Black-box DAST/API security scanners."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from sentinelx_security.scanners.agentic_ai_adapter import run_agentic_ai_security_scan
from sentinelx_security.scanners.api_security_adapter import run_api_security_scan
from sentinelx_security.scanners.aspm_correlator import correlate_and_enrich_results
from sentinelx_security.scanners.gitleaks_adapter import run_gitleaks_scan
from sentinelx_security.scanners.models import ScannerExecutionResult
from sentinelx_security.scanners.owasp_zap_adapter import run_owasp_zap_scan
from sentinelx_security.scanners.semgrep_adapter import run_semgrep_scan
from sentinelx_security.scanners.trivy_adapter import run_trivy_scan
from sentinelx_security.scope_guard import AllowlistGuard

SUPPORTED_WHITEBOX_SCANNERS = ("SEMGREP", "TRIVY", "GITLEAKS")
SUPPORTED_BLACKBOX_SCANNERS = ("OWASP_ZAP", "API_SECURITY", "AI_LLM_SECURITY")
DEFAULT_BLACKBOX_SCANNERS = ("OWASP_ZAP", "API_SECURITY")
SUPPORTED_SCAN_PROFILES = ("PASSIVE", "SAFE", "STANDARD")

WHITEBOX_PROFILE_POLICIES: dict[str, dict[str, int | bool]] = {
    "PASSIVE": {"prefer_cli": False, "max_files": 200, "timeout_s": 10},
    "SAFE": {"prefer_cli": True, "max_files": 400, "timeout_s": 30},
    "STANDARD": {"prefer_cli": True, "max_files": 800, "timeout_s": 60},
}

BLACKBOX_PROFILE_POLICIES: dict[str, dict[str, int | bool]] = {
    "PASSIVE": {
        "prefer_zap": False,
        "max_crawl_urls": 0,
        "endpoint_limit": 4,
        "rate_burst": 0,
    },
    "SAFE": {
        "prefer_zap": True,
        "max_crawl_urls": 4,
        "endpoint_limit": 6,
        "rate_burst": 4,
    },
    "STANDARD": {
        "prefer_zap": True,
        "max_crawl_urls": 10,
        "endpoint_limit": 12,
        "rate_burst": 6,
    },
}


def normalize_scan_profile(profile: str | None) -> str:
    """Normalizes scan profile names to supported PASSIVE / SAFE / STANDARD tiers."""
    cleaned = (profile or "SAFE").strip().upper()
    return cleaned if cleaned in SUPPORTED_SCAN_PROFILES else "SAFE"


def _filter_requested(
    requested_scanners: Iterable[str] | None,
    supported: tuple[str, ...],
) -> list[str] | None:
    if not requested_scanners:
        return None
    normalized = [s.strip().upper() for s in requested_scanners if s and s.strip()]
    if not normalized:
        return None
    invalid = [s for s in normalized if s not in supported]
    if invalid:
        raise ValueError(f"Unsupported scanner(s): {invalid}. Supported: {list(supported)}")
    return list(dict.fromkeys(normalized))


def select_whitebox_scanners(
    categories: Iterable[str] | None,
    requested_scanners: Iterable[str] | None = None,
) -> list[str]:
    """Selects applicable white-box scanners from requested filters or assessment categories."""
    filtered = _filter_requested(requested_scanners, SUPPORTED_WHITEBOX_SCANNERS)
    if filtered is not None:
        return filtered

    cat_set = {c.strip().upper() for c in (categories or []) if c and c.strip()}
    if not cat_set:
        return list(SUPPORTED_WHITEBOX_SCANNERS)

    selected: list[str] = []
    if "SECURITY_TESTING" in cat_set or "CONFIGURATION_TESTING" in cat_set:
        selected.extend(["SEMGREP", "GITLEAKS"])
    if "DEPENDENCY_TESTING" in cat_set:
        selected.append("TRIVY")
    return selected or list(SUPPORTED_WHITEBOX_SCANNERS)


def select_blackbox_scanners(
    categories: Iterable[str] | None,
    requested_scanners: Iterable[str] | None = None,
) -> list[str]:
    """Selects applicable DAST, API, and Agentic LLM security scanners."""
    filtered = _filter_requested(requested_scanners, SUPPORTED_BLACKBOX_SCANNERS)
    if filtered is not None:
        return filtered

    cat_set = {c.strip().upper() for c in (categories or []) if c and c.strip()}
    if not cat_set:
        return list(DEFAULT_BLACKBOX_SCANNERS)

    selected: list[str] = []
    if "SECURITY_TESTING" in cat_set or "CONFIGURATION_TESTING" in cat_set:
        selected.append("OWASP_ZAP")
    if "API_TESTING" in cat_set or "SECURITY_TESTING" in cat_set:
        selected.append("API_SECURITY")
    if any(k in cat_set for k in ("AI_SECURITY", "LLM_SECURITY", "AGENTIC_SECURITY")):
        selected.append("AI_LLM_SECURITY")
    return selected or list(DEFAULT_BLACKBOX_SCANNERS)


def run_whitebox_scanners(
    repo_dir: Path,
    *,
    profile: str = "SAFE",
    scanners: Iterable[str] | None = None,
    categories: Iterable[str] | None = None,
    prefer_cli: bool = True,
) -> list[ScannerExecutionResult]:
    """Executes selected white-box scanners and applies ASPM reachability & EPSS/KEV enrichment."""
    enriched, _ = run_whitebox_scanners_with_aspm(
        repo_dir,
        profile=profile,
        scanners=scanners,
        categories=categories,
        prefer_cli=prefer_cli,
    )
    return enriched


def run_whitebox_scanners_with_aspm(
    repo_dir: Path,
    *,
    profile: str = "SAFE",
    scanners: Iterable[str] | None = None,
    categories: Iterable[str] | None = None,
    prefer_cli: bool = True,
) -> tuple[list[ScannerExecutionResult], dict[str, object]]:
    """Executes white-box scanners and returns enriched results plus ASPM posture summary."""
    normalized_profile = normalize_scan_profile(profile)
    policy = WHITEBOX_PROFILE_POLICIES[normalized_profile]
    effective_cli = prefer_cli and bool(policy["prefer_cli"])
    max_files = int(policy["max_files"])
    timeout_s = int(policy["timeout_s"])

    enabled = select_whitebox_scanners(categories, scanners)
    results: list[ScannerExecutionResult] = []
    for scanner_name in enabled:
        if scanner_name == "SEMGREP":
            results.append(
                run_semgrep_scan(
                    repo_dir,
                    prefer_cli=effective_cli,
                    profile=normalized_profile,
                    max_files=max_files,
                    timeout_s=timeout_s,
                )
            )
        elif scanner_name == "TRIVY":
            results.append(
                run_trivy_scan(
                    repo_dir,
                    prefer_cli=effective_cli,
                    profile=normalized_profile,
                    max_files=max_files,
                    timeout_s=timeout_s,
                )
            )
        elif scanner_name == "GITLEAKS":
            results.append(
                run_gitleaks_scan(
                    repo_dir,
                    prefer_cli=effective_cli,
                    profile=normalized_profile,
                    max_files=max_files,
                )
            )
    return correlate_and_enrich_results(results, repo_dir=repo_dir, internet_facing=True)


def run_blackbox_scanners(
    target_url: str,
    guard: AllowlistGuard,
    *,
    profile: str = "SAFE",
    scanners: Iterable[str] | None = None,
    categories: Iterable[str] | None = None,
    prefer_zap: bool = True,
    zap_base_url: str | None = None,
    zap_api_key: str | None = None,
    api_endpoints: list[str] | None = None,
    auth_headers: dict[str, str] | None = None,
    secondary_auth_headers: dict[str, str] | None = None,
) -> list[ScannerExecutionResult]:
    """Executes selected DAST, API & Agentic AI scanners with ASPM risk enrichment."""
    enriched, _ = run_blackbox_scanners_with_aspm(
        target_url,
        guard,
        profile=profile,
        scanners=scanners,
        categories=categories,
        prefer_zap=prefer_zap,
        zap_base_url=zap_base_url,
        zap_api_key=zap_api_key,
        api_endpoints=api_endpoints,
        auth_headers=auth_headers,
        secondary_auth_headers=secondary_auth_headers,
    )
    return enriched


def run_blackbox_scanners_with_aspm(
    target_url: str,
    guard: AllowlistGuard,
    *,
    profile: str = "SAFE",
    scanners: Iterable[str] | None = None,
    categories: Iterable[str] | None = None,
    prefer_zap: bool = True,
    zap_base_url: str | None = None,
    zap_api_key: str | None = None,
    api_endpoints: list[str] | None = None,
    auth_headers: dict[str, str] | None = None,
    secondary_auth_headers: dict[str, str] | None = None,
) -> tuple[list[ScannerExecutionResult], dict[str, object]]:
    """Executes black-box scanners and returns enriched results plus ASPM risk summary."""
    guard.assert_authorized(target_url)
    normalized_profile = normalize_scan_profile(profile)
    policy = BLACKBOX_PROFILE_POLICIES[normalized_profile]
    effective_zap = prefer_zap and bool(policy["prefer_zap"])

    enabled = select_blackbox_scanners(categories, scanners)
    results: list[ScannerExecutionResult] = []
    for scanner_name in enabled:
        if scanner_name == "OWASP_ZAP":
            results.append(
                run_owasp_zap_scan(
                    target_url,
                    guard,
                    profile=normalized_profile,
                    prefer_zap=effective_zap,
                    zap_base_url=zap_base_url,
                    zap_api_key=zap_api_key,
                )
            )
        elif scanner_name == "API_SECURITY":
            results.append(
                run_api_security_scan(
                    target_url,
                    guard,
                    profile=normalized_profile,
                    api_endpoints=api_endpoints,
                    auth_headers=auth_headers,
                    secondary_auth_headers=secondary_auth_headers,
                )
            )
        elif scanner_name == "AI_LLM_SECURITY":
            results.append(
                run_agentic_ai_security_scan(
                    target_url,
                    guard,
                    profile=normalized_profile,
                    api_endpoints=api_endpoints,
                    auth_headers=auth_headers,
                )
            )
    return correlate_and_enrich_results(results, internet_facing=True)
