"""White-box and black-box security scanner adapters."""

from sentinelx_security.scanners.aspm_correlator import correlate_and_enrich_results
from sentinelx_security.scanners.models import (
    DependencyComponent,
    NormalizedFinding,
    ScannerExecutionResult,
)
from sentinelx_security.scanners.orchestrator import (
    SUPPORTED_BLACKBOX_SCANNERS,
    SUPPORTED_WHITEBOX_SCANNERS,
    run_blackbox_scanners,
    run_whitebox_scanners,
    select_blackbox_scanners,
    select_whitebox_scanners,
)

__all__ = [
    "DependencyComponent",
    "NormalizedFinding",
    "ScannerExecutionResult",
    "SUPPORTED_BLACKBOX_SCANNERS",
    "SUPPORTED_WHITEBOX_SCANNERS",
    "correlate_and_enrich_results",
    "run_blackbox_scanners",
    "run_whitebox_scanners",
    "select_blackbox_scanners",
    "select_whitebox_scanners",
]
