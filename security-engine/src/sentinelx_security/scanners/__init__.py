"""Phase 5 white-box and Phase 6 black-box security scanner adapters."""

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
    "run_blackbox_scanners",
    "run_whitebox_scanners",
    "select_blackbox_scanners",
    "select_whitebox_scanners",
]
