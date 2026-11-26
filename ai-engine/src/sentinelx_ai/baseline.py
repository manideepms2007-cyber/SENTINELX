"""Deterministic rule-based risk baseline used for benchmarking ML models in Phase 8."""

from __future__ import annotations

from enum import StrEnum


class SeverityBand(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


def classify_cvss_band(cvss_score: float) -> SeverityBand:
    """Maps a validated CVSS v3/v4 numeric score (0.0-10.0) into a severity band."""
    if not 0.0 <= cvss_score <= 10.0:
        raise ValueError(f"CVSS score must be between 0.0 and 10.0, got {cvss_score}")
    if cvss_score >= 9.0:
        return SeverityBand.CRITICAL
    if cvss_score >= 7.0:
        return SeverityBand.HIGH
    if cvss_score >= 4.0:
        return SeverityBand.MEDIUM
    if cvss_score > 0.0:
        return SeverityBand.LOW
    return SeverityBand.INFO

