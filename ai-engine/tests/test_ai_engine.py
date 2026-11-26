import pytest
from sentinelx_ai.baseline import SeverityBand, classify_cvss_band


def test_cvss_severity_band_mapping() -> None:
    assert classify_cvss_band(9.8) == SeverityBand.CRITICAL
    assert classify_cvss_band(7.5) == SeverityBand.HIGH
    assert classify_cvss_band(5.0) == SeverityBand.MEDIUM
    assert classify_cvss_band(2.1) == SeverityBand.LOW
    assert classify_cvss_band(0.0) == SeverityBand.INFO


def test_cvss_rejects_out_of_range_scores() -> None:
    with pytest.raises(ValueError):
        classify_cvss_band(10.5)
    with pytest.raises(ValueError):
        classify_cvss_band(-0.1)

