from pathlib import Path

from sentinelx_forensics.hasher import (
    compute_sha256_bytes,
    compute_sha256_file,
    verify_sha256_file,
)


def test_sha256_file_verification_detects_tampering_without_mutating_source(tmp_path: Path) -> None:
    evidence = tmp_path / "scan-artifact.json"
    content = b'{"finding":"baseline","verified":true}\n'
    evidence.write_bytes(content)

    expected = compute_sha256_bytes(content)
    assert compute_sha256_file(evidence) == expected
    assert verify_sha256_file(evidence, expected) is True

    evidence.write_bytes(b'{"finding":"tampered"}\n')
    assert verify_sha256_file(evidence, expected) is False

