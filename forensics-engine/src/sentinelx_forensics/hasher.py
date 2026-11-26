"""Read-only SHA-256 cryptographic hashing utilities for forensic evidence integrity."""

from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK_SIZE_BYTES = 65536


def compute_sha256_bytes(payload: bytes) -> str:
    """Computes lowercase hex SHA-256 digest of an in-memory payload."""
    return hashlib.sha256(payload).hexdigest()


def compute_sha256_file(path: Path) -> str:
    """Streams a file in read-only mode without modifying original evidence."""
    if not path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256_file(path: Path, expected_sha256: str) -> bool:
    """Compares current file SHA-256 digest against the recorded chain-of-custody hash."""
    actual = compute_sha256_file(path)
    return actual.lower() == expected_sha256.strip().lower()

