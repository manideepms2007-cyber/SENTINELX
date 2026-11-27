"""Strict target allowlist validation enforcing authorized-only security assessments."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


class ScopeViolationError(PermissionError):
    """Raised when a target host or URL is not explicitly authorized."""


@dataclass(frozen=True)
class ScopeValidationResult:
    target: str
    authorized: bool
    host: str | None
    reason: str


BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "0.0.0.0",
        "::",
        "metadata.google.internal",
        "metadata.azure.internal",
    }
)


class AllowlistGuard:
    """Validates target URLs/hosts against an explicit set of authorized lab hosts."""

    DEFAULT_HOSTS = frozenset({"localhost", "127.0.0.1", "juice-shop", "sentinelx-backend"})

    def __init__(self, allowed_hosts: set[str] | frozenset[str] | None = None) -> None:
        hosts = allowed_hosts if allowed_hosts is not None else self.DEFAULT_HOSTS
        self._allowed_hosts = frozenset(
            host.strip().lower() for host in hosts if host and host.strip()
        )

    @classmethod
    def from_json_file(cls, path: Path) -> AllowlistGuard:
        data = json.loads(path.read_text(encoding="utf-8"))
        hosts = set(data.get("allowed_hosts", []))
        return cls(hosts)

    @classmethod
    def from_authorized_targets(cls, targets: Iterable[str]) -> AllowlistGuard:
        hosts: set[str] = set()
        for entry in targets:
            cleaned = (entry or "").strip()
            if not cleaned:
                continue
            if "://" in cleaned:
                parsed = urlparse(cleaned)
                if parsed.hostname:
                    hosts.add(parsed.hostname.lower())
            else:
                hosts.add(cleaned.lower())
        return cls(hosts)

    def validate(self, target: str) -> ScopeValidationResult:
        raw = target.strip()
        try:
            parsed = urlparse(raw)
            _ = parsed.port
        except ValueError as exc:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=None,
                reason=f"Malformed target URL or port: {exc}",
            )

        if parsed.scheme not in {"http", "https"}:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=parsed.hostname,
                reason=f"Unsupported URL scheme '{parsed.scheme}'",
            )
        if parsed.username is not None or parsed.password is not None:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=parsed.hostname,
                reason="Target URL must not contain embedded credentials",
            )

        host = (parsed.hostname or "").lower()
        if not host:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=None,
                reason="Missing target hostname",
            )
        if host in BLOCKED_METADATA_HOSTS or host.startswith("169.254."):
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=host,
                reason=f"Blocked cloud metadata or unspecified target host '{host}'",
            )
        if host not in self._allowed_hosts:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=host,
                reason=f"Target host '{host}' is not on the authorized allowlist",
            )
        return ScopeValidationResult(
            target=target,
            authorized=True,
            host=host,
            reason="Authorized local or explicitly allowlisted target",
        )

    def assert_authorized(self, target: str) -> ScopeValidationResult:
        result = self.validate(target)
        if not result.authorized:
            raise ScopeViolationError(result.reason)
        return result
