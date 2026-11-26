"""Strict target allowlist validation enforcing authorized-only security assessments."""

from __future__ import annotations

import json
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


class AllowlistGuard:
    """Validates target URLs/hosts against an explicit set of authorized lab hosts."""

    DEFAULT_HOSTS = frozenset({"localhost", "127.0.0.1", "juice-shop", "sentinelx-backend"})

    def __init__(self, allowed_hosts: set[str] | frozenset[str] | None = None) -> None:
        hosts = allowed_hosts if allowed_hosts is not None else self.DEFAULT_HOSTS
        self._allowed_hosts = frozenset(host.strip().lower() for host in hosts if host.strip())

    @classmethod
    def from_json_file(cls, path: Path) -> AllowlistGuard:
        data = json.loads(path.read_text(encoding="utf-8"))
        hosts = set(data.get("allowed_hosts", []))
        return cls(hosts)

    def validate(self, target: str) -> ScopeValidationResult:
        parsed = urlparse(target.strip())
        if parsed.scheme not in {"http", "https"}:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=parsed.hostname,
                reason=f"Unsupported URL scheme '{parsed.scheme}'",
            )
        host = (parsed.hostname or "").lower()
        if not host or host not in self._allowed_hosts:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=host or None,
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

