"""Strict target allowlist validation enforcing authorized-only security assessments."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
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
        "metadata.tencentyun.com",
    }
)

_HEX_OR_INT_HOST = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)
_DEFAULT_SCHEME_PORTS = {"http": 80, "https": 443}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV6_ULA_NET = ipaddress.ip_network("fc00::/7")
_EXPLICIT_LOCAL_HOSTS = frozenset(
    {"localhost", "127.0.0.1", "::1", "juice-shop", "sentinelx-backend"}
)


def _effective_port(scheme: str, explicit_port: int | None) -> int | None:
    if explicit_port is not None:
        return explicit_port
    return _DEFAULT_SCHEME_PORTS.get(scheme.lower())


def _is_unsafe_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool = True,
) -> bool:
    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        candidates.append(ip_obj.ipv4_mapped)
    for addr in candidates:
        if addr.is_unspecified or addr.is_link_local or addr.is_multicast:
            return True
        if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
            return True
        if isinstance(addr, ipaddress.IPv6Address) and addr in _IPV6_ULA_NET:
            return True
        if not allow_loopback and (addr.is_loopback or addr.is_private):
            return True
    return False


def _is_blocked_ip_literal(host: str) -> str | None:
    stripped = host.strip().lower().strip("[]")
    if stripped in BLOCKED_METADATA_HOSTS or stripped.startswith("169.254."):
        return f"Blocked cloud metadata or unspecified target host '{host}'"
    if _HEX_OR_INT_HOST.match(stripped):
        return f"Blocked obfuscated numeric host '{host}'"
    try:
        ip_obj = ipaddress.ip_address(stripped)
    except ValueError:
        return None
    if _is_unsafe_ip(ip_obj, allow_loopback=True):
        return f"Blocked non-routable/metadata/CGNAT IP address '{host}'"
    return None


def _is_dns_rebind_risk(host: str) -> str | None:
    """Blocks domains whose DNS resolves to loopback, private, CGNAT, or metadata IPs."""
    stripped = host.strip().lower().strip("[]")
    if not stripped or stripped in _EXPLICIT_LOCAL_HOSTS or stripped.endswith(".local"):
        return None
    try:
        ipaddress.ip_address(stripped)
        return None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(stripped, None, type=socket.SOCK_STREAM)
    except OSError:
        return None
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            resolved = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if _is_unsafe_ip(resolved, allow_loopback=False):
            return f"Blocked DNS resolution to internal/metadata IP '{raw_ip}' for host '{host}'"
    return None


class AllowlistGuard:
    """Validates target URLs/origins against an explicit set of authorized targets."""

    DEFAULT_HOSTS = frozenset({"localhost", "127.0.0.1", "juice-shop", "sentinelx-backend"})

    def __init__(
        self,
        allowed_hosts: set[str] | frozenset[str] | None = None,
        allowed_origins: set[tuple[str, str, int | None]]
        | frozenset[tuple[str, str, int | None]]
        | None = None,
    ) -> None:
        if allowed_hosts is None and allowed_origins is None:
            hosts = self.DEFAULT_HOSTS
            origins: set[tuple[str, str, int | None]] = set()
        else:
            hosts = allowed_hosts or frozenset()
            origins = set(allowed_origins or ())
        self._allowed_hosts = frozenset(
            host.strip().lower() for host in hosts if host and host.strip()
        )
        self._allowed_origins = frozenset(origins)

    @classmethod
    def from_json_file(cls, path: Path) -> AllowlistGuard:
        data = json.loads(path.read_text(encoding="utf-8"))
        hosts = set(data.get("allowed_hosts", []))
        return cls(allowed_hosts=hosts)

    @classmethod
    def from_authorized_targets(cls, targets: Iterable[str]) -> AllowlistGuard:
        hosts: set[str] = set()
        origins: set[tuple[str, str, int | None]] = set()
        for entry in targets:
            cleaned = (entry or "").strip()
            if not cleaned:
                continue
            if "://" in cleaned:
                try:
                    parsed = urlparse(cleaned)
                    scheme = parsed.scheme.lower()
                    host = (parsed.hostname or "").lower()
                    port = _effective_port(scheme, parsed.port)
                except ValueError:
                    continue
                if scheme in _DEFAULT_SCHEME_PORTS and host:
                    origins.add((scheme, host, port))
            else:
                hosts.add(cleaned.lower())
        return cls(allowed_hosts=hosts, allowed_origins=origins)

    def validate(self, target: str) -> ScopeValidationResult:
        raw = target.strip()
        try:
            parsed = urlparse(raw)
            explicit_port = parsed.port
        except ValueError as exc:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=None,
                reason=f"Malformed target URL or port: {exc}",
            )

        scheme = (parsed.scheme or "").lower()
        if scheme not in _DEFAULT_SCHEME_PORTS:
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

        blocked_reason = _is_blocked_ip_literal(host)
        if blocked_reason is not None:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=host,
                reason=blocked_reason,
            )

        rebind_reason = _is_dns_rebind_risk(host)
        if rebind_reason is not None:
            return ScopeValidationResult(
                target=target,
                authorized=False,
                host=host,
                reason=rebind_reason,
            )

        origin_key = (scheme, host, _effective_port(scheme, explicit_port))
        if origin_key in self._allowed_origins or host in self._allowed_hosts:
            return ScopeValidationResult(
                target=target,
                authorized=True,
                host=host,
                reason="Authorized local or explicitly allowlisted target",
            )

        return ScopeValidationResult(
            target=target,
            authorized=False,
            host=host,
            reason=f"Target '{scheme}://{host}:{origin_key[2]}' is not on the authorized allowlist",
        )

    def assert_authorized(self, target: str) -> ScopeValidationResult:
        result = self.validate(target)
        if not result.authorized:
            raise ScopeViolationError(result.reason)
        return result
