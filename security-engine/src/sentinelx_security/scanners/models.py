"""Shared scanner data models, repository traversal, and sanitization helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

_SAFE_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)


def safe_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Builds a minimal scrubbed environment excluding host DB/JWT/LLM secrets."""
    cleaned: dict[str, str] = {}
    for key in _SAFE_SUBPROCESS_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            cleaned[key] = val
    if extra:
        cleaned.update(extra)
    return cleaned

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "node_modules",
        "target",
        "dist",
        "build",
        ".next",
    }
)

MAX_SCAN_FILE_BYTES = 512 * 1024


@dataclass(frozen=True)
class NormalizedFinding:
    """Normalized SAST, SCA, Secret, or Configuration finding across adapters."""

    scanner: str
    scan_type: str
    rule_id: str
    title: str
    description: str
    severity: str
    cvss_score: float
    cwe_id: str | None
    owasp_category: str | None
    file_path: str | None
    line_number: int | None
    package_purl: str | None = None
    fixed_version: str | None = None
    code_snippet: str | None = None
    remediation: str | None = None
    endpoint_url: str | None = None
    http_method: str | None = None
    evidence: str | None = None
    category: str = "SECURITY_TESTING"
    fingerprint: str = ""
    reachability_status: str | None = None
    epss_score: float | None = None
    in_cisa_kev: bool | None = None
    aspm_risk_score: float | None = None
    aspm_priority_tier: str | None = None
    correlated_endpoints: list[str] = field(default_factory=list)
    intel_source: str | None = None

    def with_fingerprint(self) -> NormalizedFinding:
        if self.fingerprint:
            return self
        parts = [
            self.scanner,
            self.rule_id,
            self.file_path or "",
            str(self.line_number or 0),
            self.package_purl or "",
        ]
        if self.endpoint_url or self.http_method:
            parts.extend([self.http_method or "", self.endpoint_url or ""])
        seed = "|".join(parts)
        digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:40]
        return NormalizedFinding(
            scanner=self.scanner,
            scan_type=self.scan_type,
            rule_id=self.rule_id,
            title=self.title,
            description=self.description,
            severity=self.severity,
            cvss_score=self.cvss_score,
            cwe_id=self.cwe_id,
            owasp_category=self.owasp_category,
            file_path=self.file_path,
            line_number=self.line_number,
            package_purl=self.package_purl,
            fixed_version=self.fixed_version,
            code_snippet=self.code_snippet,
            remediation=self.remediation,
            endpoint_url=self.endpoint_url,
            http_method=self.http_method,
            evidence=self.evidence,
            category=self.category,
            fingerprint=f"{self.scanner.lower()}:{digest}",
            reachability_status=self.reachability_status,
            epss_score=self.epss_score,
            in_cisa_kev=self.in_cisa_kev,
            aspm_risk_score=self.aspm_risk_score,
            aspm_priority_tier=self.aspm_priority_tier,
            correlated_endpoints=list(self.correlated_endpoints),
            intel_source=self.intel_source,
        )

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class DependencyComponent:
    """Normalized software package component discovered by SCA manifest/lockfile parsing."""

    ecosystem: str
    name: str
    version: str
    purl: str
    file_path: str
    line_number: int | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ScannerExecutionResult:
    """Output produced by a single scanner execution inside a white-box assessment."""

    scanner: str
    scan_type: str
    mode: str
    exit_code: int
    duration_ms: int
    files_scanned: int
    findings: list[NormalizedFinding] = field(default_factory=list)
    dependencies: list[DependencyComponent] = field(default_factory=list)
    raw_payload: dict[str, object] = field(default_factory=dict)
    payload_sha256: str = ""
    error: str | None = None
    fallback_used: bool = False
    fallback_reason: str | None = None
    advisory_db_version: str | None = None
    advisory_db_updated_at: str | None = None

    def finalized(self) -> ScannerExecutionResult:
        seen: set[str] = set()
        unique_findings: list[NormalizedFinding] = []
        for finding in self.findings:
            fp = finding.fingerprint or finding.with_fingerprint().fingerprint
            if fp not in seen:
                seen.add(fp)
                unique_findings.append(finding)

        payload = dict(self.raw_payload)
        if isinstance(payload.get("results"), list) and len(unique_findings) != len(self.findings):
            payload["results"] = [f.to_dict() for f in unique_findings]
            if "findings_count" in payload:
                payload["findings_count"] = len(unique_findings)

        payload.setdefault("fallback_used", self.fallback_used)
        if self.fallback_reason:
            payload.setdefault("fallback_reason", self.fallback_reason)
        if self.advisory_db_version:
            payload.setdefault("advisory_db_version", self.advisory_db_version)
        if self.advisory_db_updated_at:
            payload.setdefault("advisory_db_updated_at", self.advisory_db_updated_at)

        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest = self.payload_sha256 or hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return ScannerExecutionResult(
            scanner=self.scanner,
            scan_type=self.scan_type,
            mode=self.mode,
            exit_code=self.exit_code,
            duration_ms=max(0, self.duration_ms),
            files_scanned=self.files_scanned,
            findings=unique_findings,
            dependencies=self.dependencies,
            raw_payload=payload,
            payload_sha256=digest,
            error=self.error,
            fallback_used=self.fallback_used,
            fallback_reason=self.fallback_reason,
            advisory_db_version=self.advisory_db_version,
            advisory_db_updated_at=self.advisory_db_updated_at,
        )


def redact_secret(value: str) -> str:
    """Masks sensitive secret values before storage or logging."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:4]}****{cleaned[-4:]}"


def sanitize_snippet(line: str, max_len: int = 180) -> str:
    """Trims code snippets cleanly without leaking trailing whitespace."""
    trimmed = line.strip()
    if len(trimmed) <= max_len:
        return trimmed
    return trimmed[:max_len] + "..."


_BEARER_PATTERN = re.compile(r"(Bearer\s+)([A-Za-z0-9._\-+/=]{8,})", re.IGNORECASE)
_API_KEY_PATTERN = re.compile(r"\b(sx_live_[A-Za-z0-9_\-]{6,})\b")
_QUERY_SECRET_PATTERN = re.compile(
    r"([?&](?:token|access_token|api_key|apikey|secret|password|auth)=)([^&\s'\"]+)",
    re.IGNORECASE,
)


_JSON_SECRET_PATTERN = re.compile(
    r'(["\']?(?:password|passwordHash|password_hash|secret|api_key|apikey|token|access_token)'
    r'["\']?\s*[:=]\s*["\'])([^"\']{4,})(["\'])',
    re.IGNORECASE,
)


def redact_url_credentials(url: str) -> str:
    """Masks sensitive query parameter values inside URLs before telemetry storage."""
    return _QUERY_SECRET_PATTERN.sub(lambda m: f"{m.group(1)}[REDACTED]", url)


def redact_sensitive_text(text: str, max_len: int = 360) -> str:
    """Masks bearer tokens, API keys, and query/JSON secrets in evidence before storage."""
    masked = _BEARER_PATTERN.sub(lambda m: f"{m.group(1)}{redact_secret(m.group(2))}", text)
    masked = _API_KEY_PATTERN.sub(lambda m: redact_secret(m.group(1)), masked)
    masked = _QUERY_SECRET_PATTERN.sub(lambda m: f"{m.group(1)}[REDACTED]", masked)
    masked = _JSON_SECRET_PATTERN.sub(
        lambda m: f"{m.group(1)}{redact_secret(m.group(2))}{m.group(3)}", masked
    )
    return sanitize_snippet(masked, max_len=max_len)


def iter_repository_files(
    repo_root: Path,
    *,
    allowed_suffixes: set[str] | None = None,
    exact_names: set[str] | None = None,
    max_files: int | None = None,
) -> Iterator[tuple[Path, str]]:
    """Safely iterates regular non-binary files inside repo_root without escaping via symlinks."""
    resolved_root = repo_root.resolve()
    yielded = 0
    for path in sorted(resolved_root.rglob("*")):
        if max_files is not None and yielded >= max_files:
            break
        if path.is_symlink():
            continue
        rel_parts = path.relative_to(resolved_root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if not path.is_file():
            continue
        if allowed_suffixes is not None or exact_names is not None:
            matched_suffix = (
                allowed_suffixes is not None and path.suffix.lower() in allowed_suffixes
            )
            matched_name = exact_names is not None and path.name in exact_names
            if not (matched_suffix or matched_name):
                continue
        try:
            if path.stat().st_size > MAX_SCAN_FILE_BYTES:
                continue
            raw_bytes = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes:
            continue
        yielded += 1
        yield path, path.relative_to(resolved_root).as_posix()
