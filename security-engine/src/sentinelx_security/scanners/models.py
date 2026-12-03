"""Shared Phase 5 scanner data models, repository traversal, and sanitization helpers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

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
    category: str = "SECURITY_TESTING"
    fingerprint: str = ""

    def with_fingerprint(self) -> NormalizedFinding:
        if self.fingerprint:
            return self
        seed = "|".join(
            [
                self.scanner,
                self.rule_id,
                self.file_path or "",
                str(self.line_number or 0),
                self.package_purl or "",
            ]
        )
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
            category=self.category,
            fingerprint=f"{self.scanner.lower()}:{digest}",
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


def iter_repository_files(
    repo_root: Path,
    *,
    allowed_suffixes: set[str] | None = None,
    exact_names: set[str] | None = None,
) -> Iterator[tuple[Path, str]]:
    """Safely iterates regular non-binary files inside repo_root without escaping via symlinks."""
    resolved_root = repo_root.resolve()
    for path in sorted(resolved_root.rglob("*")):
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
        yield path, path.relative_to(resolved_root).as_posix()
