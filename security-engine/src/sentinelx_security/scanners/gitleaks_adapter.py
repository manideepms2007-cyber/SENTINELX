"""Gitleaks secret & credential scanner adapter with strict redaction."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from sentinelx_security.scanners.container_sandbox import (
    build_host_preexec_limits,
    sandbox_policy_for_scan,
)
from sentinelx_security.scanners.models import (
    NormalizedFinding,
    ScannerExecutionResult,
    iter_repository_files,
    redact_secret,
    safe_subprocess_env,
)

BUILTIN_SECRET_VERSION = "2026.12.05-builtin-secrets-v2"

SECRET_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".yml",
    ".yaml",
    ".json",
    ".properties",
    ".env",
    ".toml",
    ".sh",
    ".ps1",
    ".tf",
}
SKIP_SECRET_FILENAMES = {".env.example", "package-lock.json", "uv.lock", "poetry.lock"}
PLACEHOLDER_MARKERS = ("change_me", "placeholder", "your_", "sentinelx-local-dev-only", "example")


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: str
    cvss: float
    pattern: re.Pattern[str]


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        "gitleaks.aws-access-token",
        "Exposed AWS Access Key ID",
        "CRITICAL",
        9.1,
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    ),
    SecretRule(
        "gitleaks.github-pat",
        "Exposed GitHub Personal Access Token",
        "CRITICAL",
        9.4,
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,})\b"),
    ),
    SecretRule(
        "gitleaks.stripe-live-key",
        "Exposed Stripe Live API Secret Key",
        "CRITICAL",
        9.0,
        re.compile(r"\b(sk_live_[0-9A-Za-z]{24,})\b"),
    ),
    SecretRule(
        "gitleaks.slack-token",
        "Exposed Slack API Token",
        "HIGH",
        7.8,
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
    ),
    SecretRule(
        "gitleaks.gcp-api-key",
        "Exposed Google Cloud API Key",
        "HIGH",
        7.5,
        re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
    ),
    SecretRule(
        "gitleaks.llm-provider-key",
        "Exposed OpenAI / Anthropic LLM API Key",
        "CRITICAL",
        9.1,
        re.compile(r"\b(sk-(?:proj|ant)-[0-9A-Za-z_\-]{20,})\b"),
    ),
    SecretRule(
        "gitleaks.db-connection-credentials",
        "Database URI With Embedded Credentials",
        "HIGH",
        7.9,
        re.compile(r"\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|redis|mysql)://[^\s:@'\"]+:([^\s@'\"]{6,})@"),
    ),
    SecretRule(
        "gitleaks.azure-storage-connection",
        "Exposed Azure Storage Connection Key",
        "CRITICAL",
        9.0,
        re.compile(r"DefaultEndpointsProtocol=https?;[^;\s]+;AccountKey=([A-Za-z0-9+/=]{20,})"),
    ),
    SecretRule(
        "gitleaks.huggingface-token",
        "Exposed Hugging Face Access Token",
        "HIGH",
        7.6,
        re.compile(r"\b(hf_[A-Za-z0-9]{24,})\b"),
    ),
    SecretRule(
        "gitleaks.sendgrid-api-key",
        "Exposed SendGrid API Key",
        "CRITICAL",
        8.6,
        re.compile(r"\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b"),
    ),
    SecretRule(
        "gitleaks.hardcoded-bearer-jwt",
        "Hardcoded Bearer JWT Credential in Source",
        "HIGH",
        7.5,
        re.compile(r"\bBearer\s+(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
    ),
    SecretRule(
        "gitleaks.private-key-header",
        "Committed Private Cryptographic Key Material",
        "CRITICAL",
        9.3,
        re.compile(r"(-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----)"),
    ),
)


def _is_placeholder(line: str) -> bool:
    lowered = line.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _run_cli(gitleaks_bin: str, repo_dir: Path, start: float) -> ScannerExecutionResult | None:
    cmd = [
        gitleaks_bin,
        "detect",
        "--source",
        str(repo_dir),
        "--no-git",
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--exit-code",
        "0",
    ]
    try:
        proc = subprocess.run(
            cmd,
            env=safe_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            preexec_fn=build_host_preexec_limits(sandbox_policy_for_scan("WHITEBOX")),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    raw_items = json.loads(proc.stdout) if proc.stdout.strip() else []
    if not isinstance(raw_items, list):
        return None

    findings: list[NormalizedFinding] = []
    for item in raw_items:
        secret = str(item.get("Secret", ""))
        redacted = redact_secret(secret) if secret else "****"
        rel = str(item.get("File", "unknown")).replace("\\", "/")
        label = str(item.get("Description", item.get("RuleID", "Credential")))
        findings.append(
            NormalizedFinding(
                scanner="GITLEAKS",
                scan_type="SAST",
                rule_id=str(item.get("RuleID", "gitleaks-secret")),
                title=f"Secret exposed: {label}"[:195],
                description=(
                    f"Hardcoded secret ({redacted}) detected in {rel}. "
                    "Never commit credentials to source control."
                ),
                severity="CRITICAL",
                cvss_score=9.1,
                cwe_id="CWE-798",
                owasp_category="A07:2021-Identification and Authentication Failures",
                file_path=rel,
                line_number=int(item.get("StartLine", 1)),
                code_snippet=f"REDACTED_SECRET={redacted}",
                remediation="Revoke exposed credential immediately and move to environment secret.",
            ).with_fingerprint()
        )
    elapsed_ms = int((time.perf_counter() - start) * 1000)
    return ScannerExecutionResult(
        scanner="GITLEAKS",
        scan_type="SAST",
        mode="CLI",
        exit_code=proc.returncode,
        duration_ms=elapsed_ms,
        files_scanned=0,
        findings=findings,
        raw_payload={"mode": "CLI", "results": [f.to_dict() for f in findings]},
        fallback_used=False,
    ).finalized()


def run_gitleaks_scan(
    repo_dir: Path,
    prefer_cli: bool = True,
    *,
    profile: str = "SAFE",
    max_files: int | None = None,
) -> ScannerExecutionResult:
    """Runs Gitleaks CLI if permitted by profile & installed, or built-in secret scanner."""
    start = time.perf_counter()
    normalized_profile = profile.strip().upper()
    cli_allowed = prefer_cli and normalized_profile != "PASSIVE"
    fallback_reason: str | None = None
    if normalized_profile == "PASSIVE":
        fallback_reason = "PASSIVE profile runs built-in local secret scanner offline"
    elif cli_allowed:
        gitleaks_bin = shutil.which("gitleaks")
        if gitleaks_bin:
            cli_res = _run_cli(gitleaks_bin, repo_dir, start)
            if cli_res is not None:
                return cli_res
            fallback_reason = "Gitleaks CLI execution failed; using built-in secret scanner"
        else:
            fallback_reason = "Gitleaks CLI not installed; using built-in secret scanner"
    else:
        fallback_reason = "prefer_cli=False; using built-in secret scanner"

    files_scanned = 0
    findings: list[NormalizedFinding] = []
    for file_path, rel_path in iter_repository_files(
        repo_dir,
        allowed_suffixes=SECRET_SUFFIXES,
        exact_names={".env"},
        max_files=max_files,
    ):
        if file_path.name in SKIP_SECRET_FILENAMES:
            continue
        files_scanned += 1
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        for line_no, line in enumerate(lines, start=1):
            if not line.strip() or _is_placeholder(line):
                continue
            for rule in SECRET_RULES:
                match = rule.pattern.search(line)
                if not match:
                    continue
                redacted = redact_secret(match.group(1))
                findings.append(
                    NormalizedFinding(
                        scanner="GITLEAKS",
                        scan_type="SAST",
                        rule_id=rule.rule_id,
                        title=rule.title,
                        description=(
                            f"Detected {rule.title.lower()} matching pattern ({redacted}) "
                            f"in `{rel_path}` line {line_no}."
                        ),
                        severity=rule.severity,
                        cvss_score=rule.cvss,
                        cwe_id="CWE-798",
                        owasp_category="A07:2021-Identification and Authentication Failures",
                        file_path=rel_path,
                        line_number=line_no,
                        code_snippet=f"REDACTED_MATCH={redacted}",
                        remediation="Rotate/revoke credential and load via secret manager / .env.",
                    ).with_fingerprint()
                )

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    return ScannerExecutionResult(
        scanner="GITLEAKS",
        scan_type="SAST",
        mode="BUILTIN_SECRET_SCANNER",
        exit_code=0,
        duration_ms=elapsed_ms,
        files_scanned=files_scanned,
        findings=findings,
        raw_payload={
            "mode": "BUILTIN_SECRET_SCANNER",
            "profile": normalized_profile,
            "files_scanned": files_scanned,
            "findings_count": len(findings),
            "results": [f.to_dict() for f in findings],
        },
        fallback_used=True,
        fallback_reason=fallback_reason,
        advisory_db_version=BUILTIN_SECRET_VERSION,
    ).finalized()
