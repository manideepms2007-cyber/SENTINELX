"""Semgrep SAST and Configuration/IaC scanner adapter."""

from __future__ import annotations

import ast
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
    safe_subprocess_env,
    sanitize_snippet,
)

BUILTIN_SAST_VERSION = "2026.12.05-builtin-ast-v2"

SAST_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".yml", ".yaml", ".tf"}
EXACT_CONFIG_NAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml"}


def _severity_cvss(sev: str) -> tuple[str, float]:
    norm = sev.upper()
    if norm in {"ERROR", "CRITICAL"}:
        return ("CRITICAL", 9.0) if norm == "CRITICAL" else ("HIGH", 7.8)
    if norm == "HIGH":
        return "HIGH", 7.8
    if norm in {"WARNING", "MEDIUM"}:
        return "MEDIUM", 5.5
    if norm == "LOW":
        return "LOW", 3.5
    return "INFO", 2.0


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _scan_python_ast(source: str, rel_path: str) -> list[NormalizedFinding]:
    lines = source.splitlines()
    findings: list[NormalizedFinding] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    def snippet_at(lineno: int) -> str:
        idx = max(0, lineno - 1)
        return sanitize_snippet(lines[idx]) if idx < len(lines) else ""

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        lineno = getattr(node, "lineno", 1)

        if name in {"eval", "exec"}:
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="python.lang.security.audit.eval-exec-detected",
                    title=f"Dangerous dynamic code execution via {name}()",
                    description=(
                        f"Call to `{name}()` executes arbitrary Python strings and enables RCE "
                        "if untrusted input reaches this sink."
                    ),
                    severity="HIGH",
                    cvss_score=8.1,
                    cwe_id="CWE-95",
                    owasp_category="A03:2021-Injection",
                    file_path=rel_path,
                    line_number=lineno,
                    code_snippet=snippet_at(lineno),
                    remediation="Replace dynamic evaluation with ast.literal_eval() or mapping.",
                ).with_fingerprint()
            )
        elif name in {"pickle.loads", "pickle.load"}:
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="python.lang.security.deserialization.pickle",
                    title="Unsafe pickle deserialization",
                    description=(
                        "Deserializing untrusted streams with pickle allows code execution."
                    ),
                    severity="HIGH",
                    cvss_score=8.1,
                    cwe_id="CWE-502",
                    owasp_category="A08:2021-Software and Data Integrity Failures",
                    file_path=rel_path,
                    line_number=lineno,
                    code_snippet=snippet_at(lineno),
                    remediation="Use JSON or schema-validated serialization instead of pickle.",
                ).with_fingerprint()
            )
        elif name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in _call_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append(
                    NormalizedFinding(
                        scanner="SEMGREP",
                        scan_type="SAST",
                        rule_id="python.lang.security.audit.unsafe-yaml-load",
                        title="Unsafe yaml.load() without SafeLoader",
                        description=(
                            "yaml.load() without SafeLoader can instantiate arbitrary objects."
                        ),
                        severity="HIGH",
                        cvss_score=7.5,
                        cwe_id="CWE-502",
                        owasp_category="A08:2021-Software and Data Integrity Failures",
                        file_path=rel_path,
                        line_number=lineno,
                        code_snippet=snippet_at(lineno),
                        remediation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                    ).with_fingerprint()
                )
        elif name == "os.system" or name.startswith("subprocess."):
            shell_true = name == "os.system" or any(
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            )
            if shell_true:
                findings.append(
                    NormalizedFinding(
                        scanner="SEMGREP",
                        scan_type="SAST",
                        rule_id="python.lang.security.audit.subprocess-shell-true",
                        title="OS command invocation with shell=True",
                        description=(
                            "Invoking subcommands with a shell interpreter risks OS injection."
                        ),
                        severity="HIGH",
                        cvss_score=8.0,
                        cwe_id="CWE-78",
                        owasp_category="A03:2021-Injection",
                        file_path=rel_path,
                        line_number=lineno,
                        code_snippet=snippet_at(lineno),
                        remediation="Pass an argument list with shell=False.",
                    ).with_fingerprint()
                )
        elif name.endswith(".execute") and node.args:
            first_arg = node.args[0]
            dynamic_sql = isinstance(first_arg, ast.JoinedStr) or (
                isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, ast.Add | ast.Mod)
            )
            if dynamic_sql:
                findings.append(
                    NormalizedFinding(
                        scanner="SEMGREP",
                        scan_type="SAST",
                        rule_id="python.lang.security.audit.formatted-sql-query",
                        title="Potentially injectable dynamic SQL query string",
                        description=(
                            "SQL query appears constructed via string concatenation/f-string."
                        ),
                        severity="CRITICAL",
                        cvss_score=9.1,
                        cwe_id="CWE-89",
                        owasp_category="A03:2021-Injection",
                        file_path=rel_path,
                        line_number=lineno,
                        code_snippet=snippet_at(lineno),
                        remediation="Use parameterized bound queries (%s or ?) safely.",
                    ).with_fingerprint()
                )
        elif name in {"hashlib.md5", "hashlib.sha1"}:
            used_nonsec = any(
                kw.arg == "usedforsecurity"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is False
                for kw in node.keywords
            )
            if not used_nonsec:
                findings.append(
                    NormalizedFinding(
                        scanner="SEMGREP",
                        scan_type="SAST",
                        rule_id="python.lang.security.audit.weak-hash-algorithm",
                        title=f"Weak cryptographic hash function ({name})",
                        description="MD5/SHA-1 are collision-vulnerable for security guarantees.",
                        severity="MEDIUM",
                        cvss_score=5.3,
                        cwe_id="CWE-328",
                        owasp_category="A02:2021-Cryptographic Failures",
                        file_path=rel_path,
                        line_number=lineno,
                        code_snippet=snippet_at(lineno),
                        remediation="Use SHA-256/SHA-3 or Argon2/bcrypt for password storage.",
                    ).with_fingerprint()
                )
        elif name.startswith(("requests.", "httpx.")) and any(
            kw.arg == "verify"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is False
            for kw in node.keywords
        ):
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="python.requests.security.disabled-cert-validation",
                    title="TLS certificate verification disabled (verify=False)",
                    description=(
                        "Disabling certificate validation enables MITM interception on TLS links."
                    ),
                    severity="HIGH",
                    cvss_score=7.4,
                    cwe_id="CWE-295",
                    owasp_category="A02:2021-Cryptographic Failures",
                    file_path=rel_path,
                    line_number=lineno,
                    code_snippet=snippet_at(lineno),
                    remediation="Remove verify=False and validate CA certificates explicitly.",
                    category="CONFIGURATION_TESTING",
                ).with_fingerprint()
            )
        elif name == "jwt.decode" and any(
            kw.arg == "options" for kw in node.keywords
        ) and "verify_signature" in snippet_at(lineno) and "False" in snippet_at(lineno):
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="python.jwt.security.unverified-signature-decode",
                    title="JWT decoded with verify_signature=False",
                    description="Decoding JWT claims without signature verification risks forgery.",
                    severity="CRITICAL",
                    cvss_score=9.1,
                    cwe_id="CWE-347",
                    owasp_category="A07:2021-Identification and Authentication Failures",
                    file_path=rel_path,
                    line_number=lineno,
                    code_snippet=snippet_at(lineno),
                    remediation="Require signature and algorithm verification in jwt.decode().",
                ).with_fingerprint()
            )
    return findings


@dataclass(frozen=True)
class _TextPatternRule:
    suffixes: frozenset[str]
    pattern: re.Pattern[str]
    rule_id: str
    title: str
    description: str
    severity: str
    cvss: float
    cwe_id: str
    owasp_category: str
    remediation: str
    category: str = "SECURITY_TESTING"


_TEXT_PATTERN_RULES: tuple[_TextPatternRule, ...] = (
    _TextPatternRule(
        frozenset({".js", ".jsx", ".ts", ".tsx"}),
        re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*="),
        "javascript.browser.security.dom-xss-sink",
        "Potential DOM XSS sink (innerHTML / dangerouslySetInnerHTML)",
        "Rendering raw HTML strings risks Cross-Site Scripting (XSS).",
        "MEDIUM",
        6.1,
        "CWE-79",
        "A03:2021-Injection",
        "Use safe React JSX escaping or sanitize HTML with DOMPurify.",
    ),
    _TextPatternRule(
        frozenset({".java"}),
        re.compile(r"Runtime\.getRuntime\(\)\.exec\("),
        "java.lang.security.audit.command-injection-runtime-exec",
        "Runtime.getRuntime().exec() command invocation",
        "Direct Runtime.exec calls require strict input allowlisting.",
        "HIGH",
        8.1,
        "CWE-78",
        "A03:2021-Injection",
        "Use ProcessBuilder with fixed args and strict validation.",
    ),
    _TextPatternRule(
        frozenset({".java"}),
        re.compile(
            r"\.(?:executeQuery|executeUpdate|execute)\s*\([^)]*[\"']\s*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;]*\+",
            re.IGNORECASE,
        ),
        "java.lang.security.audit.sqli-formatted-statement",
        "Potentially injectable Java SQL string concatenation",
        "Dynamic SQL concatenation passed to Statement execution risks SQL Injection.",
        "CRITICAL",
        8.9,
        "CWE-89",
        "A03:2021-Injection",
        "Use PreparedStatement with bound positional or named parameters.",
    ),
    _TextPatternRule(
        frozenset({".java"}),
        re.compile(r"\bnew\s+ObjectInputStream\s*\("),
        "java.lang.security.deserialization.objectinputstream",
        "Unsafe Java ObjectInputStream deserialization",
        "Deserializing untrusted streams with ObjectInputStream enables gadget RCE.",
        "HIGH",
        8.1,
        "CWE-502",
        "A08:2021-Software and Data Integrity Failures",
        "Replace binary Java serialization with JSON/schema-validated DTOs or ObjectInputFilter.",
    ),
    _TextPatternRule(
        frozenset({".yml", ".yaml"}),
        re.compile(r"^\s*privileged\s*:\s*true\b", re.IGNORECASE),
        "yaml.kubernetes.security.privileged-container",
        "Container configured with privileged: true",
        "Privileged containers bypass kernel isolation and risk escape.",
        "HIGH",
        7.8,
        "CWE-250",
        "A05:2021-Security Misconfiguration",
        "Set securityContext.privileged: false and drop unnecessary caps.",
        "CONFIGURATION_TESTING",
    ),
    _TextPatternRule(
        frozenset({".yml", ".yaml"}),
        re.compile(r"^\s*ddl-auto\s*:\s*(create|create-drop)\b", re.IGNORECASE),
        "java.spring.security.hibernate-ddl-auto-destructive",
        "Destructive Hibernate ddl-auto configuration",
        "ddl-auto create/create-drop drops persisted schema data on boot.",
        "MEDIUM",
        5.5,
        "CWE-200",
        "A05:2021-Security Misconfiguration",
        "Use ddl-auto: validate paired with Flyway/Liquibase migrations.",
        "CONFIGURATION_TESTING",
    ),
    _TextPatternRule(
        frozenset({".yml", ".yaml"}),
        re.compile(r"^\s*network_mode\s*:\s*['\"]?host\b", re.IGNORECASE),
        "yaml.docker.security.host-network-mode",
        "Container configured with host network_mode",
        "Host network namespace bypasses bridge isolation and exposes host sockets.",
        "HIGH",
        7.4,
        "CWE-284",
        "A05:2021-Security Misconfiguration",
        "Use isolated bridge networks and publish only required ports.",
        "CONFIGURATION_TESTING",
    ),
    _TextPatternRule(
        frozenset({".js", ".jsx", ".ts", ".tsx"}),
        re.compile(r"\b(?:exec|execSync)\s*\("),
        "javascript.lang.security.child-process-exec",
        "Node.js child_process exec() shell invocation",
        "exec()/execSync() spawns a shell and risks command injection.",
        "HIGH",
        8.1,
        "CWE-78",
        "A03:2021-Injection",
        "Use execFile/spawn with an array of fixed arguments.",
    ),
    _TextPatternRule(
        frozenset({".js", ".jsx", ".ts", ".tsx"}),
        re.compile(r"\brejectUnauthorized\s*:\s*false\b"),
        "javascript.node.security.tls-reject-unauthorized-false",
        "Node.js TLS certificate verification disabled (rejectUnauthorized: false)",
        "Disabling Node.js TLS validation permits MITM interception of outbound traffic.",
        "HIGH",
        7.4,
        "CWE-295",
        "A02:2021-Cryptographic Failures",
        "Remove rejectUnauthorized: false and validate trusted CA certificates.",
        "CONFIGURATION_TESTING",
    ),
    _TextPatternRule(
        frozenset({".js", ".jsx", ".ts", ".tsx"}),
        re.compile(r"\bnew\s+Function\s*\("),
        "javascript.lang.security.audit.new-function-eval",
        "Dynamic JavaScript code compilation via new Function()",
        "Constructing functions from strings behaves like eval() and enables code injection.",
        "HIGH",
        8.1,
        "CWE-95",
        "A03:2021-Injection",
        "Replace dynamic Function constructors with explicit typed handlers.",
    ),
    _TextPatternRule(
        frozenset({".tf"}),
        re.compile(r"0\.0\.0\.0/0"),
        "terraform.aws.security.open-cidr-ingress",
        "Terraform security rule exposes 0.0.0.0/0 open CIDR",
        "Unrestricted IPv4 CIDR 0.0.0.0/0 permits global internet ingress.",
        "MEDIUM",
        5.3,
        "CWE-284",
        "A05:2021-Security Misconfiguration",
        "Scope CIDR blocks strictly to private VPCs or trusted gateways.",
        "CONFIGURATION_TESTING",
    ),
)


def _scan_text_rules(text: str, path: Path, rel_path: str) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    suffix = path.suffix.lower()
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue

        for rule in _TEXT_PATTERN_RULES:
            if suffix not in rule.suffixes or not rule.pattern.search(line):
                continue
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id=rule.rule_id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    cvss_score=rule.cvss,
                    cwe_id=rule.cwe_id,
                    owasp_category=rule.owasp_category,
                    file_path=rel_path,
                    line_number=idx,
                    code_snippet=sanitize_snippet(line),
                    remediation=rule.remediation,
                    category=rule.category,
                ).with_fingerprint()
            )

    if path.name == "Dockerfile":
        has_user = any(re.match(r"^\s*USER\s+(?!root\b)\S+", ln, re.I) for ln in lines)
        if lines and not has_user:
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="dockerfile.security.missing-user-instruction",
                    title="Dockerfile does not specify a non-root USER",
                    description="Containers defaulting to root increase blast radius cleanly.",
                    severity="MEDIUM",
                    cvss_score=5.5,
                    cwe_id="CWE-250",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=rel_path,
                    line_number=1,
                    code_snippet=sanitize_snippet(lines[0]),
                    remediation="Create an unprivileged user and add `USER <nonroot>` before CMD.",
                    category="CONFIGURATION_TESTING",
                ).with_fingerprint()
            )
    return findings


def _run_cli(
    semgrep_bin: str,
    repo_dir: Path,
    start: float,
    *,
    timeout_s: int = 90,
) -> tuple[ScannerExecutionResult | None, str | None]:
    cmd = [semgrep_bin, "--config", "auto", "--json", "--quiet", str(repo_dir)]
    try:
        proc = subprocess.run(
            cmd,
            env=safe_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
            preexec_fn=build_host_preexec_limits(sandbox_policy_for_scan("WHITEBOX")),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"Semgrep CLI execution failed ({type(exc).__name__})"
    if proc.returncode not in {0, 1} or not proc.stdout.strip():
        return None, f"Semgrep CLI exited with code {proc.returncode}"
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None, "Semgrep CLI produced malformed JSON output"

    findings: list[NormalizedFinding] = []
    for item in payload.get("results", []):
        extra = item.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        sev, cvss = _severity_cvss(str(extra.get("severity", "MEDIUM")))
        raw_cwe = meta.get("cwe")
        cwe_val = str(raw_cwe[0]) if isinstance(raw_cwe, list) and raw_cwe else (
            str(raw_cwe) if raw_cwe else None
        )
        raw_owasp = meta.get("owasp")
        owasp_val = str(raw_owasp[0]) if isinstance(raw_owasp, list) and raw_owasp else (
            str(raw_owasp) if raw_owasp else "A05:2021-Security Misconfiguration"
        )
        rel = Path(str(item.get("path", "")))
        try:
            rel_str = rel.resolve().relative_to(repo_dir.resolve()).as_posix()
        except ValueError:
            rel_str = rel.as_posix()
        findings.append(
            NormalizedFinding(
                scanner="SEMGREP",
                scan_type="SAST",
                rule_id=str(item.get("check_id", "semgrep-rule")),
                title=str(extra.get("message", "Semgrep static analysis finding"))[:195],
                description=str(extra.get("message", "Semgrep SAST rule triggered")),
                severity=sev,
                cvss_score=cvss,
                cwe_id=cwe_val,
                owasp_category=owasp_val,
                file_path=rel_str,
                line_number=int((item.get("start", {}) or {}).get("line", 1)),
                code_snippet=sanitize_snippet(str(extra.get("lines", ""))),
                remediation=str(meta.get("fix", "Review rule advisory and apply safe pattern.")),
            ).with_fingerprint()
        )
    elapsed_ms = int((time.perf_counter() - start) * 1000)
    return (
        ScannerExecutionResult(
            scanner="SEMGREP",
            scan_type="SAST",
            mode="CLI",
            exit_code=proc.returncode,
            duration_ms=elapsed_ms,
            files_scanned=len(payload.get("paths", {}).get("scanned", [])),
            findings=findings,
            raw_payload={"mode": "CLI", "results": findings_to_dicts(findings)},
            fallback_used=False,
        ).finalized(),
        None,
    )


def findings_to_dicts(findings: list[NormalizedFinding]) -> list[dict[str, object]]:
    return [f.to_dict() for f in findings]


def run_semgrep_scan(
    repo_dir: Path,
    prefer_cli: bool = True,
    *,
    profile: str = "SAFE",
    max_files: int | None = None,
    timeout_s: int = 90,
) -> ScannerExecutionResult:
    """Runs Semgrep CLI if allowed by profile & installed, or built-in AST/SAST rules."""
    start = time.perf_counter()
    normalized_profile = profile.strip().upper()
    cli_allowed = prefer_cli and normalized_profile != "PASSIVE"
    fallback_reason: str | None = None
    if normalized_profile == "PASSIVE":
        fallback_reason = "PASSIVE profile runs offline AST/config rules without remote CLI sync"
    elif cli_allowed:
        semgrep_bin = shutil.which("semgrep")
        if semgrep_bin:
            cli_res, cli_err = _run_cli(semgrep_bin, repo_dir, start, timeout_s=timeout_s)
            if cli_res is not None:
                return cli_res
            fallback_reason = cli_err
        else:
            fallback_reason = "Semgrep CLI not installed; using built-in AST/SAST rules"
    else:
        fallback_reason = "prefer_cli=False; using built-in AST/SAST rules"

    files_scanned = 0
    findings: list[NormalizedFinding] = []
    for file_path, rel_path in iter_repository_files(
        repo_dir,
        allowed_suffixes=SAST_SUFFIXES,
        exact_names=EXACT_CONFIG_NAMES,
        max_files=max_files,
    ):
        files_scanned += 1
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if file_path.suffix.lower() == ".py":
            findings.extend(_scan_python_ast(text, rel_path))
        elif normalized_profile != "PASSIVE":
            findings.extend(_scan_text_rules(text, file_path, rel_path))

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    return ScannerExecutionResult(
        scanner="SEMGREP",
        scan_type="SAST",
        mode="BUILTIN_AST_SAST",
        exit_code=0,
        duration_ms=elapsed_ms,
        files_scanned=files_scanned,
        findings=findings,
        raw_payload={
            "mode": "BUILTIN_AST_SAST",
            "profile": normalized_profile,
            "max_files": max_files,
            "files_scanned": files_scanned,
            "findings_count": len(findings),
            "results": findings_to_dicts(findings),
        },
        fallback_used=True,
        fallback_reason=fallback_reason,
        advisory_db_version=BUILTIN_SAST_VERSION,
    ).finalized()
