"""Semgrep SAST and Configuration/IaC scanner adapter."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

from sentinelx_security.scanners.models import (
    NormalizedFinding,
    ScannerExecutionResult,
    iter_repository_files,
    sanitize_snippet,
)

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
    return findings


def _scan_text_rules(text: str, path: Path, rel_path: str) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    suffix = path.suffix.lower()
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue

        if suffix in {".js", ".jsx", ".ts", ".tsx"} and (
            "dangerouslySetInnerHTML" in line or ".innerHTML =" in line or ".innerHTML=" in line
        ):
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="javascript.browser.security.dom-xss-sink",
                    title="Potential DOM XSS sink (innerHTML / dangerouslySetInnerHTML)",
                    description="Rendering raw HTML strings risks Cross-Site Scripting (XSS).",
                    severity="MEDIUM",
                    cvss_score=6.1,
                    cwe_id="CWE-79",
                    owasp_category="A03:2021-Injection",
                    file_path=rel_path,
                    line_number=idx,
                    code_snippet=sanitize_snippet(line),
                    remediation="Use safe React JSX escaping or sanitize HTML with DOMPurify.",
                ).with_fingerprint()
            )
        elif suffix == ".java" and "Runtime.getRuntime().exec(" in line:
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="java.lang.security.audit.command-injection-runtime-exec",
                    title="Runtime.getRuntime().exec() command invocation",
                    description="Direct Runtime.exec calls require strict input allowlisting.",
                    severity="HIGH",
                    cvss_score=8.1,
                    cwe_id="CWE-78",
                    owasp_category="A03:2021-Injection",
                    file_path=rel_path,
                    line_number=idx,
                    code_snippet=sanitize_snippet(line),
                    remediation="Use ProcessBuilder with fixed args and strict validation.",
                ).with_fingerprint()
            )
        elif suffix in {".yml", ".yaml"} and re.search(
            r"^\s*privileged\s*:\s*true\b", line, re.IGNORECASE
        ):
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="yaml.kubernetes.security.privileged-container",
                    title="Container configured with privileged: true",
                    description="Privileged containers bypass kernel isolation and risk escape.",
                    severity="HIGH",
                    cvss_score=7.8,
                    cwe_id="CWE-250",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=rel_path,
                    line_number=idx,
                    code_snippet=sanitize_snippet(line),
                    remediation="Set securityContext.privileged: false and drop unnecessary caps.",
                    category="CONFIGURATION_TESTING",
                ).with_fingerprint()
            )
        elif suffix in {".yml", ".yaml"} and re.search(
            r"^\s*ddl-auto\s*:\s*(create|create-drop)\b", line, re.IGNORECASE
        ):
            findings.append(
                NormalizedFinding(
                    scanner="SEMGREP",
                    scan_type="SAST",
                    rule_id="java.spring.security.hibernate-ddl-auto-destructive",
                    title="Destructive Hibernate ddl-auto configuration",
                    description="ddl-auto create/create-drop drops persisted schema data on boot.",
                    severity="MEDIUM",
                    cvss_score=5.5,
                    cwe_id="CWE-200",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=rel_path,
                    line_number=idx,
                    code_snippet=sanitize_snippet(line),
                    remediation="Use ddl-auto: validate paired with Flyway/Liquibase migrations.",
                    category="CONFIGURATION_TESTING",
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


def _run_cli(semgrep_bin: str, repo_dir: Path, start: float) -> ScannerExecutionResult | None:
    cmd = [semgrep_bin, "--config", "auto", "--json", "--quiet", str(repo_dir)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode not in {0, 1} or not proc.stdout.strip():
        return None
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None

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
    return ScannerExecutionResult(
        scanner="SEMGREP",
        scan_type="SAST",
        mode="CLI",
        exit_code=proc.returncode,
        duration_ms=elapsed_ms,
        files_scanned=len(payload.get("paths", {}).get("scanned", [])),
        findings=findings,
        raw_payload={"mode": "CLI", "results": findings_to_dicts(findings)},
    ).finalized()


def findings_to_dicts(findings: list[NormalizedFinding]) -> list[dict[str, object]]:
    return [f.to_dict() for f in findings]


def run_semgrep_scan(repo_dir: Path, prefer_cli: bool = True) -> ScannerExecutionResult:
    """Runs Semgrep CLI if available or built-in Python AST + multi-lang SAST/Config rules."""
    start = time.perf_counter()
    if prefer_cli:
        semgrep_bin = shutil.which("semgrep")
        if semgrep_bin:
            cli_res = _run_cli(semgrep_bin, repo_dir, start)
            if cli_res is not None:
                return cli_res

    files_scanned = 0
    findings: list[NormalizedFinding] = []
    for file_path, rel_path in iter_repository_files(
        repo_dir, allowed_suffixes=SAST_SUFFIXES, exact_names=EXACT_CONFIG_NAMES
    ):
        files_scanned += 1
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if file_path.suffix.lower() == ".py":
            findings.extend(_scan_python_ast(text, rel_path))
        else:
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
            "files_scanned": files_scanned,
            "findings_count": len(findings),
            "results": findings_to_dicts(findings),
        },
    ).finalized()
