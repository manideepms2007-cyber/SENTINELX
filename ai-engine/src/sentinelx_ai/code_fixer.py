"""Targeted AI Code Remediation Engine fixing vulnerabilities cleanly at the exact error line."""

from __future__ import annotations

import ast
import difflib
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class ChangedLineDetail:
    line_number: int
    original_line: str
    fixed_line: str
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "line_number": self.line_number,
            "original_line": self.original_line,
            "fixed_line": self.fixed_line,
            "reason": self.reason,
        }


def detect_language(code: str, file_path: str | None = None, hint: str | None = None) -> str:
    if hint and hint.strip().lower() not in {"auto", ""}:
        return hint.strip().lower()
    if file_path:
        lower_path = file_path.lower()
        if lower_path.endswith(".py"):
            return "python"
        if lower_path.endswith((".ts", ".tsx")):
            return "typescript"
        if lower_path.endswith((".js", ".jsx")):
            return "javascript"
        if lower_path.endswith(".java"):
            return "java"
        if lower_path.endswith("dockerfile"):
            return "dockerfile"
        if lower_path.endswith((".yml", ".yaml")):
            return "yaml"
        if lower_path.endswith(".tf"):
            return "terraform"
        if lower_path.endswith((".html", ".htm")):
            return "html"

    lower = code.lower()
    if "def " in lower or "import " in lower and (":" in code or "verify=false" in lower):
        return "python"
    if "public class " in lower or "statement" in lower or "objectinputstream" in lower:
        return "java"
    if "dangerouslysetinnerhtml" in lower or "rejectunauthorized" in lower or "const " in lower:
        return "javascript"
    if "<html" in lower or "<form" in lower or "<img" in lower:
        return "html"
    if "from " in lower and "cmd " in lower:
        return "dockerfile"
    if "cidr_blocks" in lower:
        return "terraform"
    if "privileged:" in lower or "network_mode:" in lower or "ddl-auto:" in lower:
        return "yaml"
    return "python"


def _leading_indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _fix_python_sql_fstring(line: str) -> tuple[str, str] | None:
    if ".execute" not in line:
        return None
    stripped = line.strip()
    try:
        tree = ast.parse(stripped)
    except SyntaxError:
        return None
    if not tree.body or not isinstance(tree.body[0], ast.Expr):
        return None
    call = tree.body[0].value
    if not isinstance(call, ast.Call) or not call.args:
        return None
    arg0 = call.args[0]
    if not isinstance(arg0, ast.JoinedStr):
        return None

    sql_parts: list[str] = []
    params: list[str] = []
    for val in arg0.values:
        if isinstance(val, ast.Constant) and isinstance(val.value, str):
            sql_parts.append(val.value)
        elif isinstance(val, ast.FormattedValue):
            # Drop surrounding single quotes when parameterizing string interpolation
            if sql_parts and sql_parts[-1].endswith("'"):
                sql_parts[-1] = sql_parts[-1][:-1]
            sql_parts.append("%s")
            expr_src = ast.unparse(val.value)
            params.append(expr_src)

    # Strip clean trailing quote right after %s placeholder if present
    cleaned_sql = re.sub(r"%s'", "%s", "".join(sql_parts))
    receiver = ast.unparse(call.func)
    param_tuple = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
    indent = _leading_indent(line)
    fixed = f'{indent}{receiver}("{cleaned_sql}", {param_tuple})'
    return fixed, "Converted interpolated f-string SQL into bound parameterized query (%s)."


def _patch_line(
    line: str,
    lang: str,
    required_imports: set[str],
) -> tuple[str, str] | None:
    indent = _leading_indent(line)

    # Python rules
    if lang == "python":
        sql_fix = _fix_python_sql_fstring(line)
        if sql_fix:
            return sql_fix
        if re.search(r"\beval\s*\(", line):
            required_imports.add("import ast")
            return (
                re.sub(r"\beval\s*\(", "ast.literal_eval(", line),
                "Replaced eval() with ast.literal_eval() to prevent code execution.",
            )
        if re.search(r"\bpickle\.loads\s*\(", line):
            required_imports.add("import json")
            return (
                re.sub(r"\bpickle\.loads\s*\(", "json.loads(", line),
                "Replaced unsafe pickle.loads() deserialization with json.loads().",
            )
        if re.search(r"\bpickle\.load\s*\(", line):
            required_imports.add("import json")
            return (
                re.sub(r"\bpickle\.load\s*\(", "json.load(", line),
                "Replaced unsafe pickle.load() deserialization with json.load().",
            )
        if re.search(r"\byaml\.load\s*\(", line) and "SafeLoader" not in line:
            patched = re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", line)
            patched = re.sub(r",\s*Loader\s*=\s*[^)]+", "", patched)
            return patched, "Switched yaml.load() to yaml.safe_load() (CWE-502 fix)."
        if "verify=False" in line:
            return (
                line.replace("verify=False", "verify=True"),
                "Enabled TLS certificate verification (verify=True) to prevent MITM attacks.",
            )
        if "verify_signature" in line and "False" in line:
            fixed = line.replace("'verify_signature': False", "'verify_signature': True")
            fixed = fixed.replace('"verify_signature": False', '"verify_signature": True')
            if "algorithms=" not in fixed:
                fixed = re.sub(r"\)\s*$", ", algorithms=['HS256'])", fixed)
            return fixed, "Enforced strict JWT signature & algorithm verification."
        if "shell=True" in line:
            required_imports.add("import shlex")
            fixed = re.sub(
                r"(subprocess\.\w+)\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*shell=True",
                r"\1(shlex.split(\2), shell=False",
                line,
            )
            if fixed == line:
                fixed = line.replace("shell=True", "shell=False")
            return fixed, "Disabled shell=True and tokenized command via shlex.split()."
        if "os.system(" in line:
            required_imports.add("import subprocess")
            required_imports.add("import shlex")
            fixed = re.sub(
                r"\bos\.system\(([^)]+)\)",
                r"subprocess.run(shlex.split(\1), shell=False, check=True)",
                line,
            )
            return fixed, "Replaced os.system() with subprocess.run(..., shell=False, check=True)."
        if "hashlib.md5(" in line or "hashlib.sha1(" in line:
            fixed = line.replace("hashlib.md5(", "hashlib.sha256(").replace(
                "hashlib.sha1(", "hashlib.sha256("
            )
            return fixed, "Upgraded collision-prone MD5/SHA-1 hash algorithm to SHA-256."

    # JavaScript / TypeScript rules
    if lang in {"javascript", "typescript"}:
        if "rejectUnauthorized: false" in line or "rejectUnauthorized:false" in line:
            return (
                re.sub(r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true", line),
                "Enabled TLS certificate validation (rejectUnauthorized: true).",
            )
        if re.search(r"\bexecSync\s*\(", line):
            return (
                re.sub(r"\bexecSync\s*\(", "execFileSync(", line),
                "Replaced shell execSync() with non-shell execFileSync().",
            )
        if re.search(r"\bexec\s*\(", line) and "execFile" not in line:
            return (
                re.sub(r"\bexec\s*\(", "execFile(", line),
                "Replaced shell exec() with non-shell execFile().",
            )
        if ".innerHTML" in line:
            return (
                line.replace(".innerHTML", ".textContent"),
                "Replaced raw HTML innerHTML assignment with XSS-safe .textContent.",
            )
        if "dangerouslySetInnerHTML" in line:
            return (
                f"{indent}{{/* Use sanitized JSX or DOMPurify.sanitize(html) before render */}}\n"
                + line,
                "Added DOMPurify sanitization guard guidance before dangerouslySetInnerHTML.",
            )
        if re.search(r"\bnew\s+Function\s*\(", line):
            return (
                f"{indent}// SECURITY FIX: Replace dynamic Function() with explicit typed handler\n"
                f"{indent}const fn = () => 0;",
                "Removed arbitrary dynamic code compilation via new Function().",
            )

    # Java rules
    if lang == "java":
        if re.search(r"\.(?:executeQuery|executeUpdate|execute)\s*\(", line) and "+" in line:
            return (
                f"{indent}// Use PreparedStatement instead of dynamic SQL concatenation\n"
                f'{indent}var sql = "SELECT * FROM users WHERE name = ?";\n'
                f"{indent}try (var ps = connection.prepareStatement(sql)) {{\n"
                f"{indent}    ps.setString(1, userInput);\n"
                f"{indent}    ps.executeQuery();\n"
                f"{indent}}}",
                "Replaced concatenated Statement SQL query with bound PreparedStatement.",
            )
        if "new ObjectInputStream(" in line:
            return (
                f"{indent}// Restrict binary deserialization or switch to JSON DTO mapping\n"
                f'{indent}throw new SecurityException("Use JSON DTO with ObjectInputFilter");',
                "Blocked unrestricted ObjectInputStream deserialization gadget risk.",
            )
        if "Runtime.getRuntime().exec(" in line:
            return (
                f'{indent}new ProcessBuilder("allowed-bin", "--safe-arg").start();',
                "Replaced Runtime.exec() with fixed-argument ProcessBuilder invocation.",
            )

    # Config / IaC / HTML rules
    if lang == "yaml":
        if re.search(r"privileged\s*:\s*true", line, re.I):
            return (
                re.sub(r"privileged\s*:\s*true", "privileged: false", line, flags=re.I),
                "Hardened container securityContext by disabling privileged mode.",
            )
        if re.search(r"network_mode\s*:\s*['\"]?host\b", line, re.I):
            fixed_nm = re.sub(
                r"network_mode\s*:\s*['\"]?host\b", "network_mode: bridge", line, flags=re.I
            )
            return fixed_nm, "Isolated container onto dedicated bridge network."
        if re.search(r"ddl-auto\s*:\s*(?:create-drop|create)\b", line, re.I):
            fixed_ddl = re.sub(
                r"ddl-auto\s*:\s*(?:create-drop|create)\b", "ddl-auto: validate", line, flags=re.I
            )
            return fixed_ddl, "Prevented schema drops by enforcing ddl-auto: validate."
    if lang == "terraform" and "0.0.0.0/0" in line:
        return (
            line.replace("0.0.0.0/0", "10.0.0.0/8"),
            "Restricted open public CIDR 0.0.0.0/0 to private network scope.",
        )
    if lang == "html":
        if "<img" in line.lower() and "alt=" not in line.lower():
            return (
                re.sub(r"<img\b", '<img alt="Descriptive asset text"', line, flags=re.I),
                "Added descriptive alt attribute for WCAG 1.1.1 compliance.",
            )
        if "<html" in line.lower() and "lang=" not in line.lower():
            return (
                re.sub(r"<html\b", '<html lang="en"', line, flags=re.I),
                "Declared primary document language (<html lang='en'>) for WCAG 3.1.1.",
            )

    return None


def _default_remediation_template(
    rule_id: str,
    title: str,
    endpoint_url: str | None,
) -> tuple[str, str, str]:
    key = f"{rule_id} {title}".lower()
    if "csp" in key or "x-frame-options" in key or "nosniff" in key or "header" in key:
        original = "# HTTP response headers missing browser hardening"
        fixed = (
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none';\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: strict-origin-when-cross-origin"
        )
        return original, fixed, "Added standard HTTP response security headers."
    if "cors" in key:
        original = "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true"
        fixed = (
            "// Allowlist only explicit trusted frontend origins in CORS config:\n"
            "cors.allowedOrigins = ['https://app.example.internal'];\n"
            "cors.allowCredentials = true;"
        )
        return original, fixed, "Restricted CORS configuration to explicit trusted origins."
    if "bola" in key or "bfla" in key or "idor" in key or "override" in key:
        ep = endpoint_url or "/api/resource/{id}"
        original = f"// Endpoint {ep} missing ownership / role authorization guard"
        fixed = (
            '@PreAuthorize("hasRole(\'ADMIN\') or @tenantAccess.ownsResource(#id, principal)")\n'
            "public ResponseEntity<?> handleEndpoint(Long id, SentinelUserPrincipal p) {\n"
            "    tenantAccess.requireProjectRead(resource.getProject(), p);\n"
            "    return ResponseEntity.ok(mapper.toSafeDto(resource));\n"
            "}"
        )
        return original, fixed, "Enforced tenant ownership & role checks before returning objects."
    if "jwt" in key:
        original = "Claims claims = Jwts.parser().parseClaimsJwt(token).getBody();"
        fixed = (
            "Claims claims = Jwts.parser()\n"
            "    .verifyWith(signingKey)\n"
            "    .build()\n"
            "    .parseSignedClaims(token)\n"
            "    .getPayload();"
        )
        return original, fixed, "Required cryptographic verification and rejected alg=none."
    if "ratelimit" in key or "throttling" in key:
        original = "// Unthrottled API endpoint missing 429 rate-limit protection"
        fixed = (
            "@RateLimiter(name = \"apiBurstGuard\") // emit X-RateLimit-Remaining & HTTP 429\n"
            "public ResponseEntity<?> handleRequest() { ... }"
        )
        return original, fixed, "Applied per-IP/identity sliding-window throttling with HTTP 429."
    if "dockerfile" in key or "missing-user" in key:
        original = "FROM python:3.12-slim\nCMD [\"python\", \"app.py\"]"
        fixed = (
            "FROM python:3.12-slim\n"
            "RUN useradd --create-home appuser\n"
            "USER appuser\n"
            "CMD [\"python\", \"app.py\"]"
        )
        return original, fixed, "Added dedicated non-root USER instruction in Dockerfile."

    fallback_orig = f"// Advisory target: {endpoint_url or title}"
    fallback_fix = f"// Apply input validation & least privilege for: {title}"
    return fallback_orig, fallback_fix, "Generated contextual security hardening guidance."


def generate_code_fix(
    *,
    code: str | None = None,
    language: str | None = "auto",
    rule_id: str | None = None,
    cwe_id: str | None = None,
    title: str | None = None,
    file_path: str | None = None,
    line_number: int | None = None,
    endpoint_url: str | None = None,
) -> dict[str, object]:
    """Produces a targeted patch at the exact error line plus a unified diff."""
    raw_code = (code or "").rstrip("\n")
    detected_lang = detect_language(raw_code, file_path=file_path, hint=language)
    changes: list[ChangedLineDetail] = []
    required_imports: set[str] = set()

    if raw_code.strip():
        lines = raw_code.splitlines()
        new_lines = list(lines)

        target_indices: list[int] = []
        if line_number and 1 <= line_number <= len(lines):
            # Prioritize exact reported error line if code is multi-line snippet from full file,
            # else check nearby / all lines if code is an excerpt.
            target_indices.append(line_number - 1)
        for i in range(len(lines)):
            if i not in target_indices:
                target_indices.append(i)

        for idx in target_indices:
            patched = _patch_line(lines[idx], detected_lang, required_imports)
            if patched:
                fixed_text, reason = patched
                new_lines[idx] = fixed_text
                changes.append(
                    ChangedLineDetail(
                        line_number=idx + 1,
                        original_line=lines[idx],
                        fixed_line=fixed_text,
                        reason=reason,
                    )
                )

        if changes and detected_lang == "dockerfile" and not any("USER " in ln for ln in new_lines):
            pass
        elif not changes and detected_lang == "dockerfile":
            lines.append("USER appuser")
            new_lines = lines
            changes.append(
                ChangedLineDetail(
                    line_number=len(lines),
                    original_line="",
                    fixed_line="USER appuser",
                    reason="Appended non-root USER instruction cleanly.",
                )
            )

        if required_imports and detected_lang == "python":
            existing_text = "\n".join(new_lines)
            missing = sorted(imp for imp in required_imports if imp not in existing_text)
            if missing:
                new_lines = missing + new_lines

        if changes:
            original_code = raw_code
            fixed_code = "\n".join(new_lines)
            summary = f"Fixed {len(changes)} issue(s) cleanly in {detected_lang} source."
            explanation = " ".join(c.reason for c in changes)
        else:
            orig_t, fix_t, reason = _default_remediation_template(
                rule_id or "", title or "Security Advisory", endpoint_url
            )
            original_code = raw_code
            fixed_code = (
                f"{raw_code}\n\n{fix_t}"
                if orig_t.startswith(("#", "//"))
                else fix_t
            )
            changes.append(
                ChangedLineDetail(
                    line_number=line_number or 1,
                    original_line=lines[0] if lines else orig_t,
                    fixed_line=fix_t,
                    reason=reason,
                )
            )
            summary = f"Generated hardening patch for {title or rule_id or 'finding'}."
            explanation = reason
    else:
        original_code, fixed_code, reason = _default_remediation_template(
            rule_id or "", title or "Security Advisory", endpoint_url
        )
        changes.append(
            ChangedLineDetail(
                line_number=line_number or 1,
                original_line=original_code,
                fixed_line=fixed_code,
                reason=reason,
            )
        )
        summary = f"Remediation patch for {title or rule_id or endpoint_url or 'advisory'}."
        explanation = reason

    label = file_path or (endpoint_url or f"snippet.{detected_lang}")
    diff_lines = list(
        difflib.unified_diff(
            original_code.splitlines(),
            fixed_code.splitlines(),
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
            lineterm="",
        )
    )

    return {
        "engine": "BUILTIN_AI_CODE_FIXER",
        "language": detected_lang,
        "file_path": file_path,
        "error_line_number": changes[0].line_number if changes else (line_number or 1),
        "rule_id": rule_id,
        "cwe_id": cwe_id,
        "issue_summary": summary,
        "explanation": explanation,
        "original_code": original_code,
        "fixed_code": fixed_code,
        "unified_diff": "\n".join(diff_lines) if diff_lines else fixed_code,
        "changed_lines": [c.to_dict() for c in changes],
        "verification_steps": [
            "Review the unified diff and verify types, imports, and error handling.",
            "Run unit and integration tests covering the updated line or endpoint.",
            "Click Retest in Assessment Center to confirm the finding no longer reproduces.",
        ],
        "safety_notice": "AI-GENERATED · VERIFY & RUN RETEST BEFORE APPLYING TO PRODUCTION",
    }
