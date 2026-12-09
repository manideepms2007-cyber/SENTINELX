"""Authorized OWASP ZAP daemon + built-in HTTP/TLS DAST adapter."""

from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from sentinelx_security.scanners.http_client import (
    _NO_REDIRECT_OPENER,
    HttpProbeOutcome,
    extract_same_origin_links,
    inspect_tls_endpoint,
    scoped_http_request,
)
from sentinelx_security.scanners.models import (
    NormalizedFinding,
    ScannerExecutionResult,
    redact_sensitive_text,
    redact_url_credentials,
)
from sentinelx_security.scope_guard import AllowlistGuard, ScopeViolationError

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_ZAP_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "owasp-zap", "sentinelx-zap"})
BUILTIN_DAST_VERSION = "2026.12.05-builtin-dast-v2"

_SECURITY_HEADER_RULES: tuple[tuple[str, str, str, float, str, str, str], ...] = (
    (
        "content-security-policy",
        "zap.http.missing-csp",
        "Missing Content-Security-Policy (CSP) header",
        5.3,
        "MEDIUM",
        "CWE-693",
        "Set a strict Content-Security-Policy header restricting script-src and frame-ancestors.",
    ),
    (
        "x-content-type-options",
        "zap.http.missing-x-content-type-options",
        "Missing X-Content-Type-Options: nosniff header",
        3.7,
        "LOW",
        "CWE-693",
        "Set X-Content-Type-Options: nosniff on all HTTP responses.",
    ),
    (
        "x-frame-options",
        "zap.http.missing-clickjacking-protection",
        "Missing X-Frame-Options or CSP frame-ancestors clickjacking protection",
        4.3,
        "MEDIUM",
        "CWE-1021",
        "Return X-Frame-Options: DENY (or SAMEORIGIN) alongside CSP frame-ancestors 'none'.",
    ),
    (
        "referrer-policy",
        "zap.http.missing-referrer-policy",
        "Missing Referrer-Policy security header",
        2.6,
        "LOW",
        "CWE-200",
        "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
    ),
)

_SENSITIVE_PROBE_SPECS: tuple[tuple[str, str, str, str, float, str], ...] = (
    (
        "/.env",
        "zap.http.exposed-dotenv",
        "Exposed environment configuration file (/.env)",
        "CRITICAL",
        9.1,
        "CWE-215",
    ),
    (
        "/.git/HEAD",
        "zap.http.exposed-git-head",
        "Exposed Git repository metadata (/.git/HEAD)",
        "HIGH",
        7.5,
        "CWE-538",
    ),
    (
        "/actuator/env",
        "zap.http.exposed-actuator-env",
        "Exposed Spring Boot Actuator /actuator/env endpoint",
        "HIGH",
        7.5,
        "CWE-215",
    ),
    (
        "/v3/api-docs",
        "zap.http.public-openapi-docs",
        "Unauthenticated OpenAPI specification exposed (/v3/api-docs)",
        "LOW",
        3.1,
        "CWE-200",
    ),
    (
        "/metrics",
        "zap.http.exposed-prometheus-metrics",
        "Unauthenticated telemetry metrics endpoint exposed (/metrics)",
        "LOW",
        3.7,
        "CWE-200",
    ),
    (
        "/.DS_Store",
        "zap.http.exposed-ds-store",
        "Exposed macOS folder metadata (/.DS_Store)",
        "MEDIUM",
        5.3,
        "CWE-538",
    ),
    (
        "/swagger-ui/index.html",
        "zap.http.public-swagger-ui",
        "Public Swagger UI interactive API docs exposed (/swagger-ui/index.html)",
        "LOW",
        3.1,
        "CWE-200",
    ),
)


@dataclass(frozen=True)
class _ZapClientConfig:
    base_url: str
    api_key: str


def _validate_zap_base_url(raw_url: str, *, strict_explicit: bool) -> str | None:
    allowed_hosts = set(DEFAULT_ZAP_HOSTS)
    env_zap_url = os.getenv("ZAP_BASE_URL", "").strip()
    if env_zap_url:
        env_host = (urlparse(env_zap_url).hostname or "").strip().lower()
        if env_host:
            allowed_hosts.add(env_host)
    for host_entry in os.getenv("ZAP_ALLOWED_HOSTS", "").split(","):
        cleaned = host_entry.strip().lower()
        if cleaned:
            allowed_hosts.add(cleaned)

    zap_guard = AllowlistGuard(allowed_hosts)
    validation = zap_guard.validate(raw_url)
    if not validation.authorized:
        if strict_explicit:
            raise ScopeViolationError(f"Blocked unauthorized ZAP daemon URL: {validation.reason}")
        return None
    return raw_url.rstrip("/")


def _resolve_zap_config(
    zap_base_url: str | None = None,
    zap_api_key: str | None = None,
) -> _ZapClientConfig | None:
    has_explicit = bool(zap_base_url and zap_base_url.strip())
    raw_url = (zap_base_url if has_explicit else os.getenv("ZAP_BASE_URL", "")).strip()
    if not raw_url:
        return None
    safe_url = _validate_zap_base_url(raw_url, strict_explicit=has_explicit)
    if not safe_url:
        return None
    key = (zap_api_key or os.getenv("ZAP_API_KEY", "")).strip()
    return _ZapClientConfig(base_url=safe_url, api_key=key)


def _zap_get_json(cfg: _ZapClientConfig, path: str, params: dict[str, str]) -> dict[str, object]:
    query = dict(params)
    if cfg.api_key:
        query["apikey"] = cfg.api_key
    qs = urllib.parse.urlencode(query)
    url = f"{cfg.base_url}{path}?{qs}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    with _NO_REDIRECT_OPENER.open(req, timeout=5.0) as resp:
        return json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))


def _map_zap_risk(risk: str) -> tuple[str, float]:
    normalized = risk.strip().lower()
    if normalized == "high":
        return "HIGH", 7.5
    if normalized == "medium":
        return "MEDIUM", 5.3
    if normalized == "low":
        return "LOW", 3.1
    return "INFO", 0.0


def _try_run_zap_daemon(
    target_url: str,
    profile: str,
    cfg: _ZapClientConfig,
    max_wait_s: float = 12.0,
) -> tuple[ScannerExecutionResult | None, str | None]:
    started = time.perf_counter()
    try:
        version_doc = _zap_get_json(cfg, "/JSON/core/view/version/", {})
        if not version_doc.get("version"):
            return None, "OWASP ZAP daemon responded without version metadata"
        max_children = "30" if profile == "STANDARD" else "12"
        spider_doc = _zap_get_json(
            cfg, "/JSON/spider/action/scan/", {"url": target_url, "maxChildren": max_children}
        )
        scan_id = str(spider_doc.get("scan", "0"))
        deadline = time.monotonic() + max_wait_s
        while time.monotonic() < deadline:
            st = _zap_get_json(cfg, "/JSON/spider/view/status/", {"scanId": scan_id})
            if str(st.get("status", "100")) == "100":
                break
            time.sleep(0.25)

        if profile == "STANDARD":
            ascan_doc = _zap_get_json(cfg, "/JSON/ascan/action/scan/", {"url": target_url})
            ascan_id = str(ascan_doc.get("scan", "0"))
            while time.monotonic() < deadline:
                ast = _zap_get_json(cfg, "/JSON/ascan/view/status/", {"scanId": ascan_id})
                if str(ast.get("status", "100")) == "100":
                    break
                time.sleep(0.35)

        alerts_doc = _zap_get_json(cfg, "/JSON/alert/view/alerts/", {"baseurl": target_url})
        alerts = alerts_doc.get("alerts")
        if not isinstance(alerts, list):
            alerts = []
    except Exception as exc:
        return None, f"OWASP ZAP daemon error: {redact_sensitive_text(str(exc), max_len=160)}"

    findings: list[NormalizedFinding] = []
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        severity, cvss = _map_zap_risk(str(alert.get("risk", "Informational")))
        plugin_id = str(alert.get("pluginId") or "unknown")
        endpoint = str(alert.get("url") or target_url)
        cwe_raw = str(alert.get("cweid") or "").strip()
        cwe = f"CWE-{cwe_raw}" if cwe_raw and cwe_raw != "-1" else None
        findings.append(
            NormalizedFinding(
                scanner="OWASP_ZAP",
                scan_type="VULNERABILITY",
                rule_id=f"zap.plugin.{plugin_id}",
                title=str(alert.get("alert") or "OWASP ZAP Alert"),
                description=str(alert.get("description") or "OWASP ZAP black-box finding"),
                severity=severity,
                cvss_score=cvss,
                cwe_id=cwe,
                owasp_category="A05:2021-Security Misconfiguration",
                file_path=None,
                line_number=None,
                endpoint_url=endpoint,
                http_method=str(alert.get("method") or "GET").upper(),
                evidence=redact_sensitive_text(str(alert.get("evidence") or "")),
                remediation=str(alert.get("solution") or "Apply vendor/OWASP DAST remediation."),
            ).with_fingerprint()
        )

    zap_version = str(version_doc.get("version") or "unknown")
    duration_ms = int((time.perf_counter() - started) * 1000)
    raw_payload: dict[str, object] = {
        "mode": "OWASP_ZAP_DAEMON",
        "zap_version": zap_version,
        "target_url": redact_url_credentials(target_url),
        "profile": profile,
        "findings_count": len(findings),
        "results": [f.to_dict() for f in findings],
    }
    return (
        ScannerExecutionResult(
            scanner="OWASP_ZAP",
            scan_type="VULNERABILITY",
            mode="OWASP_ZAP_DAEMON",
            exit_code=0,
            duration_ms=duration_ms,
            files_scanned=1,
            findings=findings,
            raw_payload=raw_payload,
            fallback_used=False,
            advisory_db_version=f"zap-daemon-{zap_version}",
        ).finalized(),
        None,
    )


def _check_security_headers(
    outcome: HttpProbeOutcome, target_url: str, is_https: bool
) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    if outcome.status_code == 0:
        return findings

    headers = outcome.headers
    csp = headers.get("content-security-policy", "")
    for hdr, rule_id, title, cvss, severity, cwe_id, remediation in _SECURITY_HEADER_RULES:
        if hdr == "x-frame-options" and (
            hdr in headers or "frame-ancestors" in csp.lower()
        ):
            continue
        if hdr not in headers:
            findings.append(
                NormalizedFinding(
                    scanner="OWASP_ZAP",
                    scan_type="VULNERABILITY",
                    rule_id=rule_id,
                    title=title,
                    description=f"HTTP response from {target_url} omitted security header '{hdr}'.",
                    severity=severity,
                    cvss_score=cvss,
                    cwe_id=cwe_id,
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=target_url,
                    http_method=outcome.method,
                    evidence=f"HTTP {outcome.status_code} missing header: {hdr}",
                    remediation=remediation,
                    category="CONFIGURATION_TESTING",
                ).with_fingerprint()
            )

    if is_https and "strict-transport-security" not in headers:
        findings.append(
            NormalizedFinding(
                scanner="OWASP_ZAP",
                scan_type="VULNERABILITY",
                rule_id="zap.http.missing-hsts",
                title="Missing Strict-Transport-Security (HSTS) header over HTTPS",
                description=f"HTTPS endpoint {target_url} does not enforce HSTS.",
                severity="MEDIUM",
                cvss_score=5.3,
                cwe_id="CWE-319",
                owasp_category="A02:2021-Cryptographic Failures",
                file_path=None,
                line_number=None,
                endpoint_url=target_url,
                http_method=outcome.method,
                evidence="Missing Strict-Transport-Security header on HTTPS response",
                remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                category="CONFIGURATION_TESTING",
            ).with_fingerprint()
        )

    for banner_hdr in ("server", "x-powered-by"):
        banner_val = headers.get(banner_hdr)
        if banner_val and any(ch.isdigit() for ch in banner_val):
            findings.append(
                NormalizedFinding(
                    scanner="OWASP_ZAP",
                    scan_type="VULNERABILITY",
                    rule_id="zap.http.server-banner-disclosure",
                    title="Server software version header disclosed",
                    description=(
                        f"Header '{banner_hdr}: {banner_val}' reveals exact runtime versions."
                    ),
                    severity="LOW",
                    cvss_score=3.1,
                    cwe_id="CWE-200",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=target_url,
                    http_method=outcome.method,
                    evidence=f"{banner_hdr}: {banner_val}",
                    remediation="Suppress version details from Server and X-Powered-By headers.",
                    category="CONFIGURATION_TESTING",
                ).with_fingerprint()
            )
    if outcome.is_json:
        cache_ctrl = headers.get("cache-control", "").lower()
        if "no-store" not in cache_ctrl:
            findings.append(
                NormalizedFinding(
                    scanner="OWASP_ZAP",
                    scan_type="VULNERABILITY",
                    rule_id="zap.http.missing-cache-control-no-store",
                    title="API JSON response omits Cache-Control: no-store",
                    description=(
                        f"Endpoint {target_url} allows shared/browser caching of JSON payloads."
                    ),
                    severity="LOW",
                    cvss_score=3.1,
                    cwe_id="CWE-524",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=target_url,
                    http_method=outcome.method,
                    evidence=f"Cache-Control: {cache_ctrl or '(absent)'}",
                    remediation="Set Cache-Control: no-store on sensitive API/auth responses.",
                    category="CONFIGURATION_TESTING",
                ).with_fingerprint()
            )
    return findings


def _check_html_forms(outcome: HttpProbeOutcome, target_url: str) -> list[NormalizedFinding]:
    if not outcome.is_html or "<form" not in outcome.body_text.lower():
        return []
    lowered = outcome.body_text.lower()
    if "csrf" in lowered or "xsrf" in lowered or "authenticity_token" in lowered:
        return []
    return [
        NormalizedFinding(
            scanner="OWASP_ZAP",
            scan_type="VULNERABILITY",
            rule_id="zap.html.form-missing-csrf-token",
            title="HTML form rendered without anti-CSRF token field",
            description=(
                f"HTML document at {target_url} contains a <form> element without an apparent "
                "CSRF hidden token field."
            ),
            severity="MEDIUM",
            cvss_score=5.4,
            cwe_id="CWE-352",
            owasp_category="A01:2021-Broken Access Control",
            file_path=None,
            line_number=None,
            endpoint_url=target_url,
            http_method=outcome.method,
            evidence="<form> without csrf/xsrf hidden token attribute",
            remediation="Enforce synchronizer/double-submit CSRF tokens on state-changing forms.",
            category="SECURITY_TESTING",
        ).with_fingerprint()
    ]


def _check_cookies(
    outcome: HttpProbeOutcome, target_url: str, is_https: bool
) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for hdr_name, hdr_val in outcome.raw_headers:
        if hdr_name != "set-cookie":
            continue
        cookie_name = hdr_val.split("=", 1)[0].strip() or "session"
        lowered = hdr_val.lower()
        missing: list[str] = []
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if is_https and "secure" not in lowered:
            missing.append("Secure")
        if missing:
            findings.append(
                NormalizedFinding(
                    scanner="OWASP_ZAP",
                    scan_type="VULNERABILITY",
                    rule_id=f"zap.cookie.missing-flags.{cookie_name.lower()}",
                    title=f"Cookie '{cookie_name}' missing protective attributes",
                    description=(
                        f"Set-Cookie header for '{cookie_name}' omits {', '.join(missing)}."
                    ),
                    severity="MEDIUM" if "HttpOnly" in missing else "LOW",
                    cvss_score=5.4 if "HttpOnly" in missing else 3.7,
                    cwe_id="CWE-614" if "Secure" in missing else "CWE-1004",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=target_url,
                    http_method=outcome.method,
                    evidence=f"Set-Cookie: {cookie_name}=[REDACTED] (missing {', '.join(missing)})",
                    remediation="Mark cookies HttpOnly, Secure, and SameSite=Lax or Strict.",
                    category="SECURITY_TESTING",
                ).with_fingerprint()
            )
    return findings


def _check_cors_and_methods(
    primary: HttpProbeOutcome, target_url: str, guard: AllowlistGuard, profile: str
) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    if profile == "PASSIVE":
        acao = primary.headers.get("access-control-allow-origin", "").strip()
        if acao == "*":
            findings.append(
                NormalizedFinding(
                    scanner="OWASP_ZAP",
                    scan_type="VULNERABILITY",
                    rule_id="zap.http.wildcard-cors",
                    title="Wildcard Access-Control-Allow-Origin (*) enabled",
                    description="Endpoint allows cross-origin reads from any origin via '*'.",
                    severity="LOW",
                    cvss_score=3.5,
                    cwe_id="CWE-942",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=target_url,
                    http_method="GET",
                    evidence="Access-Control-Allow-Origin: *",
                    remediation=(
                        "Use explicit origin allowlists on authenticated or private routes."
                    ),
                ).with_fingerprint()
            )
        return findings

    untrusted_origin = "https://untrusted-audit.sentinelx.local"
    cors_probe = scoped_http_request(
        target_url, guard, method="GET", headers={"Origin": untrusted_origin}, timeout_s=3.5
    )
    acao = cors_probe.headers.get("access-control-allow-origin", "").strip()
    acac = cors_probe.headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == untrusted_origin or (acao == "*" and acac == "true"):
        findings.append(
            NormalizedFinding(
                scanner="OWASP_ZAP",
                scan_type="VULNERABILITY",
                rule_id="zap.http.permissive-cors-origin",
                title="Overly permissive CORS origin policy detected",
                description=(
                    f"Target reflected or trusted arbitrary Origin ({acao}) with "
                    f"Allow-Credentials={acac or 'false'}."
                ),
                severity="HIGH" if acac == "true" or acao == untrusted_origin else "MEDIUM",
                cvss_score=7.5 if acac == "true" else 5.4,
                cwe_id="CWE-942",
                owasp_category="A05:2021-Security Misconfiguration",
                file_path=None,
                line_number=None,
                endpoint_url=target_url,
                http_method="GET",
                evidence=f"Origin: {untrusted_origin} -> ACAO={acao}, ACAC={acac or 'absent'}",
                remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins.",
            ).with_fingerprint()
        )
    elif acao == "*":
        findings.append(
            NormalizedFinding(
                scanner="OWASP_ZAP",
                scan_type="VULNERABILITY",
                rule_id="zap.http.wildcard-cors",
                title="Wildcard Access-Control-Allow-Origin (*) enabled",
                description="Endpoint allows cross-origin reads from any origin via '*'.",
                severity="LOW",
                cvss_score=3.5,
                cwe_id="CWE-942",
                owasp_category="A05:2021-Security Misconfiguration",
                file_path=None,
                line_number=None,
                endpoint_url=target_url,
                http_method="GET",
                evidence="Access-Control-Allow-Origin: *",
                remediation="Use explicit origin allowlists on authenticated or private routes.",
            ).with_fingerprint()
        )

    if profile != "PASSIVE":
        opt = scoped_http_request(target_url, guard, method="OPTIONS", timeout_s=3.0)
        allow_hdr = opt.headers.get("allow", "").upper()
        if "TRACE" in allow_hdr or "TRACK" in allow_hdr:
            findings.append(
                NormalizedFinding(
                    scanner="OWASP_ZAP",
                    scan_type="VULNERABILITY",
                    rule_id="zap.http.trace-method-enabled",
                    title="HTTP TRACE/TRACK diagnostic method enabled",
                    description="OPTIONS Allow header advertises HTTP TRACE/TRACK.",
                    severity="LOW",
                    cvss_score=3.7,
                    cwe_id="CWE-693",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=target_url,
                    http_method="OPTIONS",
                    evidence=f"Allow: {allow_hdr}",
                    remediation="Disable TRACE and TRACK HTTP methods on the web server/proxy.",
                ).with_fingerprint()
            )
    return findings


def _check_tls_posture(
    target_url: str, guard: AllowlistGuard
) -> tuple[dict[str, object], list[NormalizedFinding]]:
    findings: list[NormalizedFinding] = []
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    tls_info = inspect_tls_endpoint(target_url, guard)
    if not tls_info.is_https:
        sev = "INFO" if host in LOOPBACK_HOSTS else "MEDIUM"
        cvss = 0.0 if host in LOOPBACK_HOSTS else 5.9
        findings.append(
            NormalizedFinding(
                scanner="OWASP_ZAP",
                scan_type="VULNERABILITY",
                rule_id="zap.tls.cleartext-http-transport",
                title="Target serves traffic over cleartext HTTP without TLS",
                description=f"Base endpoint {target_url} uses unencrypted HTTP.",
                severity=sev,
                cvss_score=cvss,
                cwe_id="CWE-319",
                owasp_category="A02:2021-Cryptographic Failures",
                file_path=None,
                line_number=None,
                endpoint_url=target_url,
                http_method="GET",
                evidence=f"scheme=http host={host}",
                remediation="Enforce HTTPS (TLS 1.2+) with automatic HTTP->HTTPS redirection.",
                category="CONFIGURATION_TESTING",
            ).with_fingerprint()
        )
    elif not tls_info.cert_valid or tls_info.protocol_version in {"TLSv1", "TLSv1.1", "SSLv3"}:
        findings.append(
            NormalizedFinding(
                scanner="OWASP_ZAP",
                scan_type="VULNERABILITY",
                rule_id="zap.tls.weak-or-untrusted-tls",
                title="Weak TLS protocol or untrusted certificate detected",
                description=(
                    f"TLS inspection reported protocol={tls_info.protocol_version}, "
                    f"cert_valid={tls_info.cert_valid}, error={tls_info.cert_error}."
                ),
                severity="HIGH",
                cvss_score=7.4,
                cwe_id="CWE-295",
                owasp_category="A02:2021-Cryptographic Failures",
                file_path=None,
                line_number=None,
                endpoint_url=target_url,
                http_method="GET",
                evidence=f"protocol={tls_info.protocol_version} cert_error={tls_info.cert_error}",
                remediation="Configure TLS 1.2/1.3 with a valid CA-signed certificate.",
                category="CONFIGURATION_TESTING",
            ).with_fingerprint()
        )
    return (
        {
            "is_https": tls_info.is_https,
            "protocol_version": tls_info.protocol_version,
            "cipher_name": tls_info.cipher_name,
            "cert_valid": tls_info.cert_valid,
            "cert_error": tls_info.cert_error,
        },
        findings,
    )


def _matches_sensitive_body(path: str, probe: HttpProbeOutcome) -> bool:
    if probe.status_code != 200:
        return False
    body = probe.body_text
    if path == "/swagger-ui/index.html":
        lowered = body.lower()
        return probe.is_html and "swagger-ui" in lowered and "swaggeruibundle" in lowered
    if probe.is_html:
        return False
    if path == "/.git/HEAD":
        return "ref: refs/" in body
    if path == "/.env":
        return "=" in body and any(line.strip() and "=" in line for line in body.splitlines())
    if path in {"/actuator/env", "/v3/api-docs"}:
        return probe.is_json and len(body.strip()) > 2
    if path == "/metrics":
        return "# TYPE " in body or "# HELP " in body
    if path == "/.DS_Store":
        return "Bud1" in body[:32]
    return False


def _check_directory_listing_and_xss(
    primary: HttpProbeOutcome,
    target_url: str,
    guard: AllowlistGuard,
    profile: str,
) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    if primary.is_html:
        lowered = primary.body_text.lower()
        if "<title>index of /" in lowered or "<h1>index of /" in lowered:
            findings.append(
                NormalizedFinding(
                    scanner="OWASP_ZAP",
                    scan_type="VULNERABILITY",
                    rule_id="zap.http.directory-listing-enabled",
                    title="Web server directory index listing enabled",
                    description=f"HTML response at {target_url} exposes directory index contents.",
                    severity="MEDIUM",
                    cvss_score=5.3,
                    cwe_id="CWE-548",
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=target_url,
                    http_method="GET",
                    evidence="Matched HTML directory index marker ('Index of /')",
                    remediation="Disable directory autoindex on Nginx/Apache/static file handlers.",
                    category="CONFIGURATION_TESTING",
                ).with_fingerprint()
            )

        if profile != "PASSIVE":
            canary = "sxCanary<probe>"
            sep = "&" if "?" in target_url else "?"
            probe_url = f"{target_url}{sep}q={urllib.parse.quote(canary, safe='')}"
            xss_res = scoped_http_request(probe_url, guard, method="GET", timeout_s=3.0)
            if (
                xss_res.status_code == 200
                and xss_res.is_html
                and canary in xss_res.body_text
            ):
                findings.append(
                    NormalizedFinding(
                        scanner="OWASP_ZAP",
                        scan_type="VULNERABILITY",
                        rule_id="zap.xss.reflected-html-canary",
                        title="Potential Reflected XSS: Unescaped HTML canary echoed in response",
                        description=(
                            f"GET {probe_url} reflected literal HTML angle-bracket canary "
                            "without entity encoding."
                        ),
                        severity="HIGH",
                        cvss_score=7.2,
                        cwe_id="CWE-79",
                        owasp_category="A03:2021-Injection",
                        file_path=None,
                        line_number=None,
                        endpoint_url=target_url,
                        http_method="GET",
                        evidence=f"Query param q={canary} reflected verbatim in text/html body",
                        remediation=(
                            "Apply context-aware HTML output encoding and strict CSP script-src."
                        ),
                        category="SECURITY_TESTING",
                    ).with_fingerprint()
                )
    return findings


def _check_sensitive_paths(
    target_url: str, guard: AllowlistGuard, profile: str
) -> list[NormalizedFinding]:
    if profile == "PASSIVE":
        return []
    findings: list[NormalizedFinding] = []
    base = target_url.rstrip("/") + "/"
    for path, rule_id, title, severity, cvss, cwe_id in _SENSITIVE_PROBE_SPECS:
        probe_url = urljoin(base, path.lstrip("/"))
        probe = scoped_http_request(probe_url, guard, method="GET", timeout_s=3.0)
        if _matches_sensitive_body(path, probe):
            findings.append(
                NormalizedFinding(
                    scanner="OWASP_ZAP",
                    scan_type="VULNERABILITY",
                    rule_id=rule_id,
                    title=title,
                    description=f"Unauthenticated GET {probe_url} returned sensitive data.",
                    severity=severity,
                    cvss_score=cvss,
                    cwe_id=cwe_id,
                    owasp_category="A05:2021-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=probe_url,
                    http_method="GET",
                    evidence=redact_sensitive_text(probe.body_text, max_len=200),
                    remediation=f"Restrict or disable public HTTP access to {path}.",
                ).with_fingerprint()
            )
    return findings


def run_owasp_zap_scan(
    target_url: str,
    guard: AllowlistGuard,
    *,
    profile: str = "SAFE",
    prefer_zap: bool = True,
    zap_base_url: str | None = None,
    zap_api_key: str | None = None,
) -> ScannerExecutionResult:
    """Runs authorized OWASP ZAP DAST or built-in HTTP/TLS/header passive+safe checks."""
    guard.assert_authorized(target_url)
    normalized_profile = (profile or "SAFE").strip().upper()
    if normalized_profile not in {"PASSIVE", "SAFE", "STANDARD"}:
        normalized_profile = "SAFE"

    fallback_used = False
    fallback_reason: str | None = None
    if normalized_profile != "PASSIVE" and prefer_zap:
        cfg = _resolve_zap_config(zap_base_url=zap_base_url, zap_api_key=zap_api_key)
        if cfg is not None:
            zap_result, zap_error = _try_run_zap_daemon(target_url, normalized_profile, cfg)
            if zap_result is not None:
                return zap_result
            fallback_used = True
            fallback_reason = (
                f"{zap_error}; fell back to built-in HTTP/TLS DAST"
                if zap_error
                else "OWASP ZAP daemon unreachable; fell back to built-in HTTP/TLS DAST"
            )
        else:
            fallback_used = True
            fallback_reason = "ZAP_BASE_URL not configured; using built-in HTTP/TLS DAST"
    elif normalized_profile != "PASSIVE":
        fallback_used = True
        fallback_reason = "prefer_zap=False; using built-in HTTP/TLS DAST"

    started = time.perf_counter()
    primary = scoped_http_request(target_url, guard, method="GET", timeout_s=4.5)
    tls_meta, findings = _check_tls_posture(target_url, guard)
    is_https = bool(tls_meta.get("is_https"))
    crawled_urls = [target_url]

    if primary.redirect_blocked:
        safe_loc = redact_url_credentials(primary.redirect_location or "")
        findings.append(
            NormalizedFinding(
                scanner="OWASP_ZAP",
                scan_type="VULNERABILITY",
                rule_id="zap.http.out-of-scope-redirect",
                title="Target redirects to unauthorized external/blocked location",
                description=(
                    f"Target returned HTTP {primary.status_code} redirecting to "
                    f"'{safe_loc}', blocked by AllowlistGuard."
                ),
                severity="MEDIUM",
                cvss_score=5.4,
                cwe_id="CWE-601",
                owasp_category="A01:2021-Broken Access Control",
                file_path=None,
                line_number=None,
                endpoint_url=target_url,
                http_method="GET",
                evidence=f"Location: {safe_loc}",
                remediation="Validate redirect destinations against a strict origin allowlist.",
            ).with_fingerprint()
        )

    if primary.status_code > 0:
        findings.extend(_check_security_headers(primary, target_url, is_https))
        findings.extend(_check_html_forms(primary, target_url))
        findings.extend(_check_cookies(primary, target_url, is_https))
        findings.extend(
            _check_directory_listing_and_xss(primary, target_url, guard, normalized_profile)
        )
        findings.extend(
            _check_cors_and_methods(primary, target_url, guard, normalized_profile)
        )
        findings.extend(_check_sensitive_paths(target_url, guard, normalized_profile))

        crawl_limit = (
            0
            if normalized_profile == "PASSIVE"
            else (4 if normalized_profile == "SAFE" else 10)
        )
        html_xss_checked = 0
        for link in extract_same_origin_links(
            target_url, primary.body_text, guard, limit=crawl_limit
        ):
            crawled_urls.append(link)
            sub = scoped_http_request(link, guard, method="GET", timeout_s=3.0)
            if sub.redirect_blocked:
                safe_sub_loc = redact_url_credentials(sub.redirect_location or "")
                findings.append(
                    NormalizedFinding(
                        scanner="OWASP_ZAP",
                        scan_type="VULNERABILITY",
                        rule_id="zap.http.out-of-scope-redirect",
                        title="Discovered route redirects outside authorized scope",
                        description=(
                            f"Link {link} redirects to unauthorized URL {safe_sub_loc}."
                        ),
                        severity="MEDIUM",
                        cvss_score=5.4,
                        cwe_id="CWE-601",
                        owasp_category="A01:2021-Broken Access Control",
                        file_path=None,
                        line_number=None,
                        endpoint_url=link,
                        http_method="GET",
                        evidence=f"Location: {safe_sub_loc}",
                        remediation="Ensure redirects stay within allowlisted domains.",
                    ).with_fingerprint()
                )
            elif normalized_profile == "STANDARD" and sub.is_html and html_xss_checked < 3:
                html_xss_checked += 1
                findings.extend(
                    _check_directory_listing_and_xss(sub, link, guard, normalized_profile)
                )
    else:
        findings.append(
            NormalizedFinding(
                scanner="OWASP_ZAP",
                scan_type="VULNERABILITY",
                rule_id="zap.connectivity.target-unreachable",
                title="Target endpoint unreachable during DAST probe",
                description=(
                    f"HTTP/1.1 connection to {target_url} failed: {primary.error or 'unreachable'}."
                ),
                severity="INFO",
                cvss_score=0.0,
                cwe_id=None,
                owasp_category="A05:2021-Security Misconfiguration",
                file_path=None,
                line_number=None,
                endpoint_url=target_url,
                http_method="GET",
                evidence=redact_sensitive_text(primary.error or "connection refused"),
                remediation="Start the authorized target application or verify host/port routing.",
            ).with_fingerprint()
        )

    duration_ms = int((time.perf_counter() - started) * 1000)
    target_unreachable = primary.status_code == 0 and not primary.redirect_blocked
    scan_error = (
        f"Target endpoint unreachable: {primary.error or 'connection failed'}"
        if target_unreachable
        else None
    )
    raw_payload: dict[str, object] = {
        "mode": "BUILTIN_HTTP_DAST",
        "target_url": redact_url_credentials(target_url),
        "profile": normalized_profile,
        "http_status": primary.status_code,
        "target_reachable": not target_unreachable,
        "urls_crawled": [redact_url_credentials(u) for u in crawled_urls],
        "tls": tls_meta,
        "findings_count": len(findings),
        "results": [f.to_dict() for f in findings],
    }
    return ScannerExecutionResult(
        scanner="OWASP_ZAP",
        scan_type="VULNERABILITY",
        mode="BUILTIN_HTTP_DAST",
        exit_code=1 if target_unreachable else 0,
        duration_ms=duration_ms,
        files_scanned=len(crawled_urls),
        findings=findings,
        raw_payload=raw_payload,
        error=scan_error,
        fallback_used=fallback_used,
        fallback_reason=fallback_reason,
        advisory_db_version=BUILTIN_DAST_VERSION,
    ).finalized()
