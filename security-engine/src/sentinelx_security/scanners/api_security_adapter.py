"""Authorized API Security adapter (JWT, BOLA/IDOR, BFLA, Error & Rate-Limit probes)."""

from __future__ import annotations

import base64
import json
import re
import time
from urllib.parse import parse_qsl, urljoin, urlparse

from sentinelx_security.scanners.http_client import (
    HttpProbeOutcome,
    discover_openapi_paths,
    resolve_authorized_url,
    scoped_http_request,
)
from sentinelx_security.scanners.models import (
    NormalizedFinding,
    ScannerExecutionResult,
    redact_sensitive_text,
    redact_url_credentials,
)
from sentinelx_security.scope_guard import AllowlistGuard

_SENSITIVE_DATA_FIELDS = frozenset(
    {"password", "passwordhash", "secret", "token", "apikey", "api_key", "ssn", "balance", "email"}
)
_ADMIN_PATH_HINTS = ("/admin", "/roles", "/config", "/audit", "/internal")
_SENSITIVE_PROPERTY_LEAK_FIELDS = frozenset(
    {"passwordhash", "password_hash", "password", "ssn", "secret", "apikey", "api_key"}
)
_OBJECT_ID_PATTERN = re.compile(r"(/\d+|/[0-9a-fA-F-]{8,})(?:$|\?)")
_TRACE_PATTERNS = (
    "traceback (most recent call last)",
    "java.lang.nullpointerexception",
    "sqlsyntaxerrorexception",
    "sqlite3.operationalerror",
    "pg8000.",
    "at org.springframework.",
    "referenceerror:",
    "syntaxerror:",
)

_PROBE_JWT_CLAIMS = base64.urlsafe_b64encode(
    b'{"sub":"sentinelx-probe","role":"ADMINISTRATOR"}'
).decode().rstrip("=")
_ALG_NONE_JWT = (
    base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    + f".{_PROBE_JWT_CLAIMS}."
)
_TAMPERED_HS256_JWT = (
    base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    + f".{_PROBE_JWT_CLAIMS}.invalid_signature_bytes"
)


def _json_contains_sensitive_keys(body_text: str) -> list[str]:
    try:
        parsed = json.loads(body_text)
    except json.JSONDecodeError:
        return []
    found: set[str] = set()

    def _walk(node: object, depth: int) -> None:
        if depth > 4:
            return
        if isinstance(node, dict):
            for key, val in node.items():
                if str(key).lower() in _SENSITIVE_DATA_FIELDS and val not in (None, "", []):
                    found.add(str(key))
                _walk(val, depth + 1)
        elif isinstance(node, list):
            for item in node[:5]:
                _walk(item, depth + 1)

    _walk(parsed, 0)
    return sorted(found)


def _collect_candidate_endpoints(
    target_url: str,
    guard: AllowlistGuard,
    api_endpoints: list[str] | None,
    profile: str = "SAFE",
) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []

    def _add(raw_url: str | None) -> None:
        if raw_url and raw_url not in seen:
            seen.add(raw_url)
            urls.append(raw_url)

    for entry in api_endpoints or []:
        _add(resolve_authorized_url(target_url, entry, guard))
    if profile != "PASSIVE":
        doc_limit = 6 if profile == "SAFE" else 12
        for doc_route in discover_openapi_paths(target_url, guard, limit=doc_limit):
            _add(doc_route)
    _add(target_url)
    cap = 4 if profile == "PASSIVE" else (8 if profile == "SAFE" else 16)
    return urls[:cap]


def _probe_jwt_validation(
    endpoints: list[str],
    guard: AllowlistGuard,
    auth_headers: dict[str, str] | None,
    profile: str,
) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    if auth_headers:
        for hdr_name, hdr_val in auth_headers.items():
            if hdr_name.lower() == "authorization" and hdr_val.lower().startswith("bearer "):
                token_parts = hdr_val.split(" ", 1)[1].strip().split(".")
                if len(token_parts) >= 2:
                    try:
                        padded = token_parts[0] + "=" * (-len(token_parts[0]) % 4)
                        hdr_json = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
                        if str(hdr_json.get("alg", "")).lower() == "none":
                            findings.append(
                                NormalizedFinding(
                                    scanner="API_SECURITY",
                                    scan_type="API_SECURITY",
                                    rule_id="api.auth.caller-jwt-alg-none",
                                    title="Supplied JWT uses insecure 'none' signing algorithm",
                                    description=(
                                        "JWT header uses alg=none without signature verification."
                                    ),
                                    severity="CRITICAL",
                                    cvss_score=9.1,
                                    cwe_id="CWE-347",
                                    owasp_category="API2:2023-Broken Authentication",
                                    file_path=None,
                                    line_number=None,
                                    endpoint_url=endpoints[0] if endpoints else None,
                                    http_method="GET",
                                    evidence="JWT header alg=none",
                                    remediation=(
                                        "Reject unsigned JWTs and enforce strong HMAC/asymmetric "
                                        "signing."
                                    ),
                                    category="API_TESTING",
                                ).with_fingerprint()
                            )
                    except Exception:
                        pass

    if profile == "PASSIVE":
        return findings

    jwt_limit = 10 if profile == "STANDARD" else 5
    for endpoint in endpoints[:jwt_limit]:
        path = urlparse(endpoint).path.lower()
        if path in {"", "/"} or "health" in path:
            continue
        anon = scoped_http_request(endpoint, guard, method="GET", timeout_s=3.0)
        if anon.status_code not in {401, 403}:
            continue
        for rule_id, label, token in (
            ("api.auth.jwt-alg-none-bypass", "unsigned alg=none JWT", _ALG_NONE_JWT),
            (
                "api.auth.jwt-invalid-signature-bypass",
                "tampered-signature JWT",
                _TAMPERED_HS256_JWT,
            ),
        ):
            probe = scoped_http_request(
                endpoint,
                guard,
                method="GET",
                headers={"Authorization": f"Bearer {token}"},
                timeout_s=3.0,
            )
            if 200 <= probe.status_code < 300 and probe.is_json:
                findings.append(
                    NormalizedFinding(
                        scanner="API_SECURITY",
                        scan_type="API_SECURITY",
                        rule_id=rule_id,
                        title=f"Protected API accepts {label} without valid signature",
                        description=(
                            f"Endpoint {endpoint} rejected anon access (HTTP {anon.status_code}) "
                            f"but returned HTTP {probe.status_code} for a {label}."
                        ),
                        severity="CRITICAL",
                        cvss_score=9.3,
                        cwe_id="CWE-347",
                        owasp_category="API2:2023-Broken Authentication",
                        file_path=None,
                        line_number=None,
                        endpoint_url=endpoint,
                        http_method="GET",
                        evidence=f"anon={anon.status_code} -> {label}={probe.status_code}",
                        remediation=(
                            "Enforce strict JWT signature and algorithm allowlist checks."
                        ),
                        category="API_TESTING",
                    ).with_fingerprint()
                )
    return findings


def _probe_bola_and_bfla(
    endpoints: list[str],
    guard: AllowlistGuard,
    auth_headers: dict[str, str] | None,
    secondary_auth_headers: dict[str, str] | None,
    profile: str,
) -> list[NormalizedFinding]:
    if profile == "PASSIVE":
        return []
    findings: list[NormalizedFinding] = []
    limit = 12 if profile == "STANDARD" else 6
    for endpoint in endpoints[:limit]:
        path = urlparse(endpoint).path.lower()
        is_object_route = bool(_OBJECT_ID_PATTERN.search(endpoint))
        is_admin_route = any(hint in path for hint in _ADMIN_PATH_HINTS)

        anon = scoped_http_request(endpoint, guard, method="GET", timeout_s=3.0)
        if anon.status_code == 200 and anon.is_json and not anon.is_html:
            sensitive = _json_contains_sensitive_keys(anon.body_text)
            if is_admin_route and "health" not in path:
                findings.append(
                    NormalizedFinding(
                        scanner="API_SECURITY",
                        scan_type="API_SECURITY",
                        rule_id="api.bfla.admin-endpoint-unprotected",
                        title="Administrative API endpoint accessible without authorization",
                        description=(
                            f"Unauthenticated GET {endpoint} returned HTTP 200 JSON payload."
                        ),
                        severity="CRITICAL",
                        cvss_score=8.5,
                        cwe_id="CWE-285",
                        owasp_category="API5:2023-Broken Function Level Authorization",
                        file_path=None,
                        line_number=None,
                        endpoint_url=endpoint,
                        http_method="GET",
                        evidence=redact_sensitive_text(anon.body_text, max_len=200),
                        remediation=(
                            "Enforce server-side role/privilege checks on all admin endpoints."
                        ),
                        category="API_TESTING",
                    ).with_fingerprint()
                )
            elif is_object_route and sensitive:
                findings.append(
                    NormalizedFinding(
                        scanner="API_SECURITY",
                        scan_type="API_SECURITY",
                        rule_id="api.bola.unauthenticated-object-access",
                        title="BOLA / IDOR: Object endpoint exposes sensitive fields anonymously",
                        description=(
                            f"Object resource {endpoint} returned HTTP 200 containing fields: "
                            f"{', '.join(sensitive)}."
                        ),
                        severity="HIGH",
                        cvss_score=7.8,
                        cwe_id="CWE-639",
                        owasp_category="API1:2023-Broken Object Level Authorization",
                        file_path=None,
                        line_number=None,
                        endpoint_url=endpoint,
                        http_method="GET",
                        evidence=redact_sensitive_text(anon.body_text, max_len=200),
                        remediation="Verify caller ownership/tenant scope on every object lookup.",
                        category="API_TESTING",
                    ).with_fingerprint()
                )

        if auth_headers and secondary_auth_headers and (is_object_route or is_admin_route):
            primary_res = scoped_http_request(
                endpoint, guard, method="GET", headers=auth_headers, timeout_s=3.0
            )
            secondary_res = scoped_http_request(
                endpoint, guard, method="GET", headers=secondary_auth_headers, timeout_s=3.0
            )
            if (
                primary_res.status_code == 200
                and secondary_res.status_code == 200
                and secondary_res.is_json
                and secondary_res.body_text.strip() not in {"", "[]", "{}"}
            ):
                rule_id = (
                    "api.bfla.cross-role-function-bypass"
                    if is_admin_route
                    else "api.bola.cross-tenant-idor"
                )
                owasp = (
                    "API5:2023-Broken Function Level Authorization"
                    if is_admin_route
                    else "API1:2023-Broken Object Level Authorization"
                )
                title = (
                    "BFLA: Low-privilege caller executed administrative API endpoint"
                    if is_admin_route
                    else "BOLA / IDOR: Secondary tenant read primary tenant object"
                )
                findings.append(
                    NormalizedFinding(
                        scanner="API_SECURITY",
                        scan_type="API_SECURITY",
                        rule_id=rule_id,
                        title=title,
                        description=(
                            f"Secondary auth context received HTTP 200 JSON from {endpoint}."
                        ),
                        severity="CRITICAL",
                        cvss_score=8.6,
                        cwe_id="CWE-639" if not is_admin_route else "CWE-285",
                        owasp_category=owasp,
                        file_path=None,
                        line_number=None,
                        endpoint_url=endpoint,
                        http_method="GET",
                        evidence=redact_sensitive_text(secondary_res.body_text, max_len=200),
                        remediation="Enforce strict per-object tenant/role ownership predicates.",
                        category="API_TESTING",
                    ).with_fingerprint()
                )
    return findings


def _probe_error_handling(
    target_url: str, endpoints: list[str], guard: AllowlistGuard, profile: str
) -> list[NormalizedFinding]:
    if profile == "PASSIVE":
        return []
    findings: list[NormalizedFinding] = []
    probe_urls = [urljoin(target_url.rstrip("/") + "/", "api/__sentinelx_nonexistent_404")]
    for ep in endpoints[:2]:
        clean_ep = redact_url_credentials(ep)
        sep = "&" if "?" in clean_ep else "?"
        probe_urls.append(f"{clean_ep}{sep}id=__sentinelx_invalid'")

    for url in probe_urls:
        outcome = scoped_http_request(url, guard, method="GET", timeout_s=3.0)
        if outcome.status_code == 0 or outcome.is_html:
            continue
        lowered = outcome.body_text.lower()
        matched_trace = next((pat for pat in _TRACE_PATTERNS if pat in lowered), None)
        if matched_trace:
            safe_url = redact_url_credentials(url)
            findings.append(
                NormalizedFinding(
                    scanner="API_SECURITY",
                    scan_type="API_SECURITY",
                    rule_id="api.error.stack-trace-disclosure",
                    title="API error response exposes internal stack trace or runtime details",
                    description=(
                        f"GET {safe_url} returned HTTP {outcome.status_code} "
                        f"matching '{matched_trace}'."
                    ),
                    severity="MEDIUM",
                    cvss_score=5.3,
                    cwe_id="CWE-209",
                    owasp_category="API8:2023-Security Misconfiguration",
                    file_path=None,
                    line_number=None,
                    endpoint_url=safe_url,
                    http_method="GET",
                    evidence=redact_sensitive_text(outcome.body_text, max_len=220),
                    remediation=(
                        "Return generic JSON error envelopes and log stack traces server-side."
                    ),
                    category="API_TESTING",
                ).with_fingerprint()
            )
            break
    return findings


def _probe_rate_limiting(
    target_url: str, endpoints: list[str], guard: AllowlistGuard, profile: str
) -> list[NormalizedFinding]:
    if profile == "PASSIVE":
        return []
    burst = 6 if profile == "STANDARD" else 4
    probe_url = endpoints[0] if endpoints else target_url
    saw_limit = False
    outcomes: list[HttpProbeOutcome] = []
    for _ in range(burst):
        res = scoped_http_request(probe_url, guard, method="GET", timeout_s=2.5)
        outcomes.append(res)
        if res.status_code == 429 or any(
            k in res.headers for k in ("x-ratelimit-limit", "ratelimit-limit", "retry-after")
        ):
            saw_limit = True
            break

    reachable = any(o.status_code > 0 for o in outcomes)
    if not reachable or saw_limit:
        return []

    route_path = urlparse(probe_url).path.lower()
    is_auth_route = any(tok in route_path for tok in ("login", "auth", "token"))
    return [
        NormalizedFinding(
            scanner="API_SECURITY",
            scan_type="API_SECURITY",
            rule_id="api.ratelimit.missing-throttling",
            title="No API rate-limiting headers or 429 throttling detected across burst probe",
            description=(
                f"Sequential {burst}-request probe to {probe_url} returned HTTP "
                f"{outcomes[-1].status_code} with no RateLimit or Retry-After headers."
            ),
            severity="MEDIUM" if is_auth_route else "LOW",
            cvss_score=5.3 if is_auth_route else 3.7,
            cwe_id="CWE-770",
            owasp_category="API4:2023-Unrestricted Resource Consumption",
            file_path=None,
            line_number=None,
            endpoint_url=probe_url,
            http_method="GET",
            evidence=(
                f"{burst} requests completed cleanly (last HTTP {outcomes[-1].status_code}), "
                "no RateLimit headers"
            ),
            remediation=(
                "Enforce per-IP/per-identity rate limits and return X-RateLimit-*/429 headers."
            ),
            category="API_TESTING",
        ).with_fingerprint()
    ]


def _probe_excessive_data_exposure(
    endpoints: list[str], guard: AllowlistGuard, profile: str
) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    limit = 4 if profile == "PASSIVE" else (12 if profile == "STANDARD" else 6)
    for endpoint in endpoints[:limit]:
        if _OBJECT_ID_PATTERN.search(endpoint):
            continue
        probe = scoped_http_request(endpoint, guard, method="GET", timeout_s=3.0)
        if probe.status_code != 200 or not probe.is_json or probe.is_html:
            continue
        leaked = [
            key
            for key in _json_contains_sensitive_keys(probe.body_text)
            if key.lower() in _SENSITIVE_PROPERTY_LEAK_FIELDS
        ]
        if leaked:
            findings.append(
                NormalizedFinding(
                    scanner="API_SECURITY",
                    scan_type="API_SECURITY",
                    rule_id="api.exposure.excessive-property-leak",
                    title="API3 Excessive Data Exposure: Sensitive attributes in JSON response",
                    description=(
                        f"Endpoint {endpoint} returned sensitive internal fields: "
                        f"{', '.join(leaked)}."
                    ),
                    severity="HIGH",
                    cvss_score=7.5,
                    cwe_id="CWE-200",
                    owasp_category="API3:2023-Broken Object Property Level Authorization",
                    file_path=None,
                    line_number=None,
                    endpoint_url=endpoint,
                    http_method="GET",
                    evidence=f"Exposed sensitive keys: {', '.join(leaked)}",
                    remediation=(
                        "Project strict output DTOs excluding hashes, secrets, and raw tokens."
                    ),
                    category="API_TESTING",
                ).with_fingerprint()
            )
    return findings


def _probe_graphql_introspection(
    target_url: str, guard: AllowlistGuard, profile: str
) -> list[NormalizedFinding]:
    if profile == "PASSIVE":
        return []
    gql_url = urljoin(
        target_url.rstrip("/") + "/", "graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D"
    )
    probe = scoped_http_request(gql_url, guard, method="GET", timeout_s=3.0)
    if probe.status_code == 200 and probe.is_json and "__schema" in probe.body_text:
        return [
            NormalizedFinding(
                scanner="API_SECURITY",
                scan_type="API_SECURITY",
                rule_id="api.graphql.introspection-enabled",
                title="GraphQL schema introspection enabled publicly",
                description=f"GET {gql_url} disclosed GraphQL __schema metadata.",
                severity="MEDIUM",
                cvss_score=5.3,
                cwe_id="CWE-200",
                owasp_category="API8:2023-Security Misconfiguration",
                file_path=None,
                line_number=None,
                endpoint_url=gql_url.split("?", 1)[0],
                http_method="GET",
                evidence=redact_sensitive_text(probe.body_text, max_len=180),
                remediation="Disable GraphQL introspection queries in non-local deployments.",
                category="API_TESTING",
            ).with_fingerprint()
        ]
    return []


_QUERY_SECRET_KEYS = frozenset(
    {"token", "access_token", "api_key", "apikey", "secret", "password", "auth"}
)


def _probe_query_credentials_and_overrides(
    target_url: str,
    endpoints: list[str],
    guard: AllowlistGuard,
    profile: str,
) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for ep in endpoints:
        parsed = urlparse(ep)
        leaked_params = [
            key
            for key, val in parse_qsl(parsed.query, keep_blank_values=False)
            if key.lower() in _QUERY_SECRET_KEYS and val.strip()
        ]
        if leaked_params:
            clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            findings.append(
                NormalizedFinding(
                    scanner="API_SECURITY",
                    scan_type="API_SECURITY",
                    rule_id="api.auth.credentials-in-query-url",
                    title="API credentials or tokens passed in URL query parameters",
                    description=(
                        f"Endpoint {clean_url} embeds sensitive query key(s) "
                        f"({', '.join(sorted(set(leaked_params)))}) in URLs logged by proxies."
                    ),
                    severity="MEDIUM",
                    cvss_score=5.5,
                    cwe_id="CWE-598",
                    owasp_category="API2:2023-Broken Authentication",
                    file_path=None,
                    line_number=None,
                    endpoint_url=clean_url,
                    http_method="GET",
                    evidence=(
                        "Redacted query param(s): "
                        + ", ".join(f"{k}=[REDACTED]" for k in leaked_params)
                    ),
                    remediation="Transmit tokens via Authorization headers instead of URL queries.",
                    category="API_TESTING",
                ).with_fingerprint()
            )

    if profile == "PASSIVE":
        return findings

    base_parsed = urlparse(target_url)
    root_url = f"{base_parsed.scheme}://{base_parsed.netloc}/"
    root_baseline = scoped_http_request(root_url, guard, method="GET", timeout_s=3.0)
    for ep in endpoints[:5]:
        ep_path = urlparse(ep).path or "/"
        if ep_path == "/":
            continue
        anon = scoped_http_request(ep, guard, method="GET", timeout_s=2.5)
        if anon.status_code not in {401, 403}:
            continue
        for hdr_name in ("X-Original-URL", "X-Rewrite-URL"):
            override_res = scoped_http_request(
                root_url,
                guard,
                method="GET",
                headers={hdr_name: ep_path},
                timeout_s=3.0,
            )
            if (
                override_res.status_code == 200
                and override_res.is_json
                and not override_res.is_html
                and (
                    root_baseline.status_code != 200
                    or override_res.body_text != root_baseline.body_text
                )
            ):
                findings.append(
                    NormalizedFinding(
                        scanner="API_SECURITY",
                        scan_type="API_SECURITY",
                        rule_id="api.bfla.header-override-bypass",
                        title=f"Protected route bypassed via {hdr_name} path override header",
                        description=(
                            f"Endpoint {ep} returned HTTP {anon.status_code} directly but "
                            f"responded HTTP 200 JSON when replayed via {hdr_name}: {ep_path}."
                        ),
                        severity="CRITICAL",
                        cvss_score=8.6,
                        cwe_id="CWE-285",
                        owasp_category="API5:2023-Broken Function Level Authorization",
                        file_path=None,
                        line_number=None,
                        endpoint_url=ep,
                        http_method="GET",
                        evidence=f"{hdr_name}: {ep_path} -> HTTP {override_res.status_code}",
                        remediation=(
                            f"Strip untrusted {hdr_name} headers at the gateway/framework."
                        ),
                        category="API_TESTING",
                    ).with_fingerprint()
                )
                break
    return findings


def run_api_security_scan(
    target_url: str,
    guard: AllowlistGuard,
    *,
    profile: str = "SAFE",
    api_endpoints: list[str] | None = None,
    auth_headers: dict[str, str] | None = None,
    secondary_auth_headers: dict[str, str] | None = None,
) -> ScannerExecutionResult:
    """Executes authorized BOLA/IDOR, BFLA, JWT, error handling, and rate-limit API probes."""
    guard.assert_authorized(target_url)
    normalized_profile = (profile or "SAFE").strip().upper()
    if normalized_profile not in {"PASSIVE", "SAFE", "STANDARD"}:
        normalized_profile = "SAFE"

    started = time.perf_counter()
    endpoints = _collect_candidate_endpoints(
        target_url, guard, api_endpoints, profile=normalized_profile
    )

    findings: list[NormalizedFinding] = []
    findings.extend(
        _probe_jwt_validation(endpoints, guard, auth_headers, normalized_profile)
    )
    findings.extend(
        _probe_bola_and_bfla(
            endpoints, guard, auth_headers, secondary_auth_headers, normalized_profile
        )
    )
    findings.extend(_probe_excessive_data_exposure(endpoints, guard, normalized_profile))
    findings.extend(_probe_graphql_introspection(target_url, guard, normalized_profile))
    findings.extend(
        _probe_query_credentials_and_overrides(
            target_url, endpoints, guard, normalized_profile
        )
    )
    findings.extend(_probe_error_handling(target_url, endpoints, guard, normalized_profile))
    findings.extend(_probe_rate_limiting(target_url, endpoints, guard, normalized_profile))

    probe_status_zero = 0
    if normalized_profile != "PASSIVE" and not findings and endpoints:
        probe_check = scoped_http_request(endpoints[0], guard, method="GET", timeout_s=3.5)
        if probe_check.status_code == 0 and not probe_check.redirect_blocked:
            probe_status_zero = 1

    safe_endpoints = [redact_url_credentials(ep) for ep in endpoints]
    safe_target = redact_url_credentials(target_url)
    duration_ms = int((time.perf_counter() - started) * 1000)
    target_unreachable = probe_status_zero == 1 and not findings
    raw_payload: dict[str, object] = {
        "mode": "BUILTIN_API_SECURITY",
        "target_url": safe_target,
        "profile": normalized_profile,
        "target_reachable": not target_unreachable,
        "endpoints_probed": safe_endpoints,
        "findings_count": len(findings),
        "results": [f.to_dict() for f in findings],
    }
    return ScannerExecutionResult(
        scanner="API_SECURITY",
        scan_type="API_SECURITY",
        mode="BUILTIN_API_SECURITY",
        exit_code=1 if target_unreachable else 0,
        duration_ms=duration_ms,
        files_scanned=len(endpoints),
        findings=findings,
        raw_payload=raw_payload,
        error="Target API unreachable across HTTP probes" if target_unreachable else None,
        fallback_used=False,
        advisory_db_version="2026.12.05-api-sec-v2",
    ).finalized()
