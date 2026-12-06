"""Scoped HTTP/1.1 & TLS probe helpers shared across Phase 6 DAST and API security adapters."""

from __future__ import annotations

import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from sentinelx_security.scope_guard import AllowlistGuard

MAX_RESPONSE_BYTES = 65536
_SENSITIVE_HEADER_NAMES = frozenset({"authorization", "cookie", "set-cookie", "x-api-key"})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents urllib from following unvalidated redirect targets automatically."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


@dataclass(frozen=True)
class HttpProbeOutcome:
    """Captured HTTP response envelope from a single scope-guarded probe."""

    url: str
    method: str
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    raw_headers: list[tuple[str, str]] = field(default_factory=list)
    body_text: str = ""
    redirect_location: str | None = None
    redirect_blocked: bool = False
    redirect_block_reason: str | None = None
    duration_ms: int = 0
    error: str | None = None

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").lower()

    @property
    def is_html(self) -> bool:
        return "text/html" in self.content_type

    @property
    def is_json(self) -> bool:
        ctype = self.content_type
        if "json" in ctype:
            return True
        stripped = self.body_text.lstrip()
        return stripped.startswith("{") or stripped.startswith("[")


@dataclass(frozen=True)
class TlsInspectionResult:
    """Captured TLS/SSL posture for the target origin."""

    is_https: bool
    protocol_version: str | None = None
    cipher_name: str | None = None
    cert_valid: bool = False
    cert_error: str | None = None


class _LinkExtractor(HTMLParser):
    """Lightweight HTML anchor & form action extractor for same-origin DAST crawling."""

    def __init__(self) -> None:
        super().__init__()
        self.candidates: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "a" and attr_map.get("href"):
            self.candidates.append(str(attr_map["href"]))
        elif tag == "form" and attr_map.get("action"):
            self.candidates.append(str(attr_map["action"]))


def resolve_authorized_url(
    base_url: str, candidate: str, guard: AllowlistGuard
) -> str | None:
    """Resolves a relative or absolute URL against base_url if strictly allowed by guard."""
    resolved = urljoin(base_url, candidate.strip())
    parsed = urlparse(resolved)
    if parsed.scheme not in {"http", "https"}:
        return None
    if not guard.validate(resolved).authorized:
        return None
    return resolved


def redact_header_value(name: str, value: str) -> str:
    """Redacts sensitive auth/cookie values before storing header metadata."""
    if name.lower() not in _SENSITIVE_HEADER_NAMES:
        return value
    return "[REDACTED]"


def _build_ssl_context(verify: bool = True) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _extract_headers(headers_obj: object) -> tuple[dict[str, str], list[tuple[str, str]]]:
    lower_map: dict[str, str] = {}
    pairs: list[tuple[str, str]] = []
    raw_items = getattr(headers_obj, "raw_items", None)
    iterator = raw_items() if callable(raw_items) else getattr(headers_obj, "items", list)()
    for name, val in iterator:
        k = str(name)
        v = str(val)
        pairs.append((k.lower(), v))
        lower_map[k.lower()] = f"{lower_map[k.lower()]}, {v}" if k.lower() in lower_map else v
    return lower_map, pairs


def scoped_http_request(
    url: str,
    guard: AllowlistGuard,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body_bytes: bytes | None = None,
    timeout_s: float = 4.0,
    follow_redirects: bool = False,
    max_redirects: int = 2,
    verify_tls: bool = True,
) -> HttpProbeOutcome:
    """Executes an AllowlistGuard-enforced HTTP/1.1 request with safe redirect checks."""
    guard.assert_authorized(url)
    current_url = url
    req_headers = {"User-Agent": "SentinelX-SecurityProbe/1.0", "Connection": "close"}
    if headers:
        req_headers.update(headers)

    started = time.perf_counter()
    hops = 0
    while True:
        guard.assert_authorized(current_url)
        request = urllib.request.Request(
            current_url,
            data=body_bytes,
            headers=req_headers,
            method=method.upper(),
        )
        ssl_ctx = _build_ssl_context(verify=verify_tls)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl_ctx),
        )
        try:
            with opener.open(request, timeout=timeout_s) as resp:
                lower_map, raw_pairs = _extract_headers(resp.headers)
                payload = resp.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
                return HttpProbeOutcome(
                    url=current_url,
                    method=method.upper(),
                    status_code=int(getattr(resp, "status", 200)),
                    headers=lower_map,
                    raw_headers=raw_pairs,
                    body_text=payload,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                )
        except urllib.error.HTTPError as err:
            lower_map, raw_pairs = _extract_headers(err.headers)
            payload = ""
            try:
                payload = err.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
            except Exception:
                payload = ""
            location = lower_map.get("location")
            if err.code in {301, 302, 303, 307, 308} and location:
                resolved_loc = urljoin(current_url, location)
                loc_check = guard.validate(resolved_loc)
                if not loc_check.authorized:
                    return HttpProbeOutcome(
                        url=current_url,
                        method=method.upper(),
                        status_code=int(err.code),
                        headers=lower_map,
                        raw_headers=raw_pairs,
                        body_text=payload,
                        redirect_location=resolved_loc,
                        redirect_blocked=True,
                        redirect_block_reason=loc_check.reason,
                        duration_ms=int((time.perf_counter() - started) * 1000),
                    )
                if follow_redirects and hops < max_redirects:
                    current_url = resolved_loc
                    hops += 1
                    continue
                return HttpProbeOutcome(
                    url=current_url,
                    method=method.upper(),
                    status_code=int(err.code),
                    headers=lower_map,
                    raw_headers=raw_pairs,
                    body_text=payload,
                    redirect_location=resolved_loc,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                )
            return HttpProbeOutcome(
                url=current_url,
                method=method.upper(),
                status_code=int(err.code),
                headers=lower_map,
                raw_headers=raw_pairs,
                body_text=payload,
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return HttpProbeOutcome(
                url=current_url,
                method=method.upper(),
                status_code=0,
                error=str(exc),
                duration_ms=int((time.perf_counter() - started) * 1000),
            )


def inspect_tls_endpoint(
    target_url: str, guard: AllowlistGuard, timeout_s: float = 3.0
) -> TlsInspectionResult:
    """Inspects HTTPS protocol version and certificate trust without modifying target state."""
    guard.assert_authorized(target_url)
    parsed = urlparse(target_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return TlsInspectionResult(is_https=False)

    port = parsed.port or 443
    try:
        ctx = _build_ssl_context(verify=True)
        with (
            socket.create_connection((parsed.hostname, port), timeout=timeout_s) as sock,
            ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock,
        ):
            cipher = ssock.cipher()
            return TlsInspectionResult(
                is_https=True,
                protocol_version=ssock.version(),
                cipher_name=cipher[0] if cipher else None,
                cert_valid=True,
            )
    except ssl.SSLCertVerificationError as exc:
        protocol_version, cipher_name = _read_unverified_tls_metadata(
            parsed.hostname, port, timeout_s
        )
        return TlsInspectionResult(
            is_https=True,
            protocol_version=protocol_version,
            cipher_name=cipher_name,
            cert_valid=False,
            cert_error=str(exc),
        )
    except OSError as exc:
        return TlsInspectionResult(is_https=True, cert_valid=False, cert_error=str(exc))


def _read_unverified_tls_metadata(
    hostname: str, port: int, timeout_s: float
) -> tuple[str | None, str | None]:
    try:
        ctx = _build_ssl_context(verify=False)
        with (
            socket.create_connection((hostname, port), timeout=timeout_s) as sock,
            ctx.wrap_socket(sock, server_hostname=hostname) as ssock,
        ):
            cipher = ssock.cipher()
            return ssock.version(), (cipher[0] if cipher else None)
    except OSError:
        return None, None


def extract_same_origin_links(
    base_url: str, html_body: str, guard: AllowlistGuard, limit: int = 6
) -> list[str]:
    """Extracts unique same-host HTTP(S) links discovered in an HTML document."""
    if not html_body:
        return []
    parser = _LinkExtractor()
    try:
        parser.feed(html_body[:MAX_RESPONSE_BYTES])
    except Exception:
        return []
    base_host = (urlparse(base_url).hostname or "").lower()
    seen: set[str] = {base_url}
    links: list[str] = []
    for raw in parser.candidates:
        resolved = resolve_authorized_url(base_url, raw, guard)
        if not resolved:
            continue
        if (urlparse(resolved).hostname or "").lower() != base_host:
            continue
        if resolved not in seen:
            seen.add(resolved)
            links.append(resolved)
        if len(links) >= limit:
            break
    return links


def discover_openapi_paths(
    target_url: str, guard: AllowlistGuard, limit: int = 6
) -> list[str]:
    """Discovers JSON API GET routes from OpenAPI endpoints if exposed without auth."""
    discovered: list[str] = []
    seen: set[str] = set()
    for suffix in ("/v3/api-docs", "/openapi.json", "/swagger.json"):
        spec_url = urljoin(target_url.rstrip("/") + "/", suffix.lstrip("/"))
        outcome = scoped_http_request(spec_url, guard, method="GET", timeout_s=2.5)
        if outcome.status_code != 200 or not outcome.is_json:
            continue
        try:
            doc = json.loads(outcome.body_text)
        except json.JSONDecodeError:
            continue
        paths = doc.get("paths")
        if not isinstance(paths, dict):
            continue
        for route in paths:
            if not isinstance(route, str) or not route.startswith("/"):
                continue
            sample_route = route.replace("{id}", "1").replace("{projectKey}", "DEMO")
            if "{" in sample_route:
                continue
            full_url = resolve_authorized_url(target_url, sample_route, guard)
            if full_url and full_url not in seen:
                seen.add(full_url)
                discovered.append(full_url)
            if len(discovered) >= limit:
                return discovered
    return discovered
