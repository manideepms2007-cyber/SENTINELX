"""Phase 7 Zero-Config Live Target & Repository Auto-Discovery + Stack Detection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlparse

from sentinelx_security.scanners.http_client import (
    discover_openapi_paths,
    extract_same_origin_links,
    scoped_http_request,
)
from sentinelx_security.scanners.models import redact_url_credentials
from sentinelx_security.scope_guard import AllowlistGuard

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class _DiscoveryHtmlParser(HTMLParser):
    """Extracts form inputs, password fields, and client framework hints from target HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict[str, object]] = []
        self._current_form: dict[str, object] | None = None
        self.has_login_form = False
        self.framework_markers: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        lower_tag = tag.lower()
        if lower_tag == "form":
            self._current_form = {
                "action": attr_map.get("action") or "",
                "method": (attr_map.get("method") or "GET").upper(),
                "inputs": 0,
                "has_password_field": False,
            }
        elif lower_tag == "input" and self._current_form is not None:
            self._current_form["inputs"] = int(self._current_form["inputs"]) + 1
            input_type = attr_map.get("type", "text").lower()
            input_name = attr_map.get("name", "").lower()
            if input_type == "password" or "pass" in input_name:
                self._current_form["has_password_field"] = True
                self.has_login_form = True
        elif "ng-version" in attr_map or "ng-app" in attr_map:
            self.framework_markers.add("Angular")
        elif attr_map.get("id") in {"root", "__next", "app"}:
            if attr_map.get("id") == "__next":
                self.framework_markers.add("Next.js")
            else:
                self.framework_markers.add("React / SPA")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


@dataclass(frozen=True)
class TargetDiscoveryResult:
    target_url: str
    reachable: bool
    http_status: int
    page_title: str | None = None
    detected_stack: list[str] = field(default_factory=list)
    discovered_routes: list[str] = field(default_factory=list)
    api_endpoints: list[str] = field(default_factory=list)
    forms: list[dict[str, object]] = field(default_factory=list)
    auth_detected: bool = False
    auth_signals: list[str] = field(default_factory=list)
    recommended_mode: str = "BLACK_BOX"
    recommended_categories: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "target_url": self.target_url,
            "reachable": self.reachable,
            "http_status": self.http_status,
            "page_title": self.page_title,
            "detected_stack": list(self.detected_stack),
            "discovered_routes": list(self.discovered_routes),
            "api_endpoints": list(self.api_endpoints),
            "forms": list(self.forms),
            "auth_detected": self.auth_detected,
            "auth_signals": list(self.auth_signals),
            "recommended_mode": self.recommended_mode,
            "recommended_categories": list(self.recommended_categories),
            "limitations": list(self.limitations),
        }


def _detect_stack_from_http(
    headers: dict[str, str],
    body: str,
    api_paths: list[str],
    parser: _DiscoveryHtmlParser,
) -> list[str]:
    stack: list[str] = []

    def _add(item: str) -> None:
        if item not in stack:
            stack.append(item)

    server_hdr = headers.get("server", "").lower()
    powered_by = headers.get("x-powered-by", "").lower()
    set_cookie = headers.get("set-cookie", "").lower()
    lower_body = body.lower()

    if "express" in powered_by:
        _add("Express.js (Node.js)")
    if "next.js" in powered_by or "/_next/" in body:
        _add("Next.js")
    if "nginx" in server_hdr:
        _add("Nginx")
    if "apache" in server_hdr:
        _add("Apache HTTPD")
    if "uvicorn" in server_hdr or "starlette" in server_hdr or "fastapi" in lower_body:
        _add("FastAPI / Python ASGI")
    if "werkzeug" in server_hdr or "flask" in server_hdr:
        _add("Flask / Werkzeug")
    if "jsessionid" in set_cookie or "spring" in headers.get("x-application-context", "").lower():
        _add("Java / Spring Boot")
    if "csrftoken" in set_cookie or "csrfmiddlewaretoken" in lower_body:
        _add("Django")
    if "juice shop" in lower_body or "/rest/user/login" in lower_body:
        _add("OWASP Juice Shop")
    for marker in sorted(parser.framework_markers):
        _add(marker)
    if api_paths:
        _add("OpenAPI / Swagger REST API")
    if "graphql" in lower_body or any("/graphql" in p for p in api_paths):
        _add("GraphQL")
    if not stack and headers:
        _add("HTTP Web Service")
    return stack


def discover_target_stack(
    target_url: str,
    guard: AllowlistGuard,
    *,
    has_repository_url: bool = False,
) -> TargetDiscoveryResult:
    """Probes an allowlisted target URL cleanly to infer technology stack, routes, forms & auth."""
    guard.assert_authorized(target_url)
    safe_target = redact_url_credentials(target_url)
    primary = scoped_http_request(target_url, guard, method="GET", timeout_s=4.5)

    if primary.status_code == 0:
        return TargetDiscoveryResult(
            target_url=safe_target,
            reachable=False,
            http_status=0,
            recommended_mode="FULL" if has_repository_url else "BLACK_BOX",
            recommended_categories=[
                "FUNCTIONAL_QA",
                "API_TESTING",
                "SECURITY_TESTING",
                "CONFIGURATION_TESTING",
            ],
            limitations=[
                f"Target could not be reached ({primary.error or 'connection refused'}); "
                "technology detection skipped — verify target availability or configure manually."
            ],
        )

    parser = _DiscoveryHtmlParser()
    if primary.body_text:
        parser.feed(primary.body_text)

    title_match = _TITLE_RE.search(primary.body_text or "")
    page_title = title_match.group(1).strip() if title_match else None

    routes = extract_same_origin_links(target_url, primary.body_text, guard, limit=20)
    api_endpoints = discover_openapi_paths(target_url, guard, limit=12)
    detected_stack = _detect_stack_from_http(
        primary.headers, primary.body_text, api_endpoints, parser
    )

    auth_signals: list[str] = []
    if primary.status_code in {401, 403} or "www-authenticate" in primary.headers:
        auth_signals.append(
            f"HTTP {primary.status_code} / WWW-Authenticate barrier on landing route"
        )
    if parser.has_login_form:
        auth_signals.append("HTML password login form detected")
    if any(
        tok in r.lower()
        for r in routes + api_endpoints
        for tok in ("/login", "/auth", "/token")
    ):
        auth_signals.append("Authentication route path discovered")
    if "authorization" in primary.headers.get("access-control-allow-headers", "").lower():
        auth_signals.append("CORS Authorization header accepted")

    recommended_categories: list[str] = [
        "FUNCTIONAL_QA",
        "CONFIGURATION_TESTING",
        "SECURITY_TESTING",
    ]
    if primary.is_html or parser.forms:
        recommended_categories.extend(
            ["UI_TESTING", "ACCESSIBILITY_TESTING", "COMPATIBILITY_TESTING"]
        )
    if api_endpoints or primary.is_json or any("API" in s for s in detected_stack):
        recommended_categories.append("API_TESTING")
    if has_repository_url:
        recommended_categories.append("DEPENDENCY_TESTING")
    recommended_categories.extend(["PERFORMANCE_TESTING", "REGRESSION_TESTING"])

    # Deduplicate preserving order cleanly
    dedup_cats = list(dict.fromkeys(recommended_categories))
    recommended_mode = "FULL" if has_repository_url else "BLACK_BOX"

    limitations: list[str] = []
    if urlparse(target_url).scheme == "http":
        limitations.append(
            "Target uses HTTP; TLS cipher inspection skipped unless HTTPS is configured."
        )
    if primary.status_code in {401, 403} and not primary.body_text:
        limitations.append(
            "Landing route requires authentication; "
            "supply auth headers for deeper API discovery."
        )

    return TargetDiscoveryResult(
        target_url=safe_target,
        reachable=True,
        http_status=primary.status_code,
        page_title=page_title,
        detected_stack=detected_stack,
        discovered_routes=[redact_url_credentials(r) for r in routes],
        api_endpoints=[redact_url_credentials(ep) for ep in api_endpoints],
        forms=parser.forms[:12],
        auth_detected=bool(auth_signals),
        auth_signals=auth_signals,
        recommended_mode=recommended_mode,
        recommended_categories=dedup_cats,
        limitations=limitations,
    )
