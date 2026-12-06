"""Unit and live HTTP integration tests for Phase 6 Black-Box DAST & API Security scanners."""

from __future__ import annotations

import http.server
import json
import threading
import urllib.parse

from fastapi.testclient import TestClient
from sentinelx_security.app import DEFAULT_WORKER_DEV_TOKEN, app

client = TestClient(app, headers={"X-SentinelX-Worker-Token": DEFAULT_WORKER_DEV_TOKEN})


class _FastHTTPServer(http.server.ThreadingHTTPServer):
    request_queue_size = 64
    daemon_threads = True
    allow_reuse_address = True


class _VulnerableTargetHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def _send_text(
        self,
        code: int,
        content_type: str,
        body: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Server", "Apache/2.4.49 (TestLab)")
        if extra_headers:
            for key, val in extra_headers.items():
                self.send_header(key, val)
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_text(
            204,
            "text/plain",
            "",
            {"Allow": "GET, POST, OPTIONS, TRACE"},
        )

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        origin = self.headers.get("Origin", "")
        cors = (
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }
            if origin
            else {}
        )

        if parsed.path == "/":
            self._send_text(
                200,
                "text/html",
                "<html><body><a href='/redirect-out'>External</a></body></html>",
                {
                    **cors,
                    "Set-Cookie": "sid=supersecret123; Path=/",
                },
            )
            return

        if parsed.path == "/redirect-out":
            self._send_text(
                302,
                "text/plain",
                "Redirecting",
                {"Location": "https://untrusted-external.example.org/exfil"},
            )
            return

        if parsed.path == "/.env":
            self._send_text(200, "text/plain", "JWT_SECRET=Bearer sx_live_shouldmask_123456\n")
            return

        if parsed.path == "/.git/HEAD":
            self._send_text(200, "text/plain", "ref: refs/heads/main\n")
            return

        if parsed.path == "/api/users/1":
            self._send_text(
                200,
                "application/json",
                json.dumps({"id": 1, "username": "alice", "email": "alice@sentinelx.local"}),
            )
            return

        if parsed.path == "/api/admin/users":
            self._send_text(
                200,
                "application/json",
                json.dumps([{"id": 1, "role": "ADMINISTRATOR"}]),
            )
            return

        if parsed.path == "/api/private/profile":
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                self._send_text(
                    200,
                    "application/json",
                    json.dumps({"user": "forged", "role": "ADMIN"}),
                )
            else:
                self._send_text(401, "application/json", '{"error":"unauthorized"}')
            return

        if "__sentinelx_nonexistent" in parsed.path or "__sentinelx_invalid" in parsed.query:
            self._send_text(
                500,
                "application/json",
                "Traceback (most recent call last): java.lang.NullPointerException at App.java:42",
            )
            return

        self._send_text(404, "application/json", '{"error":"not found"}')


class _MockZapDaemonHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/JSON/core/view/version/":
            payload = {"version": "2.15.0"}
        elif parsed.path == "/JSON/spider/action/scan/":
            payload = {"scan": "1"}
        elif parsed.path == "/JSON/spider/view/status/":
            payload = {"status": "100"}
        elif parsed.path == "/JSON/alert/view/alerts/":
            payload = {
                "alerts": [
                    {
                        "pluginId": "10038",
                        "alert": "Content Security Policy (CSP) Header Not Set",
                        "description": "CSP header was not detected by OWASP ZAP.",
                        "risk": "Medium",
                        "cweid": "693",
                        "url": "http://127.0.0.1/app",
                        "method": "GET",
                        "evidence": "HTTP/1.1 200 OK",
                        "solution": "Define a Content-Security-Policy header.",
                    }
                ]
            }
        else:
            payload = {}
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def test_engines_endpoint_marks_api_security_active() -> None:
    resp = client.get("/api/v1/engines")
    assert resp.status_code == 200
    engines = {item["id"]: item for item in resp.json()["engines"]}
    assert len(engines) == 5
    assert engines["api-security"]["status"] == "ACTIVE"
    assert engines["api-security"]["target_phase"] == 6


def test_blackbox_endpoint_enforces_allowlist_and_endpoint_scope() -> None:
    for blocked_url in (
        "http://169.254.169.254/latest/meta-data",
        "https://unlisted.example.org/app",
        "http://user:pass@localhost:3001/",
    ):
        res = client.post(
            "/api/v1/scans/blackbox",
            json={
                "target_url": blocked_url,
                "project_key": "DAST_SCOPE",
                "authorized_targets": ["http://localhost:3001", "http://169.254.169.254"],
            },
        )
        assert res.status_code == 403

    bad_endpoint = client.post(
        "/api/v1/scans/blackbox",
        json={
            "target_url": "http://localhost:3001",
            "project_key": "DAST_SCOPE",
            "authorized_targets": ["http://localhost:3001"],
            "api_endpoints": ["http://unlisted.example.org/api/users/1"],
        },
    )
    assert bad_endpoint.status_code == 403


def test_blackbox_scan_detects_dast_and_api_vulnerabilities_over_live_http() -> None:
    with _FastHTTPServer(("127.0.0.1", 0), _VulnerableTargetHandler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{port}"
            raw_token = "Bearer SuperSecretToken99887766"
            resp = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": target,
                    "project_key": "DAST6",
                    "authorized_targets": [target],
                    "profile": "SAFE",
                    "prefer_zap": False,
                    "api_endpoints": [
                        "/api/users/1",
                        "/api/admin/users",
                        "/api/private/profile",
                    ],
                    "auth_headers": {"Authorization": raw_token},
                    "secondary_auth_headers": {"Authorization": "Bearer SecondaryToken112233"},
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["scanners_executed"] == ["OWASP_ZAP", "API_SECURITY"]
            by_scanner = {item["scanner"]: item for item in data["scanner_results"]}

            zap_rules = {f["rule_id"] for f in by_scanner["OWASP_ZAP"]["findings"]}
            assert "zap.http.missing-csp" in zap_rules
            assert "zap.http.server-banner-disclosure" in zap_rules
            assert "zap.cookie.missing-flags.sid" in zap_rules
            assert "zap.http.permissive-cors-origin" in zap_rules
            assert "zap.http.trace-method-enabled" in zap_rules
            assert "zap.http.exposed-dotenv" in zap_rules
            assert "zap.http.exposed-git-head" in zap_rules
            assert "zap.http.out-of-scope-redirect" in zap_rules

            api_rules = {f["rule_id"] for f in by_scanner["API_SECURITY"]["findings"]}
            assert "api.bola.unauthenticated-object-access" in api_rules
            assert "api.bola.cross-tenant-idor" in api_rules
            assert "api.bfla.admin-endpoint-unprotected" in api_rules
            assert "api.auth.jwt-alg-none-bypass" in api_rules
            assert "api.error.stack-trace-disclosure" in api_rules
            assert "api.ratelimit.missing-throttling" in api_rules

            serialized = json.dumps(data)
            assert "SuperSecretToken99887766" not in serialized
            assert "SecondaryToken112233" not in serialized
            assert "sx_live_shouldmask_123456" not in serialized
            for result in data["scanner_results"]:
                assert len(result["payload_sha256"]) == 64
        finally:
            httpd.shutdown()


def test_blackbox_scan_uses_owasp_zap_daemon_when_available() -> None:
    with _FastHTTPServer(("127.0.0.1", 0), _MockZapDaemonHandler) as zap_srv:
        zap_port = zap_srv.server_address[1]
        thread = threading.Thread(target=zap_srv.serve_forever, daemon=True)
        thread.start()
        try:
            resp = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": "http://localhost:3001",
                    "project_key": "ZAP_MOCK",
                    "authorized_targets": ["http://localhost:3001"],
                    "scanners": ["OWASP_ZAP"],
                    "prefer_zap": True,
                    "zap_base_url": f"http://127.0.0.1:{zap_port}",
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["scanners_executed"] == ["OWASP_ZAP"]
            zap_res = data["scanner_results"][0]
            assert zap_res["mode"] == "OWASP_ZAP_DAEMON"
            assert zap_res["findings"][0]["rule_id"] == "zap.plugin.10038"
            assert zap_res["findings"][0]["cwe_id"] == "CWE-693"
        finally:
            zap_srv.shutdown()


def test_expanded_dast_and_api_security_checks() -> None:
    class _ExpandedVulnHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                body = "<html><body><form method='post' action='/submit'></form></body></html>"
                ctype = "text/html"
            elif parsed.path == "/metrics":
                body = "# TYPE http_requests_total counter\nhttp_requests_total 42\n"
                ctype = "text/plain"
            elif parsed.path == "/graphql":
                body = json.dumps({"data": {"__schema": {"types": [{"name": "Query"}]}}})
                ctype = "application/json"
            elif parsed.path == "/api/feed":
                body = json.dumps({"items": [{"user": "bob", "passwordHash": "$2a$10$abc"}]})
                ctype = "application/json"
            else:
                body = "{}"
                ctype = "application/json"
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with _FastHTTPServer(("127.0.0.1", 0), _ExpandedVulnHandler) as srv:
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{port}"
            res = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": target,
                    "project_key": "DAST6_EXP",
                    "authorized_targets": [target],
                    "profile": "SAFE",
                    "prefer_zap": False,
                    "api_endpoints": ["/api/feed"],
                },
            )
            assert res.status_code == 200, res.text
            by_scanner = {item["scanner"]: item for item in res.json()["scanner_results"]}
            zap_rules = {f["rule_id"] for f in by_scanner["OWASP_ZAP"]["findings"]}
            api_rules = {f["rule_id"] for f in by_scanner["API_SECURITY"]["findings"]}
            assert "zap.html.form-missing-csrf-token" in zap_rules
            assert "zap.http.exposed-prometheus-metrics" in zap_rules
            assert "api.graphql.introspection-enabled" in api_rules
            assert "api.exposure.excessive-property-leak" in api_rules
        finally:
            srv.shutdown()


def test_reflected_xss_directory_listing_and_override_bypass_checks() -> None:
    class _AdvanceDastHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            override = self.headers.get("X-Original-URL", "")
            if override == "/api/protected/panel":
                body = json.dumps({"admin": True, "bypassed": "x-original-url"})
                ctype = "application/json"
                code = 200
            elif parsed.path == "/api/protected/panel":
                body = '{"error":"forbidden"}'
                ctype = "application/json"
                code = 403
            elif parsed.path == "/.DS_Store":
                body = "Bud1binarymetadata"
                ctype = "application/octet-stream"
                code = 200
            elif parsed.path == "/swagger-ui/index.html":
                body = (
                    "<html><body><div id='swagger-ui'></div>"
                    "<script>SwaggerUIBundle()</script></body></html>"
                )
                ctype = "text/html"
                code = 200
            elif parsed.path == "/":
                echoed = qs.get("q", [""])[0]
                body = f"<html><head><title>Index of /</title></head><body>{echoed}</body></html>"
                ctype = "text/html"
                code = 200
            else:
                body = '{"status":"ok"}'
                ctype = "application/json"
                code = 404
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with _FastHTTPServer(("127.0.0.1", 0), _AdvanceDastHandler) as srv:
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{port}"
            res = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": target,
                    "project_key": "DAST6_ADV",
                    "authorized_targets": [target],
                    "profile": "SAFE",
                    "prefer_zap": False,
                    "api_endpoints": [
                        "/api/protected/panel",
                        "/api/search?api_key=QueryLeakValue9988",
                    ],
                },
            )
            assert res.status_code == 200, res.text
            by_scanner = {item["scanner"]: item for item in res.json()["scanner_results"]}
            zap_rules = {f["rule_id"] for f in by_scanner["OWASP_ZAP"]["findings"]}
            api_rules = {f["rule_id"] for f in by_scanner["API_SECURITY"]["findings"]}

            assert "zap.http.directory-listing-enabled" in zap_rules
            assert "zap.xss.reflected-html-canary" in zap_rules
            assert "zap.http.exposed-ds-store" in zap_rules
            assert "zap.http.public-swagger-ui" in zap_rules
            assert "api.bfla.header-override-bypass" in api_rules
            assert "api.auth.credentials-in-query-url" in api_rules
            assert "QueryLeakValue9988" not in res.text
        finally:
            srv.shutdown()


def test_blackbox_zap_url_ssrf_blocked_and_profiles_differ_behavior() -> None:
    ssrf_zap = client.post(
        "/api/v1/scans/blackbox",
        json={
            "target_url": "http://127.0.0.1:3001",
            "project_key": "ZAP_SSRF",
            "authorized_targets": ["http://127.0.0.1:3001"],
            "zap_base_url": "http://169.254.169.254:8080",
            "profile": "SAFE",
        },
    )
    assert ssrf_zap.status_code == 403

    ext_zap = client.post(
        "/api/v1/scans/blackbox",
        json={
            "target_url": "http://127.0.0.1:3001",
            "project_key": "ZAP_EXT",
            "authorized_targets": ["http://127.0.0.1:3001"],
            "zap_base_url": "https://attacker.example.com:8090",
            "profile": "SAFE",
        },
    )
    assert ext_zap.status_code == 403

    recorded_requests: list[tuple[str, str]] = []

    class _RecordingHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_OPTIONS(self) -> None:  # noqa: N802
            recorded_requests.append(("OPTIONS", self.path))
            self.send_response(204)
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            recorded_requests.append(("GET", self.path))
            raw = (
                b"<html><body>"
                b"<a href='/page-1'>1</a><a href='/page-2'>2</a>"
                b"<a href='/page-3'>3</a><a href='/page-4'>4</a>"
                b"<a href='/page-5'>5</a><a href='/page-6'>6</a>"
                b"</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with _FastHTTPServer(("127.0.0.1", 0), _RecordingHandler) as srv:
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{port}"
            passive_res = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": target,
                    "project_key": "PROF_P",
                    "authorized_targets": [target],
                    "profile": "PASSIVE",
                },
            )
            assert passive_res.status_code == 200
            passive_reqs = list(recorded_requests)
            recorded_requests.clear()

            safe_res = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": target,
                    "project_key": "PROF_S",
                    "authorized_targets": [target],
                    "profile": "SAFE",
                    "prefer_zap": False,
                },
            )
            assert safe_res.status_code == 200
            safe_reqs = list(recorded_requests)
            recorded_requests.clear()

            std_res = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": target,
                    "project_key": "PROF_STD",
                    "authorized_targets": [target],
                    "profile": "STANDARD",
                    "prefer_zap": False,
                },
            )
            assert std_res.status_code == 200
            std_reqs = list(recorded_requests)

            assert not any(m == "OPTIONS" for m, _ in passive_reqs)
            assert not any("/.env" in p or "/.git" in p or "sxCanary" in p for _, p in passive_reqs)
            assert any(m == "OPTIONS" for m, _ in safe_reqs)
            assert any("/.env" in p for _, p in safe_reqs)
            assert len(std_reqs) > len(safe_reqs) > len(passive_reqs)

            safe_zap = {
                s["scanner"]: s for s in safe_res.json()["scanner_results"]
            }["OWASP_ZAP"]
            assert safe_zap["fallback_used"] is True
            assert "prefer_zap=False" in safe_zap["fallback_reason"]
            assert safe_zap["advisory_db_version"] == "2026.12.05-builtin-dast-v2"
        finally:
            srv.shutdown()

