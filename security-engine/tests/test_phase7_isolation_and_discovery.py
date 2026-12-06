"""Phase 7 tests for hardened container isolation policies and target auto-discovery."""

from __future__ import annotations

import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sentinelx_security.app import DEFAULT_WORKER_DEV_TOKEN, app
from sentinelx_security.scanners.container_sandbox import (
    SandboxPolicy,
    build_container_run_args,
    build_host_preexec_limits,
    sandbox_policy_for_scan,
)

HEADERS = {"X-SentinelX-Worker-Token": DEFAULT_WORKER_DEV_TOKEN}


class _FastTargetServer(ThreadingHTTPServer):
    request_queue_size = 64
    daemon_threads = True
    allow_reuse_address = True


class _DemoTargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/openapi.json":
            spec = {
                "openapi": "3.0.1",
                "paths": {
                    "/api/items": {"get": {"summary": "List items"}},
                    "/api/auth/login": {"post": {"summary": "Authenticate"}},
                },
            }
            payload = json.dumps(spec).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        html = (
            b"<!doctype html><html><head><title>Demo QA App</title></head>"
            b"<body><div id='root'></div>"
            b"<form action='/login' method='POST'>"
            b"<input type='text' name='username'/>"
            b"<input type='password' name='password'/>"
            b"<button type='submit'>Login</button></form>"
            b"<a href='/dashboard'>Dashboard</a></body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "Express")
        self.send_header("Server", "Express")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, format: str, *args: object) -> None:
        return


def test_sandbox_policy_enforces_non_root_and_no_socket(tmp_path: Path) -> None:
    policy = sandbox_policy_for_scan("WHITEBOX", "SAFE")
    assert policy.user == "10001:10001"
    assert policy.network_mode == "none"
    assert policy.read_only_root is True
    assert policy.cap_drop == ("ALL",)
    assert policy.mount_docker_socket is False

    args = build_container_run_args(["semgrep", "."], tmp_path, policy=policy)
    assert "--user" in args and "10001:10001" in args
    assert "--cap-drop" in args and "ALL" in args
    assert "--read-only" in args
    assert "--network" in args and "none" in args
    assert "--pids-limit" in args
    assert any(item.endswith(":/workspace:ro") for item in args)

    with pytest.raises(ValueError, match="Docker socket"):
        build_container_run_args(
            ["semgrep", "."],
            tmp_path,
            policy=SandboxPolicy(mount_docker_socket=True),
        )

    preexec = build_host_preexec_limits(policy)
    if os.name == "posix":
        assert callable(preexec)
    else:
        assert preexec is None


def test_sandbox_policy_endpoint_and_engine_activation() -> None:
    client = TestClient(app)
    res = client.get("/api/v1/sandbox/policy")
    assert res.status_code == 200
    body = res.json()
    assert body["default_whitebox"]["user"] == "10001:10001"
    assert body["default_whitebox"]["network_mode"] == "none"
    assert "NON_ROOT_UID_10001" in body["enforcement"]
    assert "infrastructure/docker/security-worker.Dockerfile" in body["dockerfiles"]

    engines_res = client.get("/api/v1/engines")
    assert engines_res.status_code == 200
    engines = {item["id"]: item for item in engines_res.json()["engines"]}
    assert engines["network-security"]["status"] == "ACTIVE"
    assert engines["network-security"]["target_phase"] == 7


def test_discover_target_live_html_openapi_and_auth_form() -> None:
    server = _FastTargetServer(("127.0.0.1", 0), _DemoTargetHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = TestClient(app)
        res = client.post(
            "/api/v1/discover/target",
            headers=HEADERS,
            json={
                "target_url": f"http://127.0.0.1:{port}/",
                "authorized_targets": ["127.0.0.1"],
                "has_repository_url": True,
            },
        )
    finally:
        server.shutdown()
        server.server_close()

    assert res.status_code == 200
    data = res.json()
    assert data["reachable"] is True
    assert data["http_status"] == 200
    assert data["page_title"] == "Demo QA App"
    assert "Express.js (Node.js)" in data["detected_stack"]
    assert "React / SPA" in data["detected_stack"]
    assert "OpenAPI / Swagger REST API" in data["detected_stack"]
    assert data["auth_detected"] is True
    assert len(data["forms"]) == 1
    assert any("/api/items" in ep for ep in data["api_endpoints"])
    assert data["recommended_mode"] == "FULL"
    assert "UI_TESTING" in data["recommended_categories"]
    assert "API_TESTING" in data["recommended_categories"]


def test_discover_target_unreachable_and_ssrf_guard() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    unused_port = sock.getsockname()[1]
    sock.close()

    client = TestClient(app)
    no_auth = client.post(
        "/api/v1/discover/target",
        json={
            "target_url": f"http://127.0.0.1:{unused_port}/",
            "authorized_targets": ["127.0.0.1"],
        },
    )
    assert no_auth.status_code == 401

    ssrf = client.post(
        "/api/v1/discover/target",
        headers=HEADERS,
        json={
            "target_url": "http://169.254.169.254/latest/meta-data",
            "authorized_targets": ["169.254.169.254"],
        },
    )
    assert ssrf.status_code == 403

    unreachable = client.post(
        "/api/v1/discover/target",
        headers=HEADERS,
        json={
            "target_url": f"http://127.0.0.1:{unused_port}/",
            "authorized_targets": ["127.0.0.1"],
        },
    )
    assert unreachable.status_code == 200
    body = unreachable.json()
    assert body["reachable"] is False
    assert body["http_status"] == 0
    assert body["detected_stack"] == []
    assert body["limitations"]
