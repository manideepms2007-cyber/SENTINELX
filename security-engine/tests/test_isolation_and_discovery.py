"""Tests for hardened container isolation policies and target auto-discovery."""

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
    assert "NON_ROOT_UID_10001" in body["configured_policy_controls"]
    if body["docker_daemon_available"]:
        assert "NON_ROOT_UID_10001" in body["enforcement"]
    else:
        assert body["enforcement"] == []
    assert "infrastructure/docker/security-worker.Dockerfile" in body["dockerfiles"]

    engines_res = client.get("/api/v1/engines")
    assert engines_res.status_code == 200
    engines = {item["id"]: item for item in engines_res.json()["engines"]}
    assert engines["network-security"]["status"] in {"ACTIVE", "SCOPE_GUARD_ONLY"}
    assert engines["network-security"]["support_tier"] == "GA"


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


def test_qa_sandbox_execution_teardown_and_secret_isolation(tmp_path: Path, monkeypatch) -> None:
    import subprocess

    from sentinelx_security.agent_runner import AgentConfig, run_agent_cycle
    from sentinelx_security.scanners.container_sandbox import (
        execute_in_ephemeral_sandbox,
        sandbox_policy_for_qa,
    )
    from sentinelx_security.scope_guard import AllowlistGuard

    monkeypatch.setenv("POSTGRES_PASSWORD", "super-secret-db-pass")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-do-not-leak")

    captured_args: list[str] = []
    destroyed_names: list[str] = []

    def fake_docker_runner(cmd: list[str], **kwargs):
        captured_args.extend(cmd)
        if kwargs.get("timeout", 90) == 10:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=10, output="partial")
        return subprocess.CompletedProcess(cmd, 0, stdout='{"ok": true}', stderr="")

    def fake_cleanup(name: str) -> bool:
        destroyed_names.append(name)
        return True

    policy = sandbox_policy_for_qa("QA_PLAYWRIGHT_JOURNEY", network_enabled=True, timeout_s=30)
    ok_res = execute_in_ephemeral_sandbox(
        ["python", "-c", "print('ok')"],
        policy=policy,
        artifact_output_dir=tmp_path / "out",
        extra_env={"SENTINELX_JOB_KEY": "job-123"},
        docker_available_override=True,
        runner_fn=fake_docker_runner,
        cleanup_fn=fake_cleanup,
    )
    assert ok_res.execution_mode == "EPHEMERAL_DOCKER_SANDBOX"
    assert ok_res.destroyed is True
    assert len(destroyed_names) == 1
    assert "--cap-drop" in captured_args and "ALL" in captured_args
    assert "--read-only" in captured_args
    assert "no-new-privileges:true" in captured_args
    assert not any("super-secret-db-pass" in item for item in captured_args)
    assert not any("sk-secret-do-not-leak" in item for item in captured_args)

    timeout_res = execute_in_ephemeral_sandbox(
        ["python", "-c", "print('slow')"],
        policy=sandbox_policy_for_qa("QA_SELENIUM", timeout_s=10),
        docker_available_override=True,
        runner_fn=fake_docker_runner,
        cleanup_fn=fake_cleanup,
    )
    assert timeout_res.timed_out is True
    assert timeout_res.exit_code == 124
    assert timeout_res.destroyed is True
    assert len(destroyed_names) == 2

    with pytest.raises(RuntimeError, match="Docker daemon is required"):
        execute_in_ephemeral_sandbox(
            ["python", "-c", "print('hi')"],
            require_docker=True,
            docker_available_override=False,
        )

    # CGNAT & IPv6 ULA & DNS rebinding SSRF checks
    guard = AllowlistGuard.from_authorized_targets(["http://100.64.10.20", "http://rebind.test"])
    assert not guard.validate("http://100.64.10.20/admin").authorized

    monkeypatch.setattr(
        "sentinelx_security.scope_guard.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("169.254.169.254", 0))],
    )
    rebinding = guard.validate("http://rebind.test/latest/meta-data")
    assert not rebinding.authorized
    assert "internal/metadata" in rebinding.reason
    monkeypatch.undo()

    # Self-hosted runner cycle against a live HTTP target executes real checks and logs
    target_srv = _FastTargetServer(("127.0.0.1", 0), _DemoTargetHandler)
    target_port = target_srv.server_address[1]
    target_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
    target_thread.start()
    try:
        submitted_payloads: list[dict[str, object]] = []
        live_url = f"http://127.0.0.1:{target_port}/"

        def fake_http(
            url: str, *, method: str = "POST", headers=None, payload=None, timeout_s=10.0
        ):
            if url.endswith("/heartbeat"):
                return 200, {"data": {"status": payload["status"]}}
            if url.endswith("/jobs/poll"):
                return 200, {
                    "data": {
                        "job": {
                            "jobKey": "job-qa-99",
                            "jobType": "QA_PLAYWRIGHT_JOURNEY",
                            "timeoutSeconds": 20,
                        },
                        "leaseToken": "lease-abc",
                        "targetUrl": live_url,
                        "authorizedTargets": [live_url],
                    }
                }
            if url.endswith("/jobs/job-qa-99/result"):
                submitted_payloads.append(payload)
                return 200, {"data": {"status": "COMPLETED", "jobKey": "job-qa-99"}}
            return 404, {}

        agent_cfg = AgentConfig(
            server_url="http://localhost:8080",
            agent_key="runner-01",
            agent_token="sx_agent_tok",
        )
        done = run_agent_cycle(agent_cfg, http_fn=fake_http, docker_available_override=False)
        assert done is not None
        assert done["status"] == "COMPLETED"
        assert submitted_payloads[0]["leaseToken"] == "lease-abc"
        assert submitted_payloads[0]["destroyed"] is False
        assert submitted_payloads[0]["executionMode"] == "AGENT_HOST_HTTP"
        assert any(
            c["caseKey"].startswith("AGENT-HTTP-") and c["status"] == "PASSED"
            for c in submitted_payloads[0]["checks"]
        )
        assert len(submitted_payloads[0]["artifacts"]) == 1
    finally:
        target_srv.shutdown()
        target_srv.server_close()
