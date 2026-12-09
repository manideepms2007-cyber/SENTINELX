"""Self-hosted QA & Security Runner Agent client with ephemeral sandbox execution."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import shutil
import socket
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sentinelx_security.discovery import discover_target_stack
from sentinelx_security.scanners.api_security_adapter import run_api_security_scan
from sentinelx_security.scanners.container_sandbox import (
    DEFAULT_QA_RUNNER_IMAGE,
    SandboxExecutionResult,
    execute_in_ephemeral_sandbox,
    is_docker_daemon_available,
    is_docker_image_available,
    sandbox_policy_for_qa,
)
from sentinelx_security.scanners.http_client import scoped_http_request
from sentinelx_security.scope_guard import AllowlistGuard, ScopeViolationError

BASE_AGENT_CAPABILITIES = (
    "HTTP_PROBE",
    "TARGET_DISCOVERY",
    "API_SECURITY_PROBE",
    "LOCALHOST",
)


def detect_agent_capabilities() -> list[str]:
    """Reports only genuinely available runtime capabilities on this agent host."""
    caps = list(BASE_AGENT_CAPABILITIES)
    if is_docker_daemon_available():
        caps.append("DOCKER_DAEMON_READY")
        if is_docker_image_available(DEFAULT_QA_RUNNER_IMAGE):
            caps.append("DOCKER_SANDBOX")
    if importlib.util.find_spec("playwright") is not None or shutil.which("playwright"):
        caps.append("PLAYWRIGHT")
    return caps


DEFAULT_AGENT_CAPABILITIES = tuple(BASE_AGENT_CAPABILITIES)


@dataclass(frozen=True)
class AgentConfig:
    server_url: str
    agent_key: str
    agent_token: str
    capabilities: tuple[str, ...] = DEFAULT_AGENT_CAPABILITIES
    poll_interval_s: float = 5.0
    require_docker: bool = False
    hostname: str = ""

    def resolved_hostname(self) -> str:
        return self.hostname or socket.gethostname()


def _http_json(
    url: str,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    timeout_s: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except ValueError:
            parsed = {"message": raw}
        return exc.code, parsed


HttpCallFn = Callable[..., tuple[int, dict[str, Any]]]


def send_heartbeat(
    config: AgentConfig,
    *,
    status_value: str = "ONLINE",
    http_fn: HttpCallFn = _http_json,
) -> dict[str, Any]:
    base = config.server_url.rstrip("/")
    caps = detect_agent_capabilities()
    status_code, response = http_fn(
        f"{base}/api/v1/agents/{config.agent_key}/heartbeat",
        method="POST",
        headers={"X-SentinelX-Agent-Token": config.agent_token},
        payload={
            "hostname": config.resolved_hostname(),
            "status": status_value,
            "capabilities": caps,
        },
        timeout_s=10.0,
    )
    if status_code >= 400:
        raise RuntimeError(f"Agent heartbeat rejected ({status_code}): {response}")
    return response.get("data", response)


def poll_next_job(
    config: AgentConfig,
    *,
    http_fn: HttpCallFn = _http_json,
) -> dict[str, Any] | None:
    base = config.server_url.rstrip("/")
    status_code, response = http_fn(
        f"{base}/api/v1/agents/{config.agent_key}/jobs/poll",
        method="POST",
        headers={"X-SentinelX-Agent-Token": config.agent_token},
        payload={"capabilities": list(config.capabilities), "hostname": config.resolved_hostname()},
        timeout_s=15.0,
    )
    if status_code == 204:
        return None
    if status_code >= 400:
        raise RuntimeError(f"Agent job poll failed ({status_code}): {response}")
    data = response.get("data", response)
    if isinstance(data, dict) and data.get("job") is not None:
        return data
    if isinstance(data, dict) and data.get("jobKey"):
        return {"job": data, "leaseToken": data.get("leaseToken", "")}
    return None


def execute_leased_job(
    leased_payload: dict[str, Any],
    *,
    require_docker: bool = False,
    docker_available_override: bool | None = None,
) -> dict[str, Any]:
    """Executes real scoped target discovery, HTTP/OpenAPI checks, and optional sandboxed checks."""
    job = (
        leased_payload.get("job")
        if isinstance(leased_payload.get("job"), dict)
        else leased_payload
    )
    job_key = str(job.get("jobKey") or job.get("job_key") or "job-unknown")
    job_type = str(job.get("jobType") or job.get("job_type") or "QA_FULL_SUITE")
    target_url = str(
        leased_payload.get("targetUrl") or job.get("targetUrl") or ""
    ).strip()
    authorized_targets = [
        str(t)
        for t in (leased_payload.get("authorizedTargets") or [])
        if isinstance(t, str) and t.strip()
    ]
    if target_url and not authorized_targets:
        authorized_targets = [target_url]

    timeout_s = int(job.get("timeoutSeconds") or 90)
    policy = sandbox_policy_for_qa(
        job_type,
        network_enabled=bool(target_url),
        timeout_s=timeout_s,
    )

    if not target_url:
        return {
            "leaseToken": leased_payload.get("leaseToken", ""),
            "status": "FAILED",
            "executionMode": "MISSING_TARGET_URL",
            "containerName": "none",
            "destroyed": False,
            "durationMs": 1,
            "failureReason": (
                "Leased job omitted targetUrl; cannot run checks without an authorized target"
            ),
            "checks": [
                {
                    "caseKey": f"AGENT-TARGET-{job_key[:8]}",
                    "title": "Agent Target Scope & HTTP Execution",
                    "suiteType": job_type,
                    "status": "FAILED",
                    "durationMs": 1,
                    "browserOrClient": "SentinelX-SelfHosted-Agent",
                    "failureReason": "Leased job has empty targetUrl",
                }
            ],
            "artifacts": [],
            "summary": {"platform": platform.platform(), "sandboxPolicy": policy.to_dict()},
        }

    guard = AllowlistGuard.from_authorized_targets(authorized_targets)
    try:
        guard.assert_authorized(target_url)
    except ScopeViolationError as exc:
        return {
            "leaseToken": leased_payload.get("leaseToken", ""),
            "status": "FAILED",
            "failureReason": f"SSRF/Scope block on agent before sandbox launch: {exc}",
            "executionMode": "BLOCKED_BY_SCOPE_GUARD",
            "containerName": "none",
            "destroyed": False,
            "checks": [
                {
                    "caseKey": f"AGENT-{job_key}-SCOPE",
                    "title": "Agent Scope & SSRF Verification",
                    "suiteType": "SECURITY_GUARD",
                    "status": "FAILED",
                    "durationMs": 1,
                    "browserOrClient": "SentinelX-SelfHosted-Agent",
                    "failureReason": str(exc),
                }
            ],
            "artifacts": [],
        }

    started = time.perf_counter()
    checks: list[dict[str, Any]] = []
    discovery = discover_target_stack(target_url, guard)
    discovery_summary = discovery.to_dict()

    http_outcome = scoped_http_request(
        target_url, guard, method="GET", timeout_s=min(8.0, timeout_s)
    )
    http_ok = http_outcome.status_code >= 200 and http_outcome.status_code < 400
    checks.append(
        {
            "caseKey": f"AGENT-HTTP-{job_key[:8]}",
            "title": "Agent HTTP reachability & response inspection",
            "suiteType": "API",
            "status": "PASSED" if http_ok else "FAILED",
            "durationMs": max(1, int(http_outcome.duration_ms)),
            "browserOrClient": "SentinelX-Agent-HTTP/1.1",
            "failureReason": (
                http_outcome.error
                or (f"HTTP {http_outcome.status_code}" if not http_ok else None)
            ),
        }
    )

    if discovery.api_endpoints:
        api_scan = run_api_security_scan(
            target_url,
            guard,
            profile="SAFE",
            api_endpoints=discovery.api_endpoints[:8],
        )
        high_crit = [f for f in api_scan.findings if f.severity in {"CRITICAL", "HIGH"}]
        checks.append(
            {
                "caseKey": f"AGENT-API-SEC-{job_key[:8]}",
                "title": "Agent scoped API security probe on discovered routes",
                "suiteType": "API",
                "status": "FAILED" if (api_scan.exit_code != 0 or high_crit) else "PASSED",
                "durationMs": max(1, api_scan.duration_ms),
                "browserOrClient": "SentinelX-Agent-API",
                "failureReason": (
                    api_scan.error
                    or (f"{len(high_crit)} HIGH/CRITICAL API finding(s)" if high_crit else None)
                ),
            }
        )

    sbx: SandboxExecutionResult | None = None
    execution_mode = "AGENT_HOST_HTTP"
    container_name = "none"
    destroyed = False
    docker_err: str | None = None
    if require_docker or docker_available_override is True:
        try:
            real_probe = (
                "import json, os, urllib.request; "
                "url=os.getenv('SENTINELX_TARGET_URL',''); "
                "req=urllib.request.Request(url, method='GET'); "
                "resp=urllib.request.urlopen(req, timeout=8); "
                "uid=getattr(os, 'getuid', lambda: -1)(); "
                "print(json.dumps({'status': resp.status, 'uid': uid}))"
            )
            sbx = execute_in_ephemeral_sandbox(
                ["python", "-c", real_probe],
                policy=policy,
                extra_env={"SENTINELX_JOB_KEY": job_key, "SENTINELX_TARGET_URL": target_url},
                require_docker=require_docker,
                docker_available_override=docker_available_override,
            )
            execution_mode = sbx.execution_mode
            container_name = sbx.container_name
            destroyed = sbx.destroyed
            checks.append(
                {
                    "caseKey": f"AGENT-SANDBOX-{job_key[:8]}",
                    "title": f"Isolated Sandbox HTTP Fetch ({sbx.execution_mode})",
                    "suiteType": job_type,
                    "status": "PASSED" if sbx.exit_code == 0 and not sbx.timed_out else "FAILED",
                    "durationMs": sbx.duration_ms,
                    "browserOrClient": f"AgentContainer/{sbx.container_name}",
                    "failureReason": sbx.stderr or None,
                }
            )
        except RuntimeError as exc:
            docker_err = str(exc)
            execution_mode = "DOCKER_UNAVAILABLE"
            checks.append(
                {
                    "caseKey": f"AGENT-SANDBOX-{job_key[:8]}",
                    "title": "Container sandbox availability check",
                    "suiteType": job_type,
                    "status": "FAILED",
                    "durationMs": 1,
                    "browserOrClient": "SentinelX-Docker",
                    "failureReason": docker_err,
                }
            )

    total_ms = max(1, int((time.perf_counter() - started) * 1000))
    any_failed = any(c["status"] == "FAILED" for c in checks)
    failure_reasons = [
        c["failureReason"]
        for c in checks
        if c["status"] == "FAILED" and c["failureReason"]
    ]
    log_payload = (
        f"jobKey={job_key}\n"
        f"targetUrl={target_url}\n"
        f"executionMode={execution_mode}\n"
        f"containerName={container_name}\n"
        f"containerDestroyed={destroyed}\n"
        f"httpStatus={http_outcome.status_code}\n"
        f"discovery={json.dumps(discovery_summary)}\n"
        + (f"sandboxStdout={sbx.stdout}\nsandboxStderr={sbx.stderr}\n" if sbx else "")
        + (f"dockerError={docker_err}\n" if docker_err else "")
    )
    return {
        "leaseToken": leased_payload.get("leaseToken", ""),
        "status": "FAILED" if any_failed else "COMPLETED",
        "executionMode": execution_mode,
        "containerName": container_name,
        "destroyed": destroyed,
        "durationMs": total_ms,
        "failureReason": "; ".join(failure_reasons) if failure_reasons else None,
        "checks": checks,
        "artifacts": [
            {
                "artifactType": "EXECUTION_LOG_TXT",
                "fileName": f"{job_key}-agent-execution.log",
                "contentType": "text/plain",
                "inlineText": log_payload,
            }
        ],
        "summary": {
            "platform": platform.platform(),
            "capabilities": detect_agent_capabilities(),
            "sandboxPolicy": policy.to_dict(),
            "containerIsolated": bool(sbx and sbx.container_isolated),
            "discovery": discovery_summary,
        },
    }


def submit_job_result(
    config: AgentConfig,
    job_key: str,
    result_payload: dict[str, Any],
    *,
    http_fn: HttpCallFn = _http_json,
) -> dict[str, Any]:
    base = config.server_url.rstrip("/")
    status_code, response = http_fn(
        f"{base}/api/v1/agents/{config.agent_key}/jobs/{job_key}/result",
        method="POST",
        headers={"X-SentinelX-Agent-Token": config.agent_token},
        payload=result_payload,
        timeout_s=20.0,
    )
    if status_code >= 400:
        raise RuntimeError(f"Agent result submission rejected ({status_code}): {response}")
    return response.get("data", response)


def run_agent_cycle(
    config: AgentConfig,
    *,
    http_fn: HttpCallFn = _http_json,
    docker_available_override: bool | None = None,
) -> dict[str, Any] | None:
    send_heartbeat(config, status_value="ONLINE", http_fn=http_fn)
    leased = poll_next_job(config, http_fn=http_fn)
    if not leased:
        return None
    job_obj = leased.get("job") if isinstance(leased.get("job"), dict) else leased
    job_key = str(job_obj.get("jobKey") or job_obj.get("job_key"))
    send_heartbeat(config, status_value="BUSY", http_fn=http_fn)
    result = execute_leased_job(
        leased,
        require_docker=config.require_docker,
        docker_available_override=docker_available_override,
    )
    submitted = submit_job_result(config, job_key, result, http_fn=http_fn)
    send_heartbeat(config, status_value="IDLE", http_fn=http_fn)
    return submitted


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SENTINELX Self-Hosted QA & Security Runner Agent")
    parser.add_argument("--server", default=os.getenv("SENTINELX_SERVER_URL", "http://localhost:8080"))
    parser.add_argument("--agent-key", required=True)
    parser.add_argument("--token", default=os.getenv("SENTINELX_AGENT_TOKEN", ""))
    parser.add_argument("--poll-interval", type=float, default=5.0)
    parser.add_argument(
        "--once", action="store_true", help="Run a single heartbeat+poll cycle and exit"
    )
    parser.add_argument(
        "--require-docker",
        action="store_true",
        help="Fail closed if Docker is unavailable",
    )
    args = parser.parse_args(argv)
    if not args.token:
        print("Error: --token or SENTINELX_AGENT_TOKEN is required", file=sys.stderr)
        return 2

    cfg = AgentConfig(
        server_url=args.server,
        agent_key=args.agent_key,
        agent_token=args.token,
        poll_interval_s=max(1.0, args.poll_interval),
        require_docker=bool(args.require_docker),
    )
    while True:
        try:
            outcome = run_agent_cycle(cfg)
            if outcome:
                print(f"[sentinelx-agent] Completed job: {json.dumps(outcome)}")
        except Exception as exc:  # noqa: BLE001
            print(f"[sentinelx-agent] Cycle warning: {exc}", file=sys.stderr)
        if args.once:
            return 0
        time.sleep(cfg.poll_interval_s)


if __name__ == "__main__":
    raise SystemExit(main())
