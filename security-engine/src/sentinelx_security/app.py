"""FastAPI worker application serving Security, AI, and Forensics baseline endpoints."""

from __future__ import annotations

import hmac
import os
import uuid
from pathlib import Path
from typing import Literal
from urllib.parse import urljoin, urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sentinelx_ai import (
    analyze_threats,
    answer_copilot_chat,
    generate_code_fix,
    optimize_code,
)

from sentinelx_security.discovery import discover_target_stack
from sentinelx_security.repo_ingestion import (
    IngestedRepository,
    RepoIngestionSpec,
    RepositoryIngestionError,
)
from sentinelx_security.scanners import run_blackbox_scanners, run_whitebox_scanners
from sentinelx_security.scanners.container_sandbox import sandbox_policy_for_scan
from sentinelx_security.scope_guard import AllowlistGuard, ScopeViolationError

APP_VERSION = "0.1.0"
DEFAULT_WORKER_DEV_TOKEN = "sentinelx-local-worker-dev-token"
DEFAULT_ALLOWLIST_PATH = (
    Path(__file__).resolve().parents[3]
    / "test-data"
    / "allowlists"
    / "authorized-targets.json"
)


def _is_non_dev_env() -> bool:
    return os.getenv("SENTINELX_ENV", "development").strip().lower() in {
        "production",
        "staging",
        "prod",
    }


def _expected_worker_token() -> str:
    configured = os.getenv("SENTINELX_WORKER_SHARED_TOKEN", "").strip()
    if _is_non_dev_env():
        if not configured or configured == DEFAULT_WORKER_DEV_TOKEN:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Worker shared token is not configured securely for non-dev mode",
            )
        return configured
    return configured or DEFAULT_WORKER_DEV_TOKEN


def require_worker_token(
    x_sentinelx_worker_token: str | None = Header(
        default=None, alias="X-SentinelX-Worker-Token"
    ),
) -> None:
    expected = _expected_worker_token()
    provided = (x_sentinelx_worker_token or "").strip()
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid X-SentinelX-Worker-Token",
        )


def _load_guard(authorized_targets: list[str] | None = None) -> AllowlistGuard:
    if authorized_targets is not None:
        return AllowlistGuard.from_authorized_targets(authorized_targets)
    if DEFAULT_ALLOWLIST_PATH.exists():
        return AllowlistGuard.from_json_file(DEFAULT_ALLOWLIST_PATH)
    return AllowlistGuard()


class ScopeCheckRequest(BaseModel):
    target_url: str = Field(..., min_length=4, max_length=512)
    authorized_targets: list[str] | None = None


class DiscoverTargetRequest(BaseModel):
    target_url: str = Field(..., min_length=4, max_length=512)
    authorized_targets: list[str] | None = None
    has_repository_url: bool = False


class WhiteBoxScanRequest(BaseModel):
    repository_url: str = Field(..., min_length=4, max_length=512)
    project_key: str = Field(..., min_length=2, max_length=64)
    authorized_targets: list[str] | None = None
    categories: list[str] = Field(default_factory=list)
    scanners: list[str] | None = None
    profile: Literal["SAFE", "STANDARD", "PASSIVE"] = "SAFE"
    prefer_cli: bool = True


class BlackBoxScanRequest(BaseModel):
    target_url: str = Field(..., min_length=4, max_length=512)
    project_key: str = Field(..., min_length=2, max_length=64)
    authorized_targets: list[str] | None = None
    categories: list[str] = Field(default_factory=list)
    scanners: list[str] | None = None
    profile: Literal["SAFE", "STANDARD", "PASSIVE"] = "SAFE"
    prefer_zap: bool = True
    zap_base_url: str | None = None
    api_endpoints: list[str] = Field(default_factory=list)
    auth_headers: dict[str, str] | None = None
    secondary_auth_headers: dict[str, str] | None = None


class AiThreatAnalyzeRequest(BaseModel):
    project_key: str = Field(..., min_length=2, max_length=64)
    target_url: str | None = Field(default=None, max_length=512)
    vulnerabilities: list[dict[str, object]] = Field(default_factory=list)
    bugs: list[dict[str, object]] = Field(default_factory=list)
    assessments: list[dict[str, object]] = Field(default_factory=list)
    code_snippet: str | None = Field(default=None, max_length=40000)


class AiFixCodeRequest(BaseModel):
    code: str | None = Field(default=None, max_length=40000)
    language: str | None = Field(default="auto", max_length=32)
    rule_id: str | None = Field(default=None, max_length=128)
    cwe_id: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=256)
    file_path: str | None = Field(default=None, max_length=512)
    line_number: int | None = Field(default=None, ge=1, le=100000)
    endpoint_url: str | None = Field(default=None, max_length=512)


class AiOptimizeCodeRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=40000)
    language: str | None = Field(default="auto", max_length=32)
    file_path: str | None = Field(default=None, max_length=512)


class AiChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    project_key: str = Field(..., min_length=2, max_length=64)
    target_url: str | None = Field(default=None, max_length=512)
    vulnerabilities: list[dict[str, object]] = Field(default_factory=list)
    bugs: list[dict[str, object]] = Field(default_factory=list)
    assessments: list[dict[str, object]] = Field(default_factory=list)
    code_snippet: str | None = Field(default=None, max_length=40000)
    language: str | None = Field(default="auto", max_length=32)
    line_number: int | None = Field(default=None, ge=1, le=100000)
    selected_finding_id: int | None = None
    history: list[dict[str, str]] = Field(default_factory=list)


app = FastAPI(
    title="SentinelX Worker Plane",
    version=APP_VERSION,
    description=(
        "Python FastAPI service hosting Security, AI Intelligence, "
        "and Digital Forensics engines."
    ),
)

allowed_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:5173").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization", "X-Correlation-ID", "X-SentinelX-Worker-Token"],
    expose_headers=["X-Correlation-ID"],
)


@app.middleware("http")
async def correlation_id_middleware(request: Request, call_next):
    correlation_id = request.headers.get("X-Correlation-ID") or str(uuid.uuid4())
    response = await call_next(request)
    response.headers["X-Correlation-ID"] = correlation_id
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "UP", "service": "sentinelx-python-worker", "version": APP_VERSION}


@app.get("/api/v1/engines")
def list_engines() -> dict[str, object]:
    return {
        "worker": "sentinelx-python-worker",
        "version": APP_VERSION,
        "engines": [
            {
                "id": "vulnerability-scanner",
                "status": "ACTIVE",
                "support_tier": "GA",
                "capabilities": ["SEMGREP_SAST", "TRIVY_SCA", "GITLEAKS_SECRETS"],
            },
            {
                "id": "api-security",
                "status": "ACTIVE",
                "support_tier": "GA",
                "capabilities": [
                    "OWASP_ZAP_DAST",
                    "BOLA_IDOR_CHECK",
                    "BFLA_AUTH_CHECK",
                    "JWT_HEADER_TLS_AUDIT",
                    "RATE_LIMIT_PROBE",
                ],
            },
            {
                "id": "network-security",
                "status": "ACTIVE",
                "support_tier": "GA",
                "capabilities": [
                    "CONTAINER_SANDBOX_ISOLATION",
                    "NON_ROOT_EPHEMERAL_POLICY",
                    "TARGET_AUTO_DISCOVERY",
                    "STACK_AND_AUTH_DETECTION",
                ],
            },
            {
                "id": "ai-engine",
                "status": "ACTIVE",
                "support_tier": "GA",
                "capabilities": [
                    "THREAT_INTELLIGENCE",
                    "SECURITY_CHATBOT",
                    "AI_CODE_FIX",
                    "AI_CODE_OPTIMIZER",
                ],
            },
            {"id": "forensics-engine", "status": "INITIALIZED", "support_tier": "PREVIEW"},
        ],
    }


@app.get("/api/v1/sandbox/policy")
def get_sandbox_policy() -> dict[str, object]:
    return {
        "default_whitebox": sandbox_policy_for_scan("WHITEBOX", "SAFE").to_dict(),
        "default_blackbox": sandbox_policy_for_scan("BLACKBOX", "SAFE").to_dict(),
        "dockerfiles": [
            "infrastructure/docker/security-worker.Dockerfile",
            "infrastructure/docker/backend.Dockerfile",
            "infrastructure/docker/frontend.Dockerfile",
        ],
        "enforcement": [
            "NON_ROOT_UID_10001",
            "CAP_DROP_ALL",
            "NO_NEW_PRIVILEGES",
            "READ_ONLY_ROOT",
            "NO_DOCKER_SOCKET",
            "WHITEBOX_NETWORK_NONE",
        ],
    }


@app.post("/api/v1/discover/target", dependencies=[Depends(require_worker_token)])
def discover_target(payload: DiscoverTargetRequest) -> dict[str, object]:
    guard = _load_guard(payload.authorized_targets)
    try:
        discovered = discover_target_stack(
            payload.target_url,
            guard,
            has_repository_url=payload.has_repository_url,
        )
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    return discovered.to_dict()


@app.post("/api/v1/scope/validate", dependencies=[Depends(require_worker_token)])
def validate_scope(payload: ScopeCheckRequest) -> dict[str, object]:
    guard = _load_guard(payload.authorized_targets)
    try:
        result = guard.assert_authorized(payload.target_url)
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    return {
        "target": result.target,
        "authorized": result.authorized,
        "host": result.host,
        "reason": result.reason,
    }


def _serialize_scan_results(results: list) -> list[dict[str, object]]:
    return [
        {
            "scanner": item.scanner,
            "scan_type": item.scan_type,
            "mode": item.mode,
            "exit_code": item.exit_code,
            "duration_ms": item.duration_ms,
            "files_scanned": item.files_scanned,
            "payload_sha256": item.payload_sha256,
            "raw_payload": item.raw_payload,
            "findings": [f.to_dict() for f in item.findings],
            "dependencies": [d.to_dict() for d in item.dependencies],
            "error": item.error,
            "fallback_used": item.fallback_used,
            "fallback_reason": item.fallback_reason,
            "advisory_db_version": item.advisory_db_version,
            "advisory_db_updated_at": item.advisory_db_updated_at,
        }
        for item in results
    ]


@app.post("/api/v1/scans/whitebox", dependencies=[Depends(require_worker_token)])
def execute_whitebox_scan(payload: WhiteBoxScanRequest) -> dict[str, object]:
    guard = _load_guard(payload.authorized_targets)
    try:
        guard.assert_authorized(payload.repository_url)
        spec = RepoIngestionSpec(
            repository_url=payload.repository_url,
            authorized_targets=payload.authorized_targets,
        )
        with IngestedRepository(spec) as ingested:
            assert ingested.workspace_path is not None
            results = run_whitebox_scanners(
                ingested.workspace_path,
                profile=payload.profile,
                scanners=payload.scanners,
                categories=payload.categories,
                prefer_cli=payload.prefer_cli,
            )
            target_host = ingested.target_host
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except RepositoryIngestionError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    return {
        "project_key": payload.project_key,
        "repository_url": payload.repository_url,
        "target_host": target_host,
        "profile": payload.profile,
        "sandbox_policy": sandbox_policy_for_scan("WHITEBOX", payload.profile).to_dict(),
        "scanners_executed": [item.scanner for item in results],
        "total_findings": sum(len(item.findings) for item in results),
        "total_dependencies": sum(len(item.dependencies) for item in results),
        "scanner_results": _serialize_scan_results(results),
    }


@app.post("/api/v1/scans/blackbox", dependencies=[Depends(require_worker_token)])
def execute_blackbox_scan(payload: BlackBoxScanRequest) -> dict[str, object]:
    guard = _load_guard(payload.authorized_targets)
    try:
        scope_check = guard.assert_authorized(payload.target_url)
        validated_endpoints: list[str] = []
        base_url = payload.target_url.rstrip("/") + "/"
        for ep in payload.api_endpoints:
            candidate = ep.strip()
            if not candidate:
                continue
            resolved = urljoin(base_url, candidate)
            guard.assert_authorized(resolved)
            validated_endpoints.append(resolved)
        results = run_blackbox_scanners(
            payload.target_url,
            guard,
            profile=payload.profile,
            scanners=payload.scanners,
            categories=payload.categories,
            prefer_zap=payload.prefer_zap,
            zap_base_url=payload.zap_base_url,
            api_endpoints=validated_endpoints,
            auth_headers=payload.auth_headers,
            secondary_auth_headers=payload.secondary_auth_headers,
        )
        parsed = urlparse(payload.target_url)
        target_host = scope_check.host or parsed.hostname or "localhost"
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    return {
        "project_key": payload.project_key,
        "target_url": payload.target_url,
        "target_host": target_host,
        "profile": payload.profile,
        "sandbox_policy": sandbox_policy_for_scan("BLACKBOX", payload.profile).to_dict(),
        "scanners_executed": [item.scanner for item in results],
        "total_findings": sum(len(item.findings) for item in results),
        "total_dependencies": 0,
        "scanner_results": _serialize_scan_results(results),
    }


@app.post("/api/v1/ai/threats", dependencies=[Depends(require_worker_token)])
def analyze_ai_threats(payload: AiThreatAnalyzeRequest) -> dict[str, object]:
    return analyze_threats(
        project_key=payload.project_key,
        target_url=payload.target_url,
        vulnerabilities=payload.vulnerabilities,
        bugs=payload.bugs,
        assessments=payload.assessments,
        code_snippet=payload.code_snippet,
    )


@app.post("/api/v1/ai/fix-code", dependencies=[Depends(require_worker_token)])
def fix_code_with_ai(payload: AiFixCodeRequest) -> dict[str, object]:
    return generate_code_fix(
        code=payload.code,
        language=payload.language,
        rule_id=payload.rule_id,
        cwe_id=payload.cwe_id,
        title=payload.title,
        file_path=payload.file_path,
        line_number=payload.line_number,
        endpoint_url=payload.endpoint_url,
    )


@app.post("/api/v1/ai/optimize-code", dependencies=[Depends(require_worker_token)])
def optimize_code_with_ai(payload: AiOptimizeCodeRequest) -> dict[str, object]:
    return optimize_code(
        code=payload.code,
        language=payload.language,
        file_path=payload.file_path,
    )


@app.post("/api/v1/ai/chat", dependencies=[Depends(require_worker_token)])
def copilot_chat(payload: AiChatRequest) -> dict[str, object]:
    return answer_copilot_chat(
        message=payload.message,
        project_key=payload.project_key,
        target_url=payload.target_url,
        vulnerabilities=payload.vulnerabilities,
        bugs=payload.bugs,
        assessments=payload.assessments,
        code_snippet=payload.code_snippet,
        language=payload.language,
        line_number=payload.line_number,
        selected_finding_id=payload.selected_finding_id,
        history=payload.history,
    )
