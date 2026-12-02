"""FastAPI worker application serving Security, AI, and Forensics baseline endpoints."""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from sentinelx_security.repo_ingestion import (
    IngestedRepository,
    RepoIngestionSpec,
    RepositoryIngestionError,
)
from sentinelx_security.scanners import run_whitebox_scanners
from sentinelx_security.scope_guard import AllowlistGuard, ScopeViolationError

APP_VERSION = "0.1.0"
DEFAULT_ALLOWLIST_PATH = (
    Path(__file__).resolve().parents[3]
    / "test-data"
    / "allowlists"
    / "authorized-targets.json"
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


class WhiteBoxScanRequest(BaseModel):
    repository_url: str = Field(..., min_length=4, max_length=512)
    project_key: str = Field(..., min_length=2, max_length=64)
    authorized_targets: list[str] | None = None
    categories: list[str] = Field(default_factory=list)
    scanners: list[str] | None = None
    profile: Literal["SAFE", "STANDARD", "PASSIVE"] = "SAFE"
    prefer_cli: bool = True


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
    allow_headers=["*"],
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
                "target_phase": 5,
                "capabilities": ["SEMGREP_SAST", "TRIVY_SCA", "GITLEAKS_SECRETS"],
            },
            {"id": "api-security", "status": "INITIALIZED", "target_phase": 6},
            {"id": "network-security", "status": "INITIALIZED", "target_phase": 7},
            {"id": "ai-engine", "status": "INITIALIZED", "target_phase": 8},
            {"id": "forensics-engine", "status": "INITIALIZED", "target_phase": 9},
        ],
    }


@app.post("/api/v1/scope/validate")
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


@app.post("/api/v1/scans/whitebox")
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
        "scanners_executed": [item.scanner for item in results],
        "total_findings": sum(len(item.findings) for item in results),
        "total_dependencies": sum(len(item.dependencies) for item in results),
        "scanner_results": [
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
            }
            for item in results
        ],
    }
