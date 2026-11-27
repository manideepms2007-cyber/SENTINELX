"""FastAPI worker application serving Security, AI, and Forensics baseline endpoints."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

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
            {"id": "vulnerability-scanner", "status": "INITIALIZED", "target_phase": 5},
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
