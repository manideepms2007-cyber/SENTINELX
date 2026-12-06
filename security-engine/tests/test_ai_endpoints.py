"""FastAPI endpoint tests for Phase 8 AI Threat, Chatbot, Code Fix & Optimizer APIs."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sentinelx_security.app import DEFAULT_WORKER_DEV_TOKEN, app

client = TestClient(app, headers={"X-SentinelX-Worker-Token": DEFAULT_WORKER_DEV_TOKEN})


def test_engines_endpoint_marks_ai_engine_active() -> None:
    res = client.get("/api/v1/engines")
    assert res.status_code == 200
    engines = {item["id"]: item for item in res.json()["engines"]}
    assert engines["ai-engine"]["status"] == "ACTIVE"
    assert "THREAT_INTELLIGENCE" in engines["ai-engine"]["capabilities"]
    assert "AI_CODE_FIX" in engines["ai-engine"]["capabilities"]
    assert "AI_CODE_OPTIMIZER" in engines["ai-engine"]["capabilities"]


def test_ai_threats_fix_optimize_and_chat_endpoints() -> None:
    threat_res = client.post(
        "/api/v1/ai/threats",
        json={
            "project_key": "AI_LAB",
            "vulnerabilities": [
                {
                    "id": 7,
                    "title": "Potentially injectable dynamic SQL query string",
                    "severity": "CRITICAL",
                    "cvss_score": 9.1,
                    "cwe_id": "CWE-89",
                    "file_path": "dao.py",
                    "line_number": 3,
                }
            ],
        },
    )
    assert threat_res.status_code == 200
    assert threat_res.json()["risk_level"] == "CRITICAL"

    fix_res = client.post(
        "/api/v1/ai/fix-code",
        json={
            "code": 'cursor.execute(f"SELECT * FROM accounts WHERE id = {uid}")',
            "language": "python",
            "file_path": "dao.py",
            "line_number": 1,
        },
    )
    assert fix_res.status_code == 200
    assert "%s" in fix_res.json()["fixed_code"]

    opt_res = client.post(
        "/api/v1/ai/optimize-code",
        json={
            "code": "SELECT * FROM assessments;",
            "language": "sql",
        },
    )
    assert opt_res.status_code == 200
    assert opt_res.json()["optimizations_count"] == 1

    chat_res = client.post(
        "/api/v1/ai/chat",
        json={
            "message": "Analyze threats in AI_LAB",
            "project_key": "AI_LAB",
            "vulnerabilities": [
                {
                    "id": 7,
                    "title": "SQL Injection",
                    "severity": "CRITICAL",
                    "cvss_score": 9.1,
                    "cwe_id": "CWE-89",
                }
            ],
        },
    )
    assert chat_res.status_code == 200
    assert chat_res.json()["intent"] == "THREAT_ANALYSIS"
    assert "VULN#7" in chat_res.json()["referenced_ids"]
