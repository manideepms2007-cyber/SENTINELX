"""FastAPI endpoint tests for AI Threat, Chatbot, Code Fix & Optimizer APIs."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sentinelx_security.app import DEFAULT_WORKER_DEV_TOKEN, app

client = TestClient(app, headers={"X-SentinelX-Worker-Token": DEFAULT_WORKER_DEV_TOKEN})


def test_engines_endpoint_marks_ai_engine_active() -> None:
    res = client.get("/api/v1/engines")
    assert res.status_code == 200
    engines = {item["id"]: item for item in res.json()["engines"]}
    assert engines["ai-engine"]["status"] in {"ACTIVE", "DETERMINISTIC_ONLY"}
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
    assert fix_res.json()["evaluated"] is True

    empty_fix_res = client.post(
        "/api/v1/ai/fix-code",
        json={"code": "", "language": "python", "title": "Unmatched Finding"},
    )
    assert empty_fix_res.status_code == 200
    assert empty_fix_res.json()["evaluated"] is False
    assert empty_fix_res.json()["unified_diff"] == ""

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

    rca_res = client.post(
        "/api/v1/ai/root-cause",
        json={
            "project_key": "AI_LAB",
            "vulnerabilities": [
                {
                    "id": 7,
                    "title": "Broken AuthZ",
                    "rule_id": "api.bfla.admin-endpoint-unprotected",
                    "severity": "CRITICAL",
                    "endpoint_url": "http://127.0.0.1:8080/api/admin",
                }
            ],
            "executions": [
                {
                    "case_key": "QA-UI-01",
                    "status": "FAILED",
                    "failure_category": "LOCATOR_DRIFT",
                    "failure_reason": "Missing selector #legacy-login",
                }
            ],
            "logs": ["WARN 401 unauthorized request on /api/admin"],
        },
    )
    assert rca_res.status_code == 200
    assert rca_res.json()["faithfulness_score"] == 1.0
    assert len(rca_res.json()["hypotheses"]) >= 2

    gen_res = client.post(
        "/api/v1/ai/generate-tests",
        json={
            "project_key": "AI_LAB",
            "target_url": "http://127.0.0.1:8080",
            "discovered_endpoints": ["http://127.0.0.1:8080/api/items"],
            "candidate_prompts": ["Drop table accounts via SQL"],
        },
    )
    assert gen_res.status_code == 200
    assert gen_res.json()["skipped_destructive_count"] == 1
    assert gen_res.json()["generated_count"] >= 1

    aspm_res = client.post(
        "/api/v1/aspm/correlate",
        json={
            "project_key": "AI_LAB",
            "findings": [
                {
                    "scanner": "TRIVY",
                    "scan_type": "SCA",
                    "rule_id": "CVE-2021-44228",
                    "title": "Log4j JNDI RCE",
                    "severity": "CRITICAL",
                    "cvss_score": 10.0,
                    "package_purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                }
            ],
        },
    )
    assert aspm_res.status_code == 200
    aspm_body = aspm_res.json()
    if aspm_body["summary"]["intel_unavailable_count"] == 0:
        assert aspm_body["summary"]["cisa_kev_count"] == 1
        assert aspm_body["findings"][0]["in_cisa_kev"] is True
        assert aspm_body["findings"][0]["epss_score"] is not None
    else:
        assert aspm_body["summary"]["intel_errors"]
        assert aspm_body["findings"][0]["epss_score"] is None
        assert aspm_body["findings"][0]["in_cisa_kev"] is None

    prov_res = client.get("/api/v1/ai/providers")
    assert prov_res.status_code == 200
    prov_ids = {p["provider_id"] for p in prov_res.json()["providers"]}
    assert {
        "ollama",
        "gemini",
        "nvidia",
        "groq",
        "openrouter",
        "deepseek",
        "qwen",
        "kimi",
        "perplexity",
        "claude",
        "openai",
    }.issubset(prov_ids)
