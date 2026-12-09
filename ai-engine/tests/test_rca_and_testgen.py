"""Unit tests for Pydantic evidence-grounded RCA and Human-Reviewed AI Test Generator."""

from __future__ import annotations

from sentinelx_ai import (
    AiTestGenerationReport,
    RootCauseAnalysisReport,
    analyze_root_causes,
    answer_copilot_chat,
    generate_test_cases,
)


def test_evidence_grounded_rca_correlates_signals_and_validates_schema() -> None:
    raw = analyze_root_causes(
        project_key="RCA_DEMO",
        target_url="http://127.0.0.1:8080",
        vulnerabilities=[
            {
                "id": 12,
                "rule_id": "api.bfla.admin-endpoint-unprotected",
                "title": "Admin endpoint accessible without JWT verification",
                "severity": "CRITICAL",
                "scan_type": "API_SECURITY",
                "endpoint_url": "http://127.0.0.1:8080/api/admin/users",
            },
            {
                "id": 15,
                "rule_id": "CVE-2021-44228",
                "title": "Log4j RCE",
                "severity": "CRITICAL",
                "scan_type": "SCA",
                "in_cisa_kev": True,
                "file_path": "pom.xml",
            },
        ],
        bugs=[
            {
                "id": 4,
                "bug_key": "BUG-401",
                "title": "Admin settings API crashed with NullPointerException",
                "severity": "HIGH",
                "status": "OPEN",
            }
        ],
        executions=[
            {
                "case_key": "QA-UI-01",
                "status": "PASSED",
                "healed_locator_count": 1,
                "healing_summary": "#old-submit -> [data-testid='submit-btn'] (DOM_EXACT_TESTID)",
            },
            {
                "case_key": "QA-API-01",
                "status": "FAILED",
                "failure_category": "APP_DEFECT",
                "failure_reason": "GET /api/admin/users returned HTTP 500",
            },
        ],
        logs=[
            "WARN HTTP 401 unauthorized Bearer token Bearer sx_live_abcdef123456",
            "ERROR HTTP 500 java.lang.NullPointerException in AdminController",
        ],
    )
    validated = RootCauseAnalysisReport.model_validate(raw)
    assert validated.faithfulness_score == 1.0
    categories = {h.category for h in validated.hypotheses}
    assert {"LOCATOR_DRIFT", "AUTH_MISCONFIG", "APP_BUG", "DEP_VULN"}.issubset(categories)
    for hyp in validated.hypotheses:
        assert hyp.evidence_level in {"OBSERVED", "CONFIRMED", "INFERRED", "HYPOTHESIS"}
        assert len(hyp.evidence_refs) >= 1
    serialized = str(raw)
    assert "sx_live_abcdef123456" not in serialized


def test_ai_test_generator_deduplicates_and_blocks_destructive_specs() -> None:
    report = generate_test_cases(
        project_key="GEN_LAB",
        target_url="http://127.0.0.1:8080",
        vulnerabilities=[
            {
                "id": 21,
                "rule_id": "api.bfla.header-override-bypass",
                "title": "Header override bypass on /api/admin",
                "severity": "CRITICAL",
                "endpoint_url": "http://127.0.0.1:8080/api/admin",
            }
        ],
        bugs=[
            {
                "id": 9,
                "bug_key": "BUG-9",
                "title": "Checkout summary total NaN",
                "severity": "HIGH",
                "status": "OPEN",
            }
        ],
        discovered_endpoints=["http://127.0.0.1:8080/api/health"],
        existing_test_titles=["AuthZ boundary verification on /api/admin"],
        candidate_prompts=[
            "Verify account dashboard loads cleanly",
            "Run DROP TABLE users against production database",
        ],
    )
    validated = AiTestGenerationReport.model_validate(report)
    assert validated.skipped_duplicate_count >= 1
    assert validated.skipped_destructive_count >= 1
    assert validated.generated_count >= 2
    assert all(spec.requires_human_review is True for spec in validated.test_cases)
    assert all(spec.review_status == "PENDING_REVIEW" for spec in validated.test_cases)

    rca_chat = answer_copilot_chat(
        message="What is the root cause of the 500 error?",
        project_key="GEN_LAB",
        bugs=[{"id": 9, "bug_key": "BUG-9", "title": "Server 500", "status": "OPEN"}],
        logs=["ERROR HTTP 500 NullPointerException"],
    )
    assert rca_chat["intent"] == "ROOT_CAUSE_ANALYSIS"
    assert rca_chat["root_cause_report"] is not None

    clean_rca = analyze_root_causes(project_key="CLEAN_NONE")
    assert clean_rca["primary_category"] == "CLEAN"
    assert clean_rca["faithfulness_score"] is None

    gen_chat = answer_copilot_chat(
        message="Generate regression tests for open issues",
        project_key="GEN_LAB",
        target_url="http://127.0.0.1:8080",
        bugs=[{"id": 9, "bug_key": "BUG-9", "title": "Server 500", "status": "OPEN"}],
    )
    assert gen_chat["intent"] == "TEST_GENERATION"
    assert gen_chat["generated_tests"] is not None
